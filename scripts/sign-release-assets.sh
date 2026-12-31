#!/usr/bin/env bash
set -euo pipefail

# Sign release checksum files with the offline ed25519 release key.
# For each <bundle>.tar.gz.sha256 argument this writes
# <bundle>.tar.gz.sha256.sig (raw 64-byte ed25519 signature over the
# checksum file bytes). Upload the .sig files as release assets next
# to the bundles; install/upgrade scripts verify them against the
# public key built into the scripts before trusting the checksum.
#
# Usage: RSNODE_SIGNING_KEY=/path/to/private.pem sign-release-assets.sh dist/*.sha256
# The private key must never be committed to this repository.
#
# The derived public key is compared against RSNODE_RELEASE_PUBKEYS
# built into install.sh next to this script: signing with the
# wrong key used to self-verify happily and only fail on user
# machines. A mismatch refuses to sign anything.
#
# Pre-publish gate (no private key needed):
#   sign-release-assets.sh --verify-only dist/*.sha256
# verifies every <sha256>.sig exists and validates against the
# built-in public keys. Run it on the downloaded draft assets
# (sha256 + sig) before publishing the draft; a missing or
# invalid signature for any architecture fails the gate.

verify_only=0
allow_subset=0
while [[ "${1:-}" == "--verify-only" || "${1:-}" == "--allow-subset" ]]; do
  # audit26 L13: duplicate flags fail instead of last-wins.
  if [[ "$1" == "--verify-only" ]]; then
    [[ "$verify_only" -eq 0 ]] || { echo "Duplicate --verify-only" >&2; exit 1; }
    verify_only=1
  else
    [[ "$allow_subset" -eq 0 ]] || { echo "Duplicate --allow-subset" >&2; exit 1; }
    allow_subset=1
  fi
  shift
done
for _arg in "$@"; do
  case "$_arg" in
    --*) echo "Unknown or misplaced flag: $_arg (flags must come first)" >&2; exit 1 ;;
  esac
done
if [[ "$allow_subset" -eq 1 && "$verify_only" -eq 0 ]]; then
  echo "--allow-subset is only valid with --verify-only" >&2
  exit 1
fi
key="${RSNODE_SIGNING_KEY:-}"
if [[ "$verify_only" -eq 0 ]]; then
  if [[ -z "$key" || ! -f "$key" ]]; then
    echo "Set RSNODE_SIGNING_KEY to the offline ed25519 private key PEM path" >&2
    exit 1
  fi
  if [[ -L "$key" ]]; then
    echo "Signing key $key is a symlink; point RSNODE_SIGNING_KEY at the real key file" >&2
    exit 1
  fi
fi
if [[ $# -eq 0 ]]; then
  echo "Usage: $0 [--verify-only] <bundle>.tar.gz.sha256 [...]" >&2
  exit 1
fi
command -v openssl >/dev/null 2>&1 || { echo "Missing required command: openssl" >&2; exit 1; }
# audit24 L19: macOS has shasum, not sha256sum.
sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    echo "Missing required command: sha256sum or shasum" >&2
    return 1
  fi
}

# Built-in release public keys, parsed from install.sh beside
# this script (the same list installers verify against).
# audit22 L11: resolve a symlinked invocation to the real
# script directory (install.sh lives beside the real file).
_sign_src="${BASH_SOURCE[0]}"
# audit23 L11: portable symlink resolution (BSD readlink
# has no -f; loop one hop at a time).
_sign_hops=0
while [[ -L "$_sign_src" ]]; do
  _sign_hops=$((_sign_hops + 1))
  if [[ "$_sign_hops" -gt 40 ]]; then
    echo "Too many symlink hops resolving $0" >&2; exit 1
  fi
  _sign_link="$(readlink "$_sign_src")"
  case "$_sign_link" in
    /*) _sign_src="$_sign_link" ;;
    *) _sign_src="$(dirname -- "$_sign_src")/$_sign_link" ;;
  esac
done
script_dir="$(cd -- "$(dirname -- "$_sign_src")" && pwd -P)"
# audit25 M2: a symlinked install.sh must not redirect the
# trusted-key parse.
# audit26 M1: parse all three lone scripts, require equal key
# sets, quote-aware comment stripping, and fail closed on any
# executable mention outside the marker block (a read on the
# same line no longer whitewashes an append after it).
parse_pubkeys() {
  # audit28 H/M01 structural, not pattern-chasing:
  # 1. The marker block must be the first executable thing in
  #    the script: before BEGIN only shebang/blank/comments
  #    and the exact `set -euo pipefail` may appear. No
  #    if/function/subshell/heredoc/string/exec/&& can wrap
  #    it, so dead-block shapes are impossible by position.
  # 2. Backslash-newline continuations are joined before any
  #    scan, so a name split across lines is seen whole.
  #    audit29 M29-01: a pure comment line never joins (bash
  #    comments do not continue), and \v/\f are rejected
  #    anywhere (bash does not treat them as blank).
  # 3. audit29 H29: outside the block every line is scanned
  #    after normalization -- quotes and backslashes removed,
  #    $'...' escape spellings (\xNN, \uNNNN, \NNN) expanded --
  #    so a name assembled from any number of quoted/escaped
  #    fragments (export 'RSNODE_'RELEASE'_PUB'KEYS=...) is
  #    seen whole and rejected on the PUBKEYS/RSNODE_RELEASE
  #    substring. Only the exact read template and an exact
  #    readonly hardening line may mention it (audit30:
  #    comment mentions after the block are refused too). Dynamic name construction with no literal
  #    fragment (eval/printf -v/indirect) remains a recorded
  #    principle blind spot of a text parser; the script is
  #    never executed here to check (that would run a
  #    possibly-tampered installer on the sign host).
  awk '
    function fail(msg) { printf "sign parse: line %d: %s\n", start_nr, msg > "/dev/stderr"; bad = 1 }
    function hexval(c) {
      if (c >= "0" && c <= "9") return c + 0
      c = tolower(c)
      return index("abcdef", c) + 9
    }
    # audit30 H30-1: EXPAND $'...'/printf escape spellings
    # (\xNN max 2, \uNNNN max 4, \UNNNNNNNN max 8, \NNN octal
    # max 3) into the character bash would produce, instead
    # of deleting them (deletion let two encoded chars break
    # both skeleton substrings at once).
    function norm(s,   out, i, c, n, v, k, d) {
      out = ""
      for (i = 1; i <= length(s); i++) {
        c = substr(s, i, 1)
        if (c == "\\" && i < length(s)) {
          n = substr(s, i + 1, 1)
          if (n == "x" || n == "u" || n == "U") {
            k = (n == "x") ? 2 : ((n == "u") ? 4 : 8)
            v = 0; d = 0
            while (d < k && substr(s, i + 2 + d, 1) ~ /[0-9a-fA-F]/) {
              v = v * 16 + hexval(substr(s, i + 2 + d, 1)); d++
            }
            if (d > 0) {
              out = out ((v > 0 && v < 128) ? sprintf("%c", v) : "?")
              i += 1 + d
              continue
            }
          } else if (n ~ /[0-7]/) {
            v = 0; d = 0
            while (d < 3 && substr(s, i + 1 + d, 1) ~ /[0-7]/) {
              v = v * 8 + substr(s, i + 1 + d, 1); d++
            }
            out = out ((v > 0 && v < 128) ? sprintf("%c", v) : "?")
            i += d
            continue
          }
          i++
          c = n
        }
        if (c == "\"" || c == "\047" || c == "\\") continue
        out = out c
      }
      return out
    }
    function joined(   line, t, n, nxt) {
      line = $0
      # Pure comment lines do not continue in bash.
      if (line ~ /^[ \t]*#/) return line
      while (1) {
        t = line; n = 0
        while (substr(t, length(t), 1) == "\\") { n++; t = substr(t, 1, length(t) - 1) }
        if (n % 2 == 1 && (getline nxt) > 0) { line = substr(line, 1, length(line) - 1) nxt; continue }
        break
      }
      return line
    }
    BEGIN { state = 0; vt = sprintf("%c", 11); ff = sprintf("%c", 12) }
    {
      start_nr = NR
      raw = joined()
      if (index(raw, vt) || index(raw, ff)) { fail("vertical-tab/form-feed byte in script"); next }
      if (state == 0) {
        if (raw ~ /^# BEGIN RSNODE_RELEASE_PUBKEYS( \(sign-release-assets\.sh parses only this block\))?[ \t]*$/) { state = 1; next }
        if (raw ~ /^#!/) {
          if (raw ~ /^#![ \t]*\/usr\/bin\/env[ \t]+bash[ \t]*$/ || raw ~ /^#![ \t]*\/bin\/bash[ \t]*$/) next
          fail("unrecognized shebang before pubkey block"); next
        }
        if (raw ~ /^[ \t]*$/) next
        if (raw == "set -euo pipefail") next
        if (raw ~ /^[ \t]*#/) next
        fail("executable line before pubkey block: " raw); next
      }
      if (state == 1) {
        if (raw ~ /^RSNODE_RELEASE_PUBKEYS=\([ \t]*$/) { state = 2; next }
        fail("expected array assignment after BEGIN"); next
      }
      if (state == 2) {
        if (raw ~ /^[ \t]*\)[ \t]*$/) { state = 3; next }
        if (raw ~ /^[ \t]*$/) next
        if (raw ~ /^[ \t]*#/) next
        if (raw ~ /^[ \t]*"[0-9a-fA-F]{64}"[ \t]*$/) {
          token = raw; gsub(/[ \t"]/, "", token)
          keys[++nkeys] = tolower(token); next
        }
        if (raw ~ /^[ \t]*\047[0-9a-fA-F]{64}\047[ \t]*$/) {
          token = raw; gsub(/[ \t\047]/, "", token)
          keys[++nkeys] = tolower(token); next
        }
        fail("non-key line inside pubkey block"); next
      }
      if (state == 3) {
        if (raw ~ /^# END RSNODE_RELEASE_PUBKEYS[ \t]*$/) { state = 4; next }
        fail("expected END marker"); next
      }
      # state 4: after block
      trimmed = raw; sub(/^[ \t]+/, "", trimmed); sub(/[ \t]+$/, "", trimmed)
      if (trimmed == "for pubkey in \"${RSNODE_RELEASE_PUBKEYS[@]}\"; do") next
      if (trimmed == "readonly RSNODE_RELEASE_PUBKEYS") next
      # audit30 H30-2: no pure-comment exemption after the
      # block -- a "# ..." line inside a multi-line double
      # quote / ${...} is string content whose expansions
      # still execute. Comment mentions are refused too
      # (fail-closed; maintenance notes belong in the block).
      # audit30 H30-3: skeleton is case-folded, so a fully
      # literal lowercase name transformed at runtime
      # (${n^^}, ${n@U}, declare -u, tr) is still seen;
      # RSNODE...KEYS with filler between and the reversed
      # spellings cover ${n//X/} deletion and rev shapes.
      skeleton = norm(raw); gsub(/[^A-Za-z0-9]/, "", skeleton)
      folded = toupper(skeleton)
      if (skeleton ~ /RSNODERELEASE/ || folded ~ /PUBKEYS|RSNODE.*KEYS|SYEKBUP/) { fail("pubkey mention outside block"); next }
    }
    END {
      if (bad || state != 4 || nkeys == 0) exit 2
      for (i = 1; i <= nkeys; i++) print keys[i]
    }
  ' "$1"
}
builtin_pubkeys=()
for _pubkey_script in install.sh install-openrc.sh upgrade.sh; do
  if [[ -L "$script_dir/$_pubkey_script" || ! -f "$script_dir/$_pubkey_script" ]]; then
    echo "Refusing to parse pubkeys from symlinked/missing $script_dir/$_pubkey_script" >&2
    exit 1
  fi
  if ! _parsed_keys="$(parse_pubkeys "$script_dir/$_pubkey_script" | sort -u)"; then
    echo "Cannot parse RSNODE_RELEASE_PUBKEYS from $script_dir/$_pubkey_script (parser rejected the script shape; see line above)" >&2
    exit 1
  fi
  if [[ -z "$_parsed_keys" ]]; then
    echo "Cannot parse RSNODE_RELEASE_PUBKEYS from $script_dir/$_pubkey_script (no keys in marker block)" >&2
    exit 1
  fi
  if [[ "${#builtin_pubkeys[@]}" -eq 0 ]]; then
    while IFS= read -r line; do builtin_pubkeys+=("$line"); done <<<"$_parsed_keys"
  elif [[ "$_parsed_keys" != "$(printf '%s\n' "${builtin_pubkeys[@]}" | sort -u)" ]]; then
    echo "RSNODE_RELEASE_PUBKEYS differs between install.sh and $_pubkey_script" >&2
    exit 1
  fi
done

# Refuse a group/other-readable private key.
if [[ "$verify_only" -eq 0 ]]; then
key_mode="$(stat -c '%a' "$key" 2>/dev/null || stat -f '%Lp' "$key" 2>/dev/null || echo '')"
case "$key_mode" in
  ''|*[!0-9]*) echo "Cannot stat signing key permissions" >&2; exit 1 ;;
esac
# audit20 L10: exactly 600 or 400 (mask also allowed 000/200).
if [[ "$key_mode" != "600" && "$key_mode" != "400" && "$key_mode" != "0600" && "$key_mode" != "0400" ]]; then
  echo "Signing key $key must be mode 600 or 400 (mode $key_mode); chmod 600 it first" >&2
  exit 1
fi
# audit24 L19: mode bits say nothing about owner or ACLs --
# a 600 key owned by someone else, or with a named-user ACL
# grant, is readable beyond the signer.
key_owner="$(stat -c '%u' "$key" 2>/dev/null || stat -f '%u' "$key" 2>/dev/null || echo '')"
if [[ "$key_owner" != "$(id -u)" ]]; then
  echo "Signing key $key is not owned by the current user; refusing" >&2
  exit 1
fi
if command -v getfacl >/dev/null 2>&1; then
  _key_acl="$(getfacl -cp "$key" 2>/dev/null)" || {
    echo "Cannot read ACLs of signing key $key; refusing" >&2; exit 1; }
  if printf '%s\n' "$_key_acl" | grep -Eq '^(user|group):[^:]+:.*r'; then
    echo "Signing key $key has an ACL read grant; refusing" >&2
    exit 1
  fi
fi
fi

# Validate every input before signing any, so a bad argument
# cannot leave a half-signed release set.
# audit25 L17: associative arrays need bash 4+.
if [[ "${BASH_VERSINFO[0]:-0}" -lt 4 ]]; then echo "sign-release-assets.sh requires bash 4+" >&2; exit 1; fi
declare -A seen=()
unique_files=()
for sha256_file in "$@"; do
  [[ -f "$sha256_file" && ! -L "$sha256_file" ]] || { echo "Not a regular file: $sha256_file" >&2; exit 1; }
  case "$sha256_file" in
    *.tar.gz.sha256) ;;
    *) echo "Refusing to sign non-bundle checksum file: $sha256_file" >&2; exit 1 ;;
  esac
  # Checksum file must contain exactly one "<64-hex>  <name>" line.
  if ! awk 'NF != 2 || length($1) != 64 || $1 ~ /[^0-9a-fA-F]/ {bad=1} END {exit (bad || NR != 1)}' "$sha256_file"; then
    echo "Malformed checksum file: $sha256_file" >&2; exit 1
  fi
  # The recorded name must be the bundle this checksum file is
  # named for: installers bind the signed name to the asset
  # they downloaded, so signing a mismatched pair would either
  # break installs or bless a replayable checksum.
  recorded_name="$(awk 'NR == 1 {print $2}' "$sha256_file")"
  recorded_name="${recorded_name#\*}"
  expected_name="$(basename -- "${sha256_file%.sha256}")"
  # Exact name (optionally ./-prefixed): a path-qualified
  # recorded name would bind the signature to a name the
  # installer never downloads.
  if [[ "$recorded_name" != "$expected_name" && "$recorded_name" != "./$expected_name" ]]; then
    echo "Checksum file $sha256_file names $recorded_name, not $expected_name; refusing to sign" >&2
    exit 1
  fi
  # Dedup by canonical path: dist/x.sha256 and ./dist/x.sha256
  # are the same file and must sign once.
  canonical="$(cd -- "$(dirname -- "$sha256_file")" && pwd -P)/$(basename -- "$sha256_file")"
  # audit16 L22: hardlinks to the same file dedupe by inode.
  inode="$(stat -c '%d:%i' "$sha256_file" 2>/dev/null || stat -f '%d:%i' "$sha256_file" 2>/dev/null || echo "$canonical")"
  [[ -n "${seen[$canonical]:-}" || -n "${seen[inode:$inode]:-}" ]] && continue
  seen[$canonical]=1
  seen[inode:$inode]=1
  unique_files+=("$sha256_file")
done
# Build a PEM for a raw built-in pubkey hex (SPKI DER prefix,
# same construction as the installers).
write_pubkey_pem() {
  local pubkey="$1" out="$2" der_hex i byte der_tmp
  der_hex="302a300506032b6570032100${pubkey}"
  # Unpredictable DER path (audit14 L-21): "${out}.der" was a
  # guessable sibling a pre-planted symlink could redirect.
  der_tmp="$(mktemp)"
  for ((i = 0; i < ${#der_hex}; i += 2)); do
    byte="${der_hex:i:2}"
    # shellcheck disable=SC2059
    printf "\x${byte}" >> "$der_tmp"
  done
  # Truncate first and propagate openssl's exit code
  # (audit13 L-15): a failed conversion must not leave a
  # previous key's PEM in place for the verify loop.
  : > "$out"
  local rc=0
  openssl pkey -pubin -inform DER -in "$der_tmp" -out "$out" >/dev/null 2>&1 || rc=$?
  rm -f "$der_tmp"
  return "$rc"
}

if [[ "$allow_subset" -eq 0 ]]; then
  # Sign and verify must both see the complete asset set
  # (audit13 L-15, audit14 L-21): 4 suffixes x (rsnode +
  # noders), one tag. Signing a subset left a half-signed
  # release that looked complete.
  if [[ "${#unique_files[@]}" -ne 8 ]]; then
    echo "expects exactly 8 checksum files (4 architectures x rsnode/noders), got ${#unique_files[@]}; --verify-only --allow-subset verifies a partial set deliberately" >&2
    exit 1
  fi
  declare -A combos=()
  gate_tag=""
  for sha256_file in "${unique_files[@]}"; do
    base="$(basename -- "$sha256_file")"
    if [[ "$base" =~ ^(rsnode|noders)-(.+)-(linux-amd64-musl|linux-arm64-musl|linux-amd64|linux-arm64)\.tar\.gz\.sha256$ ]]; then
      combos["${BASH_REMATCH[1]}-${BASH_REMATCH[3]}"]=1
      if [[ -z "$gate_tag" ]]; then gate_tag="${BASH_REMATCH[2]}";
      elif [[ "$gate_tag" != "${BASH_REMATCH[2]}" ]]; then
        echo "checksum set mixes release tags ($gate_tag vs ${BASH_REMATCH[2]}); refusing" >&2
        exit 1
      fi
    else
      echo "checksum file does not match the release asset naming: $base" >&2
      exit 1
    fi
  done
  if [[ "${#combos[@]}" -ne 8 ]]; then
    echo "checksum set is missing architecture/name combinations (${#combos[@]}/8 present); refusing" >&2
    exit 1
  fi
  # audit15 L-25: complete set must live in one directory and
  # each tarball must exist and match its checksum, so signing
  # cannot bless a set whose bundles are absent/mismatched.
  gate_dir=""
  for sha256_file in "${unique_files[@]}"; do
    dir="$(cd -- "$(dirname -- "$sha256_file")" && pwd -P)"
    if [[ -z "$gate_dir" ]]; then gate_dir="$dir";
    elif [[ "$gate_dir" != "$dir" ]]; then
      echo "checksum set spans multiple directories; refusing" >&2
      exit 1
    fi
    # Signing must see the bundles; --verify-only runs on a
    # sha256+sig-only download (release checklist), so there
    # the tarball check is skipped deliberately.
    [[ "$verify_only" -eq 1 ]] && continue
    bundle="${sha256_file%.sha256}"
    if [[ ! -f "$bundle" || -L "$bundle" ]]; then
      echo "bundle for $sha256_file is missing: $bundle" >&2
      exit 1
    fi
    recorded_hash="$(awk 'NR == 1 {print $1}' "$sha256_file")"
    actual_hash="$(sha256_of "$bundle")"
    if [[ "${recorded_hash,,}" != "${actual_hash,,}" ]]; then
      echo "bundle $bundle does not match its checksum file; refusing" >&2
      exit 1
    fi
  done
fi
if [[ "$verify_only" -eq 1 ]]; then
  pub_tmp="$(mktemp)"
  trap 'rm -f "$pub_tmp"' EXIT
  failures=0
  for sha256_file in "${unique_files[@]}"; do
    sig_file="${sha256_file}.sig"
    if [[ ! -f "$sig_file" || -L "$sig_file" ]]; then
      echo "MISSING signature: $sig_file" >&2
      failures=$((failures + 1))
      continue
    fi
    verified=0
    for pubkey in "${builtin_pubkeys[@]}"; do
      if write_pubkey_pem "$pubkey" "$pub_tmp" \
          && openssl pkeyutl -verify -pubin -inkey "$pub_tmp" -rawin \
               -in "$sha256_file" -sigfile "$sig_file" >/dev/null 2>&1; then
        verified=1
        break
      fi
    done
    if [[ "$verified" -eq 1 ]]; then
      echo "verified $sig_file"
    else
      echo "INVALID signature: $sig_file" >&2
      failures=$((failures + 1))
    fi
  done
  if [[ "$failures" -ne 0 ]]; then
    echo "$failures signature(s) missing/invalid; do not publish" >&2
    exit 1
  fi
  echo "all ${#unique_files[@]} signature(s) verified against built-in release keys"
  exit 0
fi

signed=()
tmp_sigs=()
pub_tmp="$(mktemp)"
# audit24 L19: tmp sigs are trap-cleaned; pre-existing .sig
# files are only replaced after EVERY new signature signs
# and self-verifies (a mid-set failure used to delete the
# old signatures it had already replaced).
trap 'rm -f "$pub_tmp" ${tmp_sigs[@]+"${tmp_sigs[@]}"}' EXIT
# audit16 L22: encrypted PEM must fail fast, never prompt;
# and the key must actually be ed25519 before tail-32 compare.
key_text="$(openssl pkey -in "$key" -passin pass: -text -noout 2>/dev/null || true)"
case "$key_text" in
  *ED25519*|*Ed25519*|*ed25519*) ;;
  *) echo "Signing key is not an unencrypted ed25519 private key; refusing" >&2; exit 1 ;;
esac
openssl pkey -in "$key" -passin pass: -pubout -out "$pub_tmp" >/dev/null 2>&1 || {
  echo "Cannot derive public key from signing key" >&2; exit 1; }
# The signing key must be one of the built-in release keys.
derived_pubkey="$(openssl pkey -in "$key" -passin pass: -pubout -outform DER 2>/dev/null | tail -c 32 | od -An -tx1 | tr -d ' \n')"
key_matches=0
for pubkey in "${builtin_pubkeys[@]}"; do
  if [[ "$derived_pubkey" == "$pubkey" ]]; then
    key_matches=1
    break
  fi
done
if [[ "$key_matches" -ne 1 ]]; then
  echo "Signing key public key ${derived_pubkey:-<underivable>} is not in RSNODE_RELEASE_PUBKEYS (install.sh); refusing to sign with the wrong key" >&2
  exit 1
fi
for sha256_file in "${unique_files[@]}"; do
  # A pre-existing .sig directory would swallow the mv and
  # report signed with no .sig file produced (audit13 L-15).
  if [[ -d "${sha256_file}.sig" || -L "${sha256_file}.sig" ]]; then
    echo "Refusing to sign: ${sha256_file}.sig exists and is not a regular file" >&2
    exit 1
  fi
done
for sha256_file in "${unique_files[@]}"; do
  tmp_sig="$(mktemp "$(dirname "$sha256_file")/.sig.XXXXXX")"
  tmp_sigs+=("$tmp_sig")
  if ! openssl pkeyutl -sign -inkey "$key" -passin pass: -rawin -in "$sha256_file" -out "$tmp_sig" \
      || ! openssl pkeyutl -verify -pubin -inkey "$pub_tmp" -rawin \
           -in "$sha256_file" -sigfile "$tmp_sig" >/dev/null 2>&1 \
      || ! chmod 644 "$tmp_sig"; then
    echo "Signing/self-verify failed for $sha256_file; existing signatures left untouched" >&2
    exit 1
  fi
done
_sig_i=0
for sha256_file in "${unique_files[@]}"; do
  tmp_sig="${tmp_sigs[$_sig_i]}"
  _sig_i=$((_sig_i + 1))
  # Re-check the destination right before mv (audit14 L-21 TOCTOU).
  if [[ -d "${sha256_file}.sig" || -L "${sha256_file}.sig" ]] \
      || ! mv "$tmp_sig" "${sha256_file}.sig"; then
    echo "Installing signature failed for $sha256_file" >&2
    exit 1
  fi
  signed+=("${sha256_file}.sig")
  echo "signed ${sha256_file}.sig"
done
tmp_sigs=()
