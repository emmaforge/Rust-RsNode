#!/usr/bin/env bash
# Bootstrap drift checks shared by CI and the release
# workflow (audit33 M33-1-1/M33-5-1: the release
# validate-ref job used to run only the installer guard,
# so a tag that never passed CI could ship a single-copy
# drifted bootstrap, an eval/source addition, or a glibc
# floor mismatch). Both workflows call this script plus
# check-installer-guards.py; keep the checks here, not
# duplicated in YAML, so the two paths cannot drift.
#
# Usage: check-bootstrap-drift.sh [repo-root]
set -euo pipefail

root="${1:-$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)}"
cd "$root"
tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT

extract() {
  # Every bootstrap block that is meant to be
  # identical across the three lone scripts,
  # including the built-in release public keys and
  # shared globals (audit14 L-22).
  # audit24 L17: append / indented / declare forms
  # of the pubkey array are part of the extract.
  # audit26 M1: markers must exist (anchored), and any
  # assignment/append mention anywhere is extracted.
  grep -Eq '^# BEGIN RSNODE_RELEASE_PUBKEYS( \(sign-release-assets\.sh parses only this block\))?[[:space:]]*$' "$1" || { echo "missing BEGIN marker in $1" >&2; exit 1; }
  grep -Eq '^# END RSNODE_RELEASE_PUBKEYS[[:space:]]*$' "$1" || { echo "missing END marker in $1" >&2; exit 1; }
  grep -E '(^|[^A-Za-z0-9_])((declare|typeset|local|readonly|export)([[:space:]]+-[a-zA-Z-]*)*[[:space:]]+)?RSNODE_RELEASE_PUBKEYS(\[[^]]*\])?\+?=' "$1" || true
  awk '/^# BEGIN RSNODE_RELEASE_PUBKEYS( \(sign-release-assets\.sh parses only this block\))?[[:space:]]*$/,/^# END RSNODE_RELEASE_PUBKEYS[[:space:]]*$/' "$1"
  # audit19 L15 + audit24 L17: shared header
  # defaults (any indent/declare form) in the file
  # header region, before the first function.
  awk '/^[A-Za-z_][A-Za-z0-9_]*\(\) \{/ {exit} {print}' "$1" | grep -E '^[[:space:]]*((declare|typeset|local|export)([[:space:]]+-[a-zA-Z]+)*[[:space:]]+)?(OLD_NAME|DEFAULT_REPOSITORY|GNU_GLIBC_FLOOR|REPOSITORY|COMMON_LIB_PATH|PREFIX|CONFIG_DIR|STATE_DIR|SERVICE_NAME|LEGACY_SERVICE_NAME|SERVICE_USER|SERVICE_GROUP|OPENRC_DIR|RUN_DIR|LOG_DIR|VERSION)=' || true
  # audit32 M32-1-2: bootstrap_release itself is in
  # the cross-script diff (it is byte-identical in
  # the three lone scripts; the per-script bundle
  # choice lives in bootstrap_bundle_script, probed
  # by the guard). Deleting the verify call in one
  # copy is drift here, in all copies it is caught
  # by the guard's behavioural probe below.
  for fn in acquire_install_lock verify_release_signature \
      extract_release_archive make_disk_tmp_root need_cmd \
      detect_asset_suffix resolve_release_tag \
      bundle_layout_ok cleanup bootstrap_release; do
    # audit16 L09: later redefinition overrides in
    # bash; exactly one definition may exist.
    # audit17 L08: count every bash definition form.
    defs="$(grep -Ec "^[[:space:]]*${fn}[[:space:]]*\\(\\)[[:space:]]*(\\{|\\()|^[[:space:]]*function[[:space:]]+${fn}([[:space:]]*\\(\\))?[[:space:]]*(\\{|\\()|^[[:space:]]*${fn}[[:space:]]*\\(\\)[[:space:]]*$" "$1" || true)"
    if [ "$defs" != "1" ]; then
      echo "expected exactly 1 definition of $fn in $1, found $defs" >&2
      exit 1
    fi
    # awk truncation guard: a missing/renamed
    # function must fail here, not extract empty
    # and diff clean against another empty extract.
    block="$(awk -v fn="$fn" '$0 ~ "^" fn "\\(\\) \\{" {p=1} p {print} p && /^\}/ {exit}' "$1")"
    if [ -z "$block" ] || [ "$(printf '%s' "$block" | tail -n 1)" != "}" ]; then
      echo "bootstrap extract failed for $fn in $1" >&2
      exit 1
    fi
    # audit15 L-26: a column-0 } inside a heredoc
    # truncates the extract; brace balance catches it.
    # audit23 L11: braces inside strings/comments
    # do not count toward balance.
    read -r opens closes <<EOF2
$(printf '%s' "$block" | python3 - <<'PYEOF'
import re, sys
text = sys.stdin.read()
# audit24 L17: heredoc bodies are data, not code --
# braces inside them do not count. Strip lines
# between <<EOF / <<'EOF' and the terminator.
lines, kept, heredoc = text.splitlines(), [], None
for line in lines:
    if heredoc is not None:
        if line.strip() == heredoc:
            heredoc = None
        continue
    kept.append(line)
    m = re.search(r"<<-?\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?", line)
    if m and '<<<' not in line:
        heredoc = m.group(1)
text = "\n".join(kept)
out, quote, i = [], None, 0
while i < len(text):
    ch = text[i]
    if quote:
        if ch == "\\" and quote == '"':
            i += 2; continue
        if ch == quote:
            quote = None
    elif ch in "'\"":
        quote = ch
    elif ch == "#" and (i == 0 or text[i-1] in " \t\n"):
        while i < len(text) and text[i] != "\n":
            i += 1
        continue
    else:
        out.append(ch)
    i += 1
body = "".join(out)
print(body.count("{"), body.count("}"))
PYEOF
)
EOF2
    if [ "$opens" -ne "$closes" ]; then
      echo "bootstrap extract truncated for $fn in $1 (braces $opens/$closes)" >&2
      exit 1
    fi
    printf '%s\n' "$block"
  done
  grep -F 'recorded_name="$(awk' "$1"
  grep -F 'Checksum file names' "$1"
}
# audit29 M18: single-source the pubkey contract --
# extract parse_pubkeys from the sign script itself
# and run it on all three lone scripts, instead of
# maintaining a weaker python copy that went green
# on shapes signing rejects (quoted-concat fragment
# names, comment continuations, key-line format).
sed -n '/^parse_pubkeys() {/,/^}$/p' scripts/sign-release-assets.sh > "$tmpdir"/parse-pubkeys.sh
if [ ! -s "$tmpdir"/parse-pubkeys.sh ]; then
  echo "parse_pubkeys extract from sign-release-assets.sh failed" >&2
  exit 1
fi
# shellcheck source=/dev/null
. "$tmpdir/parse-pubkeys.sh"
pubkey_sets=""
for file in scripts/install.sh scripts/install-openrc.sh scripts/upgrade.sh; do
  keys="$(parse_pubkeys "$file" | sort -u)" || { echo "pubkey contract rejected $file" >&2; exit 1; }
  if [ -z "$keys" ]; then echo "no pubkeys parsed from $file" >&2; exit 1; fi
  if [ -z "$pubkey_sets" ]; then pubkey_sets="$keys";
  elif [ "$keys" != "$pubkey_sets" ]; then echo "pubkey set drift in $file" >&2; exit 1; fi
done
extract scripts/install.sh > "$tmpdir"/bootstrap-install.txt
extract scripts/install-openrc.sh > "$tmpdir"/bootstrap-openrc.txt
extract scripts/upgrade.sh > "$tmpdir"/bootstrap-upgrade.txt
diff "$tmpdir"/bootstrap-install.txt "$tmpdir"/bootstrap-openrc.txt
diff "$tmpdir"/bootstrap-install.txt "$tmpdir"/bootstrap-upgrade.txt
# audit32 M32-1-2: load_common_or_bootstrap is
# identical in the two installers (upgrade.sh has
# no loader); diff it explicitly with the same
# definition-count/truncation checks.
for fn in load_common_or_bootstrap; do
  for file in scripts/install.sh scripts/install-openrc.sh; do
    defs="$(grep -Ec "^[[:space:]]*${fn}[[:space:]]*\\(\\)[[:space:]]*(\\{|\\()|^[[:space:]]*function[[:space:]]+${fn}([[:space:]]*\\(\\))?[[:space:]]*(\\{|\\()|^[[:space:]]*${fn}[[:space:]]*\\(\\)[[:space:]]*$" "$file" || true)"
    if [ "$defs" != "1" ]; then
      echo "expected exactly 1 definition of $fn in $file, found $defs" >&2
      exit 1
    fi
  done
  awk -v fn="$fn" '$0 ~ "^" fn "\\(\\) \\{" {p=1} p {print} p && /^\}/ {exit}' \
    scripts/install.sh > "$tmpdir"/bootstrap-loader.txt
  awk -v fn="$fn" '$0 ~ "^" fn "\\(\\) \\{" {p=1} p {print} p && /^\}/ {exit}' \
    scripts/install-openrc.sh > "$tmpdir"/bootstrap-loader-openrc.txt
  if [ ! -s "$tmpdir"/bootstrap-loader.txt ] || [ ! -s "$tmpdir"/bootstrap-loader-openrc.txt ]; then
    echo "bootstrap extract failed for $fn" >&2
    exit 1
  fi
  diff "$tmpdir"/bootstrap-loader.txt "$tmpdir"/bootstrap-loader-openrc.txt
done
# Fourth lock copy lives in the generated manager
# script inside install-common.sh; it must match too,
# with the same definition-count/truncation checks
# (audit17 L08).
for fn in acquire_install_lock need_cmd; do
  for file in scripts/install.sh scripts/lib/install-common.sh; do
    defs="$(grep -Ec "^[[:space:]]*${fn}[[:space:]]*\\(\\)[[:space:]]*(\\{|\\()|^[[:space:]]*function[[:space:]]+${fn}([[:space:]]*\\(\\))?[[:space:]]*(\\{|\\()|^[[:space:]]*${fn}[[:space:]]*\\(\\)[[:space:]]*$" "$file" || true)"
    if [ "$defs" != "1" ]; then
      echo "expected exactly 1 definition of $fn in $file, found $defs" >&2
      exit 1
    fi
  done
  awk -v fn="$fn" '$0 ~ "^" fn "\\(\\) \\{" {p=1} p {print} p && /^\}/ {exit}' \
    scripts/install.sh > "$tmpdir"/bootstrap-fn.txt
  awk -v fn="$fn" '$0 ~ "^" fn "\\(\\) \\{" {p=1} p {print} p && /^\}/ {exit}' \
    scripts/lib/install-common.sh > "$tmpdir"/bootstrap-fn-common.txt
  if [ ! -s "$tmpdir"/bootstrap-fn-common.txt ] || [ "$(tail -n 1 "$tmpdir"/bootstrap-fn-common.txt)" != "}" ]; then
    echo "bootstrap extract failed for $fn in install-common.sh" >&2
    exit 1
  fi
  diff "$tmpdir"/bootstrap-fn.txt "$tmpdir"/bootstrap-fn-common.txt
done
# audit17 L08: lone scripts hardcode the glibc floor;
# it must equal install-common's GNU_GLIBC_FLOOR.
floor="$(sed -n 's/^GNU_GLIBC_FLOOR="\([0-9.]*\)"/\1/p' scripts/lib/install-common.sh)"
if [ -z "$floor" ]; then
  echo 'GNU_GLIBC_FLOOR not found in install-common.sh' >&2
  exit 1
fi
for file in scripts/install.sh scripts/install-openrc.sh scripts/upgrade.sh; do
  if ! grep -q "version_at_least \"\$detected_glibc_version\" \"$floor\"" "$file"; then
    echo "glibc floor drift in $file (want $floor)" >&2
    exit 1
  fi
  # audit18 L14 + audit19 L15: dynamic redefinition
  # via eval would bypass the definition count; the
  # lone scripts use no eval at all, so refuse any.
  # audit24 L17: eval$IFS / "eval" forms count; the
  # nullglob-restore eval of a saved shopt line is
  # the one legitimate use.
  if grep -vE '^[[:space:]]*eval "\$_ng_saved_[0-9]+"[[:space:]]*$' "$file" | grep -Eq '(^|[[:space:];&|(`])eval([[:space:]]|$|\$\{?IFS)|(^|[[:space:];&|])(command|builtin)([[:space:]]+-[a-zA-Z]+)*[[:space:]]+(--+[[:space:]]+)?eval([[:space:]]|$)|\\eval([[:space:]]|$)|(^|[[:space:];&|])[A-Za-z_][A-Za-z0-9_]*=eval([[:space:];&|]|$)|["'"'"']ev["'"'"']+["'"'"']al["'"'"']|["'"'"']eval["'"'"']|e\\val([[:space:]]|$)' ; then
    echo "eval in bootstrap script $file" >&2
    exit 1
  fi
  # Only the bundle lib may be sourced.
  if grep -vE '^[[:space:]]*#' "$file" | grep -E '(^|[[:space:];&|(`])source[[:space:]]|(^|[[:space:];&|(`])\.[[:space:]][^[:space:]|]|(^|[[:space:];&|])(command|builtin)([[:space:]]+-[a-zA-Z]+)*[[:space:]]+(--+[[:space:]]+)?(source|\.)[[:space:]]|["'"'"']sou["'"'"']+["'"'"']rce["'"'"']' | grep -vE '^[[:space:]]*source "\$COMMON_LIB_PATH"[[:space:]]*$' | grep -q .; then
    echo "unexpected source in bootstrap script $file" >&2
    exit 1
  fi
done
# audit18 L14: release.yml floor and install-common
# detect logic are part of the same contract.
release_floor="$(sed -n 's/^  GNU_GLIBC_FLOOR: "\([0-9.]*\)"/\1/p' .github/workflows/release.yml)"
if [ "$release_floor" != "$floor" ]; then
  echo "glibc floor drift in release.yml (want $floor, got $release_floor)" >&2
  exit 1
fi
if ! grep -q 'version_at_least "$glibc_version" "$GNU_GLIBC_FLOOR"' scripts/lib/install-common.sh; then
  echo 'install-common detect no longer compares against GNU_GLIBC_FLOOR' >&2
  exit 1
fi

echo "bootstrap drift checks OK"
