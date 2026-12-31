#!/usr/bin/env bash
set -euo pipefail

BIN_NAME="${BIN_NAME:-rsnode}"
# audit22 L11: BIN_NAME is not a free choice -- only the
# shipped binary names may be packaged.
case "$BIN_NAME" in
  rsnode|noders) ;;
  *) echo "BIN_NAME must be rsnode or noders: $BIN_NAME" >&2; exit 1 ;;
esac
# audit22 L11: resolve repo root from the script location,
# not the caller's cwd.
# audit23 L11: resolve a symlinked invocation (portable
# readlink loop; BSD/macOS readlink has no -f).
_pkg_src="${BASH_SOURCE[0]}"
_pkg_hops=0
while [[ -L "$_pkg_src" ]]; do
  _pkg_hops=$((_pkg_hops + 1))
  if [[ "$_pkg_hops" -gt 40 ]]; then
    echo "Too many symlink hops resolving $0" >&2; exit 1
  fi
  _pkg_link="$(readlink "$_pkg_src")"
  case "$_pkg_link" in
    /*) _pkg_src="$_pkg_link" ;;
    *) _pkg_src="$(dirname -- "$_pkg_src")/$_pkg_link" ;;
  esac
done
_pkg_root="$(cd -- "$(dirname -- "$_pkg_src")/.." && pwd -P)"
if [[ ! -f "$_pkg_root/Cargo.toml" ]]; then
  echo "Cannot locate repo root from ${BASH_SOURCE[0]}" >&2
  exit 1
fi
cd "$_pkg_root"
# Pre-rename name, only for the legacy release-asset alias below
# so already-installed old upgraders can still fetch a bundle.
OLD_NAME="noders"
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
RELEASE_TAG=""
TARGET=""
ASSET_SUFFIX=""

usage() {
  cat <<'EOF'
Usage: package-release-bundle.sh --release-tag <tag> --target <rust-target> --asset-suffix <suffix>
EOF
}

if [[ "${BASH_VERSINFO[0]:-0}" -lt 4 ]]; then echo "package-release-bundle.sh requires bash 4+" >&2; exit 1; fi
declare -A seen_pkg=()
help_seen=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --release-tag|--target|--asset-suffix)
      # audit21 L09: empty first value must not bypass dup check.
      if [[ -n "${seen_pkg[$1]:-}" ]]; then
        echo "duplicate $1" >&2; exit 1
      fi
      seen_pkg["$1"]=1
      if [[ $# -lt 2 || -z "$2" ]]; then
        echo "$1 requires a value." >&2
        exit 1
      fi
      ;;
  esac
  case "$1" in
    --release-tag)
      [[ -z "$RELEASE_TAG" ]] || { echo "duplicate --release-tag" >&2; exit 1; }
      RELEASE_TAG="$2"
      shift 2
      ;;
    --target)
      [[ -z "$TARGET" ]] || { echo "duplicate --target" >&2; exit 1; }
      TARGET="$2"
      shift 2
      ;;
    --asset-suffix)
      [[ -z "$ASSET_SUFFIX" ]] || { echo "duplicate --asset-suffix" >&2; exit 1; }
      ASSET_SUFFIX="$2"
      shift 2
      ;;
    -h|--help)
      # audit33 L33-5-1: help does not mask an unknown,
      # duplicate or missing-value argument elsewhere.
      if [[ -n "${seen_pkg[--help]:-}" ]]; then
        echo "duplicate --help" >&2; exit 1
      fi
      seen_pkg[--help]=1
      help_seen=1
      shift
      ;;
    *)
      echo "Unknown argument: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

# audit33 L33-5-1: provided values are shape-checked even
# with --help; only the required-set check is skipped for
# a bare --help.
for value in "$RELEASE_TAG" "$TARGET" "$ASSET_SUFFIX" "$BIN_NAME"; do
  [[ -n "$value" ]] || continue
  if [[ ! "$value" =~ ^[A-Za-z0-9][A-Za-z0-9._+-]*$ ]] || [[ "$value" == *".."* ]]; then
    echo "Invalid value: $value" >&2
    exit 1
  fi
done
if [[ "$help_seen" -eq 1 ]]; then
  # A provided target/suffix pair must still pair up.
  if [[ -n "$TARGET" && -n "$ASSET_SUFFIX" ]]; then
    case "$ASSET_SUFFIX" in
      linux-amd64) [[ "$TARGET" == "x86_64-unknown-linux-gnu" ]] || { echo "Target $TARGET does not match suffix $ASSET_SUFFIX" >&2; exit 1; } ;;
      linux-amd64-musl) [[ "$TARGET" == "x86_64-unknown-linux-musl" ]] || { echo "Target $TARGET does not match suffix $ASSET_SUFFIX" >&2; exit 1; } ;;
      linux-arm64) [[ "$TARGET" == "aarch64-unknown-linux-gnu" ]] || { echo "Target $TARGET does not match suffix $ASSET_SUFFIX" >&2; exit 1; } ;;
      linux-arm64-musl) [[ "$TARGET" == "aarch64-unknown-linux-musl" ]] || { echo "Target $TARGET does not match suffix $ASSET_SUFFIX" >&2; exit 1; } ;;
      *) echo "Unknown asset suffix: $ASSET_SUFFIX" >&2; exit 1 ;;
    esac
  elif [[ -n "$ASSET_SUFFIX" ]]; then
    case "$ASSET_SUFFIX" in
      linux-amd64|linux-amd64-musl|linux-arm64|linux-arm64-musl) ;;
      *) echo "Unknown asset suffix: $ASSET_SUFFIX" >&2; exit 1 ;;
    esac
  fi
  usage
  exit 0
fi
[[ -n "$RELEASE_TAG" && -n "$TARGET" && -n "$ASSET_SUFFIX" ]] || {
  usage >&2
  exit 1
}

# target <-> suffix pairing (audit14 L-20): a musl binary in
# a gnu bundle (or arm64 in amd64) only fails on user machines.
case "$ASSET_SUFFIX" in
  linux-amd64) [[ "$TARGET" == "x86_64-unknown-linux-gnu" ]] || { echo "Target $TARGET does not match suffix $ASSET_SUFFIX" >&2; exit 1; } ;;
  linux-amd64-musl) [[ "$TARGET" == "x86_64-unknown-linux-musl" ]] || { echo "Target $TARGET does not match suffix $ASSET_SUFFIX" >&2; exit 1; } ;;
  linux-arm64) [[ "$TARGET" == "aarch64-unknown-linux-gnu" ]] || { echo "Target $TARGET does not match suffix $ASSET_SUFFIX" >&2; exit 1; } ;;
  linux-arm64-musl) [[ "$TARGET" == "aarch64-unknown-linux-musl" ]] || { echo "Target $TARGET does not match suffix $ASSET_SUFFIX" >&2; exit 1; } ;;
  *) echo "Unknown asset suffix: $ASSET_SUFFIX" >&2; exit 1 ;;
esac
# Old-tag residue in dist/ would ride into artifact upload
# (audit14 L-20): refuse rather than silently ship it.
if [[ -d dist ]]; then
  # audit15 L-24: exact expected names only (substring tag
  # match let异-tag bundles through), including .sha256/.sig
  # residue and nested files.
  residue=""
  while IFS= read -r -d '' found; do
    base="$(basename -- "$found")"
    case "$base" in
      "rsnode-${RELEASE_TAG}-linux-amd64.tar.gz"|"rsnode-${RELEASE_TAG}-linux-amd64.tar.gz.sha256"|"rsnode-${RELEASE_TAG}-linux-amd64.tar.gz.sha256.sig"|\
      "rsnode-${RELEASE_TAG}-linux-arm64.tar.gz"|"rsnode-${RELEASE_TAG}-linux-arm64.tar.gz.sha256"|"rsnode-${RELEASE_TAG}-linux-arm64.tar.gz.sha256.sig"|\
      "rsnode-${RELEASE_TAG}-linux-amd64-musl.tar.gz"|"rsnode-${RELEASE_TAG}-linux-amd64-musl.tar.gz.sha256"|"rsnode-${RELEASE_TAG}-linux-amd64-musl.tar.gz.sha256.sig"|\
      "rsnode-${RELEASE_TAG}-linux-arm64-musl.tar.gz"|"rsnode-${RELEASE_TAG}-linux-arm64-musl.tar.gz.sha256"|"rsnode-${RELEASE_TAG}-linux-arm64-musl.tar.gz.sha256.sig"|\
      "noders-${RELEASE_TAG}-linux-amd64.tar.gz"|"noders-${RELEASE_TAG}-linux-amd64.tar.gz.sha256"|"noders-${RELEASE_TAG}-linux-amd64.tar.gz.sha256.sig"|\
      "noders-${RELEASE_TAG}-linux-arm64.tar.gz"|"noders-${RELEASE_TAG}-linux-arm64.tar.gz.sha256"|"noders-${RELEASE_TAG}-linux-arm64.tar.gz.sha256.sig"|\
      "noders-${RELEASE_TAG}-linux-amd64-musl.tar.gz"|"noders-${RELEASE_TAG}-linux-amd64-musl.tar.gz.sha256"|"noders-${RELEASE_TAG}-linux-amd64-musl.tar.gz.sha256.sig"|\
      "noders-${RELEASE_TAG}-linux-arm64-musl.tar.gz"|"noders-${RELEASE_TAG}-linux-arm64-musl.tar.gz.sha256"|"noders-${RELEASE_TAG}-linux-arm64-musl.tar.gz.sha256.sig")
        # Same-tag assets from sibling suffix legs are fine,
        # but only at dist/ top level and never as symlinks
        # (audit19 L15: a sibling leg symlink passed residue).
        # audit20 L10: sibling assets must be regular
        # single-link files too (FIFO/hardlink residue).
        if [[ "$found" != "dist/$base" || -L "$found" || ! -f "$found" ]]; then
          residue="${residue}${found}"$'\n'
        else
          _links="$(stat -c %h "$found" 2>/dev/null || stat -f %l "$found" 2>/dev/null || echo 0)"
          [[ "$_links" == "1" ]] || residue="${residue}${found}"$'\n'
        fi
        ;;
      *) residue="${residue}${found}"$'\n' ;;
    esac
  done < <(find dist ! -type d -print0) # audit18 L14: any name, not just rsnode-*/noders-* -- artifact upload globs dist/*.tar.gz
  # audit17 L03: directory residue too (only this run's own
  # unpacked package dirs may pre-exist; they are rm -rf'd).
  while IFS= read -r -d '' found; do
    case "$found" in
      "dist/rsnode-${RELEASE_TAG}-linux-amd64"|"dist/rsnode-${RELEASE_TAG}-linux-arm64"|"dist/rsnode-${RELEASE_TAG}-linux-amd64-musl"|"dist/rsnode-${RELEASE_TAG}-linux-arm64-musl"|"dist/noders-${RELEASE_TAG}-linux-amd64"|"dist/noders-${RELEASE_TAG}-linux-arm64"|"dist/noders-${RELEASE_TAG}-linux-amd64-musl"|"dist/noders-${RELEASE_TAG}-linux-arm64-musl") ;;
      *) residue="${residue}${found}"$'\n' ;;
    esac
  done < <(find dist -mindepth 1 -maxdepth 1 -type d -print0) # audit18 L14: any directory residue
  if [[ -n "$residue" ]]; then
    echo "Refusing to package: dist/ holds unexpected bundle residue:" >&2
    printf '%s' "$residue" >&2
    exit 1
  fi
fi
package_dir="dist/rsnode-${RELEASE_TAG}-${ASSET_SUFFIX}"
# Refuse a pre-planted symlink: rm would remove only the link
# and the mkdir/cp below would write into its target.
if [[ -L "$package_dir" || -L dist ]]; then
  echo "Refusing symlinked package path: $package_dir" >&2
  exit 1
fi
# Output files too (audit14 L-20): tar/sha256 redirects must
# not follow a pre-planted symlink.
for output in "${package_dir}.tar.gz" "${package_dir}.tar.gz.sha256" \
    "dist/${OLD_NAME}-${RELEASE_TAG}-${ASSET_SUFFIX}.tar.gz" \
    "dist/${OLD_NAME}-${RELEASE_TAG}-${ASSET_SUFFIX}.tar.gz.sha256"; do
  if [[ -L "$output" ]]; then
    echo "Refusing symlinked package output: $output" >&2
    exit 1
  fi
  # audit17 L24: hardlink/FIFO outputs would be written
  # through / block; require plain single-link files.
  if [[ -e "$output" ]]; then
    # audit18 L14: GNU stat -c, BSD stat -f fallback; neither
    # working reads as 0 and fails closed.
    link_count="$(stat -c %h "$output" 2>/dev/null || stat -f %l "$output" 2>/dev/null || echo 0)"
    if [[ ! -f "$output" ]] || [[ "$link_count" != "1" ]]; then
      echo "Refusing non-regular or hardlinked package output: $output" >&2
      exit 1
    fi
  fi
done
# audit17 L24: a stale .sig beside a fresh .sha256 invites
# uploading the old signature; remove this suffix's old sigs.
rm -f "${package_dir}.tar.gz.sha256.sig" \
  "dist/${OLD_NAME}-${RELEASE_TAG}-${ASSET_SUFFIX}.tar.gz.sha256.sig"
rm -rf "$package_dir"
mkdir -p "$package_dir/packaging/systemd" "$package_dir/lib"
if [[ -L "$package_dir" ]]; then
  echo "Refusing symlinked package path: $package_dir" >&2
  exit 1
fi
# The bundle binary is always rsnode, whatever the build output
# was called. No pre-rename binary copy is shipped: old upgraders
# extract the bundle and run its (new) upgrade.sh, which migrates
# the installed layout to rsnode paths/units/user.
for source in "target/${TARGET}/release/${BIN_NAME}" README.md LICENSE \
    config.example.toml scripts/install.sh scripts/install-openrc.sh \
    scripts/lib/install-common.sh scripts/upgrade.sh \
    packaging/systemd/rsnode.service; do
  if [[ -L "$source" || ! -f "$source" ]]; then
    echo "Refusing to package from symlinked/missing source: $source" >&2
    exit 1
  fi
  _src_links="$(stat -c %h "$source" 2>/dev/null || stat -f %l "$source" 2>/dev/null || echo 0)"
  if [[ "$_src_links" != "1" ]]; then
    echo "Refusing hardlinked package source: $source" >&2
    exit 1
  fi
  # audit16 L07: parent components must not be symlinks either.
  parent="$(dirname -- "$source")"
  while [[ "$parent" != "." && "$parent" != "/" ]]; do
    if [[ -L "$parent" ]]; then
      echo "Refusing to package through symlinked directory: $parent" >&2
      exit 1
    fi
    parent="$(dirname -- "$parent")"
  done
done
cp "target/${TARGET}/release/${BIN_NAME}" "$package_dir/rsnode"
cp README.md LICENSE config.example.toml "$package_dir/"
cp scripts/install.sh "$package_dir/install.sh"
cp scripts/install-openrc.sh "$package_dir/install-openrc.sh"
cp scripts/lib/install-common.sh "$package_dir/lib/install-common.sh"
cp scripts/upgrade.sh "$package_dir/upgrade.sh"
cp packaging/systemd/rsnode.service "$package_dir/packaging/systemd/rsnode.service"
# Normalize modes (source-tree modes must not leak into the
# bundle) and, with --sort-name/--mtime below, make the tarball
# reproducible from the same inputs.
find "$package_dir" -type d -exec chmod 0755 {} +
find "$package_dir" -type f -exec chmod 0644 {} +
chmod 0755 "$package_dir/install.sh" "$package_dir/install-openrc.sh" "$package_dir/upgrade.sh" "$package_dir/rsnode"
# Hard assertion: runtime residue (self-signed/ACME private keys,
# traffic-recovery state) must never ride along in a bundle, even
# if the whitelist above is edited later. These paths are
# gitignored local state, generated at runtime/test time.
# audit17 L22: no grep -q on a pipe under pipefail (SIGPIPE).
residue_files="$(find "$package_dir" \( -name 'key.pem' -o -name '*.key' -o -name 'certs' \
      -o -name '.rsnode-recovery' -o -name 'xboard-traffic-*.json' \) -print)"
if [[ -n "$residue_files" ]]; then
  echo "Refusing to package: private-key/recovery residue in $package_dir" >&2
  find "$package_dir" \( -name 'key.pem' -o -name '*.key' -o -name 'certs' \
      -o -name '.rsnode-recovery' -o -name 'xboard-traffic-*.json' \) >&2
  exit 1
fi
# Architecture sanity (audit13 L-17): a wrong-arch binary in
# the bundle only fails on user machines. `file` output for
# the four release suffixes; missing file(1) fails closed
# (audit14 L-20) instead of skipping the only arch check.
# audit15 M-F/L-24: file(1) is not guaranteed in the musl
# cross images; fall back to readelf (cross toolchain always
# ships it). Neither present still fails closed. Also verify
# ELF + libc flavour, not just the arch string.
bin_desc=""
if command -v file >/dev/null 2>&1; then
  bin_desc="$(file -b "$package_dir/rsnode")"
elif command -v readelf >/dev/null 2>&1; then
  bin_desc="$(readelf -h -l "$package_dir/rsnode" 2>/dev/null || true)"
  case "$bin_desc" in
    *"Machine:"*"X86-64"*) bin_desc="ELF x86-64 ${bin_desc}" ;;
    *"Machine:"*"AArch64"*) bin_desc="ELF aarch64 ${bin_desc}" ;;
    *) bin_desc="ELF unknown ${bin_desc}" ;;
  esac
  # audit16 L07: an ld-musl INTERP is a DYNAMIC musl binary,
  # not static; no INTERP is static but libc flavour is
  # unprovable from readelf alone, so label it distinctly and
  # let the suffix check below decide (musl legs build static;
  # a static glibc binary there is the residual risk file(1)
  # would have caught -- prefer file when present).
  case "$bin_desc" in
    *ld-musl*) bin_desc="${bin_desc} dynamically linked musl" ;;
    *ld-linux*) bin_desc="${bin_desc} dynamically linked" ;;
    *INTERP*) bin_desc="${bin_desc} dynamically linked unknown-interp" ;;
    *) bin_desc="${bin_desc} statically linked" ;;
  esac
else
  echo "file(1) or readelf is required for the bundle architecture check; refusing to package without either" >&2
  exit 1
fi
case "$bin_desc" in
  *ELF*) ;;
  *) echo "Bundle binary is not ELF for $ASSET_SUFFIX: $bin_desc" >&2; exit 1 ;;
esac
case "$ASSET_SUFFIX" in
  linux-amd64|linux-amd64-musl)
    case "$bin_desc" in "ELF "*"x86-64,"*|"ELF "*"x86-64 "*) ;; *) echo "Binary arch mismatch for $ASSET_SUFFIX: $bin_desc" >&2; exit 1 ;; esac ;;
  linux-arm64|linux-arm64-musl)
    case "$bin_desc" in "ELF "*"aarch64,"*|"ELF "*"aarch64 "*) ;; *) echo "Binary arch mismatch for $ASSET_SUFFIX: $bin_desc" >&2; exit 1 ;; esac ;;
esac
case "$ASSET_SUFFIX" in
  *-musl)
    case "$bin_desc" in *"dynamically linked musl"*) echo "Binary libc mismatch for $ASSET_SUFFIX (dynamic musl, want static): $bin_desc" >&2; exit 1 ;; *"statically linked"*|*"static-pie"*) ;; *) echo "Binary libc mismatch for $ASSET_SUFFIX (want musl/static): $bin_desc" >&2; exit 1 ;; esac ;;
  *)
    # audit17 L03: dynamic musl also says "dynamically linked".
    case "$bin_desc" in *musl*) echo "Binary libc mismatch for $ASSET_SUFFIX (musl binary in gnu bundle): $bin_desc" >&2; exit 1 ;; *"dynamically linked"*|*ld-linux*) ;; *) echo "Binary libc mismatch for $ASSET_SUFFIX (want glibc dynamic): $bin_desc" >&2; exit 1 ;; esac ;;
esac
# Version must match the tag when the binary can run here
# (cross-arch legs cannot execute it; validate-ref already
# checks Cargo.toml, this catches a stale target/ binary).
# audit16 M6: dev dispatch (RELEASE_TAG=dev) is exempt from
# the tag comparison -- it is the non-publish CI proof path
# and validate-ref already exempts it. Instead compare
# against Cargo.toml. And a same-arch binary that runs but
# exits non-zero / prints the wrong version must fail, not
# skip: only an exec-format failure (cross-arch) skips.
expected_version="${RELEASE_TAG#v}"
if [[ ! "$RELEASE_TAG" =~ ^v[0-9] ]]; then
  # audit19 L15: same [package]-section parse as release.yml
  # validate-ref (first ^version line could be a dependency).
  expected_version="$(python3 -c '
import tomllib
d = tomllib.load(open("Cargo.toml", "rb"))
v = d["package"]["version"]
if isinstance(v, dict):
    v = d["workspace"]["package"]["version"]
print(v)
' 2>/dev/null || true)"
fi
host_arch="$(uname -m)"
same_arch=0
case "$ASSET_SUFFIX:$host_arch" in
  linux-amd64*:x86_64|linux-arm64*:aarch64|linux-arm64*:arm64) same_arch=1 ;;
esac
set +e
bin_version="$("$package_dir/rsnode" --version 2>/dev/null | head -n 1)"
bin_rc=${PIPESTATUS[0]}
set -e
if [[ "$bin_rc" -ne 0 && "$same_arch" -eq 1 ]]; then
  echo "Bundle binary --version failed (rc=$bin_rc) on a same-arch host; refusing to package" >&2
  exit 1
fi
if [[ -z "$expected_version" ]]; then
  # audit18 L14: also when the binary cannot run here
  # (cross-arch dev leg) -- an empty expected version must
  # never silently skip the comparison.
  echo "Could not determine expected version for tag $RELEASE_TAG; refusing to package" >&2
  exit 1
fi
if [[ "$bin_rc" -ne 0 && "$same_arch" -eq 0 ]]; then
  echo "Note: cross-arch bundle binary cannot run here; version/stale check limited to ELF machine/libc above." >&2
fi
if [[ "$bin_rc" -eq 0 && -n "$expected_version" ]]; then
  case "$bin_version" in
    "rsnode ${expected_version}"|"noders ${expected_version}") ;;
    *) echo "Binary version '$bin_version' does not match expected $expected_version (tag $RELEASE_TAG)" >&2; exit 1 ;;
  esac
fi
_tmp_tar="$(mktemp dist/.bundle.XXXXXX)"
tar --format=gnu --sort=name --mtime='@0' --owner=0 --group=0 --numeric-owner -C dist -I 'gzip -n' -cf "$_tmp_tar" "$(basename "$package_dir")"
mv -f "$_tmp_tar" "${package_dir}.tar.gz"
_hash="$(sha256_of "${package_dir}.tar.gz")"
[[ "$_hash" =~ ^[0-9a-fA-F]{64}$ ]] || { echo "sha256 failed for ${package_dir}.tar.gz" >&2; exit 1; }
_tmp_sum="$(mktemp dist/.checksum.XXXXXX)"
printf '%s  %s\n' "$_hash" "$(basename "${package_dir}.tar.gz")" > "$_tmp_sum"
mv -f "$_tmp_sum" "${package_dir}.tar.gz.sha256"

# Legacy asset name: an already-installed pre-rename upgrader
# downloads <old>-<tag>-<suffix>.tar.gz and expects that exact
# top-level directory inside it, then runs the bundle's (new)
# upgrade.sh, which migrates the install to rsnode paths, units
# and service user. Publish the same bundle under the old asset
# name so those installs can upgrade.
legacy_package_dir="dist/${OLD_NAME}-${RELEASE_TAG}-${ASSET_SUFFIX}"
if [[ "$legacy_package_dir" != "$package_dir" ]]; then
  if [[ -L "$legacy_package_dir" ]]; then
    echo "Refusing symlinked package path: $legacy_package_dir" >&2
    exit 1
  fi
  rm -rf "$legacy_package_dir"
  cp -Rp "$package_dir" "$legacy_package_dir"
  _tmp_tar="$(mktemp dist/.bundle.XXXXXX)"
  tar --format=gnu --sort=name --mtime='@0' --owner=0 --group=0 --numeric-owner -C dist -I 'gzip -n' -cf "$_tmp_tar" "$(basename "$legacy_package_dir")"
  mv -f "$_tmp_tar" "${legacy_package_dir}.tar.gz"
  _hash="$(sha256_of "${legacy_package_dir}.tar.gz")"
  [[ "$_hash" =~ ^[0-9a-fA-F]{64}$ ]] || { echo "sha256 failed for ${legacy_package_dir}.tar.gz" >&2; exit 1; }
  _tmp_sum="$(mktemp dist/.checksum.XXXXXX)"
  printf '%s  %s\n' "$_hash" "$(basename "${legacy_package_dir}.tar.gz")" > "$_tmp_sum"
  mv -f "$_tmp_sum" "${legacy_package_dir}.tar.gz.sha256"
fi

# Remove the unpacked bundle directories (audit13 M-H): dist/
# must contain only release assets, or artifact upload ships
# the directories and the publish asset assert fails.
rm -rf "$package_dir" "$legacy_package_dir"
