#!/usr/bin/env bash
set -euo pipefail

BIN_NAME="${BIN_NAME:-rsnode}"
RELEASE_TAG=""
TARGET=""
ASSET_SUFFIX=""

usage() {
  cat <<'EOF'
Usage: package-release-bundle.sh --release-tag <tag> --target <rust-target> --asset-suffix <suffix>
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --release-tag)
      RELEASE_TAG="$2"
      shift 2
      ;;
    --target)
      TARGET="$2"
      shift 2
      ;;
    --asset-suffix)
      ASSET_SUFFIX="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

[[ -n "$RELEASE_TAG" && -n "$TARGET" && -n "$ASSET_SUFFIX" ]] || {
  usage >&2
  exit 1
}

package_dir="dist/${BIN_NAME}-${RELEASE_TAG}-${ASSET_SUFFIX}"
rm -rf "$package_dir"
mkdir -p "$package_dir/packaging/systemd" "$package_dir/lib"
cp "target/${TARGET}/release/${BIN_NAME}" "$package_dir/${BIN_NAME}"
# Legacy binary name inside the bundle: upgraders installed before the
# noders -> rsnode rename look for staging/noders, so keep a copy under
# the old name alongside rsnode. New installers prefer rsnode and fall
# back to noders, and remove the old installed binary after upgrading.
if [[ "$BIN_NAME" != "noders" ]]; then
  cp "target/${TARGET}/release/${BIN_NAME}" "$package_dir/noders"
elif [[ -f "target/${TARGET}/release/rsnode" ]]; then
  cp "target/${TARGET}/release/rsnode" "$package_dir/rsnode"
fi
cp README.md LICENSE config.example.toml "$package_dir/"
cp scripts/install.sh "$package_dir/install.sh"
cp scripts/install-openrc.sh "$package_dir/install-openrc.sh"
cp scripts/lib/install-common.sh "$package_dir/lib/install-common.sh"
cp scripts/upgrade.sh "$package_dir/upgrade.sh"
cp packaging/systemd/noders.service "$package_dir/packaging/systemd/noders.service"
chmod +x "$package_dir/install.sh" "$package_dir/install-openrc.sh" "$package_dir/upgrade.sh" "$package_dir/${BIN_NAME}" "$package_dir/noders" "$package_dir/rsnode" 2>/dev/null || true
tar -C dist -czf "${package_dir}.tar.gz" "$(basename "$package_dir")"
(cd dist && sha256sum "$(basename "${package_dir}.tar.gz")") > "${package_dir}.tar.gz.sha256"

# Legacy asset name: an already-installed old upgrader downloads
# noders-<tag>-<suffix>.tar.gz and expects that exact top-level
# directory inside it, then runs the bundle's (new) upgrade.sh, which
# migrates the install to the rsnode binary/manager names. Publish the
# same bundle under the old asset name so those installs can upgrade.
legacy_package_dir="dist/noders-${RELEASE_TAG}-${ASSET_SUFFIX}"
if [[ "$legacy_package_dir" != "$package_dir" ]]; then
  rm -rf "$legacy_package_dir"
  cp -a "$package_dir" "$legacy_package_dir"
  tar -C dist -czf "${legacy_package_dir}.tar.gz" "$(basename "$legacy_package_dir")"
  (cd dist && sha256sum "$(basename "${legacy_package_dir}.tar.gz")") > "${legacy_package_dir}.tar.gz.sha256"
fi
