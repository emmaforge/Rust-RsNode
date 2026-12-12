#!/usr/bin/env bash
set -euo pipefail

BIN_NAME="${BIN_NAME:-rsnode}"
# Pre-rename name, only for the legacy release-asset alias below
# so already-installed old upgraders can still fetch a bundle.
OLD_NAME="noders"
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

package_dir="dist/rsnode-${RELEASE_TAG}-${ASSET_SUFFIX}"
rm -rf "$package_dir"
mkdir -p "$package_dir/packaging/systemd" "$package_dir/lib"
# The bundle binary is always rsnode, whatever the build output
# was called. No pre-rename binary copy is shipped: old upgraders
# extract the bundle and run its (new) upgrade.sh, which migrates
# the installed layout to rsnode paths/units/user.
cp "target/${TARGET}/release/${BIN_NAME}" "$package_dir/rsnode"
cp README.md LICENSE config.example.toml "$package_dir/"
cp scripts/install.sh "$package_dir/install.sh"
cp scripts/install-openrc.sh "$package_dir/install-openrc.sh"
cp scripts/lib/install-common.sh "$package_dir/lib/install-common.sh"
cp scripts/upgrade.sh "$package_dir/upgrade.sh"
cp packaging/systemd/rsnode.service "$package_dir/packaging/systemd/rsnode.service"
chmod +x "$package_dir/install.sh" "$package_dir/install-openrc.sh" "$package_dir/upgrade.sh" "$package_dir/rsnode"
tar -C dist -czf "${package_dir}.tar.gz" "$(basename "$package_dir")"
(cd dist && sha256sum "$(basename "${package_dir}.tar.gz")") > "${package_dir}.tar.gz.sha256"

# Legacy asset name: an already-installed pre-rename upgrader
# downloads <old>-<tag>-<suffix>.tar.gz and expects that exact
# top-level directory inside it, then runs the bundle's (new)
# upgrade.sh, which migrates the install to rsnode paths, units
# and service user. Publish the same bundle under the old asset
# name so those installs can upgrade.
legacy_package_dir="dist/${OLD_NAME}-${RELEASE_TAG}-${ASSET_SUFFIX}"
if [[ "$legacy_package_dir" != "$package_dir" ]]; then
  rm -rf "$legacy_package_dir"
  cp -R "$package_dir" "$legacy_package_dir"
  chmod +x "$legacy_package_dir/install.sh" "$legacy_package_dir/install-openrc.sh" "$legacy_package_dir/upgrade.sh" "$legacy_package_dir/rsnode"
  tar -C dist -czf "${legacy_package_dir}.tar.gz" "$(basename "$legacy_package_dir")"
  (cd dist && sha256sum "$(basename "${legacy_package_dir}.tar.gz")") > "${legacy_package_dir}.tar.gz.sha256"
fi
