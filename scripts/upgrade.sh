#!/usr/bin/env bash
set -euo pipefail

# Pre-rename name, kept only to migrate/uninstall old installs
# and to fetch legacy release assets; everything canonical is
# rsnode / RSNODE_*.
OLD_NAME="noders"
OLD_ENV_PREFIX="$(printf '%s' "$OLD_NAME" | tr '[:lower:]' '[:upper:]')"
_legacy_repository_var="${OLD_ENV_PREFIX}_REPOSITORY"
REPOSITORY="${RSNODE_REPOSITORY:-${!_legacy_repository_var:-emmaforge/Rust-RsNode}}"
unset _legacy_repository_var
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
COMMON_LIB_PATH="$SCRIPT_DIR/lib/install-common.sh"
PREFIX="/usr/local"
CONFIG_DIR="/etc/rsnode/anytls"
STATE_DIR="/var/lib/rsnode/anytls"
OPENRC_DIR="/etc/init.d"
RUN_DIR="/run/rsnode"
LOG_DIR="/var/log/rsnode"
SERVICE_NAME="rsnode"
LEGACY_SERVICE_NAME="${SERVICE_NAME}-anytls"
VERSION="latest"
NO_RESTART=0
TMP_ROOT=""
BACKUP_BINARY=""
RESTART_STATE="pending"
SERVICE_MANAGER="none"
OPENRC_SERVICE_USER="rsnode"
OPENRC_SERVICE_GROUP="rsnode"
declare -a DISCOVERED_UNITS=()
declare -a ACTIVE_UNITS=()
declare -a RESTART_TARGET_UNITS=()
declare -a RESTARTED_UNITS=()

if [[ -f "$COMMON_LIB_PATH" ]]; then
  # shellcheck source=/dev/null
  source "$COMMON_LIB_PATH"
fi

cleanup() {
  if [[ -n "$TMP_ROOT" && -d "$TMP_ROOT" ]]; then
    rm -rf "$TMP_ROOT"
  fi
}
trap cleanup EXIT

# Download/extract workspace must be disk-backed: /tmp is often a
# small tmpfs (e.g. 107M) and the release bundle does not fit.
# Prefer /var/tmp, then the install prefix, then ~/.cache.
# RSNODE_TMP_DIR overrides. Created dir is mktemp 0700; the
# existing EXIT cleanup removes it.
make_disk_tmp_root() {
  local base
  for base in "${RSNODE_TMP_DIR:-}" /var/tmp "${PREFIX:-/usr/local}/lib/rsnode/tmp" "${HOME:-/root}/.cache/rsnode-tmp"; do
    [[ -n "$base" ]] || continue
    mkdir -p "$base" 2>/dev/null || continue
    [[ -w "$base" ]] || continue
    mktemp -d "$base/rsnode.XXXXXX" 2>/dev/null && return 0
  done
  echo "无法创建磁盘临时目录（/var/tmp 等均不可写），请设置 RSNODE_TMP_DIR。" >&2
  return 1
}

usage() {
  cat <<'EOF'
Usage: upgrade.sh [options]

Upgrade the installed RsNode binary in place.
Existing machine configs, certificates, ACME account files, and state are preserved.

Options:
  --version <tag>       Release tag to install, default: latest
  --prefix <path>       Binary prefix, default: /usr/local
  --config-dir <path>   Config directory, default: /etc/rsnode/anytls
  --state-dir <path>    Working/state directory, default: /var/lib/rsnode/anytls
  --log-dir <path>      Log directory (OpenRC), default: /var/log/rsnode
  --run-dir <path>      Run/pid directory (OpenRC), default: /run/rsnode
  --openrc-dir <path>   OpenRC service directory, default: /etc/init.d
  --no-restart          Replace the binary but do not restart services
  -h, --help            Show this help message

Environment:
  RSNODE_REPOSITORY     Release repository, default: emmaforge/Rust-RsNode

Examples:
  bash upgrade.sh
  bash upgrade.sh --version v0.0.8
  bash upgrade.sh --version v0.0.8 --no-restart
EOF
}

need_cmd() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "Missing required command: $1" >&2
    exit 1
  }
}

require_linux() {
  if [[ "$(uname -s)" != "Linux" ]]; then
    echo "This upgrader only supports Linux." >&2
    exit 1
  fi
}

detect_asset_suffix() {
  if declare -F detect_release_asset_suffix >/dev/null 2>&1; then
    detect_release_asset_suffix
    return
  fi

  local arch detected_glibc_version libc_family asset_prefix
  version_at_least() {
    local lhs rhs
    lhs="$1"
    rhs="$2"
    awk -v lhs="$lhs" -v rhs="$rhs" '
      BEGIN {
        split(lhs, left, ".");
        split(rhs, right, ".");
        max_len = length(left) > length(right) ? length(left) : length(right);
        for (i = 1; i <= max_len; i++) {
          left_part = (i in left) ? left[i] + 0 : 0;
          right_part = (i in right) ? right[i] + 0 : 0;
          if (left_part > right_part) exit 0;
          if (left_part < right_part) exit 1;
        }
        exit 0;
      }
    '
  }
  glibc_version() {
    if command -v getconf >/dev/null 2>&1; then
      getconf GNU_LIBC_VERSION 2>/dev/null | awk '{print $2}'
    fi
  }
  detect_local_libc() {
    local output version
    version="$(glibc_version)"
    if [[ -n "$version" ]]; then
      printf 'glibc\n'
      return
    fi
    if command -v ldd >/dev/null 2>&1; then
      output="$(ldd --version 2>&1 || true)"
      if printf '%s' "$output" | grep -qi 'musl'; then
        printf 'musl\n'
        return
      fi
    fi
    if compgen -G '/lib/ld-musl-*.so.1' >/dev/null || compgen -G '/usr/lib/ld-musl-*.so.1' >/dev/null; then
      printf 'musl\n'
      return
    fi
    printf 'unknown\n'
  }

  arch="$(uname -m)"
  case "$arch" in
    x86_64|amd64)
      asset_prefix='linux-amd64'
      ;;
    aarch64|arm64)
      asset_prefix='linux-arm64'
      ;;
    *)
      echo "Unsupported architecture for prebuilt releases: $arch" >&2
      exit 1
      ;;
  esac

  libc_family="$(detect_local_libc)"
  if [[ "$libc_family" == "glibc" ]]; then
    detected_glibc_version="$(glibc_version)"
    if [[ -n "$detected_glibc_version" ]] && version_at_least "$detected_glibc_version" "2.36"; then
      printf '%s\n' "$asset_prefix"
      return
    fi
    echo "Detected glibc ${detected_glibc_version:-unknown}; falling back to ${asset_prefix}-musl because GNU builds target glibc >= 2.36." >&2
    printf '%s-musl\n' "$asset_prefix"
    return
  fi
  if [[ "$libc_family" == "musl" ]]; then
    echo "Detected musl userspace; using ${asset_prefix}-musl release bundle." >&2
  else
    echo "Unable to detect the host libc; using ${asset_prefix}-musl release bundle for compatibility." >&2
  fi
  printf '%s-musl\n' "$asset_prefix"
}

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --version)
        VERSION="$2"
        shift 2
        ;;
      --prefix)
        PREFIX="$2"
        shift 2
        ;;
      --config-dir)
        CONFIG_DIR="$2"
        shift 2
        ;;
      --state-dir)
        STATE_DIR="$2"
        shift 2
        ;;
      --log-dir)
        LOG_DIR="$2"
        shift 2
        ;;
      --run-dir)
        RUN_DIR="$2"
        shift 2
        ;;
      --openrc-dir)
        OPENRC_DIR="$2"
        shift 2
        ;;
      --no-restart)
        NO_RESTART=1
        shift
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
}

release_layout_present() {
  [[ -f "$SCRIPT_DIR/rsnode" || -f "$SCRIPT_DIR/${OLD_NAME}" ]] &&
  [[ -f "$SCRIPT_DIR/config.example.toml" ]] &&
  [[ -f "$COMMON_LIB_PATH" ]] &&
  [[ ! -f "$SCRIPT_DIR/install.env" ]]
}

resolve_release_tag() {
  if [[ "$VERSION" != "latest" ]]; then
    printf '%s\n' "$VERSION"
    return
  fi
  need_cmd curl
  local tag
  # Prefer the releases/latest redirect: it does not count against the
  # unauthenticated GitHub API rate limit (60/hour/IP), which shared or
  # NAT egress IPs hit easily and then every install/update fails 403.
  tag="$(curl -fsSI "https://github.com/$REPOSITORY/releases/latest" 2>/dev/null \
    | sed -n 's/^[Ll]ocation:.*\/releases\/tag\///p' | tr -d '\r' | head -n1)"
  case "$tag" in
    *[!A-Za-z0-9._-]*) tag="" ;;
  esac
  if [[ -z "$tag" ]]; then
    tag="$(curl -fsSL "https://api.github.com/repos/$REPOSITORY/releases/latest" 2>/dev/null | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n1)"
  fi
  [[ -n "$tag" ]] || {
    echo "Unable to detect the latest release tag for $REPOSITORY" >&2
    echo "Retry later, or pin a version: --version vX.Y.Z" >&2
    exit 1
  }
  printf '%s\n' "$tag"
}

bootstrap_release() {
  need_cmd curl
  need_cmd tar
  need_cmd mktemp

  local tag asset_suffix package_name archive_path package_root
  tag="$(resolve_release_tag)"
  asset_suffix="$(detect_asset_suffix)"
  TMP_ROOT="$(make_disk_tmp_root)"
  # Current asset name is rsnode-<tag>-<suffix>; releases from
  # before the rename use the pre-rename asset name.
  package_name="rsnode-${tag}-${asset_suffix}"
  archive_path="$TMP_ROOT/${package_name}.tar.gz"
  echo "Downloading ${package_name}.tar.gz from GitHub Release ${tag}"
  if ! curl -fL -o "$archive_path" "https://github.com/${REPOSITORY}/releases/download/${tag}/${package_name}.tar.gz"; then
    package_name="${OLD_NAME}-${tag}-${asset_suffix}"
    archive_path="$TMP_ROOT/${package_name}.tar.gz"
    echo "Downloading ${package_name}.tar.gz from GitHub Release ${tag} (legacy asset name)"
    curl -fL -o "$archive_path" "https://github.com/${REPOSITORY}/releases/download/${tag}/${package_name}.tar.gz" || {
      echo "Unable to download the RsNode release bundle for ${tag} (${asset_suffix})." >&2
      exit 1
    }
  fi
  # Verify integrity before extracting/executing anything from the
  # archive. Fail closed: no checksum file or a mismatch aborts.
  # (Signed releases are planned; sha256 from the same release is
  # the minimum bar and catches corruption / asset tampering that
  # does not also replace the checksum.)
  need_cmd sha256sum
  curl -fsSL -o "${archive_path}.sha256" "https://github.com/${REPOSITORY}/releases/download/${tag}/${package_name}.tar.gz.sha256" || {
    echo "Checksum file missing for ${package_name}.tar.gz; refusing to install unverified package" >&2
    exit 1
  }
  # Compare hashes directly, ignoring the path recorded in the
  # .sha256 file: release packaging wrote it with a dist/ prefix,
  # which does not exist in the download temp dir, so
  # `sha256sum -c` failed with "No such file or directory".
  local expected_sha256 actual_sha256
  expected_sha256="$(awk 'NR == 1 {print $1}' "${archive_path}.sha256")"
  actual_sha256="$(sha256sum "$archive_path" | awk '{print $1}')"
  [[ "$expected_sha256" =~ ^[0-9a-fA-F]{64}$ && "${expected_sha256,,}" == "$actual_sha256" ]] || {
    echo "Checksum verification FAILED for ${package_name}.tar.gz; refusing to install" >&2
    exit 1
  }
  tar -xzf "$archive_path" -C "$TMP_ROOT"
  package_root="$TMP_ROOT/$package_name"
  [[ -d "$package_root" ]] || {
    echo "Release package layout is invalid: $package_root not found" >&2
    exit 1
  }

  bash "$package_root/upgrade.sh" "$@"
}

ensure_existing_installation() {
  local installed_binary
  installed_binary="$(installed_runtime_binary_path)"
  if [[ ! -x "$installed_binary" && "$MIGRATION_NEEDED" -ne 1 ]]; then
    echo "Existing installation not found at $(runtime_binary_path) (or a pre-rename path)" >&2
    echo "Use scripts/install.sh for first-time installation." >&2
    exit 1
  fi
  [[ -d "$CONFIG_DIR" ]] || {
    echo "Config directory $CONFIG_DIR was not found." >&2
    echo "Use scripts/install.sh for first-time installation." >&2
    exit 1
  }
}

# Validate the bundle binary before touching the installed layout:
# it must run here and accept every existing instance config.
validate_staging_binary() {
  local staging_dir="$1" staging_binary config_path
  staging_binary="$(staging_binary_path "$staging_dir")"
  if ! "$staging_binary" --version >/dev/null 2>&1; then
    echo "Downloaded RsNode binary does not run on this host; upgrade aborted, existing installation untouched." >&2
    exit 1
  fi
  shopt -s nullglob
  for config_path in "${CONFIG_DIR%/}/machines/"*.toml; do
    if ! "$staging_binary" config-check "$config_path" >/dev/null; then
      shopt -u nullglob
      echo "Downloaded RsNode binary rejects existing config $config_path; upgrade aborted, existing installation untouched." >&2
      exit 1
    fi
  done
  shopt -u nullglob
}

discover_units() {
  DISCOVERED_UNITS=()

  if command -v systemctl >/dev/null 2>&1; then
    SERVICE_MANAGER="systemd"

    local unit_path unit_name
    shopt -s nullglob
    for unit_path in \
      /etc/systemd/system/${SERVICE_NAME}.service \
      /etc/systemd/system/${SERVICE_NAME}-*.service \
      /etc/systemd/system/${LEGACY_SERVICE_NAME}.service \
      /etc/systemd/system/${LEGACY_SERVICE_NAME}-*.service \
      /etc/systemd/system/${OLD_SERVICE_NAME}.service \
      /etc/systemd/system/${OLD_SERVICE_NAME}-*.service \
      /etc/systemd/system/${OLD_LEGACY_SERVICE_NAME}.service \
      /etc/systemd/system/${OLD_LEGACY_SERVICE_NAME}-*.service; do
      [[ -f "$unit_path" ]] || continue
      unit_name="$(basename "$unit_path" .service)"
      append_unique_service_unit "$unit_name"
    done
    shopt -u nullglob
    return
  fi

  if command -v rc-service >/dev/null 2>&1; then
    SERVICE_MANAGER="openrc"

    local service_path unit_name
    shopt -s nullglob
    for service_path in \
      "${OPENRC_DIR%/}/${SERVICE_NAME}" \
      "${OPENRC_DIR%/}/${SERVICE_NAME}"-* \
      "${OPENRC_DIR%/}/${LEGACY_SERVICE_NAME}" \
      "${OPENRC_DIR%/}/${LEGACY_SERVICE_NAME}"-* \
      "${OPENRC_DIR%/}/${OLD_SERVICE_NAME}" \
      "${OPENRC_DIR%/}/${OLD_SERVICE_NAME}"-* \
      "${OPENRC_DIR%/}/${OLD_LEGACY_SERVICE_NAME}" \
      "${OPENRC_DIR%/}/${OLD_LEGACY_SERVICE_NAME}"-*; do
      [[ -f "$service_path" ]] || continue
      unit_name="$(basename "$service_path")"
      append_unique_service_unit "$unit_name"
    done
    shopt -u nullglob
  fi
}

discover_active_units() {
  ACTIVE_UNITS=()

  local unit_name
  case "$SERVICE_MANAGER" in
    systemd)
      for unit_name in "${DISCOVERED_UNITS[@]}"; do
        if systemctl is-active --quiet "$unit_name"; then
          ACTIVE_UNITS+=("$unit_name")
        fi
      done
      ;;
    openrc)
      for unit_name in "${DISCOVERED_UNITS[@]}"; do
        if rc-service "$unit_name" status >/dev/null 2>&1; then
          ACTIVE_UNITS+=("$unit_name")
        fi
      done
      ;;
  esac
}

openrc_unit_enabled() {
  [[ -e "/etc/runlevels/default/$1" ]]
}

# True when a unit is handled by the pre-rename migration (old
# name, its rsnode replacement, or a stale legacy unit), so the
# generic restart path must not also restart it.
unit_is_migration_handled() {
  local candidate="$1" i
  for i in "${!MIGRATION_OLD_UNITS[@]}"; do
    if [[ "$candidate" == "${MIGRATION_OLD_UNITS[$i]}" || "$candidate" == "${MIGRATION_NEW_UNITS[$i]}" ]]; then
      return 0
    fi
  done
  for i in "${!MIGRATION_STALE_UNITS[@]}"; do
    if [[ "$candidate" == "${MIGRATION_STALE_UNITS[$i]}" ]]; then
      return 0
    fi
  done
  return 1
}

discover_restart_targets() {
  RESTART_TARGET_UNITS=()

  local unit_name
  case "$SERVICE_MANAGER" in
    systemd)
      for unit_name in "${DISCOVERED_UNITS[@]}"; do
        unit_is_migration_handled "$unit_name" && continue
        case "$(systemctl show -p ActiveState --value "$unit_name" 2>/dev/null || true)" in
          active|activating|reloading|failed)
            RESTART_TARGET_UNITS+=("$unit_name")
            ;;
        esac
      done
      ;;
    openrc)
      for unit_name in "${DISCOVERED_UNITS[@]}"; do
        unit_is_migration_handled "$unit_name" && continue
        if rc-service "$unit_name" status >/dev/null 2>&1 || openrc_unit_enabled "$unit_name"; then
          RESTART_TARGET_UNITS+=("$unit_name")
        fi
      done
      ;;
  esac
}

backup_current_binary() {
  local current_binary
  current_binary="$(installed_runtime_binary_path)"
  if [[ -x "$current_binary" ]]; then
    need_cmd mktemp
    TMP_ROOT="${TMP_ROOT:-$(make_disk_tmp_root)}"
    BACKUP_BINARY="$TMP_ROOT/rsnode.previous"
    cp "$current_binary" "$BACKUP_BINARY"
  else
    BACKUP_BINARY=""
  fi
}

restore_previous_binary() {
  [[ -n "$BACKUP_BINARY" && -f "$BACKUP_BINARY" ]] || return 0
  install -m 0755 "$BACKUP_BINARY" "$(runtime_binary_path)"
}

discover_openrc_service_account() {
  OPENRC_SERVICE_USER="rsnode"
  OPENRC_SERVICE_GROUP="rsnode"

  local unit_path command_user
  shopt -s nullglob
  for unit_path in \
    "${OPENRC_DIR%/}/${SERVICE_NAME}" \
    "${OPENRC_DIR%/}/${SERVICE_NAME}"-* \
    "${OPENRC_DIR%/}/${LEGACY_SERVICE_NAME}" \
    "${OPENRC_DIR%/}/${LEGACY_SERVICE_NAME}"-* \
    "${OPENRC_DIR%/}/${OLD_SERVICE_NAME}" \
    "${OPENRC_DIR%/}/${OLD_SERVICE_NAME}"-* \
    "${OPENRC_DIR%/}/${OLD_LEGACY_SERVICE_NAME}" \
    "${OPENRC_DIR%/}/${OLD_LEGACY_SERVICE_NAME}"-*; do
    [[ -f "$unit_path" ]] || continue
    command_user="$(sed -n 's/^command_user="\([^"]*\)"$/\1/p' "$unit_path" | head -n1)"
    if [[ -n "$command_user" ]]; then
      IFS=':' read -r OPENRC_SERVICE_USER OPENRC_SERVICE_GROUP <<<"$command_user"
      OPENRC_SERVICE_USER="$(mapped_service_account "$OPENRC_SERVICE_USER")"
      OPENRC_SERVICE_GROUP="$(mapped_service_account "${OPENRC_SERVICE_GROUP:-$OPENRC_SERVICE_USER}")"
      break
    fi
  done
  shopt -u nullglob
}

repair_openrc_permissions() {
  [[ "$SERVICE_MANAGER" == "openrc" ]] || return 0
  [[ "$(id -u)" -eq 0 ]] || return 0

  discover_openrc_service_account
  ensure_service_account "$OPENRC_SERVICE_USER" "$OPENRC_SERVICE_GROUP"

  local path log_path
  for path in "$STATE_DIR" "$CONFIG_DIR" "$CONFIG_DIR/machines" "$LOG_DIR" "$RUN_DIR"; do
    [[ -e "$path" ]] || continue
    if id "$OPENRC_SERVICE_USER" >/dev/null 2>&1; then
      chown -R "$OPENRC_SERVICE_USER":"$OPENRC_SERVICE_GROUP" "$path"
    fi
    chmod 700 "$path"
  done
  shopt -s nullglob
  for log_path in "${LOG_DIR%/}/"*.log; do
    chmod 600 "$log_path"
  done
  shopt -u nullglob
}

refresh_systemd_unit_files() {
  [[ "$SERVICE_MANAGER" == "systemd" ]] || return 0
  refresh_existing_systemd_units "$(systemd_template_path "$SCRIPT_DIR")"
}

refresh_openrc_unit_scripts() {
  [[ "$SERVICE_MANAGER" == "openrc" ]] || return 0
  refresh_existing_openrc_units
}

install_from_bundle() {
  local staging_dir staging_binary runtime_binary
  staging_dir="$1"
  validate_bundle_panels "$staging_dir"
  staging_binary="$(staging_binary_path "$staging_dir")"
  runtime_binary="$(runtime_binary_path)"

  install -d "$PREFIX/bin" "$CONFIG_DIR/machines" "$STATE_DIR"
  install_management_support "$staging_dir"
  if [[ -e "$runtime_binary" && "$staging_binary" -ef "$runtime_binary" ]]; then
    :
  else
    install -m 0755 "$staging_binary" "$runtime_binary"
  fi
  # Pre-rename binaries/directories are removed by
  # finalize_legacy_migration only after services restart
  # healthy, so a rollback still has the old layout available.
}

# Roll the whole upgrade back: previous binary at the canonical
# path, pre-rename units restored and restarted, generic units
# restarted on the previous binary.
rollback_upgrade() {
  restore_previous_binary
  rollback_legacy_migration
  local unit_name
  for unit_name in "${RESTART_TARGET_UNITS[@]:-}"; do
    [[ -n "$unit_name" ]] || continue
    if [[ "$SERVICE_MANAGER" == "systemd" ]]; then
      systemctl restart "$unit_name" >/dev/null 2>&1 || true
    elif [[ "$SERVICE_MANAGER" == "openrc" ]]; then
      rc-service "$unit_name" restart >/dev/null 2>&1 || rc-service "$unit_name" start >/dev/null 2>&1 || true
    fi
  done
}

restart_active_units() {
  RESTARTED_UNITS=()

  [[ "$NO_RESTART" -eq 0 ]] || {
    RESTART_STATE="skipped-no-restart"
    echo "Binary upgraded; service restart skipped because --no-restart was used."
    return 0
  }

  if [[ "$SERVICE_MANAGER" == "none" && ${#MIGRATION_OLD_UNITS[@]} -eq 0 ]]; then
    RESTART_STATE="skipped-no-service-manager"
    echo "Binary upgraded; no supported service manager was detected, so services were not restarted."
    return 0
  fi

  if [[ "$(id -u)" -ne 0 ]]; then
    RESTART_STATE="skipped-non-root"
    echo "Binary upgraded; run as root if you want the upgrader to restart services automatically."
    return 0
  fi

  if [[ "$SERVICE_MANAGER" == "systemd" ]]; then
    systemctl daemon-reload
  fi

  local migrated_targets=0 i
  for i in "${!MIGRATION_OLD_UNITS[@]}"; do
    if [[ "${MIGRATION_UNIT_WAS_ACTIVE[$i]}" -eq 1 ]] \
        || { [[ "${MIGRATION_UNIT_MANAGERS[$i]}" == "openrc" ]] && [[ "${MIGRATION_UNIT_WAS_ENABLED[$i]}" -eq 1 ]]; }; then
      migrated_targets=$((migrated_targets + 1))
    fi
  done

  if [[ ${#RESTART_TARGET_UNITS[@]} -eq 0 && "$migrated_targets" -eq 0 ]]; then
    if [[ ${#DISCOVERED_UNITS[@]} -eq 0 && ${#MIGRATION_OLD_UNITS[@]} -eq 0 ]]; then
      RESTART_STATE="no-services"
      echo "Binary upgraded; no RsNode units were found."
    else
      RESTART_STATE="no-active-services"
      echo "Binary upgraded; no active RsNode services needed a restart."
    fi
    return 0
  fi

  # Migrated units first: stop the pre-rename unit, start its
  # rsnode replacement on the new binary and migrated paths.
  local include_enabled=0
  if [[ "$SERVICE_MANAGER" == "openrc" ]]; then
    include_enabled=1
  fi
  if ! restart_migrated_units "$include_enabled"; then
    echo "Restart failed for a migrated unit; rolling upgrade back." >&2
    rollback_upgrade
    exit 1
  fi
  for i in "${!MIGRATION_OLD_UNITS[@]}"; do
    if [[ "${MIGRATION_UNIT_WAS_ACTIVE[$i]}" -eq 1 ]] \
        || { [[ "$include_enabled" -eq 1 ]] && [[ "${MIGRATION_UNIT_WAS_ENABLED[$i]}" -eq 1 ]]; }; then
      RESTARTED_UNITS+=("${MIGRATION_NEW_UNITS[$i]}")
    fi
  done

  local unit_name
  for unit_name in "${RESTART_TARGET_UNITS[@]}"; do
    echo "Restarting $unit_name"
    if [[ "$SERVICE_MANAGER" == "systemd" ]]; then
      if ! systemctl restart "$unit_name"; then
        echo "Restart failed for $unit_name; rolling upgrade back." >&2
        rollback_upgrade
        exit 1
      fi
    else
      if ! rc-service "$unit_name" restart >/dev/null 2>&1 && ! rc-service "$unit_name" start >/dev/null 2>&1; then
        echo "Restart failed for $unit_name; rolling upgrade back." >&2
        rollback_upgrade
        exit 1
      fi
    fi
    RESTARTED_UNITS+=("$unit_name")
  done

  # xbnode parity: a restart that comes up unhealthy rolls the
  # upgrade back instead of leaving a crash-looping new version.
  if ! migrated_units_health_ok; then
    echo "Upgraded migrated service is unhealthy; rolling upgrade back." >&2
    rollback_upgrade
    echo "Upgrade failed health check and was rolled back to the previous binary and layout." >&2
    exit 1
  fi
  local instance_id config_path port
  for unit_name in "${RESTART_TARGET_UNITS[@]}"; do
    instance_id="$(unit_instance_id "$unit_name")"
    config_path="$(node_config_path "$instance_id")"
    [[ -f "$config_path" ]] || continue
    port="$(health_port_for_config "$config_path")"
    if ! wait_for_health_port "$port" "unit $unit_name"; then
      echo "Upgraded service $unit_name is unhealthy; rolling upgrade back." >&2
      rollback_upgrade
      echo "Upgrade failed health check and was rolled back to the previous binary and layout." >&2
      exit 1
    fi
    if [[ "$port" -gt 0 ]]; then
      echo "Health check ok: $unit_name (http://127.0.0.1:${port}/healthz)"
    fi
  done
  RESTART_STATE="restarted"
}

print_summary() {
  local unit_name
  cat <<EOF
Upgraded RsNode
  Binary: $(runtime_binary_path)
  Manager: ${MANAGER_SCRIPT_PATH:-$PREFIX/bin/rsnode}
  Config: $CONFIG_DIR
EOF

  case "$RESTART_STATE" in
    skipped-no-restart)
      echo "  Restart: skipped"
      ;;
    skipped-no-service-manager)
      echo "  Restart: skipped because no supported service manager was detected"
      ;;
    skipped-non-root)
      echo "  Restart: skipped because the upgrader was not run as root"
      ;;
    no-services)
      echo "  Restart: no services found"
      ;;
    no-active-services)
      echo "  Restart: no active services"
      ;;
    restarted)
      for unit_name in "${RESTARTED_UNITS[@]}"; do
        echo "  Restarted: $unit_name"
      done
      ;;
    *)
      echo "  Restart: not attempted"
      ;;
  esac
}

main() {
  parse_args "$@"
  require_linux

  if ! release_layout_present; then
    bootstrap_release "$@"
    return
  fi

  # Validate the new binary against the existing configs before
  # migrating anything, then copy any pre-rename layout to rsnode
  # paths/units/user (old files kept for rollback), refresh unit
  # files, swap the binary, restart, and only then clean up the
  # old layout. With --no-restart / non-root / no service manager
  # the old layout is kept for the still-running processes and
  # the next upgrade finishes the cleanup.
  validate_staging_binary "$SCRIPT_DIR"
  migrate_legacy_layout_dirs
  ensure_existing_installation
  validate_staging_binary "$SCRIPT_DIR"
  discover_units
  refresh_existing_systemd_units "$(systemd_template_path "$SCRIPT_DIR")"
  repair_openrc_permissions
  refresh_existing_openrc_units
  discover_active_units
  discover_restart_targets
  backup_current_binary
  install_from_bundle "$SCRIPT_DIR"
  restart_active_units
  case "$RESTART_STATE" in
    skipped-no-restart|skipped-non-root|skipped-no-service-manager)
      MIGRATION_DIRS_DEFERRED=1
      ;;
  esac
  finalize_legacy_migration
  remove_legacy_runtime_binary
  print_summary
}

main "$@"
