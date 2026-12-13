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
SERVICE_NAME="rsnode"
LEGACY_SERVICE_NAME="${SERVICE_NAME}-anytls"
SERVICE_USER="rsnode"
SERVICE_GROUP="rsnode"
OPENRC_DIR="/etc/init.d"
RUN_DIR="/run/rsnode"
LOG_DIR="/var/log/rsnode"
VERSION="latest"
NO_SERVICE=0
UNINSTALL=0
REMOVE_ALL=0
PANEL_TYPE="xboard"
PANEL_API=""
PANEL_KEY=""
PANEL_MACHINE_ID=""
PANEL_NODE_ID=""
PANEL_NODE_TYPE=""
HEALTH_PORT=""
HEALTH_PORT_SET=0
SKIP_PANEL_CHECK=0
ALLOW_INSECURE_PANEL=0
PURGE=0
ASSUME_YES=0
SERVICES_STARTED=0
TMP_ROOT=""
declare -a XBOARD_SPECS=()
declare -a GENERATED_CONFIGS=()
declare -a INSTALLED_SERVICES=()
declare -a TARGET_MACHINE_IDS=()
declare -a TARGET_NODE_IDS=()
declare -a TARGET_INSTANCE_IDS=()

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
Usage: install-openrc.sh [options]

Install mode:
  This installer is for Alpine/OpenRC or other non-systemd Linux hosts.
  It downloads the Linux release bundle automatically, writes configs under
  /etc/rsnode/anytls, creates OpenRC service scripts, enables them, and starts them.
  With no binding arguments it installs the binary and the RsNode manager
  only (xbnode-style "install first, bind later"): afterwards run `rsnode`
  and pick menu 1 (bind node) or 2 (bind machine).

Uninstall mode:
  Pass `--uninstall` to remove one instance or the whole installation.

Options:
  --version <tag>             Release tag to install, default: latest
  --prefix <path>             Binary installation prefix, default: /usr/local
  --config-dir <path>         Config directory, default: /etc/rsnode/anytls
  --state-dir <path>          Working directory, default: /var/lib/rsnode/anytls
  --panel-type <type>         Panel type: xboard (default) or pxboard
  --api <url>                 Panel API address
  --key <token>               Panel machine key
  --machine-id <id>           Panel machine id; with --uninstall it removes all local instances for that machine id
  --node-id <id>              Panel node id (node mode, server_token as --key); with --uninstall it removes all local instances for that node id
  --node-type <type>          Optional node type hint for node mode
  --instance-id <id>          With --uninstall: remove exactly this instance id
  --machine <url> <key> <id>  Add one panel machine triplet; may be repeated; with --uninstall it removes the exact instance
  --node <url> <key> <id>     Add one panel node triplet (node mode); may be repeated; with --uninstall it removes the exact instance
  --health-port <port>        Local /healthz port written to instance configs (default: 65530, next free port for extra instances; 0 disables)
  --skip-panel-check          Do not validate panel reachability/machine key before installing (offline installs)
  --allow-insecure-panel      Allow http:// panel addresses (local testing only)
  --log-dir <path>            Log directory (OpenRC), default: /var/log/rsnode
  --run-dir <path>            Run/pid directory (OpenRC), default: /run/rsnode
  --openrc-dir <path>         OpenRC service directory, default: /etc/init.d
  --uninstall                 Remove installed service(s), binary, and related files
  --all                       Used with --uninstall to remove all instances
  --purge                     With --uninstall: also delete configs and state (default: preserve them for reinstall)
  --yes                       With --uninstall: do not ask for confirmation
  --no-service                Skip OpenRC service installation
  -h, --help                  Show this help message

Environment:
  RSNODE_REPOSITORY           Release repository, default: emmaforge/Rust-RsNode

Examples:
  bash install-openrc.sh --api https://api.example.com --key token --machine-id 1
  bash install-openrc.sh --machine https://secapi.example.com tokenA 10 --machine https://api.example.com tokenB 10
  bash install-openrc.sh --api https://api.example.com --key token --machine-id 171 --uninstall
  bash install-openrc.sh --uninstall --all
  bash install-openrc.sh --uninstall --purge --yes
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
    echo "This installer only supports Linux." >&2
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

release_layout_present() {
  [[ -f "$SCRIPT_DIR/rsnode" || -f "$SCRIPT_DIR/${OLD_NAME}" ]] &&
  [[ -f "$SCRIPT_DIR/config.example.toml" ]] &&
  [[ -f "$COMMON_LIB_PATH" ]]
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

  local tag asset_suffix package_name archive_path package_root bundle_script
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
  bundle_script="$package_root/install-openrc.sh"
  [[ -d "$package_root" && -f "$bundle_script" && -f "$package_root/lib/install-common.sh" ]] || {
    echo "Release package layout is invalid under $package_root" >&2
    exit 1
  }

  exec bash "$bundle_script" "$@"
}

bootstrap_args_only() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --version)
        VERSION="$2"
        shift 2
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      *)
        shift
        ;;
    esac
  done
}

load_common_or_bootstrap() {
  if declare -F parse_args >/dev/null 2>&1; then
    return
  fi

  bootstrap_args_only "$@"
  bootstrap_release "$@"
}

ensure_directories() {
  install -d "$PREFIX/bin" "$(support_root_dir)"
  # Config/state hold machine and ACME keys; logs can carry panel
  # details. Owner-only, matching the systemd install.
  install -d -m 700 "$CONFIG_DIR" "$STATE_DIR" "$CONFIG_DIR/machines" "$LOG_DIR" "$RUN_DIR"
}

node_service_path() {
  openrc_node_service_path "$1"
}

node_service_pid_path() {
  openrc_node_service_pid_path "$1"
}

node_service_log_path() {
  openrc_node_service_log_path "$1"
}

service_account_spec() {
  if [[ "$(id -u)" -eq 0 ]]; then
    ensure_service_account "$SERVICE_USER" "$SERVICE_GROUP"
  fi
  printf '%s|%s\n' "$SERVICE_USER" "$SERVICE_GROUP"
}

render_service_file() {
  render_openrc_service_file "$@"
}

install_service() {
  local service_user service_group spec panel_api machine_id instance_id config_path service_path service_unit spec_panel_type

  [[ "$NO_SERVICE" -eq 0 ]] || return 0
  if [[ "$(id -u)" -ne 0 ]]; then
    echo "Skipping OpenRC service installation because the script is not running as root."
    return 0
  fi
  if ! command -v rc-service >/dev/null 2>&1 || ! command -v rc-update >/dev/null 2>&1 || ! command -v start-stop-daemon >/dev/null 2>&1; then
    echo "OpenRC not detected; service installation skipped."
    return 0
  fi

  IFS='|' read -r service_user service_group <<<"$(service_account_spec)"
  if id "$service_user" >/dev/null 2>&1; then
    chown -R "$service_user":"$service_group" "$STATE_DIR" "$CONFIG_DIR" "$LOG_DIR" "$RUN_DIR"
  fi
  chmod 700 "$STATE_DIR" "$CONFIG_DIR" "$CONFIG_DIR/machines" "$LOG_DIR" "$RUN_DIR"
  local existing_log
  shopt -s nullglob
  for existing_log in "${LOG_DIR%/}/"*.log; do
    chmod 600 "$existing_log"
  done
  shopt -u nullglob

  for spec in "${XBOARD_SPECS[@]}"; do
    IFS='|' read -r panel_api _ machine_id spec_panel_type spec_mode _ <<<"$spec"
    instance_id="$(binding_instance_id "$panel_api" "$machine_id" "${spec_panel_type:-xboard}" "${spec_mode:-machine}")"
    config_path="$(node_config_path "$instance_id")"
    service_path="$(node_service_path "$instance_id")"
    service_unit="${SERVICE_NAME}-${instance_id}"
    MIGRATION_SKIP_INSTANCES+=("$instance_id")
    if [[ "${spec_panel_type:-xboard}" == "xboard" && "${spec_mode:-machine}" == "machine" ]]; then
      stop_unit_quietly openrc "${SERVICE_NAME}-${machine_id}"
      stop_unit_quietly openrc "${LEGACY_SERVICE_NAME}-${machine_id}"
      stop_unit_quietly openrc "${LEGACY_SERVICE_NAME}-${instance_id}"
      stop_unit_quietly openrc "${OLD_SERVICE_NAME}-${machine_id}"
      stop_unit_quietly openrc "${OLD_SERVICE_NAME}-${instance_id}"
      stop_unit_quietly openrc "${OLD_LEGACY_SERVICE_NAME}-${machine_id}"
      stop_unit_quietly openrc "${OLD_LEGACY_SERVICE_NAME}-${instance_id}"
    else
      stop_unit_quietly openrc "${OLD_SERVICE_NAME}-${instance_id}"
      stop_unit_quietly openrc "${OLD_LEGACY_SERVICE_NAME}-${instance_id}"
    fi
    render_service_file "$service_path" "$instance_id" "$config_path" "$service_user" "$service_group"
    INSTALLED_SERVICES+=("$service_unit")
  done

  for service_unit in "${INSTALLED_SERVICES[@]}"; do
    rc-update add "$service_unit" default >/dev/null 2>&1 || true
    if ! rc-service "$service_unit" restart >/dev/null 2>&1 && ! rc-service "$service_unit" start; then
      echo "Failed to start $service_unit." >&2
      rollback_failed_install
      exit 1
    fi
  done
  SERVICES_STARTED=1
}

# Health-wait rollback: stop and remove the services this install
# just started so a bad binary/config cannot respawn-loop. Configs,
# state, logs and the binary stay for inspection and a fixed re-run.
rollback_failed_install() {
  local service_unit
  for service_unit in "${INSTALLED_SERVICES[@]:-}"; do
    [[ -n "$service_unit" ]] || continue
    stop_disable_unit "$service_unit"
  done
  rollback_legacy_migration
  echo "Rolled back: installed services were stopped and removed; configs and state were preserved." >&2
  echo "Inspect the failure in $LOG_DIR, fix it, and re-run the install." >&2
}

stop_disable_unit() {
  local unit_name service_path
  unit_name="$1"
  service_path="${OPENRC_DIR%/}/${unit_name}"
  if command -v rc-service >/dev/null 2>&1; then
    rc-service "$unit_name" stop >/dev/null 2>&1 || true
  fi
  if command -v rc-update >/dev/null 2>&1; then
    rc-update del "$unit_name" default >/dev/null 2>&1 || true
  fi
  rm -f "$service_path"
}

remove_service_account() {
  local account group
  for account in "$SERVICE_USER" "$OLD_SERVICE_USER"; do
    if id "$account" >/dev/null 2>&1; then
      if command -v deluser >/dev/null 2>&1; then
        deluser "$account" >/dev/null 2>&1 || true
      elif command -v userdel >/dev/null 2>&1; then
        userdel "$account" >/dev/null 2>&1 || true
      fi
    fi
  done
  for group in "$SERVICE_GROUP" rsnode "$OLD_SERVICE_USER"; do
    if command -v delgroup >/dev/null 2>&1; then
      delgroup "$group" >/dev/null 2>&1 || true
    elif command -v groupdel >/dev/null 2>&1; then
      groupdel "$group" >/dev/null 2>&1 || true
    fi
  done
}

remove_single_node() {
  local instance_id machine_id config_path unit_name log_path pid_path
  instance_id="$1"
  machine_id="${2:-}"
  config_path="$(node_config_path "$instance_id")"
  unit_name="${SERVICE_NAME}-${instance_id}"
  log_path="$(node_service_log_path "$instance_id")"
  pid_path="$(node_service_pid_path "$instance_id")"

  stop_disable_unit "$unit_name"
  stop_disable_unit "${LEGACY_SERVICE_NAME}-${instance_id}"
  stop_disable_unit "${OLD_SERVICE_NAME}-${instance_id}"
  stop_disable_unit "${OLD_LEGACY_SERVICE_NAME}-${instance_id}"
  if [[ -n "$machine_id" && "$instance_id" != pxboard-* && "$instance_id" != node-* ]]; then
    stop_disable_unit "${SERVICE_NAME}-${machine_id}"
    stop_disable_unit "${LEGACY_SERVICE_NAME}-${machine_id}"
    stop_disable_unit "${OLD_SERVICE_NAME}-${machine_id}"
    stop_disable_unit "${OLD_LEGACY_SERVICE_NAME}-${machine_id}"
    rm -f "$(legacy_node_config_path "$machine_id")"
    if [[ -n "${MIGRATION_OLD_CONFIG_DIR:-}" ]]; then
      rm -f "${MIGRATION_OLD_CONFIG_DIR%/}/machines/${machine_id}.toml"
    fi
  fi
  rm -f "$config_path" "$log_path" "$pid_path" \
    "${LOG_DIR%/}/${OLD_SERVICE_NAME}-${instance_id}.log" \
    "${RUN_DIR%/}/${OLD_SERVICE_NAME}-${instance_id}.pid" \
    "${LOG_DIR%/}/${OLD_LEGACY_SERVICE_NAME}-${instance_id}.log" \
    "${RUN_DIR%/}/${OLD_LEGACY_SERVICE_NAME}-${instance_id}.pid"
  if [[ -n "${MIGRATION_OLD_CONFIG_DIR:-}" ]]; then
    rm -f "${MIGRATION_OLD_CONFIG_DIR%/}/machines/${instance_id}.toml"
  fi
  if [[ -n "${MIGRATION_OLD_LOG_DIR:-}" ]]; then
    rm -f "${MIGRATION_OLD_LOG_DIR%/}/${OLD_SERVICE_NAME}-${instance_id}.log" \
      "${MIGRATION_OLD_LOG_DIR%/}/${SERVICE_NAME}-${instance_id}.log"
  fi
  if [[ -n "${MIGRATION_OLD_RUN_DIR:-}" ]]; then
    rm -f "${MIGRATION_OLD_RUN_DIR%/}/${OLD_SERVICE_NAME}-${instance_id}.pid" \
      "${MIGRATION_OLD_RUN_DIR%/}/${SERVICE_NAME}-${instance_id}.pid"
  fi
}

remove_machine_instances() {
  local machine_id unit_path unit_name config_path log_path pid_path
  machine_id="$1"
  if [[ "${PANEL_TYPE:-xboard}" == "pxboard" && "$machine_id" =~ ^[0-9]+$ ]]; then machine_id="pxboard-$machine_id"; fi

  shopt -s nullglob
  for unit_path in \
    "${OPENRC_DIR%/}/${SERVICE_NAME}-${machine_id}" \
    "${OPENRC_DIR%/}/${SERVICE_NAME}-${machine_id}-"* \
    "${OPENRC_DIR%/}/${LEGACY_SERVICE_NAME}-${machine_id}" \
    "${OPENRC_DIR%/}/${LEGACY_SERVICE_NAME}-${machine_id}-"* \
    "${OPENRC_DIR%/}/${OLD_SERVICE_NAME}-${machine_id}" \
    "${OPENRC_DIR%/}/${OLD_SERVICE_NAME}-${machine_id}-"* \
    "${OPENRC_DIR%/}/${OLD_LEGACY_SERVICE_NAME}-${machine_id}" \
    "${OPENRC_DIR%/}/${OLD_LEGACY_SERVICE_NAME}-${machine_id}-"*; do
    [[ -e "$unit_path" ]] || continue
    unit_name="$(basename "$unit_path")"
    stop_disable_unit "$unit_name"
  done
  shopt -u nullglob

  rm -f "$(legacy_node_config_path "$machine_id")"
  shopt -s nullglob
  for config_path in "${CONFIG_DIR%/}/machines/${machine_id}-"*.toml \
      "${MIGRATION_OLD_CONFIG_DIR:-/nonexistent}/machines/${machine_id}-"*.toml; do
    rm -f "$config_path"
  done
  for log_path in "${LOG_DIR%/}/${SERVICE_NAME}-${machine_id}-"*.log \
      "${LOG_DIR%/}/${OLD_SERVICE_NAME}-${machine_id}-"*.log \
      "${MIGRATION_OLD_LOG_DIR:-/nonexistent}/${SERVICE_NAME}-${machine_id}-"*.log \
      "${MIGRATION_OLD_LOG_DIR:-/nonexistent}/${OLD_SERVICE_NAME}-${machine_id}-"*.log; do
    rm -f "$log_path"
  done
  for pid_path in "${RUN_DIR%/}/${SERVICE_NAME}-${machine_id}-"*.pid \
      "${RUN_DIR%/}/${OLD_SERVICE_NAME}-${machine_id}-"*.pid \
      "${MIGRATION_OLD_RUN_DIR:-/nonexistent}/${SERVICE_NAME}-${machine_id}-"*.pid \
      "${MIGRATION_OLD_RUN_DIR:-/nonexistent}/${OLD_SERVICE_NAME}-${machine_id}-"*.pid; do
    rm -f "$pid_path"
  done
  shopt -u nullglob
  rm -f \
    "${LOG_DIR%/}/${SERVICE_NAME}-${machine_id}.log" \
    "${RUN_DIR%/}/${SERVICE_NAME}-${machine_id}.pid" \
    "${LOG_DIR%/}/${LEGACY_SERVICE_NAME}-${machine_id}.log" \
    "${RUN_DIR%/}/${LEGACY_SERVICE_NAME}-${machine_id}.pid" \
    "${LOG_DIR%/}/${OLD_SERVICE_NAME}-${machine_id}.log" \
    "${RUN_DIR%/}/${OLD_SERVICE_NAME}-${machine_id}.pid" \
    "${LOG_DIR%/}/${OLD_LEGACY_SERVICE_NAME}-${machine_id}.log" \
    "${RUN_DIR%/}/${OLD_LEGACY_SERVICE_NAME}-${machine_id}.pid"
  if [[ -n "${MIGRATION_OLD_CONFIG_DIR:-}" ]]; then
    rm -f "${MIGRATION_OLD_CONFIG_DIR%/}/machines/${machine_id}.toml"
  fi
}

# Node-mode instances live under node-<node_id>-<hash>; the same
# glob removal applies with that prefix.
remove_node_instances() {
  remove_machine_instances "node-$1"
}

remove_all_nodes() {
  local unit_path unit_name
  for unit_path in \
    "${OPENRC_DIR%/}/${SERVICE_NAME}" \
    "${OPENRC_DIR%/}/${SERVICE_NAME}-"* \
    "${OPENRC_DIR%/}/${LEGACY_SERVICE_NAME}" \
    "${OPENRC_DIR%/}/${LEGACY_SERVICE_NAME}-"* \
    "${OPENRC_DIR%/}/${OLD_SERVICE_NAME}" \
    "${OPENRC_DIR%/}/${OLD_SERVICE_NAME}-"* \
    "${OPENRC_DIR%/}/${OLD_LEGACY_SERVICE_NAME}" \
    "${OPENRC_DIR%/}/${OLD_LEGACY_SERVICE_NAME}-"*; do
    [[ -e "$unit_path" ]] || continue
    unit_name="$(basename "$unit_path")"
    stop_disable_unit "$unit_name"
  done

  rm -f "$(runtime_binary_path)" "$(legacy_runtime_binary_path)" \
    "$PREFIX/bin/${SERVICE_NAME}-anytls" "$PREFIX/bin/${OLD_LEGACY_SERVICE_NAME}"
  remove_management_support
  if [[ "${PURGE:-0}" -eq 1 ]]; then
    remove_dir_and_empty_parent "$CONFIG_DIR"
    remove_dir_and_empty_parent "$STATE_DIR"
    remove_dir_and_empty_parent "$LOG_DIR"
    remove_dir_and_empty_parent "$RUN_DIR"
    remove_dir_and_empty_parent "${MIGRATION_OLD_CONFIG_DIR:-}"
    remove_dir_and_empty_parent "${MIGRATION_OLD_STATE_DIR:-}"
    remove_dir_and_empty_parent "${MIGRATION_OLD_LOG_DIR:-}"
    remove_dir_and_empty_parent "${MIGRATION_OLD_RUN_DIR:-}"
    remove_service_account
  else
    # Preserve-config uninstall (xbnode semantics): services,
    # binary and manager are gone, but configs (with keys),
    # state, logs and the service accounts stay for a reinstall.
    rm -f "${RUN_DIR%/}/"*.pid
    if [[ -n "${MIGRATION_OLD_RUN_DIR:-}" && -d "$MIGRATION_OLD_RUN_DIR" ]]; then
      rm -f "${MIGRATION_OLD_RUN_DIR%/}/"*.pid
    fi
    if [[ -d "$CONFIG_DIR" ]]; then
      echo "Config preserved under $CONFIG_DIR (state under $STATE_DIR); reinstall to reuse it, or re-run with --purge to delete it."
    elif [[ -n "${MIGRATION_OLD_CONFIG_DIR:-}" && -d "$MIGRATION_OLD_CONFIG_DIR" ]]; then
      echo "Config preserved under $MIGRATION_OLD_CONFIG_DIR (state under ${MIGRATION_OLD_STATE_DIR:-}); reinstall to reuse and migrate it, or re-run with --purge to delete it."
    else
      echo "No existing config found under $CONFIG_DIR; nothing was preserved."
    fi
  fi
}

uninstall() {
  local spec panel_api machine_id instance_id skip_machine_id spec_machine_id spec_panel_type spec_mode node_id
  require_linux
  prepare_legacy_uninstall_paths

  if [[ "$REMOVE_ALL" -eq 1 || (${#TARGET_MACHINE_IDS[@]} -eq 0 && ${#TARGET_NODE_IDS[@]} -eq 0 && ${#TARGET_INSTANCE_IDS[@]} -eq 0 && ${#XBOARD_SPECS[@]} -eq 0) ]]; then
    if [[ "${ASSUME_YES:-0}" -ne 1 ]]; then
      local answer=""
      if [[ "${PURGE:-0}" -eq 1 ]]; then
        echo "This removes RsNode services, binary, manager, configs, state and logs."
      else
        echo "This removes RsNode services, binary and manager; configs and state are preserved (use --purge to delete them)."
      fi
      printf 'Proceed with uninstall? [y/N]: '
      read -r answer || answer=""
      case "${answer,,}" in
        y|yes) ;;
        *)
          echo "Uninstall cancelled"
          return
          ;;
      esac
    fi
    remove_all_nodes
    if [[ "${PURGE:-0}" -eq 1 ]]; then
      echo "Removed all RsNode machine instances, configs, OpenRC services, logs, and binary."
    else
      echo "Removed all RsNode OpenRC services and binary; configs and state preserved."
    fi
    return
  fi

  for spec in "${XBOARD_SPECS[@]}"; do
    IFS='|' read -r panel_api _ machine_id spec_panel_type spec_mode _ <<<"$spec"
    spec_mode="${spec_mode:-machine}"
    instance_id="$(binding_instance_id "$panel_api" "$machine_id" "${spec_panel_type:-xboard}" "$spec_mode")"
    remove_single_node "$instance_id" "$machine_id"
    echo "Removed ${spec_mode} ${machine_id} instance ${instance_id}."
  done

  for instance_id in "${TARGET_INSTANCE_IDS[@]}"; do
    remove_single_node "$instance_id" ""
    echo "Removed instance ${instance_id}."
  done

  for machine_id in "${TARGET_MACHINE_IDS[@]}"; do
    skip_machine_id=0
    for spec in "${XBOARD_SPECS[@]}"; do
      IFS='|' read -r _ _ spec_machine_id spec_panel_type spec_mode _ <<<"$spec"
      if [[ "$spec_machine_id" == "$machine_id" && "${spec_mode:-machine}" == "machine" ]]; then
        skip_machine_id=1
        break
      fi
    done
    if [[ "$skip_machine_id" -eq 1 ]]; then
      continue
    fi
    remove_machine_instances "$machine_id"
    echo "Removed all machine ${machine_id} instances."
  done

  for node_id in "${TARGET_NODE_IDS[@]}"; do
    skip_machine_id=0
    for spec in "${XBOARD_SPECS[@]}"; do
      IFS='|' read -r _ _ spec_machine_id spec_panel_type spec_mode _ <<<"$spec"
      if [[ "$spec_machine_id" == "$node_id" && "${spec_mode:-machine}" == "node" ]]; then
        skip_machine_id=1
        break
      fi
    done
    if [[ "$skip_machine_id" -eq 1 ]]; then
      continue
    fi
    remove_node_instances "$node_id"
    echo "Removed all node ${node_id} instances."
  done
}

print_summary() {
  local service_unit log_path
  cat <<EOF
Installed RsNode (OpenRC)
  Binary: $(runtime_binary_path)
  Manager: ${MANAGER_SCRIPT_PATH:-$PREFIX/bin/rsnode}
  State:  $STATE_DIR
  Logs:   $LOG_DIR
EOF

  for config_path in "${GENERATED_CONFIGS[@]}"; do
    echo "  Config: $config_path"
    local health_port
    health_port="$(health_port_for_config "$config_path")"
    if [[ "$health_port" -gt 0 ]]; then
      echo "  Health: http://127.0.0.1:${health_port}/healthz"
    else
      echo "  Health: disabled"
    fi
  done
  for service_unit in "${INSTALLED_SERVICES[@]}"; do
    log_path="${LOG_DIR%/}/${service_unit}.log"
    echo "  Service: $service_unit"
    echo "  Log:     $log_path"
  done
}

install_from_bundle() {
  local staging_dir staging_binary
  staging_dir="$1"
  staging_binary="$(staging_binary_path "$staging_dir")"

  migrate_legacy_layout_dirs
  validate_bundle_panels "$staging_dir"
  if [[ "${INSTALL_ONLY:-0}" -ne 1 ]]; then
    validate_panel_bindings "$staging_dir"
  fi

  ensure_directories
  install_management_support "$staging_dir"
  if [[ -e "$(runtime_binary_path)" && "$staging_binary" -ef "$(runtime_binary_path)" ]]; then
    :
  else
    install -m 0755 "$staging_binary" "$(runtime_binary_path)"
  fi
  if [[ "${INSTALL_ONLY:-0}" -eq 1 ]]; then
    refresh_existing_openrc_units
    refresh_existing_systemd_units "$(systemd_template_path "$staging_dir")"
    if [[ "$NO_SERVICE" -eq 0 && "$(id -u)" -eq 0 ]]; then
      if ! restart_migrated_units 0 || ! migrated_units_health_ok; then
        rollback_legacy_migration
        echo "Install failed: migrated services did not come up healthy; pre-rename layout restored." >&2
        exit 1
      fi
      finalize_legacy_migration
    else
      local i any_active=0
      for i in "${!MIGRATION_UNIT_WAS_ACTIVE[@]}"; do
        if [[ "${MIGRATION_UNIT_WAS_ACTIVE[$i]}" -eq 1 ]]; then any_active=1; fi
      done
      if [[ "$any_active" -eq 1 ]]; then
        MIGRATION_DIRS_DEFERRED=1
      fi
      finalize_legacy_migration
    fi
    remove_legacy_runtime_binary
    print_summary
    print_bind_later_guidance
    return
  fi
  write_xboard_configs "$staging_dir"
  install_service
  refresh_existing_openrc_units
  refresh_existing_systemd_units "$(systemd_template_path "$staging_dir")"
  if [[ "$SERVICES_STARTED" -eq 1 ]]; then
    if ! restart_migrated_units 0; then
      rollback_failed_install
      exit 1
    fi
    if ! wait_for_generated_health || ! migrated_units_health_ok; then
      rollback_failed_install
      exit 1
    fi
    finalize_legacy_migration
  else
    local i any_active=0
    for i in "${!MIGRATION_UNIT_WAS_ACTIVE[@]}"; do
      if [[ "${MIGRATION_UNIT_WAS_ACTIVE[$i]}" -eq 1 ]]; then any_active=1; fi
    done
    if [[ "$any_active" -eq 1 || "$NO_SERVICE" -eq 1 ]]; then
      MIGRATION_DIRS_DEFERRED=1
    fi
    finalize_legacy_migration
  fi
  remove_legacy_runtime_binary
  print_summary
}

main() {
  load_common_or_bootstrap "$@"
  parse_args "$@"
  validate_args

  if [[ "$UNINSTALL" -eq 1 ]]; then
    uninstall
    return
  fi

  require_linux

  if ! release_layout_present; then
    bootstrap_release "$@"
    return
  fi

  install_from_bundle "$SCRIPT_DIR"
}

main "$@"
