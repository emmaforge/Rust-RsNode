#!/usr/bin/env bash
set -euo pipefail

REPOSITORY="${NODERS_REPOSITORY:-emmaforge/Rust-RsNode}"
SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
COMMON_LIB_PATH="$SCRIPT_DIR/lib/install-common.sh"
PREFIX="/usr/local"
CONFIG_DIR="/etc/noders/anytls"
STATE_DIR="/var/lib/noders/anytls"
SERVICE_NAME="noders"
LEGACY_SERVICE_NAME="${SERVICE_NAME}-anytls"
SERVICE_USER="noders"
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

usage() {
  cat <<'EOF'
Usage: install.sh [options]

Install mode:
  The script can run directly from the repo/raw URL and will download the Linux
  release bundle automatically. If it is already running inside an unpacked
  release bundle, it installs from local files without downloading again.
  On non-systemd Linux hosts with OpenRC available, it automatically switches
  to the OpenRC installer.
  With no binding arguments on a terminal, it prompts interactively for
  machine/node binding (panel address, key, id), xbnode-style.

Uninstall mode:
  Pass `--uninstall` to remove one instance or the whole installation.

Options:
  --version <tag>             Release tag to install, default: latest
  --prefix <path>             Binary installation prefix, default: /usr/local
  --config-dir <path>         Config directory, default: /etc/noders/anytls
  --state-dir <path>          Working directory, default: /var/lib/noders/anytls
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
  --log-dir <path>            Log directory (OpenRC), default: /var/log/noders
  --run-dir <path>            Run/pid directory (OpenRC), default: /run/noders
  --openrc-dir <path>         OpenRC service directory, default: /etc/init.d
  --uninstall                 Remove installed service(s), binary, and related files
  --all                       Used with --uninstall to remove all instances
  --purge                     With --uninstall: also delete configs and state (default: preserve them for reinstall)
  --yes                       With --uninstall: do not ask for confirmation
  --no-service                Skip service installation
  -h, --help                  Show this help message

Environment:
  NODERS_REPOSITORY           Release repository, default: emmaforge/Rust-RsNode

Examples:
  bash install.sh --api https://api.example.com --key token --machine-id 1
  bash install.sh --machine https://secapi.example.com tokenA 10 --machine https://api.example.com tokenB 10
  bash install.sh --api https://api.example.com --key token --machine-id 171 --uninstall
  bash install.sh --uninstall --all
  bash install.sh --uninstall --purge --yes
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
  [[ -f "$SCRIPT_DIR/noders" ]] &&
  [[ -f "$SCRIPT_DIR/config.example.toml" ]] &&
  [[ -f "$SCRIPT_DIR/packaging/systemd/noders.service" ]] &&
  [[ -f "$COMMON_LIB_PATH" ]]
}

should_use_openrc() {
  ! command -v systemctl >/dev/null 2>&1 &&
  command -v rc-service >/dev/null 2>&1 &&
  command -v rc-update >/dev/null 2>&1 &&
  command -v start-stop-daemon >/dev/null 2>&1
}

delegate_to_openrc_if_needed() {
  local openrc_script
  if ! should_use_openrc; then
    return 1
  fi

  openrc_script="$SCRIPT_DIR/install-openrc.sh"
  if [[ ! -f "$openrc_script" ]]; then
    echo "OpenRC was detected, but $openrc_script is missing." >&2
    exit 1
  fi

  echo "systemd not detected; switching to the OpenRC installer." >&2
  exec bash "$openrc_script" "$@"
}

resolve_release_tag() {
  if [[ "$VERSION" != "latest" ]]; then
    printf '%s\n' "$VERSION"
    return
  fi
  need_cmd curl
  local tag
  tag="$(curl -fsSL "https://api.github.com/repos/$REPOSITORY/releases/latest" | sed -n 's/.*"tag_name": *"\([^"]*\)".*/\1/p' | head -n1)"
  [[ -n "$tag" ]] || {
    echo "Unable to detect the latest release tag for $REPOSITORY" >&2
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
  package_name="noders-${tag}-${asset_suffix}"
  TMP_ROOT="$(mktemp -d)"
  archive_path="$TMP_ROOT/${package_name}.tar.gz"

  echo "Downloading ${package_name}.tar.gz from GitHub Release ${tag}"
  curl -fL -o "$archive_path" "https://github.com/${REPOSITORY}/releases/download/${tag}/${package_name}.tar.gz"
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
  if should_use_openrc; then
    bundle_script="$package_root/install-openrc.sh"
  else
    bundle_script="$package_root/install.sh"
  fi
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
  # Config/state hold machine keys and ACME private keys: owner-only.
  install -d -m 700 "$CONFIG_DIR" "$STATE_DIR" "$CONFIG_DIR/machines"
}

render_service_file() {
  local staging_dir target config_path
  staging_dir="$1"
  target="$2"
  config_path="$3"
  render_systemd_service_file "$target" "$config_path" "$staging_dir/packaging/systemd/noders.service"
}

install_service() {
  local staging_dir spec panel_api machine_id instance_id config_path unit_path service_unit spec_panel_type
  staging_dir="$1"
  [[ "$NO_SERVICE" -eq 0 ]] || return 0
  if [[ "$(id -u)" -ne 0 ]]; then
    echo "Skipping service installation because the script is not running as root."
    return 0
  fi
  if ! command -v systemctl >/dev/null 2>&1; then
    echo "systemd not detected; service installation skipped."
    return 0
  fi
  if ! id "$SERVICE_USER" >/dev/null 2>&1; then
    useradd --system --home "$STATE_DIR" --shell /usr/sbin/nologin "$SERVICE_USER" 2>/dev/null || \
      useradd --system --home "$STATE_DIR" --shell /sbin/nologin "$SERVICE_USER"
  fi
  chown -R "$SERVICE_USER":"$SERVICE_USER" "$STATE_DIR" "$CONFIG_DIR"

  for spec in "${XBOARD_SPECS[@]}"; do
    IFS='|' read -r panel_api _ machine_id spec_panel_type spec_mode _ <<<"$spec"
    instance_id="$(binding_instance_id "$panel_api" "$machine_id" "${spec_panel_type:-xboard}" "${spec_mode:-machine}")"
    config_path="$(node_config_path "$instance_id")"
    service_unit="${SERVICE_NAME}-${instance_id}"
    if [[ "${spec_panel_type:-xboard}" == "xboard" && "${spec_mode:-machine}" == "machine" ]]; then
      stop_disable_unit "${SERVICE_NAME}-${machine_id}"
      if [[ "$LEGACY_SERVICE_NAME" != "$SERVICE_NAME" ]]; then
        stop_disable_unit "${LEGACY_SERVICE_NAME}-${machine_id}"
        stop_disable_unit "${LEGACY_SERVICE_NAME}-${instance_id}"
      fi
    fi
    unit_path="/etc/systemd/system/${service_unit}.service"
    render_service_file "$staging_dir" "$unit_path" "$config_path"
    INSTALLED_SERVICES+=("$service_unit")
  done

  systemctl daemon-reload
  for service_unit in "${INSTALLED_SERVICES[@]}"; do
    systemctl enable "$service_unit" >/dev/null 2>&1 || true
    if ! systemctl restart "$service_unit" >/dev/null 2>&1 && ! systemctl start "$service_unit"; then
      echo "Failed to start $service_unit." >&2
      rollback_failed_install
      exit 1
    fi
  done
  SERVICES_STARTED=1
}

# Health-wait rollback: stop and remove the units this install just
# started so a bad binary/config cannot crash-loop. Configs, state
# and the binary stay for inspection and a fixed re-run.
rollback_failed_install() {
  local service_unit
  for service_unit in "${INSTALLED_SERVICES[@]:-}"; do
    [[ -n "$service_unit" ]] || continue
    stop_disable_unit "$service_unit"
  done
  if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || true
  fi
  echo "Rolled back: installed services were stopped and removed; configs and state were preserved." >&2
  echo "Inspect the failure (journalctl -u <unit>), fix it, and re-run the install." >&2
}

stop_disable_unit() {
  local unit_name
  unit_name="$1"
  if command -v systemctl >/dev/null 2>&1; then
    systemctl disable --now "$unit_name" >/dev/null 2>&1 || true
  fi
  rm -f "/etc/systemd/system/${unit_name}.service"
}

remove_single_node() {
  local instance_id machine_id config_path
  instance_id="$1"
  machine_id="${2:-}"
  config_path="$(node_config_path "$instance_id")"

  stop_disable_unit "${SERVICE_NAME}-${instance_id}"
  if [[ -n "$machine_id" && "$instance_id" != pxboard-* && "$instance_id" != node-* ]]; then
    stop_disable_unit "${SERVICE_NAME}-${machine_id}"
    if [[ "$LEGACY_SERVICE_NAME" != "$SERVICE_NAME" ]]; then
      stop_disable_unit "${LEGACY_SERVICE_NAME}-${machine_id}"
      stop_disable_unit "${LEGACY_SERVICE_NAME}-${instance_id}"
    fi
    rm -f "$(legacy_node_config_path "$machine_id")"
  fi
  rm -f "$config_path"
}

remove_machine_instances() {
  local machine_id unit_path unit_name config_path
  machine_id="$1"
  if [[ "${PANEL_TYPE:-xboard}" == "pxboard" && "$machine_id" =~ ^[0-9]+$ ]]; then machine_id="pxboard-$machine_id"; fi

  if command -v systemctl >/dev/null 2>&1; then
    shopt -s nullglob
    for unit_path in \
      /etc/systemd/system/${SERVICE_NAME}-${machine_id}.service \
      /etc/systemd/system/${SERVICE_NAME}-${machine_id}-*.service \
      /etc/systemd/system/${LEGACY_SERVICE_NAME}-${machine_id}.service \
      /etc/systemd/system/${LEGACY_SERVICE_NAME}-${machine_id}-*.service; do
      [[ -e "$unit_path" ]] || continue
      unit_name="$(basename "$unit_path" .service)"
      stop_disable_unit "$unit_name"
    done
    shopt -u nullglob
  fi

  rm -f "$(legacy_node_config_path "$machine_id")"
  shopt -s nullglob
  for config_path in "${CONFIG_DIR%/}/machines/${machine_id}-"*.toml; do
    rm -f "$config_path"
  done
  shopt -u nullglob
}

# Node-mode instances live under node-<node_id>-<hash>; the same
# glob removal applies with that prefix.
remove_node_instances() {
  remove_machine_instances "node-$1"
}

remove_all_nodes() {
  local unit_path unit_name
  if command -v systemctl >/dev/null 2>&1; then
    for unit_path in \
      /etc/systemd/system/${SERVICE_NAME}.service \
      /etc/systemd/system/${SERVICE_NAME}-*.service \
      /etc/systemd/system/${LEGACY_SERVICE_NAME}.service \
      /etc/systemd/system/${LEGACY_SERVICE_NAME}-*.service; do
      [[ -e "$unit_path" ]] || continue
      unit_name="$(basename "$unit_path" .service)"
      systemctl disable --now "$unit_name" >/dev/null 2>&1 || true
      rm -f "$unit_path"
    done
    systemctl daemon-reload >/dev/null 2>&1 || true
  fi

  rm -f "$(runtime_binary_path)" "$PREFIX/bin/${SERVICE_NAME}-anytls"
  remove_management_support
  if [[ "${PURGE:-0}" -eq 1 ]]; then
    rm -rf "$CONFIG_DIR" "$STATE_DIR"
    if id "$SERVICE_USER" >/dev/null 2>&1; then
      userdel "$SERVICE_USER" >/dev/null 2>&1 || true
    fi
  else
    # Preserve-config uninstall (xbnode semantics): units, binary,
    # manager and rsnode link are gone, but configs (with keys),
    # state and the service account stay so a reinstall reuses them.
    if [[ -d "$CONFIG_DIR" ]]; then
      echo "Config preserved under $CONFIG_DIR (state under $STATE_DIR); reinstall to reuse it, or re-run with --purge to delete it."
    else
      echo "No existing config found under $CONFIG_DIR; nothing was preserved."
    fi
  fi
}

uninstall() {
  local spec panel_api machine_id instance_id skip_machine_id spec_machine_id spec_panel_type spec_mode node_id
  require_linux

  if [[ "$REMOVE_ALL" -eq 1 || (${#TARGET_MACHINE_IDS[@]} -eq 0 && ${#TARGET_NODE_IDS[@]} -eq 0 && ${#TARGET_INSTANCE_IDS[@]} -eq 0 && ${#XBOARD_SPECS[@]} -eq 0) ]]; then
    if [[ "${ASSUME_YES:-0}" -ne 1 ]]; then
      local answer=""
      if [[ "${PURGE:-0}" -eq 1 ]]; then
        echo "This removes NodeRS services, binary, manager, configs and state."
      else
        echo "This removes NodeRS services, binary and manager; configs and state are preserved (use --purge to delete them)."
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
      echo "Removed all NodeRS machine instances, configs, services, and binary."
    else
      echo "Removed all NodeRS services and binary; configs and state preserved."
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
  if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || true
  fi
}

print_summary() {
  local service_unit
  cat <<EOF
Installed NodeRS
  Binary: $(runtime_binary_path)
  Manager: $PREFIX/bin/noders
  State:  $STATE_DIR
EOF
  if rsnode_link_is_managed; then
    echo "  Menu:    $PREFIX/bin/rsnode"
  fi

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
    echo "  Service: $service_unit"
  done
}

install_from_bundle() {
  local staging_dir
  staging_dir="$1"

  validate_bundle_panels "$staging_dir"
  validate_panel_bindings "$staging_dir"

  ensure_directories
  install_management_support "$staging_dir"
  install -m 0755 "$staging_dir/noders" "$(runtime_binary_path)"
  rm -f "$PREFIX/bin/${SERVICE_NAME}-anytls"
  write_xboard_configs "$staging_dir"
  install_service "$staging_dir"
  if [[ "$SERVICES_STARTED" -eq 1 ]] && ! wait_for_generated_health; then
    rollback_failed_install
    exit 1
  fi
  print_summary
}

# Interactive binding prompt for the bootstrap path: the raw script
# downloads a release bundle whose lib may predate interactive
# install, so when run on a terminal with no binding arguments we
# prompt here first and pass the answers as arguments (key via env,
# never argv) into the bundle. In-bundle runs prompt in
# lib/install-common.sh validate_args instead; argument mode and
# non-tty runs are unchanged.
declare -a INTERACTIVE_ARGS=()
maybe_interactive_binding() {
  local arg choice mode panel_api panel_key binding_id node_type confirm
  for arg in "$@"; do
    case "$arg" in
      --api|--key|--machine|--node|--machine-id|--node-id|--uninstall|-h|--help)
        return 0
        ;;
    esac
  done
  if [[ ! -t 0 && "${NODERS_INSTALL_INTERACTIVE:-0}" != "1" ]]; then
    return 0
  fi
  echo "未检测到绑定参数，进入交互式安装。"
  echo "请选择绑定方式："
  echo "  1) 机器绑定（推荐，面板机器管理里添加机器后填机器 ID 和机器密钥）"
  echo "  2) 节点绑定（填节点 ID 和 server_token）"
  while true; do
    printf '请输入选项 [1/2]（留空=1）：'
    IFS= read -r choice || { echo "已取消安装。" >&2; exit 1; }
    case "${choice:-1}" in
      1) mode="machine"; break ;;
      2) mode="node"; break ;;
      *) echo "请输入 1 或 2。" >&2 ;;
    esac
  done
  while true; do
    printf '请输入面板地址（https:// 开头）：'
    IFS= read -r panel_api || { echo "已取消安装。" >&2; exit 1; }
    panel_api="${panel_api%/}"
    case "$panel_api" in
      https://?*) ;;
      *) echo "面板地址必须以 https:// 开头。" >&2; continue ;;
    esac
    case "$panel_api" in
      *[[:space:]\|\"\\@?#]*) echo "面板地址不能包含空格、|、引号、反斜杠、@、? 或 #。" >&2; continue ;;
    esac
    break
  done
  while true; do
    if [[ "$mode" == "machine" ]]; then
      printf '请输入机器密钥（输入不回显）：'
    else
      printf '请输入节点密钥 server_token（输入不回显）：'
    fi
    if [[ -t 0 ]]; then
      IFS= read -r -s panel_key || { echo; echo "已取消安装。" >&2; exit 1; }
      echo
    else
      IFS= read -r panel_key || { echo "已取消安装。" >&2; exit 1; }
    fi
    if [[ -z "$panel_key" ]]; then
      echo "密钥不能为空。" >&2; continue
    fi
    case "$panel_key" in
      *[[:space:]\|\"\\]*) echo "密钥不能包含空格、|、引号或反斜杠。" >&2; continue ;;
    esac
    break
  done
  while true; do
    if [[ "$mode" == "machine" ]]; then
      printf '请输入机器 ID（面板机器管理里的编号）：'
    else
      printf '请输入节点 ID（面板里的节点编号）：'
    fi
    IFS= read -r binding_id || { echo "已取消安装。" >&2; exit 1; }
    if [[ "$binding_id" =~ ^[1-9][0-9]*$ && ${#binding_id} -le 18 ]]; then
      break
    fi
    echo "ID 必须是正整数。" >&2
  done
  node_type=""
  if [[ "$mode" == "node" ]]; then
    while true; do
      printf '节点类型（可选，如 vless，留空跳过）：'
      IFS= read -r node_type || { echo "已取消安装。" >&2; exit 1; }
      if [[ -z "$node_type" || "$node_type" =~ ^[A-Za-z0-9_-]{1,32}$ ]]; then
        break
      fi
      echo "节点类型只能包含字母、数字、- 或 _。" >&2
    done
  fi
  echo "即将绑定，信息如下（密钥不回显）："
  if [[ "$mode" == "machine" ]]; then
    printf '  绑定方式：机器绑定\n  面板地址：%s\n  机器 ID：%s\n' "$panel_api" "$binding_id"
  else
    printf '  绑定方式：节点绑定\n  面板地址：%s\n  节点 ID：%s\n' "$panel_api" "$binding_id"
    if [[ -n "$node_type" ]]; then
      printf '  节点类型：%s\n' "$node_type"
    fi
  fi
  printf '确认开始安装吗？[y/N]：'
  IFS= read -r confirm || { echo "已取消安装。" >&2; exit 1; }
  case "${confirm,,}" in
    y|yes|是) ;;
    *) echo "已取消安装。" >&2; exit 1 ;;
  esac
  export NODERS_PANEL_KEY="$panel_key"
  unset panel_key
  INTERACTIVE_ARGS=(--api "$panel_api")
  if [[ "$mode" == "machine" ]]; then
    INTERACTIVE_ARGS+=(--machine-id "$binding_id")
  else
    INTERACTIVE_ARGS+=(--node-id "$binding_id")
    if [[ -n "$node_type" ]]; then
      INTERACTIVE_ARGS+=(--node-type "$node_type")
    fi
  fi
}

main() {
  maybe_interactive_binding "$@"
  load_common_or_bootstrap "$@" "${INTERACTIVE_ARGS[@]}"
  parse_args "$@" "${INTERACTIVE_ARGS[@]}"
  validate_args

  delegate_to_openrc_if_needed "$@" "${INTERACTIVE_ARGS[@]}" || true

  if [[ "$UNINSTALL" -eq 1 ]]; then
    uninstall
    return
  fi

  require_linux

  if ! release_layout_present; then
    bootstrap_release "$@" "${INTERACTIVE_ARGS[@]}"
    return
  fi

  install_from_bundle "$SCRIPT_DIR"
}

main "$@"
