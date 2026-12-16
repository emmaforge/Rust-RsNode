#!/usr/bin/env bash

# Canonical name everywhere: command, binary, service units, service
# user, config/state/log/run directories, support (lib) directory
# and environment variables are all rsnode / RSNODE_*.
# OLD_NAME is the single pre-rename spelling kept in this file, used
# only to detect, migrate, roll back and uninstall installs made
# before the rename; every old path/unit/user/env name below is
# derived from it so the old spelling appears exactly once here.
OLD_NAME="noders"
OLD_SERVICE_NAME="$OLD_NAME"
OLD_LEGACY_SERVICE_NAME="${OLD_NAME}-anytls"
OLD_SERVICE_USER="$OLD_NAME"
OLD_ENV_PREFIX="$(printf '%s' "$OLD_NAME" | tr '[:lower:]' '[:upper:]')"

: "${PREFIX:=/usr/local}"
: "${CONFIG_DIR:=/etc/rsnode/anytls}"
: "${STATE_DIR:=/var/lib/rsnode/anytls}"
: "${LOG_DIR:=/var/log/rsnode}"
: "${RUN_DIR:=/run/rsnode}"
: "${OPENRC_DIR:=/etc/init.d}"
: "${SERVICE_NAME:=rsnode}"
: "${LEGACY_SERVICE_NAME:=${SERVICE_NAME}-anytls}"
INSTALL_ONLY="${INSTALL_ONLY:-0}"
# User-facing product name; the command/binary name stays lowercase.
DISPLAY_NAME="RsNode"

# Pre-rename migration state, filled by migrate_legacy_layout_dirs /
# scan_legacy_units. Old directories and unit files are kept until
# the migrated services are proven healthy, then cleaned up; the
# backup directory (under the new state dir) keeps the old unit
# files, install.env and binary for manual rollback.
MIGRATION_NEEDED=0
MIGRATION_BACKUP_DIR=""
MIGRATION_OLD_CONFIG_DIR=""
MIGRATION_OLD_STATE_DIR=""
MIGRATION_OLD_LOG_DIR=""
MIGRATION_OLD_RUN_DIR=""
MIGRATION_OLD_SUPPORT_DIR=""
MIGRATION_DIRS_DEFERRED=0
declare -a MIGRATION_OLD_UNITS=()
declare -a MIGRATION_NEW_UNITS=()
declare -a MIGRATION_UNIT_INSTANCES=()
declare -a MIGRATION_UNIT_WAS_ACTIVE=()
declare -a MIGRATION_UNIT_WAS_ENABLED=()
declare -a MIGRATION_UNIT_MANAGERS=()
declare -a MIGRATION_STALE_UNITS=()
declare -a MIGRATION_STALE_MANAGERS=()
declare -a MIGRATION_SKIP_INSTANCES=()

# Value of a pre-rename environment variable (RSNODE_<suffix> is the
# canonical name; the old spelling is read only as a fallback so
# existing operator scripts keep working through the rename).
legacy_env_value() {
  local legacy_name="${OLD_ENV_PREFIX}_$1"
  printf '%s' "${!legacy_name:-}"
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

GNU_GLIBC_FLOOR="2.36"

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
        if (left_part > right_part) {
          exit 0;
        }
        if (left_part < right_part) {
          exit 1;
        }
      }
      exit 0;
    }
  '
}

detect_glibc_version() {
  if command -v getconf >/dev/null 2>&1; then
    getconf GNU_LIBC_VERSION 2>/dev/null | awk '{print $2}'
  fi
}

detect_linux_libc() {
  local glibc_version ldd_output
  glibc_version="$(detect_glibc_version)"
  if [[ -n "$glibc_version" ]]; then
    printf 'glibc\n'
    return
  fi

  if command -v ldd >/dev/null 2>&1; then
    ldd_output="$(ldd --version 2>&1 || true)"
    if printf '%s' "$ldd_output" | grep -qi 'musl'; then
      printf 'musl\n'
      return
    fi
    if printf '%s' "$ldd_output" | grep -qiE 'glibc|gnu libc'; then
      printf 'glibc\n'
      return
    fi
  fi

  if compgen -G '/lib/ld-musl-*.so.1' >/dev/null || compgen -G '/usr/lib/ld-musl-*.so.1' >/dev/null; then
    printf 'musl\n'
    return
  fi

  printf 'unknown\n'
}

detect_release_asset_suffix() {
  local arch libc_family glibc_version asset_prefix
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

  libc_family="$(detect_linux_libc)"
  if [[ "$libc_family" == "glibc" ]]; then
    glibc_version="$(detect_glibc_version)"
    if [[ -n "$glibc_version" ]] && version_at_least "$glibc_version" "$GNU_GLIBC_FLOOR"; then
      printf '%s\n' "$asset_prefix"
      return
    fi
    if [[ -n "$glibc_version" ]]; then
      echo "Detected glibc ${glibc_version}; falling back to ${asset_prefix}-musl because GNU builds target glibc >= ${GNU_GLIBC_FLOOR}." >&2
    else
      echo "Detected glibc but could not determine the exact version; falling back to ${asset_prefix}-musl for compatibility." >&2
    fi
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
  HEALTH_PORT="${HEALTH_PORT:-}"
  HEALTH_PORT_SET="${HEALTH_PORT_SET:-0}"
  SKIP_PANEL_CHECK="${SKIP_PANEL_CHECK:-0}"
  ALLOW_INSECURE_PANEL="${ALLOW_INSECURE_PANEL:-0}"
  PURGE="${PURGE:-0}"
  ASSUME_YES="${ASSUME_YES:-0}"
  PANEL_NODE_ID="${PANEL_NODE_ID:-}"
  PANEL_NODE_TYPE="${PANEL_NODE_TYPE:-}"
  if [[ -z "${TARGET_NODE_IDS+x}" ]]; then TARGET_NODE_IDS=(); fi
  if [[ -z "${TARGET_INSTANCE_IDS+x}" ]]; then TARGET_INSTANCE_IDS=(); fi
  # The interactive menu passes the machine key via the environment so it
  # never shows up in argv. It must survive the bootstrap exec into the
  # downloaded bundle, so it is intentionally not unset here.
  if [[ -z "${PANEL_KEY:-}" && -n "${RSNODE_PANEL_KEY:-}" ]]; then
    PANEL_KEY="$RSNODE_PANEL_KEY"
  fi
  if [[ -z "${PANEL_KEY:-}" ]]; then
    PANEL_KEY="$(legacy_env_value PANEL_KEY)"
  fi
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --version|--prefix|--config-dir|--state-dir|--log-dir|--run-dir|--openrc-dir|--api|--panel-type|--key|--machine-id|--node-id|--node-type|--instance-id|--health-port)
        if [[ $# -lt 2 ]]; then
          echo "$1 requires a value." >&2
          exit 1
        fi
        ;;
    esac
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
      --api)
        PANEL_API="$2"
        shift 2
        ;;
      --panel-type)
        PANEL_TYPE="${2,,}"
        shift 2
        ;;
      --key)
        PANEL_KEY="$2"
        shift 2
        ;;
      --machine-id)
        PANEL_MACHINE_ID="$2"
        TARGET_MACHINE_IDS+=("$2")
        shift 2
        ;;
      --node-id)
        PANEL_NODE_ID="$2"
        TARGET_NODE_IDS+=("$2")
        shift 2
        ;;
      --node-type)
        PANEL_NODE_TYPE="$2"
        shift 2
        ;;
      --instance-id)
        TARGET_INSTANCE_IDS+=("$2")
        shift 2
        ;;
      --machine)
        if [[ $# -lt 4 ]]; then
          echo "--machine requires <url> <key> <id>." >&2
          exit 1
        fi
        XBOARD_SPECS+=("$2|$3|$4||machine|")
        shift 4
        ;;
      --node)
        if [[ $# -lt 4 ]]; then
          echo "--node requires <url> <key> <id>." >&2
          exit 1
        fi
        XBOARD_SPECS+=("$2|$3|$4|xboard|node|")
        shift 4
        ;;
      --health-port)
        if [[ $# -lt 2 ]]; then
          echo "--health-port requires a port number (0 disables)." >&2
          exit 1
        fi
        HEALTH_PORT="$2"
        HEALTH_PORT_SET=1
        shift 2
        ;;
      --skip-panel-check)
        SKIP_PANEL_CHECK=1
        shift
        ;;
      --allow-insecure-panel)
        ALLOW_INSECURE_PANEL=1
        shift
        ;;
      --uninstall)
        UNINSTALL=1
        shift
        ;;
      --all)
        REMOVE_ALL=1
        shift
        ;;
      --purge)
        PURGE=1
        shift
        ;;
      --yes|-y)
        ASSUME_YES=1
        shift
        ;;
      --no-service)
        NO_SERVICE=1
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

# Binding values are carried as an api|key|id spec string and rendered
# into TOML with sed. Separators, quotes, backslashes, whitespace or
# control characters would corrupt the spec or inject extra TOML, so
# they are rejected up front — the same guard the interactive menu
# applies. The offending value is never echoed (it may be the key).
validate_binding_value() {
  local label value
  label="$1"
  value="$2"
  if [[ -z "$value" ]]; then
    echo "$label must not be empty." >&2
    exit 1
  fi
  case "$value" in
    *[[:space:][:cntrl:]\|\"\\]*)
      echo "$label must not contain whitespace, |, quotes, backslashes or control characters." >&2
      exit 1
      ;;
  esac
}

validate_panel_api_value() {
  local api
  api="$1"
  validate_binding_value "Panel API address" "$api"
  case "$api" in
    *@*|*\?*|*\#*)
      echo "Panel API address must be a plain address without credentials, query or fragment." >&2
      exit 1
      ;;
  esac
  case "$api" in
    https://?*)
      ;;
    http://?*)
      # Uninstall only uses the address to identify the instance, so
      # a legacy plaintext binding can still be removed.
      if [[ "${ALLOW_INSECURE_PANEL:-0}" -ne 1 && "${UNINSTALL:-0}" -ne 1 ]]; then
        echo "Panel API address must use https:// (the machine key and user credentials are sent over it). Pass --allow-insecure-panel only for local testing." >&2
        exit 1
      fi
      ;;
    *)
      echo "Panel API address must start with https://." >&2
      exit 1
      ;;
  esac
}

# xbnode first-install pattern: installing with no binding info at
# all is a supported flow, not an error. The installer lays down the
# binary and the rsnode manager only; binding happens afterwards in
# the interactive menu (1 = node, 2 = machine), which writes the
# instance config and starts the service. Partial binding info is
# still refused by validate_args below.
print_bind_later_guidance() {
  local config_path preserved=0
  shopt -s nullglob
  for config_path in "${CONFIG_DIR%/}/machines/"*.toml; do
    preserved=1
    break
  done
  shopt -u nullglob
  echo "$DISPLAY_NAME 安装完成（仅安装二进制，未绑定面板）"
  if [[ "$preserved" -eq 1 ]]; then
    echo "已有实例配置已保留：${CONFIG_DIR%/}/machines/"
  fi
  echo "请运行不带参数的 rsnode 打开中文交互菜单：rsnode"
  echo "在菜单里选 1 绑定节点，或选 2 绑定机器，按提示填写面板地址、密钥和节点/机器 ID"
  echo "绑定完成后服务会自动启动"
}

validate_args() {
  PANEL_TYPE="${PANEL_TYPE:-xboard}"
  case "$PANEL_TYPE" in xboard|pxboard) ;; *) echo "--panel-type must be xboard or pxboard." >&2; exit 1 ;; esac
  if [[ -n "$PANEL_API" || -n "$PANEL_KEY" ]]; then
    if [[ -z "$PANEL_API" || -z "$PANEL_KEY" ]]; then
      echo "--api and --key must be provided together with --machine-id or --node-id." >&2
      exit 1
    fi
    if [[ -n "${PANEL_MACHINE_ID:-}" && -n "${PANEL_NODE_ID:-}" ]]; then
      echo "--machine-id and --node-id are mutually exclusive (machine mode vs node mode)." >&2
      exit 1
    fi
    if [[ -n "${PANEL_NODE_ID:-}" ]]; then
      XBOARD_SPECS+=("$PANEL_API|$PANEL_KEY|$PANEL_NODE_ID||node|${PANEL_NODE_TYPE:-}")
    elif [[ -n "${PANEL_MACHINE_ID:-}" ]]; then
      XBOARD_SPECS+=("$PANEL_API|$PANEL_KEY|$PANEL_MACHINE_ID||machine|")
    else
      echo "--api and --key must be provided together with --machine-id or --node-id." >&2
      exit 1
    fi
  elif [[ "$UNINSTALL" -eq 0 && ( -n "${PANEL_MACHINE_ID:-}" || -n "${PANEL_NODE_ID:-}" ) ]]; then
    echo "--api and --key must be provided together with --machine-id or --node-id." >&2
    exit 1
  fi

  if [[ "${HEALTH_PORT_SET:-0}" -eq 1 ]]; then
    if [[ ! "${HEALTH_PORT:-}" =~ ^[0-9]+$ ]] || [[ "$HEALTH_PORT" -gt 65535 ]]; then
      echo "--health-port must be an integer between 0 and 65535 (0 disables the health endpoint)." >&2
      exit 1
    fi
    # A leading zero would render as invalid TOML; normalize it away.
    HEALTH_PORT=$((10#$HEALTH_PORT))
  fi
  if [[ "${PURGE:-0}" -eq 1 && "$UNINSTALL" -ne 1 ]]; then
    echo "--purge is only valid together with --uninstall." >&2
    exit 1
  fi

  local spec spec_id target_id index spec_api spec_key spec_panel_type spec_mode spec_node_type
  local -a seen_instances=()
  local instance_id seen
  for index in "${!XBOARD_SPECS[@]}"; do
    spec="${XBOARD_SPECS[$index]}"
    IFS='|' read -r spec_api spec_key spec_id spec_panel_type spec_mode spec_node_type <<<"$spec"
    spec_panel_type="${spec_panel_type:-$PANEL_TYPE}"
    spec_panel_type="${spec_panel_type,,}"
    spec_mode="${spec_mode:-machine}"
    case "$spec_panel_type" in xboard|pxboard) ;; *) echo "Panel type must be xboard or pxboard." >&2; exit 1 ;; esac
    case "$spec_mode" in machine|node) ;; *) echo "Binding mode must be machine or node." >&2; exit 1 ;; esac
    if [[ "$spec_mode" == "node" && "$spec_panel_type" == "pxboard" ]]; then
      echo "PxBoard panels bind by machine only; node mode requires --panel-type xboard." >&2
      exit 1
    fi
    if [[ -n "${spec_node_type:-}" && ! "$spec_node_type" =~ ^[A-Za-z0-9_-]{1,32}$ ]]; then
      echo "node_type must be a short protocol name (letters, digits, - or _)." >&2
      exit 1
    fi
    validate_panel_api_value "$spec_api"
    validate_binding_value "Binding key" "$spec_key"
    XBOARD_SPECS[$index]="$spec_api|$spec_key|$spec_id|$spec_panel_type|$spec_mode|${spec_node_type:-}"
    if [[ ! "$spec_id" =~ ^[1-9][0-9]*$ ]] || [[ ${#spec_id} -gt 18 ]]; then
      printf '%s_id must be a positive decimal integer: %q\n' "$spec_mode" "$spec_id" >&2
      exit 1
    fi
    instance_id="$(binding_instance_id "$spec_api" "$spec_id" "$spec_panel_type" "$spec_mode")"
    for seen in "${seen_instances[@]:-}"; do
      if [[ "$seen" == "$instance_id" ]]; then
        echo "The same instance was given more than once: $instance_id" >&2
        exit 1
      fi
    done
    seen_instances+=("$instance_id")
  done
  for target_id in "${TARGET_MACHINE_IDS[@]:-}" "${TARGET_NODE_IDS[@]:-}"; do
    [[ -n "$target_id" ]] || continue
    if [[ ! "$target_id" =~ ^[1-9][0-9]*$ ]]; then
      printf 'binding id must be a positive decimal integer: %q\n' "$target_id" >&2
      exit 1
    fi
  done
  for target_id in "${TARGET_INSTANCE_IDS[@]:-}"; do
    [[ -n "$target_id" ]] || continue
    if [[ ! "$target_id" =~ ^[A-Za-z0-9][A-Za-z0-9_-]*$ ]]; then
      printf 'instance id is invalid: %q\n' "$target_id" >&2
      exit 1
    fi
  done

  if [[ "${HEALTH_PORT_SET:-0}" -eq 1 && "${HEALTH_PORT:-0}" -gt 0 && ${#XBOARD_SPECS[@]} -gt 1 ]]; then
    # Each instance in one install gets base, base+1, ... so the
    # whole range must fit.
    if [[ $((HEALTH_PORT + ${#XBOARD_SPECS[@]} - 1)) -gt 65535 ]]; then
      echo "--health-port $HEALTH_PORT leaves no room for ${#XBOARD_SPECS[@]} instances (ports would exceed 65535)." >&2
      exit 1
    fi
  fi

  if [[ "$UNINSTALL" -eq 1 ]]; then
    if [[ "${PURGE:-0}" -eq 1 && ( ${#TARGET_MACHINE_IDS[@]} -gt 0 || ${#TARGET_NODE_IDS[@]} -gt 0 || ${#TARGET_INSTANCE_IDS[@]} -gt 0 || ${#XBOARD_SPECS[@]} -gt 0 ) ]]; then
      echo "--purge removes the whole installation; do not combine it with instance selection." >&2
      exit 1
    fi
    return
  fi

  # No binding info at all: install-only (xbnode pattern). The
  # binary and rsnode menu are installed and the user binds later
  # from the menu; nothing is prompted for here and no service is
  # started. Partial binding info was already refused above.
  if [[ ${#XBOARD_SPECS[@]} -eq 0 ]]; then
    if [[ -n "${PANEL_NODE_TYPE:-}" ]]; then
      echo "--node-type is only valid together with a node binding (--api/--key/--node-id or --node)." >&2
      exit 1
    fi
    INSTALL_ONLY=1
  else
    INSTALL_ONLY=0
  fi
}

sed_escape() {
  printf '%s' "$1" | sed -e 's/[\/&]/\\&/g'
}

normalized_panel_api() {
  printf '%s\n' "${1%/}"
}

machine_instance_id() {
  local panel_api machine_id panel_hash
  panel_api="$(normalized_panel_api "$1")"
  machine_id="$2"
  panel_hash="$(printf '%s' "$panel_api" | cksum | awk '{print $1}')"
  if [[ "${3:-xboard}" == "pxboard" ]]; then
    printf 'pxboard-%s-%s\n' "$machine_id" "$panel_hash"
  else
    printf '%s-%s\n' "$machine_id" "$panel_hash"
  fi
}

# Node-mode instance ids are prefixed so a node and a machine with
# the same numeric id on the same panel never collide.
binding_instance_id() {
  local panel_api panel_hash
  if [[ "${4:-machine}" == "node" ]]; then
    panel_api="$(normalized_panel_api "$1")"
    panel_hash="$(printf '%s' "$panel_api" | cksum | awk '{print $1}')"
    printf 'node-%s-%s\n' "$2" "$panel_hash"
  else
    machine_instance_id "$1" "$2" "${3:-xboard}"
  fi
}

valid_managed_service_unit_name() {
  local candidate
  candidate="$1"
  case "$candidate" in
    "$SERVICE_NAME"|"$SERVICE_NAME"-*|"$LEGACY_SERVICE_NAME"|"$LEGACY_SERVICE_NAME"-*|\
    "$OLD_SERVICE_NAME"|"$OLD_SERVICE_NAME"-*|"$OLD_LEGACY_SERVICE_NAME"|"$OLD_LEGACY_SERVICE_NAME"-*)
      ;;
    *)
      return 1
      ;;
  esac
  [[ "$candidate" =~ ^[A-Za-z0-9_.:@-]+$ ]]
}

append_unique_service_unit() {
  local candidate existing
  candidate="$1"
  if ! valid_managed_service_unit_name "$candidate"; then
    printf 'Skipping invalid RsNode service unit name: %q\n' "$candidate" >&2
    return 0
  fi
  for existing in "${DISCOVERED_UNITS[@]}"; do
    if [[ "$existing" == "$candidate" ]]; then
      return 0
    fi
  done
  DISCOVERED_UNITS+=("$candidate")
}

# Instance id carried by a unit name, for canonical, anytls-legacy
# and pre-rename prefixes alike. Bare unit names yield empty.
unit_instance_id() {
  local unit_name="$1"
  case "$unit_name" in
    "$LEGACY_SERVICE_NAME"-*) printf '%s\n' "${unit_name#${LEGACY_SERVICE_NAME}-}" ;;
    "$OLD_LEGACY_SERVICE_NAME"-*) printf '%s\n' "${unit_name#${OLD_LEGACY_SERVICE_NAME}-}" ;;
    "$SERVICE_NAME"-*) printf '%s\n' "${unit_name#${SERVICE_NAME}-}" ;;
    "$OLD_SERVICE_NAME"-*) printf '%s\n' "${unit_name#${OLD_SERVICE_NAME}-}" ;;
    *) printf '\n' ;;
  esac
}

is_old_unit_name() {
  case "$1" in
    "$OLD_SERVICE_NAME"|"$OLD_SERVICE_NAME"-*|"$OLD_LEGACY_SERVICE_NAME"|"$OLD_LEGACY_SERVICE_NAME"-*) return 0 ;;
    *) return 1 ;;
  esac
}

# Service account after the rename: the old account maps to rsnode,
# a customized account is preserved, empty means the canonical user.
mapped_service_account() {
  if [[ -z "${1:-}" || "$1" == "$OLD_SERVICE_USER" ]]; then
    printf 'rsnode\n'
  else
    printf '%s\n' "$1"
  fi
}

# Create the canonical rsnode system user/group when running as
# root. Customized accounts are the operator's to manage and are
# never created or deleted here; the old account is left in place
# for rollback (purge uninstall removes it).
ensure_service_account() {
  local user="${1:-rsnode}" group="${2:-rsnode}"
  [[ "$(id -u)" -eq 0 ]] || return 0
  if [[ "$group" == "rsnode" ]] && ! getent group "$group" >/dev/null 2>&1; then
    if command -v addgroup >/dev/null 2>&1; then
      addgroup -S "$group" >/dev/null 2>&1 || true
    elif command -v groupadd >/dev/null 2>&1; then
      groupadd --system "$group" >/dev/null 2>&1 || true
    fi
  fi
  if [[ "$user" == "rsnode" ]] && ! id "$user" >/dev/null 2>&1; then
    if command -v adduser >/dev/null 2>&1 && [[ -f /etc/alpine-release ]]; then
      adduser -S -D -H -h "$STATE_DIR" -s /sbin/nologin -G "$group" "$user" >/dev/null 2>&1 || true
    elif command -v useradd >/dev/null 2>&1; then
      useradd --system --home "$STATE_DIR" --shell /usr/sbin/nologin --gid "$group" "$user" 2>/dev/null || \
        useradd --system --home "$STATE_DIR" --shell /sbin/nologin "$user" >/dev/null 2>&1 || true
    elif command -v adduser >/dev/null 2>&1; then
      adduser -S -D -H -h "$STATE_DIR" -s /sbin/nologin -G "$group" "$user" >/dev/null 2>&1 || true
    fi
  fi
}

# First service account named by an existing unit (canonical,
# anytls-legacy or pre-rename), mapped through the rename. Sets
# SERVICE_USER / SERVICE_GROUP when one is found so a customized
# account keeps owning the migrated directories and units.
detect_existing_service_account() {
  local unit_path user group command_user
  shopt -s nullglob
  for unit_path in \
    /etc/systemd/system/${SERVICE_NAME}-*.service \
    /etc/systemd/system/${OLD_SERVICE_NAME}-*.service \
    /etc/systemd/system/${OLD_LEGACY_SERVICE_NAME}-*.service; do
    [[ -f "$unit_path" ]] || continue
    user="$(sed -n 's/^User=//p' "$unit_path" 2>/dev/null | head -n 1)"
    if [[ "$user" =~ ^[A-Za-z0-9_-]+$ ]]; then
      SERVICE_USER="$(mapped_service_account "$user")"
      SERVICE_GROUP="$SERVICE_USER"
      shopt -u nullglob
      return 0
    fi
  done
  for unit_path in \
    "${OPENRC_DIR:-/etc/init.d}/${SERVICE_NAME}-"* \
    "${OPENRC_DIR:-/etc/init.d}/${OLD_SERVICE_NAME}-"* \
    "${OPENRC_DIR:-/etc/init.d}/${OLD_LEGACY_SERVICE_NAME}-"*; do
    [[ -f "$unit_path" ]] || continue
    command_user="$(sed -n 's/^command_user="\([^"]*\)"$/\1/p' "$unit_path" | head -n 1)"
    if [[ -n "$command_user" ]]; then
      IFS=':' read -r user group <<<"$command_user"
      if [[ "$user" =~ ^[A-Za-z0-9_-]+$ ]]; then
        SERVICE_USER="$(mapped_service_account "$user")"
        SERVICE_GROUP="$(mapped_service_account "${group:-$user}")"
        shopt -u nullglob
        return 0
      fi
    fi
  done
  shopt -u nullglob
  return 0
}

path_has_name_segment() {
  case "/${1#/}/" in
    *"/$2/"*) return 0 ;;
    *) return 1 ;;
  esac
}

# Replace every /<from>/ path segment (and a trailing /<from>) with
# the new name: /etc/<old>/anytls -> /etc/rsnode/anytls.
replace_name_segment() {
  local path="$1" from="$2" to="$3"
  path="${path//\/$from\//\/$to\/}"
  case "$path" in
    */"$from") path="${path%/$from}/$to" ;;
  esac
  printf '%s\n' "$path"
}

# Echo "<old>|<new>" for a directory setting. A path carrying the
# old name segment migrates to the rsnode spelling; the canonical
# new default pairs with the canonical old default; a custom rsnode
# path pairs with its old spelling (for cleanup of a deferred
# migration); any other custom path has no old counterpart.
resolve_dir_pair() {
  local current="$1" canonical_new="$2" canonical_old="$3"
  if path_has_name_segment "$current" "$OLD_NAME"; then
    printf '%s|%s\n' "$current" "$(replace_name_segment "$current" "$OLD_NAME" rsnode)"
  elif [[ "$current" == "$canonical_new" ]]; then
    printf '%s|%s\n' "$canonical_old" "$current"
  elif path_has_name_segment "$current" rsnode; then
    printf '%s|%s\n' "$(replace_name_segment "$current" rsnode "$OLD_NAME")" "$current"
  else
    printf '|%s\n' "$current"
  fi
}

# Merge-copy a tree without clobbering files that already exist at
# the destination (a re-run after a partial migration must not
# overwrite newer configs with the stale pre-rename copy).
copy_tree_merge() {
  local src="$1" dst="$2" mode="${3:-700}" rel src_path dst_path dir_mode
  [[ -d "$src" ]] || return 0
  install -d -m "$mode" "$dst"
  while IFS= read -r rel; do
    rel="${rel#./}"
    src_path="$src/$rel"
    dst_path="$dst/$rel"
    if [[ -d "$src_path" && ! -L "$src_path" ]]; then
      dir_mode="$(stat -c %a "$src_path" 2>/dev/null || printf '%s' "$mode")"
      install -d -m "$dir_mode" "$dst_path"
    elif [[ ! -e "$dst_path" && ! -L "$dst_path" ]]; then
      install -d "$(dirname "$dst_path")"
      cp -a "$src_path" "$dst_path"
    fi
  done < <(cd "$src" && find . -mindepth 1)
}

# Literal string replacement in a text file (paths may contain sed
# metacharacters, so this goes through awk index/substr).
replace_literal_in_file() {
  local file="$1" from="$2" to="$3" tmp
  [[ -f "$file" && -n "$from" && "$from" != "$to" ]] || return 0
  grep -Fq -- "$from" "$file" 2>/dev/null || return 0
  tmp="$(mktemp "$(dirname "$file")/.rsnode-migrate.XXXXXX")" || return 1
  RSNODE_MIGRATE_FROM="$from" RSNODE_MIGRATE_TO="$to" awk '
    BEGIN { from = ENVIRON["RSNODE_MIGRATE_FROM"]; to = ENVIRON["RSNODE_MIGRATE_TO"] }
    {
      line = $0; out = ""
      while ((i = index(line, from)) > 0) {
        out = out substr(line, 1, i - 1) to
        line = substr(line, i + length(from))
      }
      print out line
    }' "$file" > "$tmp"
  chmod --reference="$file" "$tmp" 2>/dev/null || chmod 600 "$tmp"
  mv "$tmp" "$file"
}

# Copy pre-rename log/pid files inside a migrated directory to
# their rsnode unit names (old files stay until final cleanup).
rename_old_prefixed_files() {
  local dir="$1" ext="$2" path base instance
  [[ -d "$dir" ]] || return 0
  shopt -s nullglob
  for path in "$dir/${OLD_LEGACY_SERVICE_NAME}-"*."$ext" "$dir/${OLD_SERVICE_NAME}-"*."$ext"; do
    [[ -f "$path" ]] || continue
    base="$(basename "$path" ".$ext")"
    instance="$(unit_instance_id "$base")"
    [[ -n "$instance" ]] || continue
    if [[ ! -e "$dir/${SERVICE_NAME}-${instance}.$ext" ]]; then
      cp -a "$path" "$dir/${SERVICE_NAME}-${instance}.$ext"
    fi
  done
  shopt -u nullglob
}

ensure_migration_backup() {
  [[ "$MIGRATION_NEEDED" -eq 1 ]] || return 0
  if [[ -n "$MIGRATION_BACKUP_DIR" && -d "$MIGRATION_BACKUP_DIR" ]]; then
    return 0
  fi
  local stamp
  stamp="$(date +%Y%m%d%H%M%S)"
  MIGRATION_BACKUP_DIR="${STATE_DIR%/}/.pre-rename-backup-${stamp}-$$"
  install -d -m 700 "$MIGRATION_BACKUP_DIR"
  {
    printf 'RsNode pre-rename migration backup\n'
    printf 'old config dir: %s\nnew config dir: %s\n' "${MIGRATION_OLD_CONFIG_DIR:-}" "$CONFIG_DIR"
    printf 'old state dir: %s\nnew state dir: %s\n' "${MIGRATION_OLD_STATE_DIR:-}" "$STATE_DIR"
    printf 'old log dir: %s\nnew log dir: %s\n' "${MIGRATION_OLD_LOG_DIR:-}" "${LOG_DIR:-}"
    printf 'old run dir: %s\nnew run dir: %s\n' "${MIGRATION_OLD_RUN_DIR:-}" "${RUN_DIR:-}"
    printf 'old support dir: %s\nnew support dir: %s\n' "${MIGRATION_OLD_SUPPORT_DIR:-}" "$(support_root_dir)"
    printf 'Rollback: stop the rsnode-* services, copy the new config/state dirs back to the old paths above, restore the unit files from this backup, and start the old units. The old service account was kept for this.\n'
  } > "$MIGRATION_BACKUP_DIR/README.txt"
  chmod 600 "$MIGRATION_BACKUP_DIR/README.txt"
  if [[ -n "$MIGRATION_OLD_SUPPORT_DIR" && -f "$MIGRATION_OLD_SUPPORT_DIR/install.env" ]]; then
    cp -a "$MIGRATION_OLD_SUPPORT_DIR/install.env" "$MIGRATION_BACKUP_DIR/install.env.old"
  fi
  local old_binary
  old_binary="$(installed_runtime_binary_path)"
  if [[ -x "$old_binary" && "$old_binary" != "$(runtime_binary_path)" \
      && ( "$old_binary" == "${MIGRATION_OLD_SUPPORT_DIR:-/nonexistent}/"* \
        || "$old_binary" == "$PREFIX/bin/${OLD_LEGACY_SERVICE_NAME}" ) ]]; then
    cp -a "$old_binary" "$MIGRATION_BACKUP_DIR/binary.old"
  fi
}

# True when a unit file is recognizably ours (references our
# binary/support/config paths, or its instance config exists), as
# opposed to a foreign unit that merely shares the old prefix.
unit_file_is_ours() {
  local unit_path="$1" instance_id="$2"
  if [[ -n "$instance_id" && -f "$(node_config_path "$instance_id")" ]]; then
    return 0
  fi
  if [[ -n "$instance_id" && -n "$MIGRATION_OLD_CONFIG_DIR" && -f "${MIGRATION_OLD_CONFIG_DIR%/}/machines/${instance_id}.toml" ]]; then
    return 0
  fi
  grep -Fq -e "$(support_root_dir)/" -e "${MIGRATION_OLD_SUPPORT_DIR:-/nonexistent}/" \
    -e "${CONFIG_DIR%/}/" -e "${MIGRATION_OLD_CONFIG_DIR:-/nonexistent}/" \
    -e "$PREFIX/bin/${OLD_LEGACY_SERVICE_NAME}" -e "Description=RsNode" \
    "$unit_path" 2>/dev/null
}

# Instance id named by a bare legacy unit's ExecStart/command_args
# config path, when the unit name itself carries none.
unit_config_instance_id() {
  local unit_path="$1" config_ref
  config_ref="$(grep -Eo '[^[:space:]"]+/machines/[A-Za-z0-9_-]+\.toml' "$unit_path" 2>/dev/null | head -n 1)"
  if [[ -n "$config_ref" ]]; then
    basename "$config_ref" .toml
  fi
}

# Rename pre-instance-id numeric configs (machines/3.toml) to the
# current <machine_id>-<api_hash>.toml naming, in the new config
# directory. Returns the migrated instance ids via
# MIGRATED_LEGACY_INSTANCES for callers that still track them.
declare -a MIGRATED_LEGACY_INSTANCES=()
migrate_numeric_instance_configs() {
  MIGRATED_LEGACY_INSTANCES=()
  local config_path file_name machine_id panel_api instance_id target_path
  [[ -d "${CONFIG_DIR%/}/machines" ]] || return 0
  shopt -s nullglob
  for config_path in "${CONFIG_DIR%/}/machines/"*.toml; do
    [[ -f "$config_path" ]] || continue
    file_name="$(basename "$config_path")"
    [[ "$file_name" =~ ^[0-9]+\.toml$ ]] || continue
    machine_id="${file_name%.toml}"
    panel_api="$(sed -n 's/^[[:space:]]*api[[:space:]]*=[[:space:]]*"\(.*\)"[[:space:]]*$/\1/p' "$config_path" | head -n1)"
    if [[ -z "$panel_api" ]] || ! grep -Eq "^[[:space:]]*machine_id[[:space:]]*=[[:space:]]*${machine_id}[[:space:]]*$" "$config_path"; then
      echo "Warning: legacy config $config_path does not contain panel.api/machine_id; leaving its name unchanged." >&2
      continue
    fi
    instance_id="$(machine_instance_id "$panel_api" "$machine_id")"
    target_path="$(node_config_path "$instance_id")"
    if [[ "$target_path" != "$config_path" ]]; then
      if [[ -e "$target_path" ]]; then
        rm -f "$config_path"
      else
        mv "$config_path" "$target_path"
      fi
      MIGRATION_NEEDED=1
    fi
    MIGRATED_LEGACY_INSTANCES+=("$instance_id")
  done
  shopt -u nullglob
}

# Current instance id for a numeric legacy unit: the migrated
# config whose machine_id matches, if any.
numeric_unit_instance_id() {
  local machine_id="$1" config_path
  shopt -s nullglob
  for config_path in "${CONFIG_DIR%/}/machines/"*.toml; do
    if grep -Eq "^[[:space:]]*machine_id[[:space:]]*=[[:space:]]*${machine_id}[[:space:]]*$" "$config_path"; then
      basename "$config_path" .toml
      shopt -u nullglob
      return 0
    fi
  done
  shopt -u nullglob
  return 1
}

chown_migrated_dirs() {
  ensure_service_account "$SERVICE_USER" "$SERVICE_GROUP"
  if [[ "$(id -u)" -eq 0 ]] && id "$SERVICE_USER" >/dev/null 2>&1; then
    local dir
    for dir in "$CONFIG_DIR" "$STATE_DIR" "$LOG_DIR" "$RUN_DIR"; do
      if [[ -d "$dir" ]]; then
        chown -R "$SERVICE_USER":"$SERVICE_GROUP" "$dir" 2>/dev/null || true
      fi
    done
  fi
}

scan_legacy_units() {
  MIGRATION_OLD_UNITS=()
  MIGRATION_NEW_UNITS=()
  MIGRATION_UNIT_INSTANCES=()
  MIGRATION_UNIT_WAS_ACTIVE=()
  MIGRATION_UNIT_WAS_ENABLED=()
  MIGRATION_UNIT_MANAGERS=()
  MIGRATION_STALE_UNITS=()
  MIGRATION_STALE_MANAGERS=()

  local manager unit_path unit_name instance_id new_unit was_active was_enabled existing
  for manager in systemd openrc; do
    shopt -s nullglob
    if [[ "$manager" == "systemd" ]]; then
      set -- /etc/systemd/system/${OLD_SERVICE_NAME}.service \
        /etc/systemd/system/${OLD_SERVICE_NAME}-*.service \
        /etc/systemd/system/${OLD_LEGACY_SERVICE_NAME}.service \
        /etc/systemd/system/${OLD_LEGACY_SERVICE_NAME}-*.service \
        /etc/systemd/system/${LEGACY_SERVICE_NAME}.service \
        /etc/systemd/system/${LEGACY_SERVICE_NAME}-*.service \
        /etc/systemd/system/${SERVICE_NAME}-[0-9]*.service
    else
      set -- "${OPENRC_DIR:-/etc/init.d}/${OLD_SERVICE_NAME}" \
        "${OPENRC_DIR:-/etc/init.d}/${OLD_SERVICE_NAME}-"* \
        "${OPENRC_DIR:-/etc/init.d}/${OLD_LEGACY_SERVICE_NAME}" \
        "${OPENRC_DIR:-/etc/init.d}/${OLD_LEGACY_SERVICE_NAME}-"* \
        "${OPENRC_DIR:-/etc/init.d}/${LEGACY_SERVICE_NAME}" \
        "${OPENRC_DIR:-/etc/init.d}/${LEGACY_SERVICE_NAME}-"* \
        "${OPENRC_DIR:-/etc/init.d}/${SERVICE_NAME}-"[0-9]*
    fi
    for unit_path in "$@"; do
      [[ -f "$unit_path" ]] || continue
      if [[ "$manager" == "systemd" ]]; then
        unit_name="$(basename "$unit_path" .service)"
      else
        unit_name="$(basename "$unit_path")"
      fi
      [[ "$unit_name" =~ ^[A-Za-z0-9_.:@-]+$ ]] || continue
      case "$unit_name" in
        "$SERVICE_NAME"-*)
          # Canonical units are only migration candidates when
          # the instance part is the stale numeric-only naming.
          if [[ ! "${unit_name#${SERVICE_NAME}-}" =~ ^[0-9]+$ ]]; then
            continue
          fi
          ;;
      esac
      instance_id="$(unit_instance_id "$unit_name")"
      if [[ -z "$instance_id" ]]; then
        instance_id="$(unit_config_instance_id "$unit_path")"
      fi
      # Numeric-only instance with no config is the stale
      # pre-instance-id naming: back it up and remove it, do not
      # resurrect it under the new name.
      if [[ "$instance_id" =~ ^[0-9]+$ ]]; then
        local mapped_instance
        mapped_instance="$(numeric_unit_instance_id "$instance_id" || true)"
        if [[ -n "$mapped_instance" ]]; then
          instance_id="$mapped_instance"
        else
          MIGRATION_STALE_UNITS+=("$unit_name")
          MIGRATION_STALE_MANAGERS+=("$manager")
          MIGRATION_NEEDED=1
          continue
        fi
      fi
      if [[ -z "$instance_id" ]] || ! unit_file_is_ours "$unit_path" "$instance_id"; then
        if [[ -n "$instance_id" ]]; then
          echo "Warning: leaving $unit_path in place; it does not look like an RsNode service." >&2
        fi
        continue
      fi
      new_unit="${SERVICE_NAME}-${instance_id}"
      # A canonical unit for the same instance already exists:
      # the pre-rename one is a leftover duplicate.
      if [[ "$manager" == "systemd" && -f "/etc/systemd/system/${new_unit}.service" && "$unit_name" != "$new_unit" ]]; then
        # Only a duplicate when this run is not the one that just
        # rendered the new unit from this old unit; render happens
        # after scanning, so an existing new unit here predates us
        # unless a previous deferred migration left both behind.
        :
      fi
      for existing in "${MIGRATION_OLD_UNITS[@]:-}"; do
        if [[ "$existing" == "$unit_name" ]]; then
          unit_name=""
          break
        fi
      done
      [[ -n "$unit_name" ]] || continue
      was_active=0
      was_enabled=0
      if [[ "$manager" == "systemd" ]] && command -v systemctl >/dev/null 2>&1; then
        if systemctl is-active --quiet "$unit_name" >/dev/null 2>&1; then was_active=1; fi
        if systemctl is-enabled --quiet "$unit_name" >/dev/null 2>&1; then was_enabled=1; fi
      elif [[ "$manager" == "openrc" ]]; then
        if command -v rc-service >/dev/null 2>&1 && rc-service "$unit_name" status >/dev/null 2>&1; then was_active=1; fi
        if [[ -e "/etc/runlevels/default/$unit_name" ]]; then was_enabled=1; fi
      fi
      MIGRATION_OLD_UNITS+=("$unit_name")
      MIGRATION_NEW_UNITS+=("$new_unit")
      MIGRATION_UNIT_INSTANCES+=("$instance_id")
      MIGRATION_UNIT_WAS_ACTIVE+=("$was_active")
      MIGRATION_UNIT_WAS_ENABLED+=("$was_enabled")
      MIGRATION_UNIT_MANAGERS+=("$manager")
      MIGRATION_NEEDED=1
    done
    shopt -u nullglob
  done

  if [[ "$MIGRATION_NEEDED" -eq 1 ]]; then
    ensure_migration_backup
    local i
    for i in "${!MIGRATION_OLD_UNITS[@]}"; do
      if [[ "${MIGRATION_UNIT_MANAGERS[$i]}" == "systemd" ]]; then
        cp -a "/etc/systemd/system/${MIGRATION_OLD_UNITS[$i]}.service" \
          "$MIGRATION_BACKUP_DIR/${MIGRATION_OLD_UNITS[$i]}.service" 2>/dev/null || true
      else
        cp -a "${OPENRC_DIR:-/etc/init.d}/${MIGRATION_OLD_UNITS[$i]}" \
          "$MIGRATION_BACKUP_DIR/${MIGRATION_OLD_UNITS[$i]}.openrc" 2>/dev/null || true
      fi
    done
    for i in "${!MIGRATION_STALE_UNITS[@]}"; do
      if [[ "${MIGRATION_STALE_MANAGERS[$i]}" == "systemd" ]]; then
        cp -a "/etc/systemd/system/${MIGRATION_STALE_UNITS[$i]}.service" \
          "$MIGRATION_BACKUP_DIR/${MIGRATION_STALE_UNITS[$i]}.service" 2>/dev/null || true
      else
        cp -a "${OPENRC_DIR:-/etc/init.d}/${MIGRATION_STALE_UNITS[$i]}" \
          "$MIGRATION_BACKUP_DIR/${MIGRATION_STALE_UNITS[$i]}.openrc" 2>/dev/null || true
      fi
    done
  fi
}

# Resolve old/new directory pairs, copy pre-rename config, state,
# log, run and support trees to their rsnode locations, rewrite
# absolute old paths inside copied instance configs, create the
# rsnode service account, and scan for pre-rename units. Old trees
# and unit files stay untouched until finalize_legacy_migration,
# so a failed install/upgrade can roll back to them.
migrate_legacy_layout_dirs() {
  local pair
  pair="$(resolve_dir_pair "$CONFIG_DIR" /etc/rsnode/anytls "/etc/${OLD_NAME}/anytls")"
  MIGRATION_OLD_CONFIG_DIR="${pair%%|*}"
  CONFIG_DIR="${pair#*|}"
  pair="$(resolve_dir_pair "$STATE_DIR" /var/lib/rsnode/anytls "/var/lib/${OLD_NAME}/anytls")"
  MIGRATION_OLD_STATE_DIR="${pair%%|*}"
  STATE_DIR="${pair#*|}"
  pair="$(resolve_dir_pair "${LOG_DIR:-/var/log/rsnode}" /var/log/rsnode "/var/log/${OLD_NAME}")"
  MIGRATION_OLD_LOG_DIR="${pair%%|*}"
  LOG_DIR="${pair#*|}"
  pair="$(resolve_dir_pair "${RUN_DIR:-/run/rsnode}" /run/rsnode "/run/${OLD_NAME}")"
  MIGRATION_OLD_RUN_DIR="${pair%%|*}"
  RUN_DIR="${pair#*|}"
  MIGRATION_OLD_SUPPORT_DIR="${PREFIX%/}/lib/${OLD_NAME}"
  if [[ "$SERVICE_NAME" == "$OLD_SERVICE_NAME" ]]; then
    SERVICE_NAME="rsnode"
  fi
  if [[ "$LEGACY_SERVICE_NAME" == "$OLD_LEGACY_SERVICE_NAME" || "$LEGACY_SERVICE_NAME" == "${OLD_NAME}-anytls" ]]; then
    LEGACY_SERVICE_NAME="rsnode-anytls"
  fi
  SERVICE_USER="$(mapped_service_account "${SERVICE_USER:-}")"
  SERVICE_GROUP="$(mapped_service_account "${SERVICE_GROUP:-${SERVICE_USER}}")"
  detect_existing_service_account

  local old_dir
  for old_dir in "$MIGRATION_OLD_CONFIG_DIR" "$MIGRATION_OLD_STATE_DIR" \
      "$MIGRATION_OLD_LOG_DIR" "$MIGRATION_OLD_RUN_DIR" "$MIGRATION_OLD_SUPPORT_DIR"; do
    if [[ -n "$old_dir" && -d "$old_dir" ]]; then
      MIGRATION_NEEDED=1
    fi
  done
  if [[ -e "$PREFIX/bin/${OLD_NAME}" || -L "$PREFIX/bin/${OLD_NAME}" \
      || -e "$PREFIX/bin/${OLD_LEGACY_SERVICE_NAME}" ]]; then
    MIGRATION_NEEDED=1
  fi

  if [[ "$MIGRATION_NEEDED" -eq 1 ]]; then
    echo "Migrating pre-rename layout to rsnode paths, units and service user (old files kept until services are healthy; backup under the new state directory)."
    copy_tree_merge "$MIGRATION_OLD_CONFIG_DIR" "$CONFIG_DIR" 700
    copy_tree_merge "$MIGRATION_OLD_STATE_DIR" "$STATE_DIR" 700
    copy_tree_merge "$MIGRATION_OLD_LOG_DIR" "$LOG_DIR" 700
    copy_tree_merge "$MIGRATION_OLD_RUN_DIR" "$RUN_DIR" 700
    copy_tree_merge "$MIGRATION_OLD_SUPPORT_DIR" "$(support_root_dir)" 755
    rename_old_prefixed_files "$LOG_DIR" log
    rename_old_prefixed_files "$RUN_DIR" pid
    local config_path
    shopt -s nullglob
    for config_path in "${CONFIG_DIR%/}/machines/"*.toml; do
      replace_literal_in_file "$config_path" "$MIGRATION_OLD_CONFIG_DIR" "$CONFIG_DIR"
      replace_literal_in_file "$config_path" "$MIGRATION_OLD_STATE_DIR" "$STATE_DIR"
      replace_literal_in_file "$config_path" "$MIGRATION_OLD_LOG_DIR" "$LOG_DIR"
      replace_literal_in_file "$config_path" "$MIGRATION_OLD_RUN_DIR" "$RUN_DIR"
      replace_literal_in_file "$config_path" "$MIGRATION_OLD_SUPPORT_DIR" "$(support_root_dir)"
    done
    shopt -u nullglob
    ensure_migration_backup
  fi

  migrate_numeric_instance_configs
  if [[ "$MIGRATION_NEEDED" -eq 1 ]]; then
    chown_migrated_dirs
  fi
  scan_legacy_units
  if [[ "$MIGRATION_NEEDED" -eq 1 ]]; then
    chown_migrated_dirs
  fi
  preseed_runtime_binary
}

# Render canonical rsnode units for every scanned pre-rename unit
# and transfer autostart. Old unit files are not removed here.
render_migrated_units() {
  local template="${1:-}" manager_filter="${2:-all}" i old_unit new_unit instance_id config_path
  local saved_user="${SERVICE_USER:-rsnode}" saved_group="${SERVICE_GROUP:-rsnode}"
  [[ "$(id -u)" -eq 0 ]] || return 0
  for i in "${!MIGRATION_OLD_UNITS[@]}"; do
    if [[ "$manager_filter" != "all" && "${MIGRATION_UNIT_MANAGERS[$i]}" != "$manager_filter" ]]; then
      continue
    fi
    old_unit="${MIGRATION_OLD_UNITS[$i]}"
    new_unit="${MIGRATION_NEW_UNITS[$i]}"
    instance_id="${MIGRATION_UNIT_INSTANCES[$i]}"
    config_path="$(node_config_path "$instance_id")"
    if [[ "${MIGRATION_UNIT_MANAGERS[$i]}" == "systemd" ]]; then
      local existing_user
      existing_user="$(sed -n 's/^User=//p' "/etc/systemd/system/${old_unit}.service" 2>/dev/null | head -n 1)"
      SERVICE_USER="$(mapped_service_account "${existing_user:-$saved_user}")"
      SERVICE_GROUP="$SERVICE_USER"
      ensure_service_account "$SERVICE_USER" "$SERVICE_GROUP"
      render_systemd_service_file "/etc/systemd/system/${new_unit}.service" "$config_path" "$template"
      if [[ "${MIGRATION_UNIT_WAS_ENABLED[$i]}" -eq 1 ]] && command -v systemctl >/dev/null 2>&1; then
        systemctl enable "$new_unit" >/dev/null 2>&1 || true
        systemctl disable "$old_unit" >/dev/null 2>&1 || true
      fi
    else
      local command_user user group
      command_user="$(sed -n 's/^command_user="\([^"]*\)"$/\1/p' "${OPENRC_DIR:-/etc/init.d}/${old_unit}" 2>/dev/null | head -n 1)"
      IFS=':' read -r user group <<<"${command_user:-}"
      user="$(mapped_service_account "${user:-$saved_user}")"
      group="$(mapped_service_account "${group:-$saved_group}")"
      ensure_service_account "$user" "$group"
      render_openrc_service_file "${OPENRC_DIR:-/etc/init.d}/${new_unit}" "$instance_id" "$config_path" "$user" "$group"
      if [[ "${MIGRATION_UNIT_WAS_ENABLED[$i]}" -eq 1 ]] && command -v rc-update >/dev/null 2>&1; then
        rc-update add "$new_unit" default >/dev/null 2>&1 || true
        rc-update del "$old_unit" default >/dev/null 2>&1 || true
      fi
    fi
  done
  SERVICE_USER="$saved_user"
  SERVICE_GROUP="$saved_group"
  if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || true
  fi
}

stop_unit_quietly() {
  local manager="$1" unit_name="$2"
  if [[ "$manager" == "systemd" ]]; then
    if command -v systemctl >/dev/null 2>&1; then
      systemctl stop "$unit_name" >/dev/null 2>&1 || true
    fi
  else
    if command -v rc-service >/dev/null 2>&1; then
      rc-service "$unit_name" stop >/dev/null 2>&1 || true
    fi
  fi
}

start_unit_quietly() {
  local manager="$1" unit_name="$2"
  if [[ "$manager" == "systemd" ]]; then
    command -v systemctl >/dev/null 2>&1 || return 1
    systemctl restart "$unit_name" >/dev/null 2>&1 || systemctl start "$unit_name" >/dev/null 2>&1
  else
    command -v rc-service >/dev/null 2>&1 || return 1
    rc-service "$unit_name" restart >/dev/null 2>&1 || rc-service "$unit_name" start >/dev/null 2>&1
  fi
}

# Stop pre-rename units and start their rsnode replacements.
# Only units that were active (or, with $1=enabled, enabled) are
# started; inactive units keep their state under the new name.
restart_migrated_units() {
  local include_enabled="${1:-0}" i failed=0 skip_instance skip
  for i in "${!MIGRATION_OLD_UNITS[@]}"; do
    skip=0
    for skip_instance in "${MIGRATION_SKIP_INSTANCES[@]:-}"; do
      if [[ "$skip_instance" == "${MIGRATION_UNIT_INSTANCES[$i]}" ]]; then
        skip=1
      fi
    done
    [[ "$skip" -eq 0 ]] || continue
    if [[ "${MIGRATION_UNIT_WAS_ACTIVE[$i]}" -ne 1 \
        && ! ( "$include_enabled" -eq 1 && "${MIGRATION_UNIT_WAS_ENABLED[$i]}" -eq 1 ) ]]; then
      continue
    fi
    stop_unit_quietly "${MIGRATION_UNIT_MANAGERS[$i]}" "${MIGRATION_OLD_UNITS[$i]}"
    echo "Restarting ${MIGRATION_NEW_UNITS[$i]} (migrated from ${MIGRATION_OLD_UNITS[$i]})"
    if ! start_unit_quietly "${MIGRATION_UNIT_MANAGERS[$i]}" "${MIGRATION_NEW_UNITS[$i]}"; then
      echo "Failed to start ${MIGRATION_NEW_UNITS[$i]}." >&2
      failed=1
    fi
  done
  return "$failed"
}

migrated_units_health_ok() {
  local i instance_id config_path port skip_instance skip
  for i in "${!MIGRATION_OLD_UNITS[@]}"; do
    [[ "${MIGRATION_UNIT_WAS_ACTIVE[$i]}" -eq 1 ]] || continue
    skip=0
    for skip_instance in "${MIGRATION_SKIP_INSTANCES[@]:-}"; do
      if [[ "$skip_instance" == "${MIGRATION_UNIT_INSTANCES[$i]}" ]]; then
        skip=1
      fi
    done
    [[ "$skip" -eq 0 ]] || continue
    instance_id="${MIGRATION_UNIT_INSTANCES[$i]}"
    config_path="$(node_config_path "$instance_id")"
    [[ -f "$config_path" ]] || continue
    port="$(health_port_for_config "$config_path")"
    if ! wait_for_health_port "$port" "unit ${MIGRATION_NEW_UNITS[$i]}"; then
      return 1
    fi
    if [[ "$port" -gt 0 ]]; then
      echo "Health check ok: ${MIGRATION_NEW_UNITS[$i]} (http://127.0.0.1:${port}/healthz)"
    fi
  done
  return 0
}

# Undo a migration whose new services failed: stop/remove the new
# units, restore autostart on the old units and restart the ones
# that were running. Old directories were never modified.
rollback_legacy_migration() {
  local i
  for i in "${!MIGRATION_OLD_UNITS[@]}"; do
    stop_unit_quietly "${MIGRATION_UNIT_MANAGERS[$i]}" "${MIGRATION_NEW_UNITS[$i]}"
    if [[ "${MIGRATION_UNIT_MANAGERS[$i]}" == "systemd" ]]; then
      if command -v systemctl >/dev/null 2>&1; then
        systemctl disable "${MIGRATION_NEW_UNITS[$i]}" >/dev/null 2>&1 || true
        if [[ "${MIGRATION_UNIT_WAS_ENABLED[$i]}" -eq 1 ]]; then
          systemctl enable "${MIGRATION_OLD_UNITS[$i]}" >/dev/null 2>&1 || true
        fi
      fi
      rm -f "/etc/systemd/system/${MIGRATION_NEW_UNITS[$i]}.service"
    else
      if command -v rc-update >/dev/null 2>&1; then
        rc-update del "${MIGRATION_NEW_UNITS[$i]}" default >/dev/null 2>&1 || true
        if [[ "${MIGRATION_UNIT_WAS_ENABLED[$i]}" -eq 1 ]]; then
          rc-update add "${MIGRATION_OLD_UNITS[$i]}" default >/dev/null 2>&1 || true
        fi
      fi
      rm -f "${OPENRC_DIR:-/etc/init.d}/${MIGRATION_NEW_UNITS[$i]}"
    fi
  done
  if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || true
  fi
  for i in "${!MIGRATION_OLD_UNITS[@]}"; do
    if [[ "${MIGRATION_UNIT_WAS_ACTIVE[$i]}" -eq 1 ]]; then
      start_unit_quietly "${MIGRATION_UNIT_MANAGERS[$i]}" "${MIGRATION_OLD_UNITS[$i]}" || true
    fi
  done
  if [[ "$MIGRATION_NEEDED" -eq 1 ]]; then
    echo "Rolled back to the pre-rename units and directories; migrated copies were kept under the rsnode paths for inspection." >&2
  fi
}

remove_old_tree() {
  local old_dir="$1" new_dir="$2"
  [[ -n "$old_dir" && -d "$old_dir" && "$old_dir" != "$new_dir" ]] || return 0
  if [[ -n "${SCRIPT_DIR:-}" ]]; then
    case "$SCRIPT_DIR" in
      "$old_dir"|"$old_dir"/*)
        echo "Warning: keeping $old_dir because this script is running from it; re-run install/upgrade to finish cleanup." >&2
        MIGRATION_DIRS_DEFERRED=1
        return 0
        ;;
    esac
  fi
  rm -rf "$old_dir"
  # Drop the now-empty pre-rename parent (e.g. /etc/<old>) too.
  local parent
  parent="$(dirname "$old_dir")"
  if [[ "$(basename "$parent")" == "$OLD_NAME" ]]; then
    rmdir "$parent" >/dev/null 2>&1 || true
  fi
}

# After migrated services are healthy (or were inactive): remove
# pre-rename unit files, stale units, old directories, old support
# tree, old binary names and the old manager alias. With
# MIGRATION_DIRS_DEFERRED=1 (services not restarted) old units and
# directories are kept and reported, because the still-running
# processes use them; the next install/upgrade finishes cleanup.
finalize_legacy_migration() {
  [[ "$MIGRATION_NEEDED" -eq 1 ]] || return 0
  if [[ "$(id -u)" -ne 0 ]]; then
    MIGRATION_DIRS_DEFERRED=1
  fi
  local i
  for i in "${!MIGRATION_STALE_UNITS[@]}"; do
    stop_unit_quietly "${MIGRATION_STALE_MANAGERS[$i]}" "${MIGRATION_STALE_UNITS[$i]}"
    if [[ "${MIGRATION_STALE_MANAGERS[$i]}" == "systemd" ]]; then
      if command -v systemctl >/dev/null 2>&1; then
        systemctl disable "${MIGRATION_STALE_UNITS[$i]}" >/dev/null 2>&1 || true
      fi
      rm -f "/etc/systemd/system/${MIGRATION_STALE_UNITS[$i]}.service"
    else
      if command -v rc-update >/dev/null 2>&1; then
        rc-update del "${MIGRATION_STALE_UNITS[$i]}" default >/dev/null 2>&1 || true
      fi
      rm -f "${OPENRC_DIR:-/etc/init.d}/${MIGRATION_STALE_UNITS[$i]}"
    fi
  done
  if [[ "$MIGRATION_DIRS_DEFERRED" -eq 1 ]]; then
    echo "Warning: services were not restarted, so pre-rename units and directories were kept for the running processes:" >&2
    for i in "${!MIGRATION_OLD_UNITS[@]}"; do
      echo "  kept unit: ${MIGRATION_OLD_UNITS[$i]}" >&2
    done
    local kept
    for kept in "$MIGRATION_OLD_CONFIG_DIR" "$MIGRATION_OLD_STATE_DIR" \
        "$MIGRATION_OLD_LOG_DIR" "$MIGRATION_OLD_RUN_DIR" "$MIGRATION_OLD_SUPPORT_DIR"; do
      if [[ -n "$kept" && -d "$kept" ]]; then
        echo "  kept directory: $kept" >&2
      fi
    done
    echo "Re-run install/upgrade with service restart to finish the rename cleanup." >&2
    remove_legacy_manager_alias
    if [[ -n "$MIGRATION_BACKUP_DIR" ]]; then
      echo "Migration backup: $MIGRATION_BACKUP_DIR"
    fi
    return 0
  fi
  for i in "${!MIGRATION_OLD_UNITS[@]}"; do
    # Never drop an old unit whose rsnode replacement was not
    # rendered (e.g. non-root or a missing service manager).
    if [[ "${MIGRATION_UNIT_MANAGERS[$i]}" == "systemd" \
        && ! -f "/etc/systemd/system/${MIGRATION_NEW_UNITS[$i]}.service" ]]; then
      echo "Warning: keeping ${MIGRATION_OLD_UNITS[$i]}; its rsnode replacement was not rendered." >&2
      continue
    fi
    if [[ "${MIGRATION_UNIT_MANAGERS[$i]}" == "openrc" \
        && ! -f "${OPENRC_DIR:-/etc/init.d}/${MIGRATION_NEW_UNITS[$i]}" ]]; then
      echo "Warning: keeping ${MIGRATION_OLD_UNITS[$i]}; its rsnode replacement was not rendered." >&2
      continue
    fi
    stop_unit_quietly "${MIGRATION_UNIT_MANAGERS[$i]}" "${MIGRATION_OLD_UNITS[$i]}"
    if [[ "${MIGRATION_UNIT_MANAGERS[$i]}" == "systemd" ]]; then
      if command -v systemctl >/dev/null 2>&1; then
        systemctl disable "${MIGRATION_OLD_UNITS[$i]}" >/dev/null 2>&1 || true
      fi
      rm -f "/etc/systemd/system/${MIGRATION_OLD_UNITS[$i]}.service"
    else
      if command -v rc-update >/dev/null 2>&1; then
        rc-update del "${MIGRATION_OLD_UNITS[$i]}" default >/dev/null 2>&1 || true
      fi
      rm -f "${OPENRC_DIR:-/etc/init.d}/${MIGRATION_OLD_UNITS[$i]}"
    fi
  done
  if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || true
  fi
  remove_old_tree "$MIGRATION_OLD_CONFIG_DIR" "$CONFIG_DIR"
  remove_old_tree "$MIGRATION_OLD_STATE_DIR" "$STATE_DIR"
  remove_old_tree "$MIGRATION_OLD_LOG_DIR" "$LOG_DIR"
  remove_old_tree "$MIGRATION_OLD_RUN_DIR" "$RUN_DIR"
  remove_old_tree "$MIGRATION_OLD_SUPPORT_DIR" "$(support_root_dir)"
  rm -f "$(support_root_dir)/${OLD_NAME}" "$PREFIX/bin/${OLD_LEGACY_SERVICE_NAME}" "$PREFIX/bin/${SERVICE_NAME}-anytls"
  remove_legacy_manager_alias
  if [[ -n "$MIGRATION_BACKUP_DIR" ]]; then
    echo "Migration backup (old units, install.env, binary): $MIGRATION_BACKUP_DIR"
  fi
  echo "Pre-rename layout migrated to rsnode; the old service account was kept for rollback."
}

# Rewrite every existing canonical systemd unit for a bound
# instance so its ExecStart follows runtime_binary_path, and render
# rsnode replacements for pre-rename units. Units whose instance
# config is gone are left alone. Root only; a customized service
# account is preserved, the old account maps to rsnode.
refresh_existing_systemd_units() {
  local template="${1:-}" unit_path unit_name instance_id config_path existing_user
  [[ "$(id -u)" -eq 0 ]] || return 0
  render_migrated_units "$template" systemd
  command -v systemctl >/dev/null 2>&1 || return 0
  local saved_user="${SERVICE_USER:-rsnode}"
  shopt -s nullglob
  for unit_path in /etc/systemd/system/${SERVICE_NAME}-*.service; do
    [[ -f "$unit_path" ]] || continue
    unit_name="$(basename "$unit_path" .service)"
    instance_id="$(unit_instance_id "$unit_name")"
    [[ -n "$instance_id" ]] || continue
    config_path="$(node_config_path "$instance_id")"
    [[ -f "$config_path" ]] || continue
    existing_user="$(sed -n 's/^User=//p' "$unit_path" 2>/dev/null | head -n 1)"
    SERVICE_USER="$(mapped_service_account "${existing_user:-$saved_user}")"
    SERVICE_GROUP="$SERVICE_USER"
    ensure_service_account "$SERVICE_USER" "$SERVICE_GROUP"
    render_systemd_service_file "$unit_path" "$config_path" "$template"
  done
  shopt -u nullglob
  SERVICE_USER="$saved_user"
  SERVICE_GROUP="$saved_user"
  systemctl daemon-reload >/dev/null 2>&1 || true
}

# OpenRC twin of refresh_existing_systemd_units.
refresh_existing_openrc_units() {
  local service_path unit_name instance_id config_path
  local service_user="${SERVICE_USER:-rsnode}" service_group="${SERVICE_GROUP:-rsnode}" command_user
  [[ "$(id -u)" -eq 0 ]] || return 0
  render_migrated_units "" openrc
  shopt -s nullglob
  for service_path in \
    "${OPENRC_DIR:-/etc/init.d}/${SERVICE_NAME}" \
    "${OPENRC_DIR:-/etc/init.d}/${SERVICE_NAME}-"* \
    "${OPENRC_DIR:-/etc/init.d}/${OLD_SERVICE_NAME}" \
    "${OPENRC_DIR:-/etc/init.d}/${OLD_SERVICE_NAME}-"* \
    "${OPENRC_DIR:-/etc/init.d}/${OLD_LEGACY_SERVICE_NAME}" \
    "${OPENRC_DIR:-/etc/init.d}/${OLD_LEGACY_SERVICE_NAME}-"*; do
    [[ -f "$service_path" ]] || continue
    command_user="$(sed -n 's/^command_user="\([^"]*\)"$/\1/p' "$service_path" | head -n 1)"
    if [[ -n "$command_user" ]]; then
      IFS=':' read -r service_user service_group <<<"$command_user"
      service_user="$(mapped_service_account "$service_user")"
      service_group="$(mapped_service_account "${service_group:-$service_user}")"
      break
    fi
  done
  for service_path in "${OPENRC_DIR:-/etc/init.d}/${SERVICE_NAME}-"*; do
    [[ -f "$service_path" ]] || continue
    unit_name="$(basename "$service_path")"
    instance_id="$(unit_instance_id "$unit_name")"
    [[ -n "$instance_id" ]] || continue
    config_path="$(node_config_path "$instance_id")"
    [[ -f "$config_path" ]] || continue
    ensure_service_account "$service_user" "$service_group"
    render_openrc_service_file "$service_path" "$instance_id" "$config_path" "$service_user" "$service_group"
  done
  shopt -u nullglob
}


# The manager/installer runs as root but the service runs as
# $SERVICE_USER. Every config write must hand the file (0600) and
# its directories under CONFIG_DIR (0700) to the service account,
# or the service crash-loops with "Permission denied" loading it.
# Also self-heals installs broken before this fix when called
# before service start/restart.
fix_config_ownership() {
  local target="$1" svc_user="${SERVICE_USER:-rsnode}" svc_group="${SERVICE_GROUP:-rsnode}"
  local dir owner config_root="${CONFIG_DIR:-}"
  config_root="${config_root%/}"
  [[ "$(id -u)" -eq 0 ]] || return 0
  ensure_service_account "$svc_user" "$svc_group"
  id "$svc_user" >/dev/null 2>&1 || return 0
  # A customized group may not exist; owner-only chown still lets
  # the service read its 0600 config.
  owner="$svc_user"
  if getent group "$svc_group" >/dev/null 2>&1; then
    owner="$svc_user:$svc_group"
  fi
  if [[ -f "$target" ]]; then
    chown "$owner" "$target" 2>/dev/null || true
    chmod 600 "$target" 2>/dev/null || true
  fi
  # Never walk (or chmod) outside a real config root: an empty or
  # "/" CONFIG_DIR would otherwise match every ancestor.
  [[ -n "$config_root" && "$config_root" != "/" ]] || return 0
  dir="$(dirname "$target")"
  while [[ "$dir" == "$config_root" || "$dir" == "$config_root/"* ]]; do
    chown "$owner" "$dir" 2>/dev/null || true
    chmod 700 "$dir" 2>/dev/null || true
    [[ "$dir" == "$config_root" ]] && break
    dir="$(dirname "$dir")"
  done
  # Parent of CONFIG_DIR (e.g. /etc/rsnode) only needs traversal;
  # never loosen /etc itself for a shallow custom CONFIG_DIR.
  case "$config_root" in
    /etc/*/*) chmod 755 "$(dirname "$config_root")" 2>/dev/null || true ;;
  esac
}

fix_all_config_ownership() {
  local config_path config_root="${CONFIG_DIR:-}"
  config_root="${config_root%/}"
  [[ -n "$config_root" && "$config_root" != "/" ]] || return 0
  shopt -s nullglob
  for config_path in "$config_root/machines/"*.toml; do
    fix_config_ownership "$config_path"
  done
  shopt -u nullglob
}

render_config_file() {
  local template_path target_path panel_api panel_key machine_id escaped_api escaped_key escaped_machine_id
  template_path="$1"
  target_path="$2"
  panel_api="$3"
  panel_key="$4"
  machine_id="$5"
  local panel_type="${6:-xboard}"
  local health_port="${7:-65530}"
  local allow_insecure_panel="${8:-0}"
  local mode="${9:-machine}"
  local node_type="${10:-}"

  escaped_api="$(sed_escape "$panel_api")"
  escaped_key="$(sed_escape "$panel_key")"
  escaped_machine_id="$(sed_escape "$machine_id")"

  sed \
    -e "s#type = \"xboard\"#type = \"$panel_type\"#g" \
    -e "s#api = \"https://xboard.example.com\"#api = \"$escaped_api\"#g" \
    -e "s#key = \"replace-me\"#key = \"$escaped_key\"#g" \
    -e "s#machine_id = 1#machine_id = $escaped_machine_id#g" \
    -e "s#^health_port = 65530#health_port = $health_port#g" \
    "$template_path" > "$target_path"
  if [[ "$mode" == "node" ]]; then
    # Node mode binds by node_id (+ server_token as key) instead
    # of machine_id. node_type was charset-validated upstream.
    sed -i "s#^machine_id = .*#node_id = $escaped_machine_id#" "$target_path"
    if [[ -n "$node_type" ]]; then
      sed -i "/^node_id = /a node_type = \"$node_type\"" "$target_path"
    fi
  fi
  if ! grep -q '^[[:space:]]*type[[:space:]]*=' "$target_path"; then
    sed -i "/^\[panel\]/a type = \"$panel_type\"" "$target_path"
  fi
  if ! grep -q '^[[:space:]]*health_port[[:space:]]*=' "$target_path"; then
    sed -i "1i health_port = $health_port" "$target_path"
  fi
  if [[ "$allow_insecure_panel" -eq 1 ]] && ! grep -q '^[[:space:]]*allow_insecure_panel[[:space:]]*=' "$target_path"; then
    sed -i -e "/^machine_id = /a allow_insecure_panel = true" -e "/^node_id = /a allow_insecure_panel = true" "$target_path"
  fi
  # Contains the panel machine key: owner-only, service-owned.
  chmod 600 "$target_path"
  fix_config_ownership "$target_path"
}

node_config_path() {
  printf '%s\n' "${CONFIG_DIR%/}/machines/${1}.toml"
}

legacy_node_config_path() {
  printf '%s\n' "${CONFIG_DIR%/}/machines/${1}.toml"
}

openrc_node_service_path() {
  printf '%s\n' "${OPENRC_DIR%/}/${SERVICE_NAME}-${1}"
}

openrc_node_service_pid_path() {
  printf '%s\n' "${RUN_DIR%/}/${SERVICE_NAME}-${1}.pid"
}

openrc_node_service_log_path() {
  printf '%s\n' "${LOG_DIR%/}/${SERVICE_NAME}-${1}.log"
}

support_root_dir() {
  printf '%s\n' "${PREFIX%/}/lib/rsnode"
}

old_support_root_dir() {
  printf '%s\n' "${PREFIX%/}/lib/${OLD_NAME}"
}

runtime_binary_path() {
  printf '%s\n' "$(support_root_dir)/rsnode"
}

# Pre-rename installed binary locations, kept only so installs made
# before the rename can be detected, backed up and migrated; the
# old support tree is removed by finalize_legacy_migration once no
# unit references it.
legacy_runtime_binary_path() {
  printf '%s\n' "$(old_support_root_dir)/${OLD_NAME}"
}

# Binary inside an unpacked release bundle: rsnode, with the
# pre-rename name as fallback for bundles built before the rename.
staging_binary_path() {
  if [[ -x "$1/rsnode" ]]; then
    printf '%s\n' "$1/rsnode"
  elif [[ -x "$1/${OLD_NAME}" ]]; then
    printf '%s\n' "$1/${OLD_NAME}"
  else
    printf '%s\n' "$1/rsnode"
  fi
}

# Currently installed binary: the canonical path, or a pre-rename
# path on an install that has not migrated yet.
installed_runtime_binary_path() {
  local candidate
  for candidate in \
    "$(runtime_binary_path)" \
    "$(old_support_root_dir)/rsnode" \
    "$(legacy_runtime_binary_path)" \
    "$PREFIX/bin/${OLD_LEGACY_SERVICE_NAME}" \
    "$PREFIX/bin/${SERVICE_NAME}-anytls"; do
    if [[ -x "$candidate" ]]; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done
  runtime_binary_path
}

# Seed the canonical binary path with the currently installed
# (old) binary before any unit file is rewritten to point at it,
# so an aborted upgrade never leaves units ExecStart-ing a
# missing file.
preseed_runtime_binary() {
  local runtime_binary installed_binary
  runtime_binary="$(runtime_binary_path)"
  [[ -x "$runtime_binary" ]] && return 0
  installed_binary="$(installed_runtime_binary_path)"
  if [[ -x "$installed_binary" && "$installed_binary" != "$runtime_binary" ]]; then
    install -d "$(support_root_dir)"
    install -m 0755 "$installed_binary" "$runtime_binary"
  fi
}

# Remove pre-rename binaries after a successful install/upgrade.
# If some unit/service script still references an old path (e.g. a
# unit we could not rewrite), keep it and say so instead of
# breaking that service on its next restart.
remove_legacy_runtime_binary() {
  local legacy_binary unit_path
  for legacy_binary in \
    "$(legacy_runtime_binary_path)" \
    "$(support_root_dir)/${OLD_NAME}" \
    "$PREFIX/bin/${OLD_LEGACY_SERVICE_NAME}"; do
    [[ -e "$legacy_binary" || -L "$legacy_binary" ]] || continue
    if [[ -e "$(runtime_binary_path)" && "$legacy_binary" -ef "$(runtime_binary_path)" ]]; then
      continue
    fi
    local referenced=0
    shopt -s nullglob
    for unit_path in \
      /etc/systemd/system/${SERVICE_NAME}.service \
      /etc/systemd/system/${SERVICE_NAME}-*.service \
      /etc/systemd/system/${LEGACY_SERVICE_NAME}.service \
      /etc/systemd/system/${LEGACY_SERVICE_NAME}-*.service \
      /etc/systemd/system/${OLD_SERVICE_NAME}.service \
      /etc/systemd/system/${OLD_SERVICE_NAME}-*.service \
      /etc/systemd/system/${OLD_LEGACY_SERVICE_NAME}.service \
      /etc/systemd/system/${OLD_LEGACY_SERVICE_NAME}-*.service \
      "${OPENRC_DIR:-/etc/init.d}/${SERVICE_NAME}" \
      "${OPENRC_DIR:-/etc/init.d}/${SERVICE_NAME}-"* \
      "${OPENRC_DIR:-/etc/init.d}/${OLD_SERVICE_NAME}" \
      "${OPENRC_DIR:-/etc/init.d}/${OLD_SERVICE_NAME}-"* \
      "${OPENRC_DIR:-/etc/init.d}/${OLD_LEGACY_SERVICE_NAME}" \
      "${OPENRC_DIR:-/etc/init.d}/${OLD_LEGACY_SERVICE_NAME}-"*; do
      [[ -f "$unit_path" ]] || continue
      if grep -Fq "$legacy_binary" "$unit_path"; then
        echo "Keeping pre-rename binary $legacy_binary: $unit_path still references it." >&2
        referenced=1
        break
      fi
    done
    shopt -u nullglob
    if [[ "$referenced" -eq 0 ]]; then
      rm -f "$legacy_binary"
    fi
  done
}


# Systemd template inside a bundle/support tree: canonical name,
# pre-rename name as fallback for old bundles.
systemd_template_path() {
  if [[ -f "$1/packaging/systemd/rsnode.service" ]]; then
    printf '%s\n' "$1/packaging/systemd/rsnode.service"
  elif [[ -f "$1/packaging/systemd/${OLD_NAME}.service" ]]; then
    printf '%s\n' "$1/packaging/systemd/${OLD_NAME}.service"
  else
    printf '%s\n' "$1/packaging/systemd/rsnode.service"
  fi
}

# Uninstall path resolution: canonicalize directory settings to
# their rsnode spelling and remember the pre-rename counterparts
# so both layouts are removed (purge) or reported (preserve).
# Nothing is copied or migrated for an uninstall.
prepare_legacy_uninstall_paths() {
  local pair
  pair="$(resolve_dir_pair "$CONFIG_DIR" /etc/rsnode/anytls "/etc/${OLD_NAME}/anytls")"
  MIGRATION_OLD_CONFIG_DIR="${pair%%|*}"
  CONFIG_DIR="${pair#*|}"
  pair="$(resolve_dir_pair "$STATE_DIR" /var/lib/rsnode/anytls "/var/lib/${OLD_NAME}/anytls")"
  MIGRATION_OLD_STATE_DIR="${pair%%|*}"
  STATE_DIR="${pair#*|}"
  pair="$(resolve_dir_pair "${LOG_DIR:-/var/log/rsnode}" /var/log/rsnode "/var/log/${OLD_NAME}")"
  MIGRATION_OLD_LOG_DIR="${pair%%|*}"
  LOG_DIR="${pair#*|}"
  pair="$(resolve_dir_pair "${RUN_DIR:-/run/rsnode}" /run/rsnode "/run/${OLD_NAME}")"
  MIGRATION_OLD_RUN_DIR="${pair%%|*}"
  RUN_DIR="${pair#*|}"
  MIGRATION_OLD_SUPPORT_DIR="$(old_support_root_dir)"
  if [[ "$SERVICE_NAME" == "$OLD_SERVICE_NAME" ]]; then
    SERVICE_NAME="rsnode"
  fi
  if [[ "$LEGACY_SERVICE_NAME" == "$OLD_LEGACY_SERVICE_NAME" ]]; then
    LEGACY_SERVICE_NAME="rsnode-anytls"
  fi
  SERVICE_USER="$(mapped_service_account "${SERVICE_USER:-}")"
  SERVICE_GROUP="$(mapped_service_account "${SERVICE_GROUP:-$SERVICE_USER}")"
}

# Delete a directory and its now-empty rsnode/old parent, for
# purge uninstall of the canonical /etc/rsnode, /var/lib/rsnode
# style parents.
remove_dir_and_empty_parent() {
  local dir="$1" parent
  [[ -n "$dir" ]] || return 0
  rm -rf "$dir"
  parent="$(dirname "$dir")"
  case "$(basename "$parent")" in
    rsnode|"$OLD_NAME") rmdir "$parent" >/dev/null 2>&1 || true ;;
  esac
}

write_manager_install_env() {
  local target
  target="$1"

  : > "$target"
  printf 'PREFIX=%q\n' "$PREFIX" >> "$target"
  printf 'CONFIG_DIR=%q\n' "$CONFIG_DIR" >> "$target"
  printf 'STATE_DIR=%q\n' "$STATE_DIR" >> "$target"
  printf 'SERVICE_NAME=%q\n' "$SERVICE_NAME" >> "$target"
  printf 'LEGACY_SERVICE_NAME=%q\n' "$LEGACY_SERVICE_NAME" >> "$target"
  if [[ -n "${LOG_DIR:-}" ]]; then
    printf 'LOG_DIR=%q\n' "$LOG_DIR" >> "$target"
  fi
  if [[ -n "${RUN_DIR:-}" ]]; then
    printf 'RUN_DIR=%q\n' "$RUN_DIR" >> "$target"
  fi
  if [[ -n "${OPENRC_DIR:-}" ]]; then
    printf 'OPENRC_DIR=%q\n' "$OPENRC_DIR" >> "$target"
  fi
  return 0
}

write_management_script() {
  local target tmp_target
  target="$1"
  # Write to a temp file and rename over the target: the manager
  # script may be the very script currently running (rsnode
  # update/bind), and truncating it in place would corrupt the
  # running shell's read offset.
  tmp_target="$(mktemp "$(dirname -- "$target")/.rsnode-manager.XXXXXX")"

  cat > "$tmp_target" <<'EOF'
#!/usr/bin/env bash
# RsNode manager script — installed and regenerated by the RsNode
# installer on install/upgrade; local edits will be overwritten.
set -euo pipefail

DEFAULT_PREFIX="/usr/local"
DEFAULT_CONFIG_DIR="/etc/rsnode/anytls"
DEFAULT_STATE_DIR="/var/lib/rsnode/anytls"
DEFAULT_LOG_DIR="/var/log/rsnode"
DEFAULT_RUN_DIR="/run/rsnode"

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# Command name is lowercase rsnode; DISPLAY_NAME is the
# user-facing product name. OLD_NAME is the pre-rename spelling,
# kept only so a not-yet-migrated install (old units, support dir
# or binary) stays manageable until install/upgrade migrates it;
# the placeholder is filled in by write_management_script.
PROG_NAME="rsnode"
DISPLAY_NAME="RsNode"
OLD_NAME="__OLD_NAME__"
OLD_SERVICE_NAME="$OLD_NAME"
OLD_LEGACY_SERVICE_NAME="${OLD_NAME}-anytls"
OLD_ENV_PREFIX="$(printf '%s' "$OLD_NAME" | tr '[:lower:]' '[:upper:]')"

legacy_env_value() {
  local legacy_name="${OLD_ENV_PREFIX}_$1"
  printf '%s' "${!legacy_name:-}"
}
SUPPORT_DIR=""
PREFIX=""
CONFIG_DIR=""
STATE_DIR=""
LOG_DIR=""
RUN_DIR=""
OPENRC_DIR=""
SERVICE_NAME="rsnode"
LEGACY_SERVICE_NAME="${SERVICE_NAME}-anytls"
SERVICE_MANAGER="none"

declare -a DISCOVERED_UNITS=()
declare -a RESOLVED_UNITS=()

action_usage() {
  cat <<'USAGE'
Usage: rsnode [command] [options] [selector...]

With no command, rsnode opens the interactive numbered menu
(xbnode-style, items 0-17) on a terminal.

Commands:
  menu
      Open the interactive numbered menu.

  status
      Show service state and autostart for all instances.

  list [--output text|json]
      List bound instances (mode, panel address and bound id;
      the key is never shown).

  instance list [--output text|json]
  instance get <id> [--output text|json]
      List instances, or show one instance by id (or machine id).

  service status|start|stop|restart|enable|disable|logs [selector...]
      Service management (logs follows by default, like xbnode).

  health [selector...]
      Probe each instance's local /healthz endpoint; exits non-zero
      when any instance is down.

  version
      Show the installed RsNode and Aerion kernel versions.

  kernel
      Show the Aerion kernel and RsNode versions.

  enable / disable
      Enable or disable autostart for all instances.

  block-ads [id] [on|off]
      Show or toggle ad blocking (all instances, or one machine id).
      With on/off the setting is persisted and services restart.

  block-rules [id] <rule> [on|off]
      Show or toggle a routing block rule: ads, bt-proto, pt-tracker,
      smtp, antivirus, competitor, abuse. Bare block-rules lists all.

  update-ads [id]
      Force re-download of the ad-blocking rule data for instances
      with ad blocking enabled; restarts only if the data changed.

  update [--version <tag>] [--no-restart]
  upgrade [--version <tag>] [--no-restart]
      Upgrade the installed RsNode binary (upgrade is an alias).

  uninstall [--purge] [--yes]
      Remove the whole installation. Without --purge the instance
      configs and state are preserved for a later reinstall; with
      --purge they are deleted too. Asks for confirmation unless
      --yes is given.
  uninstall [--panel-type xboard|pxboard] [--machine-id <id> | --node-id <id> | --instance-id <id> | --machine <url> <key> <id> | --node <url> <key> <id>]
      Remove one instance.

  bind add-node --panel-url <url> --token <server_token> --node-id <id> [--node-type <type>]
      Bind a single node (node mode); validates against the panel,
      writes the instance config and (re)starts its service.
  bind add-machine --panel-url <url> --token <key> --machine-id <id> [--panel-type xboard|pxboard]
      Bind a machine (all its nodes sync automatically).
  bind remove <instance-id>
  bind remove-node --panel <url> --node-id <id>
  bind remove-machine --panel <url> --machine-id <id>
      Remove one binding (service and config; other instances and
      the manager stay). Aliases: bind-node, bind-machine,
      unbind-node, unbind-machine. --token-env <NAME> reads the
      token from the environment instead of argv.

  config init --mode node|machine|standalone [flags]
      Generate an instance config (printed INSTANCE_ID=... when
      written under the managed config directory).
  config check [path]
  config health-port [--config <path>]
      Validate a config / print its health-check port.

  start [all|selector...]
  stop [all|selector...]
  restart [all|selector...]
      Control discovered RsNode services. With no selector, all services are targeted.

  log [-f|--follow] [-n|--lines <count>] [all|selector...]
      Show RsNode logs. With no selector, all services are targeted.

  help
      Show this help message.

Environment:
  RSNODE_REPOSITORY
      Override the release repository used by update/install (default: emmaforge/Rust-RsNode).

Selectors:
  - Full service name, for example: rsnode-1-123456789
  - Machine ID, for example: 1
  - Node instance, for example: node-7 (or the full instance id)
  - PxBoard machine, for example: pxboard-1
  - Instance suffix, for example: 1-123456789
  - all

Examples:
  rsnode
  rsnode status
  rsnode block-rules
  rsnode block-rules smtp on
  rsnode update-ads
  rsnode
  rsnode update
  rsnode restart
  rsnode restart 1
  rsnode log -f
  rsnode uninstall --machine-id 1
  rsnode uninstall
  rsnode uninstall --purge --yes
  rsnode list --output json
  rsnode service restart
  rsnode health
USAGE
}

append_unique_unit() {
  local candidate existing
  candidate="$1"
  case "$candidate" in
    "$SERVICE_NAME"|"$SERVICE_NAME"-*|"$LEGACY_SERVICE_NAME"|"$LEGACY_SERVICE_NAME"-*|    "$OLD_SERVICE_NAME"|"$OLD_SERVICE_NAME"-*|"$OLD_LEGACY_SERVICE_NAME"|"$OLD_LEGACY_SERVICE_NAME"-*)
      ;;
    *)
      return 0
      ;;
  esac
  if [[ ! "$candidate" =~ ^[A-Za-z0-9_.:@-]+$ ]]; then
    printf 'Skipping invalid RsNode service unit name: %q\n' "$candidate" >&2
    return 0
  fi
  for existing in "${DISCOVERED_UNITS[@]}"; do
    if [[ "$existing" == "$candidate" ]]; then
      return 0
    fi
  done
  DISCOVERED_UNITS+=("$candidate")
}

append_resolved_unit() {
  local candidate existing
  candidate="$1"
  for existing in "${RESOLVED_UNITS[@]:-}"; do
    if [[ "$existing" == "$candidate" ]]; then
      return 0
    fi
  done
  RESOLVED_UNITS+=("$candidate")
}

discover_support_dir() {
  if [[ -f "$SCRIPT_DIR/install.sh" && -f "$SCRIPT_DIR/lib/install-common.sh" ]]; then
    SUPPORT_DIR="$SCRIPT_DIR"
    return
  fi

  local prefix_candidate candidate
  prefix_candidate="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)"
  for candidate in \
    "$prefix_candidate/lib/rsnode" \
    "$prefix_candidate/lib/${OLD_NAME}" \
    "$DEFAULT_PREFIX/lib/rsnode" \
    "$DEFAULT_PREFIX/lib/${OLD_NAME}"; do
    if [[ -f "$candidate/install.sh" && -f "$candidate/lib/install-common.sh" ]]; then
      SUPPORT_DIR="$candidate"
      return
    fi
  done

  SUPPORT_DIR="$SCRIPT_DIR"
}

load_install_env() {
  local env_path
  env_path="$SUPPORT_DIR/install.env"
  if [[ -f "$env_path" ]]; then
    # shellcheck source=/dev/null
    source "$env_path"
  fi

  if [[ -z "$PREFIX" ]]; then
    if [[ "$SUPPORT_DIR" == */lib/rsnode || "$SUPPORT_DIR" == */lib/${OLD_NAME} ]]; then
      PREFIX="$(CDPATH= cd -- "$SUPPORT_DIR/../.." && pwd)"
    else
      PREFIX="$DEFAULT_PREFIX"
    fi
  fi
  CONFIG_DIR="${CONFIG_DIR:-$DEFAULT_CONFIG_DIR}"
  STATE_DIR="${STATE_DIR:-$DEFAULT_STATE_DIR}"
  LOG_DIR="${LOG_DIR:-$DEFAULT_LOG_DIR}"
  RUN_DIR="${RUN_DIR:-$DEFAULT_RUN_DIR}"
  OPENRC_DIR="${OPENRC_DIR:-/etc/init.d}"
  # A pre-rename install.env names the old service; canonicalize
  # it (discovery below still finds the old units until migrated).
  if [[ -z "${SERVICE_NAME:-}" || "$SERVICE_NAME" == "$OLD_SERVICE_NAME" ]]; then
    SERVICE_NAME="rsnode"
  fi
  if [[ -z "${LEGACY_SERVICE_NAME:-}" || "$LEGACY_SERVICE_NAME" == "$OLD_LEGACY_SERVICE_NAME" ]]; then
    LEGACY_SERVICE_NAME="${SERVICE_NAME}-anytls"
  fi
}

# Installed agent binary: rsnode, with pre-rename paths as
# fallback so an install that has not migrated yet keeps working.
manager_binary_path() {
  local candidate
  for candidate in \
    "$SUPPORT_DIR/rsnode" \
    "$PREFIX/lib/rsnode/rsnode" \
    "$PREFIX/lib/${OLD_NAME}/rsnode" \
    "$SUPPORT_DIR/${OLD_NAME}" \
    "$PREFIX/lib/${OLD_NAME}/${OLD_NAME}"; do
    if [[ -x "$candidate" ]]; then
      printf '%s\n' "$candidate"
      return
    fi
  done
  printf '%s\n' "$SUPPORT_DIR/rsnode"
}

# Instance id carried by a unit name under any known prefix.
manager_unit_instance_id() {
  local unit_name="$1"
  case "$unit_name" in
    "$LEGACY_SERVICE_NAME"-*) printf '%s\n' "${unit_name#${LEGACY_SERVICE_NAME}-}" ;;
    "$OLD_LEGACY_SERVICE_NAME"-*) printf '%s\n' "${unit_name#${OLD_LEGACY_SERVICE_NAME}-}" ;;
    "$SERVICE_NAME"-*) printf '%s\n' "${unit_name#${SERVICE_NAME}-}" ;;
    "$OLD_SERVICE_NAME"-*) printf '%s\n' "${unit_name#${OLD_SERVICE_NAME}-}" ;;
    *) printf '\n' ;;
  esac
}

# When a deferred migration left both the old and the rsnode unit
# for one instance, manage only the rsnode one.
dedupe_discovered_units() {
  local unit instance other keep
  local -a filtered=()
  for unit in "${DISCOVERED_UNITS[@]}"; do
    keep=1
    case "$unit" in
      "$OLD_SERVICE_NAME"|"$OLD_SERVICE_NAME"-*|"$OLD_LEGACY_SERVICE_NAME"|"$OLD_LEGACY_SERVICE_NAME"-*)
        instance="$(manager_unit_instance_id "$unit")"
        for other in "${DISCOVERED_UNITS[@]}"; do
          if [[ -n "$instance" && "$other" == "${SERVICE_NAME}-${instance}" ]]; then
            keep=0
          fi
        done
        ;;
    esac
    if [[ "$keep" -eq 1 ]]; then
      filtered+=("$unit")
    fi
  done
  DISCOVERED_UNITS=("${filtered[@]}")
}

print_discovered_units() {
  if [[ ${#DISCOVERED_UNITS[@]} -eq 0 ]]; then
    echo "No RsNode services were discovered."
    return
  fi

  echo "Discovered RsNode services (${SERVICE_MANAGER}):"
  local unit
  for unit in "${DISCOVERED_UNITS[@]}"; do
    echo "  - $unit"
  done
}

discover_systemd_units() {
  local unit_path unit_name found=1
  if ! command -v systemctl >/dev/null 2>&1; then
    return 1
  fi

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
    append_unique_unit "$unit_name"
    found=0
  done
  shopt -u nullglob
  return "$found"
}

discover_openrc_units() {
  local service_path unit_name found=1
  if ! command -v rc-service >/dev/null 2>&1; then
    return 1
  fi

  shopt -s nullglob
  for service_path in \
    "${OPENRC_DIR:-/etc/init.d}/${SERVICE_NAME}" \
    "${OPENRC_DIR:-/etc/init.d}/${SERVICE_NAME}-"* \
    "${OPENRC_DIR:-/etc/init.d}/${LEGACY_SERVICE_NAME}" \
    "${OPENRC_DIR:-/etc/init.d}/${LEGACY_SERVICE_NAME}-"* \
    "${OPENRC_DIR:-/etc/init.d}/${OLD_SERVICE_NAME}" \
    "${OPENRC_DIR:-/etc/init.d}/${OLD_SERVICE_NAME}-"* \
    "${OPENRC_DIR:-/etc/init.d}/${OLD_LEGACY_SERVICE_NAME}" \
    "${OPENRC_DIR:-/etc/init.d}/${OLD_LEGACY_SERVICE_NAME}-"*; do
    [[ -f "$service_path" ]] || continue
    unit_name="$(basename "$service_path")"
    append_unique_unit "$unit_name"
    found=0
  done
  shopt -u nullglob
  return "$found"
}

discover_units() {
  DISCOVERED_UNITS=()
  if discover_systemd_units; then
    SERVICE_MANAGER="systemd"
    dedupe_discovered_units
    return
  fi
  if discover_openrc_units; then
    SERVICE_MANAGER="openrc"
    dedupe_discovered_units
    return
  fi

  if command -v systemctl >/dev/null 2>&1; then
    SERVICE_MANAGER="systemd"
  elif command -v rc-service >/dev/null 2>&1; then
    SERVICE_MANAGER="openrc"
  else
    SERVICE_MANAGER="none"
  fi
}

selector_matches_unit() {
  local selector unit
  selector="$1"
  unit="$2"

  [[ "$selector" == "$unit" ]] \
    || [[ "$unit" == "${SERVICE_NAME}-${selector}" ]] \
    || [[ "$unit" == "${LEGACY_SERVICE_NAME}-${selector}" ]] \
    || [[ "$unit" == "${OLD_SERVICE_NAME}-${selector}" ]] \
    || [[ "$unit" == "${OLD_LEGACY_SERVICE_NAME}-${selector}" ]] \
    || [[ "$unit" == "${SERVICE_NAME}-${selector}-"* ]] \
    || [[ "$unit" == "${LEGACY_SERVICE_NAME}-${selector}-"* ]] \
    || [[ "$unit" == "${OLD_SERVICE_NAME}-${selector}-"* ]] \
    || [[ "$unit" == "${OLD_LEGACY_SERVICE_NAME}-${selector}-"* ]] \
    || [[ "$selector" =~ ^[0-9]+$ && "$unit" == "${SERVICE_NAME}-pxboard-${selector}-"* ]] \
    || [[ "$selector" =~ ^[0-9]+$ && "$unit" == "${OLD_SERVICE_NAME}-pxboard-${selector}-"* ]]
}

resolve_targets() {
  local selector unit matched
  discover_units
  RESOLVED_UNITS=()

  if [[ "$SERVICE_MANAGER" == "none" ]]; then
    echo "No supported service manager was detected on this host." >&2
    exit 1
  fi
  if [[ ${#DISCOVERED_UNITS[@]} -eq 0 ]]; then
    echo "No RsNode services were discovered." >&2
    exit 1
  fi

  if [[ $# -eq 0 || ( $# -eq 1 && "$1" == "all" ) ]]; then
    RESOLVED_UNITS=("${DISCOVERED_UNITS[@]}")
    return
  fi

  for selector in "$@"; do
    matched=1
    for unit in "${DISCOVERED_UNITS[@]}"; do
      if selector_matches_unit "$selector" "$unit"; then
        append_resolved_unit "$unit"
        matched=0
      fi
    done
    if [[ "$matched" -ne 0 ]]; then
      echo "No RsNode service matched selector: $selector" >&2
      print_discovered_units >&2
      exit 1
    fi
  done
}

run_allow_interrupt() {
  local status
  set +e
  "$@"
  status=$?
  set -e
  if [[ "$status" -ne 0 && "$status" -ne 130 ]]; then
    return "$status"
  fi
  return 0
}

require_helper_script() {
  local helper
  helper="$1"
  if [[ ! -f "$helper" ]]; then
    echo "Required helper script not found: $helper" >&2
    echo "Please reinstall RsNode so the support files are refreshed." >&2
    exit 1
  fi
}

preferred_install_helper() {
  discover_units
  if [[ "$SERVICE_MANAGER" == "openrc" ]]; then
    printf '%s\n' "$SUPPORT_DIR/install-openrc.sh"
  else
    printf '%s\n' "$SUPPORT_DIR/install.sh"
  fi
}

run_update() {
  local helper
  helper="$SUPPORT_DIR/upgrade.sh"
  require_helper_script "$helper"
  bash "$helper" --prefix "$PREFIX" --config-dir "$CONFIG_DIR" --state-dir "$STATE_DIR" --log-dir "$LOG_DIR" --run-dir "$RUN_DIR" --openrc-dir "$OPENRC_DIR" "$@"
}

run_uninstall() {
  local helper
  helper="$(preferred_install_helper)"
  require_helper_script "$helper"
  bash "$helper" --prefix "$PREFIX" --config-dir "$CONFIG_DIR" --state-dir "$STATE_DIR" --log-dir "$LOG_DIR" --run-dir "$RUN_DIR" --openrc-dir "$OPENRC_DIR" --uninstall "$@"
}

# Manager copy of the installer's fix_config_ownership (the
# manager script is generated from this heredoc and cannot see
# installer-section functions). Keep in sync; the manager never
# creates the service account, that is the installer's job.
fix_config_ownership() {
  local target="$1" svc_user="${SERVICE_USER:-rsnode}" svc_group="${SERVICE_GROUP:-rsnode}"
  local dir owner config_root="${CONFIG_DIR:-}"
  config_root="${config_root%/}"
  [[ "$(id -u)" -eq 0 ]] || return 0
  id "$svc_user" >/dev/null 2>&1 || return 0
  owner="$svc_user"
  if getent group "$svc_group" >/dev/null 2>&1; then
    owner="$svc_user:$svc_group"
  fi
  if [[ -f "$target" ]]; then
    chown "$owner" "$target" 2>/dev/null || true
    chmod 600 "$target" 2>/dev/null || true
  fi
  [[ -n "$config_root" && "$config_root" != "/" ]] || return 0
  dir="$(dirname "$target")"
  while [[ "$dir" == "$config_root" || "$dir" == "$config_root/"* ]]; do
    chown "$owner" "$dir" 2>/dev/null || true
    chmod 700 "$dir" 2>/dev/null || true
    [[ "$dir" == "$config_root" ]] && break
    dir="$(dirname "$dir")"
  done
  case "$config_root" in
    /etc/*/*) chmod 755 "$(dirname "$config_root")" 2>/dev/null || true ;;
  esac
}

fix_all_config_ownership() {
  local config_path config_root="${CONFIG_DIR:-}"
  config_root="${config_root%/}"
  [[ -n "$config_root" && "$config_root" != "/" ]] || return 0
  shopt -s nullglob
  for config_path in "$config_root/machines/"*.toml; do
    fix_config_ownership "$config_path"
  done
  shopt -u nullglob
}

perform_service_action() {
  local action unit
  action="$1"
  shift
  if [[ "$action" == "start" || "$action" == "restart" ]]; then
    fix_all_config_ownership
  fi
  resolve_targets "$@"

  case "$SERVICE_MANAGER" in
    systemd)
      systemctl "$action" "${RESOLVED_UNITS[@]}"
      ;;
    openrc)
      for unit in "${RESOLVED_UNITS[@]}"; do
        rc-service "$unit" "$action"
      done
      ;;
    *)
      echo "No supported service manager was detected on this host." >&2
      exit 1
      ;;
  esac
}

show_logs() {
  local follow lines unit log_path
  follow=0
  lines=100
  local -a selectors=()
  local -a log_files=()

  while [[ $# -gt 0 ]]; do
    case "$1" in
      -f|--follow)
        follow=1
        shift
        ;;
      -n|--lines)
        if [[ $# -lt 2 ]]; then
          echo "Missing value for $1" >&2
          exit 1
        fi
        lines="$2"
        shift 2
        ;;
      *)
        selectors+=("$1")
        shift
        ;;
    esac
  done

  if [[ ! "$lines" =~ ^[0-9]+$ ]]; then
    echo "Log line count must be a non-negative integer: $lines" >&2
    exit 1
  fi

  resolve_targets "${selectors[@]}"

  case "$SERVICE_MANAGER" in
    systemd)
      if ! command -v journalctl >/dev/null 2>&1; then
        echo "journalctl is required to view systemd logs." >&2
        exit 1
      fi
      local -a journal_cmd=(journalctl --no-pager -n "$lines")
      if [[ "$follow" -eq 1 ]]; then
        journal_cmd+=(-f)
      fi
      for unit in "${RESOLVED_UNITS[@]}"; do
        journal_cmd+=(-u "$unit")
      done
      run_allow_interrupt "${journal_cmd[@]}"
      ;;
    openrc)
      for unit in "${RESOLVED_UNITS[@]}"; do
        log_path="${LOG_DIR%/}/${unit}.log"
        if [[ -f "$log_path" ]]; then
          log_files+=("$log_path")
        fi
      done
      if [[ ${#log_files[@]} -eq 0 ]]; then
        echo "No OpenRC log files were found under $LOG_DIR." >&2
        exit 1
      fi
      local -a tail_cmd=(tail -n "$lines")
      if [[ "$follow" -eq 1 ]]; then
        tail_cmd+=(-f)
      fi
      tail_cmd+=("${log_files[@]}")
      run_allow_interrupt "${tail_cmd[@]}"
      ;;
    *)
      echo "No supported service manager was detected on this host." >&2
      exit 1
      ;;
  esac
}

# ---- Interactive menu (xbnode-style numbered menu) ----
# Numbering, titles and layout mirror xbnode's menu (cmd/xbnode/menu.go)
# verbatim; only the binary/service names differ. Items whose backend
# feature does not exist yet in RsNode (1 node binding, 10 kernel switch,
# 16/17/18 block rules) say so plainly instead of pretending to work.

menu_is_tty() {
  [[ -t 0 && -t 1 ]]
}

# menu_read <prompt> <varname>: returns 1 on EOF so callers can exit the
# menu cleanly instead of looping forever on a closed stdin.
menu_read() {
  local prompt="$1"
  local -n menu_read_ref="$2"
  if ! IFS= read -r -p "$prompt" menu_read_ref; then
    return 1
  fi
  return 0
}

# confirm_prompt <msg>: xbnode wording, [y/N], y/yes/是 accepts.
# Returns 0 yes, 1 no, 2 EOF.
confirm_prompt() {
  local answer
  if ! menu_read "$1 [y/N]：" answer; then
    return 2
  fi
  case "${answer,,}" in
    y|yes|是) return 0 ;;
    *) return 1 ;;
  esac
}

pause_for_menu() {
  local line
  if ! menu_read "按回车返回主菜单（直接输入 q 退出）：" line; then
    echo "已退出菜单。"
    return 1
  fi
  case "$line" in
    q|Q|退出)
      echo "已退出菜单。"
      return 1
      ;;
  esac
  return 0
}

unit_active_state() {
  local unit="$1" state=""
  case "$SERVICE_MANAGER" in
    systemd)
      state="$(systemctl is-active "$unit" 2>/dev/null || true)"
      ;;
    openrc)
      if rc-service "$unit" status >/dev/null 2>&1; then
        state="active"
      else
        state="inactive"
      fi
      ;;
  esac
  printf '%s\n' "${state:-unknown}"
}

unit_enabled_state() {
  local unit="$1" state=""
  case "$SERVICE_MANAGER" in
    systemd)
      state="$(systemctl is-enabled "$unit" 2>/dev/null || true)"
      ;;
    openrc)
      if rc-update show default 2>/dev/null | grep -qw "$unit"; then
        state="enabled"
      else
        state="disabled"
      fi
      ;;
  esac
  printf '%s\n' "${state:-unknown}"
}

format_service_status() {
  case "$1" in
    active) echo "已运行" ;;
    failed) echo "异常" ;;
    activating) echo "启动中" ;;
    deactivating) echo "停止中" ;;
    unknown|"") echo "未知" ;;
    *) echo "未运行" ;;
  esac
}

colorize_status() {
  # $1 = text, $2 = green|red|none; colors only on a real terminal.
  # Callers run this inside $(...), where stdout is a pipe and -t 1
  # always fails, so print_menu_status_lines decides once on the real
  # stdout and passes the verdict via RSNODE_MENU_COLOR (mirrors
  # xbnode menuOutputIsTerminal on the actual output writer).
  if [[ "${RSNODE_MENU_COLOR:-}" != "1" ]]; then
    printf '%s' "$1"
    return
  fi
  case "$2" in
    green) printf '\033[32m%s\033[0m' "$1" ;;
    red) printf '\033[31m%s\033[0m' "$1" ;;
    *) printf '%s' "$1" ;;
  esac
}

# Bottom-of-menu status block, same position as xbnode's. Block-rule
# lines report the persisted [routing] toggles across instances.
print_menu_status_lines() {
  local unit state any_active=0 any_enabled=0 status autostart
  # Decide color on the real stdout before any $(...) substitution.
  if [[ -t 1 ]]; then RSNODE_MENU_COLOR=1; else RSNODE_MENU_COLOR=0; fi
  discover_units
  for unit in "${DISCOVERED_UNITS[@]}"; do
    state="$(unit_active_state "$unit")"
    case "$state" in
      active|activating) any_active=1 ;;
    esac
    if [[ "$(unit_enabled_state "$unit")" == "enabled" ]]; then
      any_enabled=1
    fi
  done
  # Mirror xbnode's footer: no bound instance = 未启动 (not 未知),
  # autostart is always 是/否, bound-but-down = 停止, up = 运行中.
  autostart="否"
  if [[ "$any_enabled" -eq 1 ]]; then autostart="是"; fi
  if [[ "$any_active" -eq 1 ]]; then
    status="运行中"
  elif [[ ${#DISCOVERED_UNITS[@]} -gt 0 || -n "$(select_instance_configs 2>/dev/null)" ]]; then
    status="停止"
  else
    status="未启动"
  fi
  case "$status" in
    运行中) status="$(colorize_status "$status" green)" ;;
    *) status="$(colorize_status "$status" red)" ;;
  esac
  case "$autostart" in
    是) autostart="$(colorize_status "$autostart" green)" ;;
    否) autostart="$(colorize_status "$autostart" red)" ;;
  esac
  echo "RsNode 状态：$status"
  echo "是否开机自启：$autostart"
  local rule rule_state
  for rule in ads bt-proto pt-tracker smtp antivirus competitor abuse; do
    rule_state="$(block_rule_aggregate_state "$rule")"
    case "$rule_state" in
      开启) rule_state="$(colorize_status "$rule_state" green)" ;;
      *) rule_state="$(colorize_status "$rule_state" red)" ;;
    esac
    printf '%s：%s\n' "$(block_rule_label "$rule")" "$rule_state"
  done
}

print_menu() {
  echo
  echo "==================== RsNode 管理菜单 ===================="
  echo "  首次安装请使用 install.sh；本菜单用于已安装后的日常管理。"
  echo "  支持系统：Ubuntu、Debian、CentOS、RHEL、Rocky、AlmaLinux、Fedora、Alpine"
  echo "  支持架构：amd64、arm64（systemd 或 OpenRC）"
  echo "------------------------------------------------------------"
  printf '  %2d. %s%s\n' 1  "安装/绑定节点    " "填写面板地址、节点密钥（server_token）和节点 ID，绑定单个节点"
  printf '  %2d. %s%s\n' 2  "绑定机器        " "填写面板地址、机器密钥和机器 ID，绑定一台机器"
  printf '  %2d. %s%s\n' 3  "启动服务        " "启动 RsNode 服务"
  printf '  %2d. %s%s\n' 4  "停止服务        " "停止 RsNode 服务（需确认）"
  printf '  %2d. %s%s\n' 5  "重启服务        " "重启 RsNode 服务（需确认）"
  printf '  %2d. %s%s\n' 6  "查看服务状态    " "服务、健康检查与实例一览"
  printf '  %2d. %s%s\n' 7  "查看实例列表    " "列出已绑定的节点/机器实例"
  printf '  %2d. %s%s\n' 8  "查看实时日志    " "跟随输出服务日志，按 Ctrl+C 返回主菜单"
  printf '  %2d. %s%s\n' 9  "查看内核版本    " "显示 Aerion 内核版本"
  printf '  %2d. %s%s\n' 10 "更新到最新版    " "从发布页下载最新版并替换二进制（需确认）"
  printf '  %2d. %s%s\n' 11 "卸载            " "停止并删除服务与二进制，可选清除配置（需确认）"
  printf '  %2d. %s%s\n' 12 "开启开机自启    " "设置 RsNode 开机自启"
  printf '  %2d. %s%s\n' 13 "关闭开机自启    " "取消 RsNode 开机自启"
  printf '  %2d. %s%s\n' 14 "删除实例        " "删除一个已绑定的节点/机器实例"
  printf '  %2d. %s%s\n' 15 "去广告开关      " "查看当前状态并一键开启/关闭广告拦截（需重启）"
  printf '  %2d. %s%s\n' 16 "更新广告规则    " "强制重新下载广告规则数据（仅已开启去广告的实例，规则变了才重启）"
  printf '  %2d. %s%s\n' 17 "路由禁止规则    " "多选批量开关路由禁止规则（需重启）"
  printf '  %2d. %s\n' 0 "退出菜单"
  echo "============================================================="
  print_menu_status_lines
}

# require_discovered_units: menu-safe guard. resolve_targets() exits the
# whole script when nothing is installed, which must not kill the menu.
require_discovered_units() {
  discover_units
  if [[ "$SERVICE_MANAGER" == "none" ]]; then
    echo "未检测到 systemd 或 OpenRC，服务管理类操作不可用。" >&2
    return 1
  fi
  if [[ ${#DISCOVERED_UNITS[@]} -eq 0 ]]; then
    echo "尚未发现已绑定的实例，请先用菜单 1 绑定节点或菜单 2 绑定机器。"
    return 1
  fi
  return 0
}

show_status() {
  local unit
  discover_units
  echo "服务管理器：$SERVICE_MANAGER"
  if [[ ${#DISCOVERED_UNITS[@]} -eq 0 ]]; then
    echo "尚未发现已绑定的实例，请先用菜单 1 绑定节点或菜单 2 绑定机器。"
    return 0
  fi
  for unit in "${DISCOVERED_UNITS[@]}"; do
    printf '%s\t状态：%s\t开机自启：%s\t健康：%s\n' \
      "$unit" \
      "$(format_service_status "$(unit_active_state "$unit")")" \
      "$([[ "$(unit_enabled_state "$unit")" == "enabled" ]] && echo 是 || echo 否)" \
      "$(instance_health_state "$(manager_unit_instance_id "$unit")")"
  done
}

# config_field <file> <key>: read a simple `key = "value"` / `key = 123`
# line from an instance config. Never used for the machine key.
config_field() {
  sed -n "s/^[[:space:]]*$2[[:space:]]*=[[:space:]]*\"\\{0,1\\}\\([^\"]*\\)\"\\{0,1\\}[[:space:]]*$/\\1/p" "$1" | head -n 1
}

# json_escape <string>: minimal JSON string escaping (quotes,
# backslashes and control characters) so list --output json stays
# valid even for panel addresses with unusual characters.
json_escape() {
  local value="$1" out="" char code i
  for ((i = 0; i < ${#value}; i++)); do
    char="${value:i:1}"
    case "$char" in
      '"') out+='\"' ;;
      '\') out+='\\' ;;
      $'\n') out+='\n' ;;
      $'\r') out+='\r' ;;
      $'\t') out+='\t' ;;
      *)
        printf -v code '%d' "'$char"
        if [[ "$code" -lt 32 ]]; then
          printf -v char '\\u%04x' "$code"
        fi
        out+="$char"
        ;;
    esac
  done
  printf '%s' "$out"
}

# Health port configured for an instance config (binary default when
# the field is absent).
instance_health_port() {
  local port
  port="$(config_field "$1" health_port)"
  if [[ "$port" =~ ^[0-9]+$ ]]; then
    printf '%s\n' "$((10#$port))"
  else
    printf '65530\n'
  fi
}

probe_health_port() {
  local port="$1" binary="$(manager_binary_path)"
  if [[ -x "$binary" ]]; then
    "$binary" health --port "$port" >/dev/null 2>&1
    return
  fi
  if command -v curl >/dev/null 2>&1; then
    curl -fsS --max-time 3 "http://127.0.0.1:${port}/healthz" 2>/dev/null | grep -Fq '"status":"ok"'
    return
  fi
  if command -v wget >/dev/null 2>&1; then
    wget -q -T 3 -O - "http://127.0.0.1:${port}/healthz" 2>/dev/null | grep -Fq '"status":"ok"'
    return
  fi
  return 1
}

# instance_health_state <instance-id>: ok | down | disabled | unknown
instance_health_state() {
  local config_path="${CONFIG_DIR%/}/machines/${1}.toml" port
  if [[ ! -f "$config_path" ]]; then
    # Legacy unit names do not map to a config stem.
    echo "unknown"
    return
  fi
  port="$(instance_health_port "$config_path")"
  if [[ "$port" -eq 0 ]]; then
    echo "disabled"
  elif probe_health_port "$port"; then
    echo "ok"
  else
    echo "down"
  fi
}

# Print instance rows. $1 = text|json, $2 = optional instance id (or
# machine id) filter. JSON fields mirror xbnode's instance rows:
# id, mode, panel, target, service, health. The machine key is never
# read for display.
list_instances() {
  local output="${1:-text}" only_id="${2:-}"
  local config_path instance_id panel_api machine_id node_id mode panel_type unit state health found=0 first=1
  local -a matched_ids=()
  if [[ -n "$only_id" ]]; then
    shopt -s nullglob
    for config_path in "${CONFIG_DIR%/}/machines/"*.toml; do
      instance_id="$(basename "$config_path" .toml)"
      machine_id="$(config_field "$config_path" machine_id)"
      node_id="$(config_field "$config_path" node_id)"
      if [[ "$only_id" == "$instance_id" || "$only_id" == "$machine_id" || "$only_id" == "$node_id" || "$only_id" == "node-$node_id" ]]; then
        matched_ids+=("$instance_id")
      fi
    done
    shopt -u nullglob
    if [[ ${#matched_ids[@]} -eq 0 ]]; then
      echo "instance not found: $only_id" >&2
      return 1
    fi
    if [[ ${#matched_ids[@]} -gt 1 ]]; then
      echo "instance selector $only_id matches multiple instances (${matched_ids[*]}); use the full instance id" >&2
      return 1
    fi
    matched_ids=()
  fi
  discover_units
  if [[ "$output" == "json" ]]; then
    printf '[\n'
  fi
  shopt -s nullglob
  for config_path in "${CONFIG_DIR%/}/machines/"*.toml; do
    instance_id="$(basename "$config_path" .toml)"
    panel_api="$(config_field "$config_path" api)"
    machine_id="$(config_field "$config_path" machine_id)"
    node_id="$(config_field "$config_path" node_id)"
    panel_type="$(config_field "$config_path" type)"
    if [[ -n "$node_id" ]]; then mode="node"; else mode="machine"; fi
    if [[ -n "$only_id" && "$only_id" != "$instance_id" && "$only_id" != "$machine_id" && "$only_id" != "$node_id" && "$only_id" != "node-$node_id" ]]; then
      continue
    fi
    found=$((found + 1))
    matched_ids+=("$instance_id")
    unit="${SERVICE_NAME}-${instance_id}"
    state="unknown"
    local discovered
    for discovered in "${DISCOVERED_UNITS[@]:-}"; do
      if [[ "$discovered" == "$unit" || "$discovered" == "${LEGACY_SERVICE_NAME}-${instance_id}" \
          || "$discovered" == "${OLD_SERVICE_NAME}-${instance_id}" \
          || "$discovered" == "${OLD_LEGACY_SERVICE_NAME}-${instance_id}" ]]; then
        state="$(unit_active_state "$discovered")"
        unit="$discovered"
        break
      fi
    done
    health="$(instance_health_state "$instance_id")"
    if [[ "$output" == "json" ]]; then
      if [[ "$first" -eq 0 ]]; then
        printf ',\n'
      fi
      first=0
      local target_id="${machine_id:-}"
      if [[ "$mode" == "node" ]]; then target_id="${node_id:-}"; fi
      printf '  {"id": "%s", "mode": "%s", "panel": "%s", "target": "%s_id=%s", "service": "%s", "health": "%s"}' \
        "$(json_escape "$instance_id")" \
        "$mode" \
        "$(json_escape "${panel_api:-}")" \
        "$mode" \
        "$(json_escape "$target_id")" \
        "$(json_escape "$state")" \
        "$(json_escape "$health")"
    elif [[ "$mode" == "node" ]]; then
      printf '%s\t节点（%s）\t面板 %s\tnode_id %s\t服务 %s\t%s\t健康 %s\n' \
        "$instance_id" "${panel_type:-xboard}" "${panel_api:-未知}" \
        "${node_id:-未知}" "$unit" "$(format_service_status "$state")" "$health"
    else
      printf '%s\t机器（%s）\t面板 %s\tmachine_id %s\t服务 %s\t%s\t健康 %s\n' \
        "$instance_id" "${panel_type:-xboard}" "${panel_api:-未知}" \
        "${machine_id:-未知}" "$unit" "$(format_service_status "$state")" "$health"
    fi
  done
  shopt -u nullglob
  if [[ "$output" == "json" ]]; then
    if [[ "$first" -eq 0 ]]; then
      printf '\n'
    fi
    printf ']\n'
  elif [[ "$found" -eq 0 && -z "$only_id" ]]; then
    echo "当前没有已绑定的实例。"
  fi
  if [[ -n "$only_id" ]]; then
    if [[ "$found" -eq 0 ]]; then
      echo "instance not found: $only_id" >&2
      return 1
    fi
    if [[ "$found" -gt 1 ]]; then
      echo "instance selector $only_id matches multiple instances (${matched_ids[*]}); use the full instance id" >&2
      return 1
    fi
  fi
  return 0
}

# Parse [--output text|json] from the remaining arguments; echoes the
# output format. Unknown arguments are an error.
parse_output_option() {
  local output="text"
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --output)
        if [[ $# -lt 2 ]]; then
          echo "--output requires a value (text or json)" >&2
          return 1
        fi
        output="$2"
        shift 2
        ;;
      --output=*)
        output="${1#--output=}"
        shift
        ;;
      *)
        echo "unknown argument: $1" >&2
        return 1
        ;;
    esac
  done
  case "$output" in
    text|json) printf '%s\n' "$output" ;;
    *)
      echo "--output must be text or json" >&2
      return 1
      ;;
  esac
}

cmd_list() {
  local output
  output="$(parse_output_option "$@")" || return 1
  list_instances "$output"
}

cmd_instance() {
  local subcommand="${1:-list}"
  case "$subcommand" in
    list)
      shift
      cmd_list "$@"
      ;;
    get)
      shift
      if [[ $# -lt 1 ]]; then
        echo "usage: $PROG_NAME instance get <id> [--output text|json]" >&2
        return 1
      fi
      local instance_id="$1"
      shift
      local output
      output="$(parse_output_option "$@")" || return 1
      list_instances "$output" "$instance_id"
      ;;
    *)
      echo "unknown instance command: $subcommand" >&2
      echo "usage: $PROG_NAME instance list|get <id> [--output text|json]" >&2
      return 1
      ;;
  esac
}

# health [selector...]: probe each instance's /healthz. Disabled
# endpoints are not a failure (xbnode semantics); any down instance
# makes the command exit non-zero.
cmd_health() {
  local config_path instance_id machine_id node_id port state found=0 failed=0 selector matched
  shopt -s nullglob
  for config_path in "${CONFIG_DIR%/}/machines/"*.toml; do
    instance_id="$(basename "$config_path" .toml)"
    machine_id="$(config_field "$config_path" machine_id)"
    node_id="$(config_field "$config_path" node_id)"
    if [[ $# -gt 0 ]]; then
      matched=0
      for selector in "$@"; do
        if [[ "$selector" == "$instance_id" || "$selector" == "$machine_id" || "$selector" == "$node_id" || "$selector" == "node-$node_id" || "$selector" == "all" ]]; then
          matched=1
        fi
      done
      [[ "$matched" -eq 1 ]] || continue
    fi
    found=1
    port="$(instance_health_port "$config_path")"
    state="$(instance_health_state "$instance_id")"
    printf '%s\t%s\tport %s\n' "$instance_id" "$state" "$port"
    if [[ "$state" == "down" ]]; then
      failed=1
    fi
  done
  shopt -u nullglob
  if [[ "$found" -eq 0 ]]; then
    echo "no bound instances found; nothing to health-check" >&2
    return 1
  fi
  [[ "$failed" -eq 0 ]]
}

show_version() {
  local binary="$(manager_binary_path)"
  if [[ -x "$binary" ]]; then
    "$binary" --version
  else
    echo "未找到 RsNode 二进制：$binary（尚未安装？）" >&2
    return 1
  fi
}

set_autostart() {
  local action="$1" unit
  shift
  if [[ $# -gt 0 ]]; then
    resolve_targets "$@"
  else
    require_discovered_units || return 1
    RESOLVED_UNITS=("${DISCOVERED_UNITS[@]}")
  fi
  case "$SERVICE_MANAGER" in
    systemd)
      systemctl "$action" "${RESOLVED_UNITS[@]}"
      ;;
    openrc)
      for unit in "${RESOLVED_UNITS[@]}"; do
        if [[ "$action" == "enable" ]]; then
          rc-update add "$unit" default
        else
          rc-update del "$unit" default
        fi
      done
      ;;
  esac
}

service_status() {
  local unit status=0
  if [[ $# -gt 0 ]]; then
    resolve_targets "$@"
  else
    require_discovered_units || return 1
    RESOLVED_UNITS=("${DISCOVERED_UNITS[@]}")
  fi
  case "$SERVICE_MANAGER" in
    systemd)
      if command -v systemctl >/dev/null 2>&1; then
        systemctl status --no-pager "${RESOLVED_UNITS[@]}" || status=$?
        return "$status"
      fi
      show_status
      ;;
    openrc)
      for unit in "${RESOLVED_UNITS[@]}"; do
        rc-service "$unit" status || status=$?
      done
      return "$status"
      ;;
  esac
}

# service status|start|stop|restart|enable|disable|logs [selector...]
# (xbnode CLI form; the bare start/stop/... shortcuts keep working).
cmd_service() {
  local subcommand="${1:-}"
  case "$subcommand" in
    status)
      shift
      service_status "$@"
      ;;
    start|stop|restart)
      shift
      perform_service_action "$subcommand" "$@"
      ;;
    enable|disable)
      shift
      set_autostart "$subcommand" "$@"
      ;;
    logs|log)
      shift
      # xbnode `service logs` follows by default; only an explicit
      # -f/-n choice changes that.
      local arg has_log_option=0
      for arg in "$@"; do
        case "$arg" in
          -f|--follow|-n|--lines) has_log_option=1 ;;
        esac
      done
      if [[ "$has_log_option" -eq 0 ]]; then
        show_logs --follow "$@"
      else
        show_logs "$@"
      fi
      ;;
    *)
      echo "usage: $PROG_NAME service <status|start|stop|restart|enable|disable|logs> [selector...]" >&2
      return 1
      ;;
  esac
}

menu_bind_node() {
  local panel_api panel_key node_id node_type helper status
  if ! menu_read "请输入面板地址（https:// 开头）：" panel_api; then
    echo "已取消。"
    return 0
  fi
  case "$panel_api" in
    https://*) ;;
    *)
      echo "面板地址必须以 https:// 开头（明文面板连接已被禁用）。" >&2
      return 1
      ;;
  esac
  case "$panel_api" in
    *[[:space:]\|\"\\]*)
      echo "面板地址不能包含空格、|、引号或反斜杠。" >&2
      return 1
      ;;
  esac
  # Key input echoes in plain text by design so he can verify it.
  if ! menu_read "请输入节点密钥 server_token：" panel_key; then
    echo "已取消。"
    return 0
  fi
  if [[ -z "$panel_key" ]]; then
    echo "节点密钥不能为空。" >&2
    return 1
  fi
  case "$panel_key" in
    *[[:space:]\|\"\\]*)
      echo "节点密钥不能包含空格、|、引号或反斜杠。" >&2
      return 1
      ;;
  esac
  if ! menu_read "请输入节点 ID（面板里的节点编号）：" node_id; then
    echo "已取消。"
    return 0
  fi
  if [[ ! "$node_id" =~ ^[1-9][0-9]*$ ]]; then
    echo "节点 ID 必须是正整数。" >&2
    return 1
  fi
  if ! menu_read "节点类型（可选，如 vless，留空跳过）：" node_type; then
    echo "已取消。"
    return 0
  fi
  if [[ -n "$node_type" && ! "$node_type" =~ ^[A-Za-z0-9_-]{1,32}$ ]]; then
    echo "节点类型只能包含字母、数字、- 或 _。" >&2
    return 1
  fi
  echo "即将绑定节点，信息如下："
  printf '  面板地址：%s\n  节点密钥：%s\n  节点 ID：%s\n' "$panel_api" "$panel_key" "$node_id"
  if [[ -n "$node_type" ]]; then
    printf '  节点类型：%s\n' "$node_type"
  fi
  status=0
  confirm_prompt "确认绑定吗？绑定后服务会自动重启" || status=$?
  if [[ "$status" -ne 0 ]]; then
    echo "已取消。"
    return 0
  fi
  helper="$(preferred_install_helper)"
  require_helper_script "$helper"
  status=0
  MENU_EXIT_AFTER=1
  local -a bind_args=(
    --prefix "$PREFIX" --config-dir "$CONFIG_DIR" --state-dir "$STATE_DIR"
    --log-dir "$LOG_DIR" --run-dir "$RUN_DIR" --openrc-dir "$OPENRC_DIR"
    --panel-type xboard --api "$panel_api" --node-id "$node_id"
  )
  if [[ -n "$node_type" ]]; then
    bind_args+=(--node-type "$node_type")
  fi
  RSNODE_PANEL_KEY="$panel_key" bash "$helper" "${bind_args[@]}" || status=$?
  unset panel_key
  return "$status"
}

menu_bind_machine() {
  # PxBoard support was declined; bind as xboard silently, no prompt.
  local panel_type="xboard" panel_api panel_key machine_id helper status
  if ! menu_read "请输入面板地址（https:// 开头）：" panel_api; then
    echo "已取消。"
    return 0
  fi
  # Phase-1 rule: panel connections are HTTPS-only. Refuse here too so a
  # typo does not write a config the binary will reject at startup.
  case "$panel_api" in
    https://*) ;;
    *)
      echo "面板地址必须以 https:// 开头（明文面板连接已被禁用）。" >&2
      return 1
      ;;
  esac
  # The installer carries api|key|id as one spec string and renders the
  # config with sed; separators/quotes/whitespace would corrupt both.
  case "$panel_api" in
    *[[:space:]\|\"\\]*)
      echo "面板地址不能包含空格、|、引号或反斜杠。" >&2
      return 1
      ;;
  esac
  # Key input echoes in plain text by design so he can verify it.
  if ! menu_read "请输入机器密钥：" panel_key; then
    echo "已取消。"
    return 0
  fi
  if [[ -z "$panel_key" ]]; then
    echo "机器密钥不能为空。" >&2
    return 1
  fi
  case "$panel_key" in
    *[[:space:]\|\"\\]*)
      echo "机器密钥不能包含空格、|、引号或反斜杠（如面板密钥含这些字符，请改用 install.sh 命令行绑定并反馈）。" >&2
      return 1
      ;;
  esac
  if ! menu_read "请输入机器 ID（面板里的机器编号）：" machine_id; then
    echo "已取消。"
    return 0
  fi
  if [[ ! "$machine_id" =~ ^[0-9]+$ ]]; then
    echo "机器 ID 必须是数字。" >&2
    return 1
  fi
  echo "即将绑定机器，信息如下："
  printf '  面板地址：%s\n  机器密钥：%s\n  机器 ID：%s\n' "$panel_api" "$panel_key" "$machine_id"
  status=0
  confirm_prompt "确认绑定吗？绑定后服务会自动重启" || status=$?
  if [[ "$status" -ne 0 ]]; then
    echo "已取消。"
    return 0
  fi
  helper="$(preferred_install_helper)"
  require_helper_script "$helper"
  status=0
  # The key travels via the environment, never argv, so it does not show
  # up in `ps`. install.sh/install-openrc.sh read RSNODE_PANEL_KEY in
  # parse_args; the download path still sha256-verifies the bundle.
  MENU_EXIT_AFTER=1
  RSNODE_PANEL_KEY="$panel_key" bash "$helper" \
    --prefix "$PREFIX" --config-dir "$CONFIG_DIR" --state-dir "$STATE_DIR" \
    --log-dir "$LOG_DIR" --run-dir "$RUN_DIR" --openrc-dir "$OPENRC_DIR" \
    --panel-type "$panel_type" --api "$panel_api" --machine-id "$machine_id" || status=$?
  unset panel_key
  return "$status"
}

# Menu 9 / `rsnode kernel`: RsNode is single-kernel (Aerion), so
# instead of xbnode's kernel switch this shows the kernel version
# xbnode's 查看版本 item was removed by design as it
# conflicted with this item; kernel version is the one kept,
# and later items renumbered sequentially (no gaps). The
# binary prints "rsnode <ver>" then "aerion <ver>" (pre-rename
# binaries print the pre-rename name); an older binary
# without the aerion line is reported as unknown rather than guessed.
show_kernel_version() {
  local binary="$(manager_binary_path)" output rsnode_version aerion_version
  if [[ ! -x "$binary" ]]; then
    echo "未找到 RsNode 二进制：$binary（尚未安装？）" >&2
    return 1
  fi
  output="$("$binary" --version)" || return 1
  rsnode_version="$(printf '%s\n' "$output" | awk -v old="$OLD_NAME" '$1 == "rsnode" || $1 == old { print $2; exit }')"
  aerion_version="$(printf '%s\n' "$output" | sed -n 's/^aerion[[:space:]]\{1,\}//p' | head -n 1)"
  echo "内核：Aerion"
  if [[ -n "$aerion_version" ]]; then
    echo "Aerion 内核版本：$aerion_version"
  else
    echo "Aerion 内核版本：未知（当前二进制未提供，更新 RsNode 后可见）"
  fi
  echo "RsNode 版本：${rsnode_version:-未知}"
}

menu_uninstall() {
  local status purge=0
  MENU_EXIT_AFTER=0
  status=0
  confirm_prompt "是否同时清除配置文件和数据（$CONFIG_DIR、$STATE_DIR）？选否仅删除服务与二进制，配置会保留" || status=$?
  if [[ "$status" -eq 2 ]]; then
    echo "已取消。"
    return 0
  fi
  if [[ "$status" -eq 0 ]]; then
    purge=1
    echo "警告：清除后所有绑定配置和密钥都将丢失，如需重装要重新绑定。"
  else
    echo "配置将保留在 $CONFIG_DIR，重装后可继续使用。"
  fi
  status=0
  confirm_prompt "确认卸载 RsNode 吗？此操作不可撤销" || status=$?
  if [[ "$status" -ne 0 ]]; then
    echo "已取消。"
    return 0
  fi
  MENU_EXIT_AFTER=1
  if [[ "$purge" -eq 1 ]]; then
    run_uninstall --all --purge --yes
  else
    run_uninstall --all --yes
  fi
}

menu_remove_instance() {
  local -a configs=()
  local config_path index choice status instance_id node_id machine_id mode_label target_label
  shopt -s nullglob
  configs=("${CONFIG_DIR%/}/machines/"*.toml)
  shopt -u nullglob
  if [[ ${#configs[@]} -eq 0 ]]; then
    echo "当前没有已绑定的实例。"
    return 0
  fi
  echo "已绑定的实例："
  index=1
  for config_path in "${configs[@]}"; do
    node_id="$(config_field "$config_path" node_id)"
    machine_id="$(config_field "$config_path" machine_id)"
    if [[ -n "$node_id" ]]; then
      mode_label="节点"; target_label="node_id $node_id"
    else
      mode_label="机器"; target_label="machine_id ${machine_id:-未知}"
    fi
    printf '  %d. %s（%s，面板 %s，%s）\n' \
      "$index" "$(basename "$config_path" .toml)" "$mode_label" \
      "$(config_field "$config_path" api)" "$target_label"
    index=$((index + 1))
  done
  if ! menu_read "请输入要删除的实例编号（直接回车取消）：" choice; then
    echo "已取消。"
    return 0
  fi
  if [[ -z "$choice" ]]; then
    echo "已取消。"
    return 0
  fi
  if [[ ! "$choice" =~ ^[0-9]+$ ]] || [[ "$choice" -lt 1 || "$choice" -gt ${#configs[@]} ]]; then
    echo "无效的实例编号：$choice" >&2
    return 1
  fi
  config_path="${configs[$((choice - 1))]}"
  instance_id="$(basename "$config_path" .toml)"
  status=0
  confirm_prompt "确认删除实例 $instance_id 吗？删除后该实例不再同步（其它实例不受影响）" || status=$?
  if [[ "$status" -ne 0 ]]; then
    echo "已取消。"
    return 0
  fi
  run_uninstall --instance-id "$instance_id"
}

# ---------------------------------------------------------------------
# Block rules (routing engine): toggles persist in each instance
# config's [routing] section; the panel never overwrites them.
# ---------------------------------------------------------------------

block_rule_key() {
  case "$1" in
    ads) echo "block_ads" ;;
    bt-proto) echo "block_bt_proto" ;;
    pt-tracker) echo "block_pt_tracker" ;;
    smtp) echo "block_smtp" ;;
    antivirus) echo "block_antivirus" ;;
    competitor) echo "block_competitor" ;;
    abuse) echo "block_abuse" ;;
    *) return 1 ;;
  esac
}

block_rule_label() {
  case "$1" in
    ads) echo "去广告" ;;
    bt-proto) echo "BT协议" ;;
    pt-tracker) echo "PT Tracker" ;;
    smtp) echo "SMTP 25端口" ;;
    antivirus) echo "杀毒软件更新" ;;
    competitor) echo "竞品 VPN" ;;
    abuse) echo "滥用域名" ;;
    *) echo "$1" ;;
  esac
}

is_block_rule() {
  block_rule_key "$1" >/dev/null 2>&1
}

# Echo instance config paths, optionally filtered by selector
# (instance stem or machine_id). Returns 1 when none match.
select_instance_configs() {
  local selector="${1:-}" config_path stem found=0
  shopt -s nullglob
  for config_path in "${CONFIG_DIR%/}/machines/"*.toml; do
    stem="$(basename "$config_path" .toml)"
    if [[ -n "$selector" && "$selector" != "$stem" \
       && "$selector" != "$(config_field "$config_path" machine_id)" \
       && "$selector" != "$(config_field "$config_path" node_id)" \
       && "$selector" != "node-$(config_field "$config_path" node_id)" ]]; then
      continue
    fi
    found=1
    printf '%s\n' "$config_path"
  done
  shopt -u nullglob
  [[ "$found" -eq 1 ]]
}

# routing_value <config> <key>: print true/false from [routing].
routing_value() {
  awk -v key="$2" '
    /^\[routing\][[:space:]]*$/ { in_routing = 1; next }
    /^\[/ { in_routing = 0 }
    in_routing {
      line = $0
      sub(/^[[:space:]]*/, "", line)
      if (index(line, key) == 1) {
        rest = substr(line, length(key) + 1)
        if (rest ~ /^[[:space:]]*=/) {
          sub(/^[[:space:]]*=[[:space:]]*/, "", rest)
          sub(/[[:space:]#].*$/, "", rest)
          print rest
          exit
        }
      }
    }
  ' "$1"
}

# set_routing_value <config> <key> <true|false>: edit [routing] in
# place, preserving the rest of the file byte-for-byte. The config
# holds the machine key, so the temp file is 0600 and the result is
# chmod 600; the key itself is never read or echoed here.
set_routing_value() {
  local config_path="$1" key="$2" value="$3" tmp
  tmp="$(mktemp "$(dirname "$config_path")/.routing.XXXXXX")" || return 1
  chmod 600 "$tmp"
  if ! awk -v key="$key" -v value="$value" '
    BEGIN { in_routing = 0; seen_section = 0; done = 0 }
    /^\[routing\][[:space:]]*$/ { in_routing = 1; seen_section = 1; print; next }
    /^\[/ {
      if (in_routing && !done) { print key " = " value; done = 1 }
      in_routing = 0
    }
    {
      if (in_routing && !done) {
        line = $0
        sub(/^[[:space:]]*/, "", line)
        if (index(line, key) == 1) {
          rest = substr(line, length(key) + 1)
          if (rest ~ /^[[:space:]]*=/) {
            print key " = " value
            done = 1
            next
          }
        }
      }
      print
    }
    END {
      if (!done) {
        if (!seen_section) print "[routing]"
        print key " = " value
      }
    }
  ' "$config_path" > "$tmp"; then
    rm -f "$tmp"
    return 1
  fi
  chmod 600 "$tmp"
  mv "$tmp" "$config_path"
  chmod 600 "$config_path"
  # The root-owned temp file just replaced the config; hand it
  # back to the service account or the next start crash-loops.
  fix_config_ownership "$config_path"
}

block_rule_state_for_config() {
  local key
  key="$(block_rule_key "$2")" || return 1
  if [[ "$(routing_value "$1" "$key")" == "true" ]]; then
    echo "已开启"
  else
    echo "已关闭"
  fi
}

# Aggregate across instances for the menu status lines; optional
# second arg narrows to one selector (empty = all instances).
block_rule_aggregate_state() {
  local rule="$1" selector="${2:-}" config_path on=0 off=0
  while IFS= read -r config_path; do
    if [[ "$(block_rule_state_for_config "$config_path" "$rule")" == "已开启" ]]; then
      on=1
    else
      off=1
    fi
  done < <(select_instance_configs "$selector")
  # xbnode wording: 开启/关闭. No instance yet = the persisted
  # default (all toggles default off), not 未知.
  if [[ "$on" -eq 1 && "$off" -eq 1 ]]; then
    echo "部分开启"
  elif [[ "$on" -eq 1 ]]; then
    echo "开启"
  else
    echo "关闭"
  fi
}

print_block_rule_status() {
  local selector="${1:-}" only_rule="${2:-}" config_path rule found=0
  while IFS= read -r config_path; do
    found=1
    echo "实例 $(basename "$config_path" .toml)："
    for rule in ads bt-proto pt-tracker smtp antivirus competitor abuse; do
      if [[ -n "$only_rule" && "$only_rule" != "$rule" ]]; then
        continue
      fi
      printf '  %s（%s）：%s\n' "$(block_rule_label "$rule")" "$rule" \
        "$(block_rule_state_for_config "$config_path" "$rule")"
    done
  done < <(select_instance_configs "$selector")
  if [[ "$found" -eq 0 ]]; then
    echo "未找到实例${selector:+：$selector}。请先用菜单 1 绑定节点或菜单 2 绑定机器。" >&2
    return 1
  fi
}

restart_instances_quietly() {
  local unit
  discover_units
  if [[ "$SERVICE_MANAGER" == "none" || ${#DISCOVERED_UNITS[@]} -eq 0 ]]; then
    echo "未发现运行中的服务管理器/实例，配置已保存，服务下次启动时生效。"
    return 0
  fi
  case "$SERVICE_MANAGER" in
    systemd) systemctl restart "${DISCOVERED_UNITS[@]}" ;;
    openrc)
      for unit in "${DISCOVERED_UNITS[@]}"; do
        rc-service "$unit" restart
      done
      ;;
  esac
}

# apply_block_rules <selector> <on|off|toggle> <rule>...
# Batch form: every selected rule is written first, then the
# services restart exactly once (not once per rule).
apply_block_rules() {
  local selector="$1" state="$2" rule key config_path current target
  local changed=0 found=0
  shift 2
  case "$state" in
    on|off|toggle) ;;
    *)
      echo "状态必须是 on 或 off。" >&2
      return 1
      ;;
  esac
  for rule in "$@"; do
    block_rule_key "$rule" >/dev/null || {
      echo "未知规则：$rule（可选：ads bt-proto pt-tracker smtp antivirus competitor abuse）" >&2
      return 1
    }
  done
  while IFS= read -r config_path; do
    found=1
    for rule in "$@"; do
      key="$(block_rule_key "$rule")"
      current="$(routing_value "$config_path" "$key")"
      case "$state" in
        on) target="true" ;;
        off) target="false" ;;
        toggle) [[ "$current" == "true" ]] && target="false" || target="true" ;;
      esac
      if [[ "$current" != "$target" ]]; then
        set_routing_value "$config_path" "$key" "$target" || return 1
        changed=1
      fi
      printf '实例 %s：%s（%s）%s\n' "$(basename "$config_path" .toml)" \
        "$(block_rule_label "$rule")" "$rule" \
        "$([[ "$target" == "true" ]] && echo 已开启 || echo 已关闭)"
    done
  done < <(select_instance_configs "$selector")
  if [[ "$found" -eq 0 ]]; then
    echo "未找到实例${selector:+：$selector}。请先用菜单 1 绑定节点或菜单 2 绑定机器。" >&2
    return 1
  fi
  if [[ "$changed" -eq 1 ]]; then
    echo "正在重启服务使配置生效……"
    restart_instances_quietly
  fi
}

# set_block_rule <rule> <selector> <on|off|toggle>
set_block_rule() {
  apply_block_rules "$2" "$3" "$1"
}

# Geo data dir for an instance config: [routing] geo_data_dir if set,
# else <machines>/<stem>.geo (matches the binary's default).
geo_dir_for_config() {
  local config_path="$1" configured stem
  configured="$(routing_value "$config_path" geo_data_dir)"
  configured="${configured%\"}"
  configured="${configured#\"}"
  if [[ -n "$configured" ]]; then
    printf '%s\n' "$configured"
    return
  fi
  stem="$(basename "$config_path" .toml)"
  printf '%s\n' "$(dirname "$config_path")/${stem}.geo"
}

download_geo_file() {
  # $1 = url, $2 = dest. Fixed upstream URLs only; size-capped;
  # validates the SRS magic; keeps the old file on any failure.
  # Echoes "changed" or "same".
  local url="$1" dest="$2" tmp magic
  tmp="${dest}.tmp.$$"
  rm -f "$tmp"
  if command -v curl >/dev/null 2>&1; then
    if ! curl -fsSL --max-time 120 --max-filesize 67108864 -o "$tmp" "$url"; then
      rm -f "$tmp"
      return 1
    fi
  elif command -v wget >/dev/null 2>&1; then
    if ! wget -q -T 120 -O "$tmp" "$url"; then
      rm -f "$tmp"
      return 1
    fi
    if [[ "$(wc -c < "$tmp")" -gt 67108864 ]]; then
      rm -f "$tmp"
      return 1
    fi
  else
    echo "未找到 curl 或 wget，无法下载规则数据。" >&2
    return 1
  fi
  magic="$(head -c 3 "$tmp" 2>/dev/null)"
  if [[ "$magic" != "SRS" ]]; then
    echo "下载的规则数据格式不正确，已保留旧文件：$dest" >&2
    rm -f "$tmp"
    return 1
  fi
  if [[ -f "$dest" ]] && cmp -s "$tmp" "$dest"; then
    rm -f "$tmp"
    touch "$dest"
    echo "same"
    return 0
  fi
  mv "$tmp" "$dest"
  echo "changed"
}

update_ads_data() {
  local selector="${1:-}" config_path geo_dir result changed=0 failed=0 found=0 enabled_any=0
  local -a ads_files=(
    "geosite-category-ads-all.srs https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/geosite-category-ads-all.srs"
    "hagezi-normal.srs https://raw.githubusercontent.com/razaxq/dns-blocklists-sing-box/rule-set/hagezi-normal.srs"
    "chn-adrules.srs https://raw.githubusercontent.com/razaxq/dns-blocklists-sing-box/rule-set/chn-adrules.srs"
  )
  while IFS= read -r config_path; do
    found=1
    if [[ -z "$selector" && "$(routing_value "$config_path" block_ads)" != "true" ]]; then
      continue
    fi
    enabled_any=1
    geo_dir="$(geo_dir_for_config "$config_path")"
    mkdir -p "$geo_dir" || return 1
    echo "实例 $(basename "$config_path" .toml)：更新广告规则数据到 $geo_dir"
    local entry file url
    for entry in "${ads_files[@]}"; do
      file="${entry%% *}"
      url="${entry#* }"
      if result="$(download_geo_file "$url" "$geo_dir/$file")"; then
        echo "  $file：$([[ "$result" == "changed" ]] && echo 已更新 || echo 无变化)"
        [[ "$result" == "changed" ]] && changed=1
      else
        echo "  $file：下载失败，保留旧数据" >&2
        failed=1
      fi
    done
  done < <(select_instance_configs "$selector")
  if [[ "$found" -eq 0 ]]; then
    echo "未找到实例${selector:+：$selector}。请先用菜单 1 绑定节点或菜单 2 绑定机器。" >&2
    return 1
  fi
  if [[ "$enabled_any" -eq 0 ]]; then
    echo "没有已开启去广告的实例，跳过更新（先用菜单 15 或 block-ads on 开启）。"
    return 0
  fi
  if [[ "$changed" -eq 1 ]]; then
    echo "规则数据已变化，正在重启服务……"
    restart_instances_quietly
  fi
  [[ "$failed" -eq 0 ]]
}

# CLI: block-ads [id] [on|off]
cmd_block_ads() {
  local selector="" state=""
  local arg
  for arg in "$@"; do
    case "$arg" in
      on|off) state="$arg" ;;
      *) selector="$arg" ;;
    esac
  done
  if [[ -z "$state" ]]; then
    print_block_rule_status "$selector" ads
  else
    set_block_rule ads "$selector" "$state"
  fi
}

# CLI: block-rules [id] <rule> [on|off]; bare lists everything.
cmd_block_rules() {
  local selector="" rule="" state=""
  local arg
  for arg in "$@"; do
    case "$arg" in
      on|off) state="$arg" ;;
      *)
        if is_block_rule "$arg" && [[ -z "$rule" ]]; then
          rule="$arg"
        elif [[ -z "$selector" ]]; then
          selector="$arg"
        else
          echo "未知参数：$arg" >&2
          return 1
        fi
        ;;
    esac
  done
  if [[ -z "$rule" ]]; then
    if [[ -n "$state" ]]; then
      echo "用法：block-rules [id] <rule> [on|off]" >&2
      return 1
    fi
    print_block_rule_status "$selector" ""
  elif [[ -z "$state" ]]; then
    print_block_rule_status "$selector" "$rule"
  else
    set_block_rule "$rule" "$selector" "$state"
  fi
}

# prompt_instance_selector <varname>: numbered instance list (same UX
# as xbnode promptInstanceSelection). Enter a number to pick one
# instance, 0 for all instances; with a single instance, plain Enter
# picks it. Typing the instance id or machine_id also works. The
# chosen selector ("" = all) is stored in <varname>. Returns 1 on EOF
# or when no instance is bound.
prompt_instance_selector() {
  local -n selector_ref="$1"
  local -a configs=()
  local config_path index choice stem machine_id
  shopt -s nullglob
  configs=("${CONFIG_DIR%/}/machines/"*.toml)
  shopt -u nullglob
  if [[ ${#configs[@]} -eq 0 ]]; then
    echo "当前没有已绑定的实例。请先用菜单 1 绑定节点或菜单 2 绑定机器。"
    return 1
  fi
  echo "当前实例："
  index=1
  for config_path in "${configs[@]}"; do
    printf '  %d. %s（机器，面板 %s，machine_id %s）\n' \
      "$index" "$(basename "$config_path" .toml)" \
      "$(config_field "$config_path" api)" \
      "$(config_field "$config_path" machine_id)"
    index=$((index + 1))
  done
  printf '  %d. %s\n' 0 "全部实例"
  while true; do
    if [[ ${#configs[@]} -eq 1 ]]; then
      if ! menu_read "请输入实例编号 [0-1]（直接回车使用默认）： " choice; then
        return 1
      fi
      if [[ -z "$choice" ]]; then
        selector_ref="$(basename "${configs[0]}" .toml)"
        return 0
      fi
    else
      if ! menu_read "请输入实例编号 [0-${#configs[@]}]： " choice; then
        return 1
      fi
    fi
    if [[ "$choice" =~ ^[0-9]+$ ]]; then
      if [[ "$choice" -eq 0 ]]; then
        selector_ref=""
        return 0
      fi
      if [[ "$choice" -ge 1 && "$choice" -le ${#configs[@]} ]]; then
        selector_ref="$(basename "${configs[$((choice - 1))]}" .toml)"
        return 0
      fi
      echo "编号超出范围，请输入 0-${#configs[@]}。"
      continue
    fi
    for config_path in "${configs[@]}"; do
      stem="$(basename "$config_path" .toml)"
      machine_id="$(config_field "$config_path" machine_id)"
      if [[ "$choice" == "$stem" || "$choice" == "$machine_id" ]]; then
        selector_ref="$stem"
        return 0
      fi
    done
    echo "输入无效，请输入列表中的编号。"
  done
}

menu_toggle_block_ads() {
  local selector
  prompt_instance_selector selector || return 0
  set_block_rule ads "$selector" toggle
}

menu_update_ads() {
  local selector
  prompt_instance_selector selector || return 0
  update_ads_data "$selector"
}

# Menu order for the block-rule multi-select; index+1 is the number
# shown to the user. Ads rides along as 7 (same switch as menu 15)
# so "all on/off" really covers every routing toggle.
BLOCK_RULE_MENU=(bt-proto pt-tracker smtp antivirus competitor abuse ads)

# parse_block_rule_selection <input>
# Fills BLOCK_RULE_SELECTION (rule names, de-duplicated, menu order)
# and BLOCK_RULE_ACTION (on|off|toggle, empty when not given).
# Accepts numbers separated by spaces/commas (1 3 5 / 1,3,5),
# ranges (1-4), all/a/全部 for everything, and an optional trailing
# action word (on/off/toggle/开/关/切换), e.g. "1 3 5 on".
# Returns 1 on any invalid token; nothing is applied then.
parse_block_rule_selection() {
  local input="$1" token start end n rule
  local -a tokens=() picked=()
  BLOCK_RULE_SELECTION=()
  BLOCK_RULE_ACTION=""
  input="${input//，/ }"
  input="${input//,/ }"
  input="${input//；/ }"
  input="${input//;/ }"
  # shellcheck disable=SC2206
  tokens=($input)
  if [[ ${#tokens[@]} -eq 0 ]]; then
    return 1
  fi
  for token in "${tokens[@]}"; do
    case "$token" in
      on|开|开启) BLOCK_RULE_ACTION="on" ;;
      off|关|关闭) BLOCK_RULE_ACTION="off" ;;
      toggle|切换) BLOCK_RULE_ACTION="toggle" ;;
      all|a|A|全部)
        for n in "${!BLOCK_RULE_MENU[@]}"; do
          picked[$n]=1
        done
        ;;
      *-*)
        start="${token%%-*}"
        end="${token##*-}"
        if ! [[ "$start" =~ ^[0-9]+$ && "$end" =~ ^[0-9]+$ ]] \
           || [[ "10#$start" -lt 1 || "10#$end" -gt ${#BLOCK_RULE_MENU[@]} || "10#$start" -gt "10#$end" ]]; then
          return 1
        fi
        for ((n = 10#$start; n <= 10#$end; n++)); do
          picked[$((n - 1))]=1
        done
        ;;
      *[!0-9]*)
        return 1
        ;;
      *)
        if [[ "10#$token" -lt 1 || "10#$token" -gt ${#BLOCK_RULE_MENU[@]} ]]; then
          return 1
        fi
        picked[$((10#$token - 1))]=1
        ;;
    esac
  done
  for n in "${!BLOCK_RULE_MENU[@]}"; do
    if [[ "${picked[$n]:-0}" -eq 1 ]]; then
      rule="${BLOCK_RULE_MENU[$n]}"
      BLOCK_RULE_SELECTION+=("$rule")
    fi
  done
  [[ ${#BLOCK_RULE_SELECTION[@]} -gt 0 ]]
}

menu_block_rules() {
  local choice action selector rule labels=""
  prompt_instance_selector selector || return 0
  echo "路由禁止规则（可多选，空格或逗号分隔，如 1 3 5；all 全选；1-4 选一段）："
  printf '  %d. %s%s（当前：%s）\n' 1 "BT协议        " "拦截 BT 协议流量（开嗅探）" "$(block_rule_aggregate_state bt-proto "$selector")"
  printf '  %d. %s%s（当前：%s）\n' 2 "PT Tracker    " "拦截 PT 站 / Tracker / IPFS 域名" "$(block_rule_aggregate_state pt-tracker "$selector")"
  printf '  %d. %s%s（当前：%s）\n' 3 "SMTP 25端口   " "拦截 25 端口出站（防垃圾邮件）" "$(block_rule_aggregate_state smtp "$selector")"
  printf '  %d. %s%s（当前：%s）\n' 4 "杀毒软件更新  " "拦截杀毒软件更新域名" "$(block_rule_aggregate_state antivirus "$selector")"
  printf '  %d. %s%s（当前：%s）\n' 5 "竞品 VPN      " "拦截竞品 VPN / 代理服务域名" "$(block_rule_aggregate_state competitor "$selector")"
  printf '  %d. %s%s（当前：%s）\n' 6 "滥用域名      " "拦截迅雷 / 三方滥用域名" "$(block_rule_aggregate_state abuse "$selector")"
  printf '  %d. %s%s（当前：%s）\n' 7 "去广告        " "拦截广告域名（同菜单 15）" "$(block_rule_aggregate_state ads "$selector")"
  printf '  %d. %s\n' 0 "返回主菜单"
  while true; do
    if ! menu_read "请输入编号（可多选，如 1 3 5 on 全部开启 / all off 全部关闭；0 返回）：" choice; then
      return 0
    fi
    case "$choice" in
      0|"") return 0 ;;
    esac
    if parse_block_rule_selection "$choice"; then
      break
    fi
    echo "输入无效：编号 1-7 可多选（空格/逗号分隔、1-4 范围、all 全选），末尾可加 on/off。"
  done
  labels=""
  for rule in "${BLOCK_RULE_SELECTION[@]}"; do
    labels="${labels:+$labels、}$(block_rule_label "$rule")"
  done
  echo "已选 ${#BLOCK_RULE_SELECTION[@]} 条：$labels"
  if [[ -z "$BLOCK_RULE_ACTION" ]]; then
    while true; do
      if ! menu_read "对所选规则：1 全部开启 / 2 全部关闭 / 3 逐个切换 / 0 取消（回车=切换）：" action; then
        return 0
      fi
      case "$action" in
        0) echo "已取消。"; return 0 ;;
        1|on|开|开启) BLOCK_RULE_ACTION="on"; break ;;
        2|off|关|关闭) BLOCK_RULE_ACTION="off"; break ;;
        3|""|toggle|切换) BLOCK_RULE_ACTION="toggle"; break ;;
        *) echo "请输入 1（全部开启）、2（全部关闭）、3（逐个切换）或 0（取消）。" ;;
      esac
    done
  fi
  apply_block_rules "$selector" "$BLOCK_RULE_ACTION" "${BLOCK_RULE_SELECTION[@]}"
}

menu_service_action() {
  local action="$1" status
  require_discovered_units || return 1
  case "$action" in
    stop)
      status=0
      confirm_prompt "确认停止 RsNode 服务吗？停止后所有节点将离线" || status=$?
      if [[ "$status" -ne 0 ]]; then
        echo "已取消。"
        return 0
      fi
      ;;
    restart)
      status=0
      confirm_prompt "确认重启 RsNode 服务吗？重启期间现有连接会中断" || status=$?
      if [[ "$status" -ne 0 ]]; then
        echo "已取消。"
        return 0
      fi
      ;;
  esac
  perform_service_action "$action"
  case "$action" in
    start) echo "服务已启动。" ;;
    stop) echo "服务已停止。" ;;
    restart) echo "服务已重启。" ;;
  esac
}

menu_dispatch() {
  local choice="$1" status
  case "$choice" in
    1) menu_bind_node ;;
    2) menu_bind_machine ;;
    3) menu_service_action start ;;
    4) menu_service_action stop ;;
    5) menu_service_action restart ;;
    6) show_status ;;
    7) list_instances ;;
    8)
      require_discovered_units || return 1
      if [[ "$SERVICE_MANAGER" == "systemd" ]] && ! command -v journalctl >/dev/null 2>&1; then
        echo "journalctl 不可用，无法查看 systemd 日志。" >&2
        return 1
      fi
      echo "正在跟随服务日志，按 Ctrl+C 返回主菜单……"
      # Ctrl+C must stop only the log follower (xbnode parity), not the
      # whole menu: trap SIGINT in the menu shell while journalctl/tail
      # (same foreground process group) still receives it and exits.
      trap 'true' INT
      show_logs --follow || true
      trap - INT
      echo "查看日志结束。"
      ;;
    9) show_kernel_version ;;
    10)
      status=0
      confirm_prompt "确认更新到最新版吗？更新会替换二进制并重启服务，失败时自动回滚" || status=$?
      if [[ "$status" -ne 0 ]]; then
        echo "已取消。"
        return 0
      fi
      # Update rewrites this manager script in place; bash reads the
      # running script from disk, so exit instead of looping back.
      MENU_EXIT_AFTER=1
      # menu_dispatch is called with || in interactive_menu, which
      # disables set -e inside it: check run_update's status
      # explicitly or a failed update (e.g. tar "No space left")
      # still prints 更新完成.
      if run_update; then
        echo "更新完成，请重新运行 $PROG_NAME 打开菜单。"
      else
        status=$?
        echo "更新失败（退出码 $status），请看上面的报错，不要当更新成功。" >&2
        return "$status"
      fi
      ;;
    11) menu_uninstall ;;
    12)
      set_autostart enable && echo "已开启开机自启。"
      ;;
    13)
      set_autostart disable && echo "已关闭开机自启。"
      ;;
    14) menu_remove_instance ;;
    15) menu_toggle_block_ads ;;
    16) menu_update_ads ;;
    17) menu_block_rules ;;
    *)
      echo "无效的选择，请输入 0-17 的编号。"
      return 0
      ;;
  esac
}

interactive_menu() {
  local choice status
  if ! menu_is_tty && [[ "${RSNODE_MENU_FORCE:-0}" != "1" && "$(legacy_env_value MENU_FORCE)" != "1" ]]; then
    echo "$PROG_NAME 交互菜单需要终端。"
    echo "请在终端里直接运行 $PROG_NAME（不带参数）打开中文交互菜单，"
    echo "或使用子命令，例如：$PROG_NAME status、$PROG_NAME list、$PROG_NAME restart、$PROG_NAME update、$PROG_NAME block-ads。"
    echo "运行 $PROG_NAME help 查看全部子命令。"
    return 0
  fi
  if ! command -v systemctl >/dev/null 2>&1 && ! command -v rc-service >/dev/null 2>&1; then
    echo "警告：未找到 systemctl / rc-service，服务管理类操作将不可用。"
  fi
  while true; do
    print_menu
    if ! menu_read "请输入选项编号 [0-17]：" choice; then
      echo "已退出菜单。"
      return 0
    fi
    case "$choice" in
      0|q|Q|退出|exit)
        echo "已退出菜单。"
        return 0
        ;;
    esac
    MENU_EXIT_AFTER=0
    status=0
    menu_dispatch "$choice" || status=$?
    if [[ "$status" -ne 0 ]]; then
      echo "操作失败（退出码 $status）。"
    fi
    # Uninstall removes this manager script; update/bind rewrite it in
    # place. Either way, do not loop back into a replaced script.
    # Exit even on failure: a half-finished update may already
    # have replaced this script on disk.
    if [[ "${MENU_EXIT_AFTER:-0}" -eq 1 ]]; then
      return 0
    fi
    if ! pause_for_menu; then
      return 0
    fi
  done
}

# ---------------------------------------------------------------------
# bind / config CLI (xbnode parity): add-node, add-machine, remove,
# remove-node, remove-machine; config init/check/health-port.
# Tokens travel to the installer helper via the environment, never
# argv, and are never echoed.
# ---------------------------------------------------------------------

# Same instance-id derivation as the installer (binding_instance_id).
manager_instance_id() {
  local panel_api="$1" binding_id="$2" mode="${3:-machine}" panel_type="${4:-xboard}" panel_hash
  panel_api="${panel_api%/}"
  panel_hash="$(printf '%s' "$panel_api" | cksum | awk '{print $1}')"
  if [[ "$mode" == "node" ]]; then
    printf 'node-%s-%s\n' "$binding_id" "$panel_hash"
  elif [[ "$panel_type" == "pxboard" ]]; then
    printf 'pxboard-%s-%s\n' "$binding_id" "$panel_hash"
  else
    printf '%s-%s\n' "$binding_id" "$panel_hash"
  fi
}

cmd_bind() {
  local subcommand="${1:-}"
  case "$subcommand" in
    add-node|add-machine|remove|remove-node|remove-machine) ;;
    *)
      echo "usage: $PROG_NAME bind <add-node|add-machine|remove|remove-node|remove-machine> [flags]" >&2
      return 1
      ;;
  esac
  shift
  local panel_url="" token="" node_id="" machine_id="" node_type="" panel_type="xboard"
  local allow_insecure=0 skip_panel_check=0 health_port="" positional=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --panel-url|--panel|--api)
        [[ $# -ge 2 ]] || { echo "$1 requires a value" >&2; return 1; }
        panel_url="$2"; shift 2 ;;
      --panel-url=*|--panel=*|--api=*) panel_url="${1#*=}"; shift ;;
      --token|--key)
        [[ $# -ge 2 ]] || { echo "$1 requires a value" >&2; return 1; }
        token="$2"; shift 2 ;;
      --token=*|--key=*) token="${1#*=}"; shift ;;
      --token-env)
        [[ $# -ge 2 ]] || { echo "$1 requires a value" >&2; return 1; }
        token="${!2:-}"
        if [[ -z "$token" ]]; then
          echo "--token-env names environment variable $2, which is unset or empty" >&2
          return 1
        fi
        shift 2 ;;
      --node-id)
        [[ $# -ge 2 ]] || { echo "$1 requires a value" >&2; return 1; }
        node_id="$2"; shift 2 ;;
      --node-id=*) node_id="${1#*=}"; shift ;;
      --machine-id)
        [[ $# -ge 2 ]] || { echo "$1 requires a value" >&2; return 1; }
        machine_id="$2"; shift 2 ;;
      --machine-id=*) machine_id="${1#*=}"; shift ;;
      --node-type)
        [[ $# -ge 2 ]] || { echo "$1 requires a value" >&2; return 1; }
        node_type="$2"; shift 2 ;;
      --node-type=*) node_type="${1#*=}"; shift ;;
      --panel-type)
        [[ $# -ge 2 ]] || { echo "$1 requires a value" >&2; return 1; }
        panel_type="${2,,}"; shift 2 ;;
      --panel-type=*) panel_type="${1#*=}"; panel_type="${panel_type,,}"; shift ;;
      --kernel)
        [[ $# -ge 2 ]] || { echo "$1 requires a value" >&2; return 1; }
        case "${2,,}" in
          singbox|sing-box|xray|aerion) ;;
          *) echo "--kernel must be singbox or xray" >&2; return 1 ;;
        esac
        shift 2 ;;
      --health-port)
        [[ $# -ge 2 ]] || { echo "$1 requires a value" >&2; return 1; }
        health_port="$2"; shift 2 ;;
      --allow-insecure-panel) allow_insecure=1; shift ;;
      --skip-panel-check) skip_panel_check=1; shift ;;
      --*)
        echo "unknown bind flag: $1" >&2
        return 1 ;;
      *)
        if [[ -n "$positional" ]]; then
          echo "unexpected argument: $1" >&2
          return 1
        fi
        positional="$1"; shift ;;
    esac
  done

  case "$subcommand" in
    add-node|add-machine)
      if [[ -z "$panel_url" || -z "$token" ]]; then
        echo "bind $subcommand requires --panel-url and --token (or --token-env)" >&2
        return 1
      fi
      local helper status=0
      helper="$(preferred_install_helper)"
      require_helper_script "$helper"
      local -a bind_args=(
        --prefix "$PREFIX" --config-dir "$CONFIG_DIR" --state-dir "$STATE_DIR"
        --log-dir "$LOG_DIR" --run-dir "$RUN_DIR" --openrc-dir "$OPENRC_DIR"
        --api "$panel_url"
      )
      if [[ "$subcommand" == "add-node" ]]; then
        if [[ ! "$node_id" =~ ^[1-9][0-9]*$ ]]; then
          echo "bind add-node requires --node-id <positive id>" >&2
          return 1
        fi
        bind_args+=(--panel-type xboard --node-id "$node_id")
        if [[ -n "$node_type" ]]; then
          bind_args+=(--node-type "$node_type")
        fi
      else
        if [[ ! "$machine_id" =~ ^[1-9][0-9]*$ ]]; then
          echo "bind add-machine requires --machine-id <positive id>" >&2
          return 1
        fi
        case "$panel_type" in
          xboard|pxboard) ;;
          *) echo "--panel-type must be xboard or pxboard" >&2; return 1 ;;
        esac
        bind_args+=(--panel-type "$panel_type" --machine-id "$machine_id")
      fi
      if [[ "$allow_insecure" -eq 1 ]]; then
        bind_args+=(--allow-insecure-panel)
      fi
      if [[ "$skip_panel_check" -eq 1 ]]; then
        bind_args+=(--skip-panel-check)
      fi
      if [[ -n "$health_port" ]]; then
        bind_args+=(--health-port "$health_port")
      fi
      RSNODE_PANEL_KEY="$token" bash "$helper" "${bind_args[@]}" || status=$?
      unset token
      return "$status"
      ;;
    remove)
      if [[ -z "$positional" ]]; then
        echo "usage: $PROG_NAME bind remove <instance-id>" >&2
        return 1
      fi
      if [[ ! "$positional" =~ ^[A-Za-z0-9][A-Za-z0-9_-]*$ ]]; then
        echo "invalid instance id: $positional" >&2
        return 1
      fi
      if [[ ! -f "${CONFIG_DIR%/}/machines/${positional}.toml" ]]; then
        echo "binding not found: $positional" >&2
        return 1
      fi
      run_uninstall --instance-id "$positional"
      ;;
    remove-node)
      if [[ -z "$panel_url" || ! "$node_id" =~ ^[1-9][0-9]*$ ]]; then
        echo "bind remove-node requires --panel <url> and --node-id <id>" >&2
        return 1
      fi
      local instance_id
      instance_id="$(manager_instance_id "$panel_url" "$node_id" node xboard)"
      if [[ ! -f "${CONFIG_DIR%/}/machines/${instance_id}.toml" ]]; then
        echo "binding not found: node $node_id on $panel_url" >&2
        return 1
      fi
      run_uninstall --instance-id "$instance_id"
      ;;
    remove-machine)
      if [[ -z "$panel_url" || ! "$machine_id" =~ ^[1-9][0-9]*$ ]]; then
        echo "bind remove-machine requires --panel <url> and --machine-id <id>" >&2
        return 1
      fi
      local instance_id candidate
      instance_id=""
      for candidate in \
        "$(manager_instance_id "$panel_url" "$machine_id" machine xboard)" \
        "$(manager_instance_id "$panel_url" "$machine_id" machine pxboard)"; do
        if [[ -f "${CONFIG_DIR%/}/machines/${candidate}.toml" ]]; then
          instance_id="$candidate"
          break
        fi
      done
      if [[ -z "$instance_id" ]]; then
        echo "binding not found: machine $machine_id on $panel_url" >&2
        return 1
      fi
      run_uninstall --instance-id "$instance_id"
      ;;
  esac
}

cmd_config() {
  local subcommand="${1:-}"
  local binary="$(manager_binary_path)"
  case "$subcommand" in
    init)
      shift
      if [[ ! -x "$binary" ]]; then
        echo "RsNode binary not found: $binary (not installed?)" >&2
        return 1
      fi
      # Peek at mode/ids/output to place the config under the
      # managed directory when no --output is given; the binary
      # validates everything and never echoes the token. The token
      # is forwarded via environment, not argv.
      local mode="" panel_url="" token="" node_id="" machine_id="" output=""
      local -a passthrough=()
      while [[ $# -gt 0 ]]; do
        case "$1" in
          --mode) mode="${2:-}"; passthrough+=("$1" "${2:-}"); shift 2 ;;
          --mode=*) mode="${1#*=}"; passthrough+=("$1"); shift ;;
          --panel-url|--api|--panel) panel_url="${2:-}"; passthrough+=("$1" "${2:-}"); shift 2 ;;
          --panel-url=*|--api=*|--panel=*) panel_url="${1#*=}"; passthrough+=("$1"); shift ;;
          --token|--key) token="${2:-}"; shift 2 ;;
          --token=*|--key=*) token="${1#*=}"; shift ;;
          --token-env)
            token="${!2:-}"
            if [[ -z "$token" ]]; then
              echo "--token-env names environment variable ${2:-}, which is unset or empty" >&2
              return 1
            fi
            shift 2 ;;
          --node-id) node_id="${2:-}"; passthrough+=("$1" "${2:-}"); shift 2 ;;
          --node-id=*) node_id="${1#*=}"; passthrough+=("$1"); shift ;;
          --machine-id) machine_id="${2:-}"; passthrough+=("$1" "${2:-}"); shift 2 ;;
          --machine-id=*) machine_id="${1#*=}"; passthrough+=("$1"); shift ;;
          --output|--config) output="${2:-}"; passthrough+=("$1" "${2:-}"); shift 2 ;;
          --output=*|--config=*) output="${1#*=}"; passthrough+=("$1"); shift ;;
          *) passthrough+=("$1"); shift ;;
        esac
      done
      local instance_id=""
      if [[ -z "$output" ]]; then
        case "${mode,,}" in
          node)
            instance_id="$(manager_instance_id "$panel_url" "$node_id" node xboard)" ;;
          machine)
            instance_id="$(manager_instance_id "$panel_url" "$machine_id" machine xboard)" ;;
          standalone)
            instance_id="standalone" ;;
          *)
            echo "config init requires --mode node|machine|standalone" >&2
            return 1 ;;
        esac
        mkdir -p "${CONFIG_DIR%/}/machines"
        output="${CONFIG_DIR%/}/machines/${instance_id}.toml"
        passthrough+=(--output "$output")
      fi
      local status=0
      if [[ -n "$token" ]]; then
        RSNODE_INIT_TOKEN="$token" "$binary" config init "${passthrough[@]}" \
          --token-env RSNODE_INIT_TOKEN || status=$?
      else
        "$binary" config init "${passthrough[@]}" || status=$?
      fi
      unset token
      if [[ "$status" -eq 0 && -n "$output" && -f "$output" ]]; then
        # The manager runs as root but the service runs as
        # $SERVICE_USER; a root-owned 0600 config makes the
        # service crash-loop with Permission denied.
        fix_config_ownership "$output"
      fi
      if [[ "$status" -eq 0 && -n "$instance_id" ]]; then
        printf 'INSTANCE_ID=%s\n' "$instance_id"
      fi
      return "$status"
      ;;
    check)
      shift
      if [[ ! -x "$binary" ]]; then
        echo "RsNode binary not found: $binary (not installed?)" >&2
        return 1
      fi
      if [[ -n "${1:-}" ]]; then
        "$binary" config check "$1"
      else
        "$binary" config check
      fi
      ;;
    health-port)
      shift
      if [[ ! -x "$binary" ]]; then
        echo "RsNode binary not found: $binary (not installed?)" >&2
        return 1
      fi
      local config_path=""
      while [[ $# -gt 0 ]]; do
        case "$1" in
          --config) config_path="${2:-}"; shift 2 ;;
          --config=*) config_path="${1#*=}"; shift ;;
          *) config_path="$1"; shift ;;
        esac
      done
      if [[ -z "$config_path" ]]; then
        local -a configs=()
        shopt -s nullglob
        configs=("${CONFIG_DIR%/}/machines/"*.toml)
        shopt -u nullglob
        if [[ ${#configs[@]} -eq 0 ]]; then
          echo "no bound instances found; pass --config <path>" >&2
          return 1
        fi
        config_path="${configs[0]}"
      fi
      "$binary" config health-port "$config_path"
      ;;
    *)
      echo "usage: $PROG_NAME config <init|check|health-port> [flags]" >&2
      return 1
      ;;
  esac
}

main() {
  discover_support_dir
  load_install_env

  if [[ $# -eq 0 ]]; then
    interactive_menu
    return
  fi

  case "$1" in
    help|-h|--help)
      action_usage
      ;;
    menu)
      interactive_menu
      ;;
    update|upgrade)
      shift
      run_update "$@"
      ;;
    uninstall)
      shift
      run_uninstall "$@"
      ;;
    start)
      shift
      perform_service_action start "$@"
      ;;
    stop)
      shift
      perform_service_action stop "$@"
      ;;
    restart)
      shift
      perform_service_action restart "$@"
      ;;
    enable)
      shift
      set_autostart enable "$@"
      ;;
    disable)
      shift
      set_autostart disable "$@"
      ;;
    service)
      shift
      cmd_service "$@"
      ;;
    instance)
      shift
      cmd_instance "$@"
      ;;
    health)
      shift
      cmd_health "$@"
      ;;
    status)
      show_status
      ;;
    list)
      shift
      cmd_list "$@"
      ;;
    version|--version|-V)
      show_version
      ;;
    kernel)
      show_kernel_version
      ;;
    log|logs)
      shift
      show_logs "$@"
      ;;
    bind)
      shift
      cmd_bind "$@"
      ;;
    bind-node)
      shift
      cmd_bind add-node "$@"
      ;;
    bind-machine)
      shift
      cmd_bind add-machine "$@"
      ;;
    unbind-node)
      shift
      cmd_bind remove-node "$@"
      ;;
    unbind-machine)
      shift
      cmd_bind remove-machine "$@"
      ;;
    config)
      shift
      cmd_config "$@"
      ;;
    block-ads)
      shift
      cmd_block_ads "$@"
      ;;
    block-rules)
      shift
      cmd_block_rules "$@"
      ;;
    update-ads)
      shift
      update_ads_data "${1:-}"
      ;;
    *)
      echo "Unknown $PROG_NAME command: $1" >&2
      action_usage >&2
      exit 1
      ;;
  esac
}

main "$@"
EOF
  # Fill in the pre-rename name placeholder (kept out of the
  # heredoc so the old spelling lives in exactly one place).
  sed -i "s/__OLD_NAME__/${OLD_NAME}/g" "$tmp_target"
  chmod 0755 "$tmp_target"
  mv -f "$tmp_target" "$target"
}

install_support_file() {
  local src dst mode tmp_dst
  src="$1"
  dst="$2"
  mode="$3"

  if [[ -e "$dst" && "$src" -ef "$dst" ]]; then
    return 0
  fi

  # Temp file + rename, never truncate in place: the support
  # script being replaced may be the one currently running
  # (manager update/uninstall delegation).
  tmp_dst="$(mktemp "$(dirname -- "$dst")/.rsnode-support.XXXXXX")"
  install -m "$mode" "$src" "$tmp_dst"
  mv -f "$tmp_dst" "$dst"
}

# Manager layout: $PREFIX/bin/rsnode is the real manager script
# (the one-command menu entry, mirroring the xbnode habit). There
# is no pre-rename alias: a managed bin/<old> symlink or manager
# script left by an older install is removed during migration.
#
# A foreign file/symlink/directory at either path (a user's own
# command) is never clobbered or deleted: install warns and
# degrades to a manager copy inside the support directory,
# uninstall leaves the foreign file in place.
MANAGER_SCRIPT_PATH=""

manager_script_is_managed() {
  # Our generated manager script carries this marker in its header.
  [[ -f "$1" && ! -L "$1" ]] || return 1
  head -n 5 "$1" 2>/dev/null | grep -Fq 'RsNode manager script'
}

# Pre-marker manager script (real file, no header marker yet).
legacy_manager_script_is_managed() {
  [[ -f "$1" && ! -L "$1" ]] || return 1
  grep -Fq 'PROG_NAME="rsnode"' "$1" 2>/dev/null
}

# True when bin/rsnode is ours: the real manager script, or the
# pre-rename symlink to the old manager.
rsnode_link_is_managed() {
  local link target
  link="${PREFIX%/}/bin/rsnode"
  if manager_script_is_managed "$link"; then
    return 0
  fi
  [[ -L "$link" ]] || return 1
  target="$(readlink "$link")" || return 1
  [[ "$target" == "$OLD_NAME" \
    || "$target" == "${PREFIX%/}/bin/${OLD_NAME}" \
    || "$target" == "$PREFIX/bin/${OLD_NAME}" ]]
}

# True when bin/<old> is our pre-rename alias symlink or manager.
legacy_alias_is_managed() {
  local link target
  link="${PREFIX%/}/bin/${OLD_NAME}"
  if manager_script_is_managed "$link" || legacy_manager_script_is_managed "$link"; then
    return 0
  fi
  [[ -L "$link" ]] || return 1
  target="$(readlink "$link")" || return 1
  [[ "$target" == "rsnode" \
    || "$target" == "${PREFIX%/}/bin/rsnode" \
    || "$target" == "$PREFIX/bin/rsnode" ]]
}

# Remove the pre-rename manager alias. A foreign file at that
# path is left untouched with a warning.
remove_legacy_manager_alias() {
  local link="${PREFIX%/}/bin/${OLD_NAME}"
  if legacy_alias_is_managed; then
    rm -f "$link"
  elif [[ -e "$link" || -L "$link" ]]; then
    echo "Warning: leaving $link in place; it is not managed by RsNode." >&2
  fi
}

install_management_support() {
  local staging_dir support_dir rsnode_path
  staging_dir="$1"
  support_dir="$(support_root_dir)"
  rsnode_path="${PREFIX%/}/bin/rsnode"

  install -d "$PREFIX/bin" "$support_dir" "$support_dir/lib"
  if [[ -L "$rsnode_path" ]] && rsnode_link_is_managed; then
    # Pre-rename layout: bin/rsnode symlinks to the old manager.
    # Remove the link first so writing the real script cannot
    # follow it and overwrite through the symlink.
    rm -f "$rsnode_path"
  fi
  if [[ -e "$rsnode_path" || -L "$rsnode_path" ]] && ! manager_script_is_managed "$rsnode_path"; then
    # Foreign rsnode: never clobber it. Degrade to a manager copy
    # inside the support directory so the install still works.
    MANAGER_SCRIPT_PATH="$support_dir/manager"
    echo "Warning: $rsnode_path already exists and is not managed by RsNode; leaving it untouched. The RsNode manager was installed as $MANAGER_SCRIPT_PATH instead." >&2
    write_management_script "$MANAGER_SCRIPT_PATH"
  else
    MANAGER_SCRIPT_PATH="$rsnode_path"
    write_management_script "$rsnode_path"
  fi
  remove_legacy_manager_alias
  install_support_file "$staging_dir/install.sh" "$support_dir/install.sh" 0755
  install_support_file "$staging_dir/install-openrc.sh" "$support_dir/install-openrc.sh" 0755
  install_support_file "$staging_dir/upgrade.sh" "$support_dir/upgrade.sh" 0755
  install_support_file "$staging_dir/lib/install-common.sh" "$support_dir/lib/install-common.sh" 0644
  if [[ -f "$staging_dir/packaging/systemd/rsnode.service" ]]; then
    install -d "$support_dir/packaging/systemd"
    install_support_file "$staging_dir/packaging/systemd/rsnode.service" "$support_dir/packaging/systemd/rsnode.service" 0644
    rm -f "$support_dir/packaging/systemd/${OLD_NAME}.service"
  fi
  write_manager_install_env "$support_dir/install.env"
}

remove_management_support() {
  local rsnode_path
  rsnode_path="${PREFIX%/}/bin/rsnode"
  if rsnode_link_is_managed; then
    rm -f "$rsnode_path"
  elif [[ -e "$rsnode_path" || -L "$rsnode_path" ]]; then
    echo "Warning: leaving $rsnode_path in place; it is not managed by RsNode." >&2
  fi
  remove_legacy_manager_alias
  rm -rf "$(support_root_dir)" "$(old_support_root_dir)"
}

render_openrc_service_file() {
  local target instance_id config_path service_user service_group pid_path log_path
  target="$1"
  instance_id="$2"
  config_path="$3"
  service_user="$4"
  service_group="$5"
  pid_path="$(openrc_node_service_pid_path "$instance_id")"
  log_path="$(openrc_node_service_log_path "$instance_id")"

  cat > "$target" <<EOF
#!/sbin/openrc-run

name="${SERVICE_NAME}-${instance_id}"
description="RsNode service for instance ${instance_id}"
command="$(runtime_binary_path)"
command_args="${config_path}"
command_user="${service_user}:${service_group}"
directory="${STATE_DIR}"
pidfile="${pid_path}"
supervisor="supervise-daemon"
respawn_delay="2"
respawn_max="0"
output_log="${log_path}"
error_log="${log_path}"

depend() {
  need net
  after firewall
}

start_pre() {
  checkpath --directory --owner ${service_user}:${service_group} --mode 0700 "${STATE_DIR}" "${RUN_DIR}" "${LOG_DIR}"
  checkpath --file --owner ${service_user}:${service_group} --mode 0600 "${log_path}"
}
EOF
  chmod 0755 "$target"
}

validate_bundle_panels() {
  local staging_dir spec spec_panel_type config_path needs_pxboard=0 staging_binary
  staging_dir="$1"
  staging_binary="$(staging_binary_path "$staging_dir")"
  for spec in "${XBOARD_SPECS[@]:-}"; do
    IFS='|' read -r _ _ _ spec_panel_type <<<"$spec"
    [[ "${spec_panel_type:-xboard}" != "pxboard" ]] || needs_pxboard=1
  done
  for config_path in "${CONFIG_DIR%/}/machines/"*.toml; do
    [[ -f "$config_path" ]] || continue
    if grep -Eq '^[[:space:]]*type[[:space:]]*=[[:space:]]*"pxboard"' "$config_path"; then needs_pxboard=1; fi
  done
  if [[ "$needs_pxboard" -eq 1 ]] && ! "$staging_binary" --supported-panels 2>/dev/null | grep -qw pxboard; then
    echo "This release does not support PxBoard. Use a release or local bundle built from the PxBoard-enabled RsNode source." >&2
    exit 1
  fi
}

# instance_config_field <file> <key>: read a simple `key = "value"` /
# `key = 123` line from an instance config. Never used to display the
# machine key; the reuse check below compares it in place only.
instance_config_field() {
  sed -n "s/^[[:space:]]*$2[[:space:]]*=[[:space:]]*\"\{0,1\}\([^\"]*\)\"\{0,1\}[[:space:]]*$/\1/p" "$1" 2>/dev/null | head -n 1
}

# True when an existing config already carries exactly this binding,
# so a reinstall (notably after a preserve-config uninstall) can
# reuse it untouched — routing toggles, health port and all — instead
# of re-rendering from the template.
existing_config_matches_binding() {
  local config_path panel_api panel_key binding_id panel_type mode
  config_path="$1"
  panel_api="$2"
  panel_key="$3"
  binding_id="$4"
  panel_type="$5"
  mode="${6:-machine}"
  [[ -f "$config_path" ]] || return 1
  [[ "$(instance_config_field "$config_path" api)" == "$panel_api" ]] || return 1
  if [[ "$mode" == "node" ]]; then
    [[ "$(instance_config_field "$config_path" node_id)" == "$binding_id" ]] || return 1
    [[ -z "$(instance_config_field "$config_path" machine_id)" ]] || return 1
  else
    [[ "$(instance_config_field "$config_path" machine_id)" == "$binding_id" ]] || return 1
  fi
  [[ "$(instance_config_field "$config_path" type)" == "$panel_type" ]] || return 1
  grep -Fqx "key = \"$panel_key\"" "$config_path"
}

# Effective health port for a config file: the configured value, or
# the binary default when the field is absent (pre-health installs).
health_port_for_config() {
  local port
  port="$(instance_config_field "$1" health_port)"
  if [[ "$port" =~ ^[0-9]+$ ]]; then
    printf '%s\n' "$((10#$port))"
  else
    printf '65530\n'
  fi
}

# Pick the health port for a newly rendered instance config.
# Explicit --health-port: base + index within this install (0 stays
# 0 = disabled). Otherwise the smallest port >= 65530 not already
# used by another instance config, so multi-instance hosts do not
# collide on the default.
allocate_health_port() {
  local instance_id index candidate config_path used_port
  instance_id="$1"
  index="$2"
  if [[ "${HEALTH_PORT_SET:-0}" -eq 1 ]]; then
    if [[ "${HEALTH_PORT:-0}" -eq 0 ]]; then
      printf '0\n'
    else
      printf '%s\n' "$((HEALTH_PORT + index))"
    fi
    return
  fi
  local -a used_ports=()
  shopt -s nullglob
  for config_path in "${CONFIG_DIR%/}/machines/"*.toml; do
    [[ "$(basename "$config_path" .toml)" == "$instance_id" ]] && continue
    used_ports+=("$(health_port_for_config "$config_path")")
  done
  shopt -u nullglob
  candidate=65530
  while [[ "$candidate" -le 65535 ]]; do
    local taken=0
    for used_port in "${used_ports[@]:-}"; do
      if [[ "$used_port" == "$candidate" ]]; then
        taken=1
        break
      fi
    done
    if [[ "$taken" -eq 0 ]]; then
      printf '%s\n' "$candidate"
      return
    fi
    candidate=$((candidate + 1))
  done
  echo "No free health-check port at or above 65530; pass --health-port <port> or --health-port 0 to disable." >&2
  exit 1
}

# Set/replace the health_port line of an existing config in place.
set_config_health_port() {
  local config_path port tmp
  config_path="$1"
  port="$2"
  tmp="$(mktemp "$(dirname "$config_path")/.health-port.XXXXXX")" || return 1
  chmod 600 "$tmp"
  if grep -q '^[[:space:]]*health_port[[:space:]]*=' "$config_path"; then
    sed "s/^[[:space:]]*health_port[[:space:]]*=.*/health_port = $port/" "$config_path" > "$tmp"
  else
    { printf 'health_port = %s\n' "$port"; cat "$config_path"; } > "$tmp"
  fi
  chmod 600 "$tmp"
  mv "$tmp" "$config_path"
  chmod 600 "$config_path"
  # Same root-temp replacement as set_routing_value: restore
  # service ownership (this runs after fix_config_ownership in
  # write_xboard_configs, so it would undo it).
  fix_config_ownership "$config_path"
}

# Copy the operator-owned [routing] section from a previous config
# onto a freshly rendered one (key rotation must not silently reset
# block-rule toggles).
preserve_routing_section() {
  local old_config new_config section
  old_config="$1"
  new_config="$2"
  [[ -f "$old_config" ]] || return 0
  section="$(awk '
    /^\[routing\][[:space:]]*$/ { in_routing = 1 }
    in_routing && /^\[/ && !/^\[routing\]/ { in_routing = 0 }
    in_routing { print }
  ' "$old_config")"
  if [[ -n "$section" ]]; then
    printf '\n%s\n' "$section" >> "$new_config"
    chmod 600 "$new_config"
  fi
}

# Validate every binding against its panel before anything is
# installed or started (xbnode install parity): a wrong address, key
# or machine id fails here with a clear message instead of leaving a
# crash-looping service. Uses the bundle binary's panel-check, which
# never prints the machine key. --skip-panel-check opts out for
# offline installs.
# allow_insecure_panel is only persisted for plaintext panels; an
# https binding must not silently carry the opt-out.
spec_allow_insecure() {
  if [[ "${ALLOW_INSECURE_PANEL:-0}" -eq 1 && "$1" == http://* ]]; then
    printf '1\n'
  else
    printf '0\n'
  fi
}

validate_panel_bindings() {
  local staging_dir spec panel_api panel_key machine_id spec_panel_type spec_mode spec_node_type instance_id config_path
  local tmp_dir tmp_config staging_binary
  staging_dir="$1"
  staging_binary="$(staging_binary_path "$staging_dir")"
  if [[ "${SKIP_PANEL_CHECK:-0}" -eq 1 ]]; then
    echo "Warning: panel binding check skipped (--skip-panel-check); a wrong panel address, key or machine id will surface as a failing service." >&2
    return 0
  fi
  if [[ ! -x "$staging_binary" ]]; then
    echo "Bundle binary not found at $staging_binary; cannot validate panel binding." >&2
    exit 1
  fi
  if [[ "${HEALTH_PORT_SET:-0}" -eq 1 && "${HEALTH_PORT:-0}" -gt 0 ]]; then
    local spec_index=0 other_config other_id wanted_port
    for spec in "${XBOARD_SPECS[@]:-}"; do
      [[ -n "$spec" ]] || continue
      IFS='|' read -r panel_api panel_key machine_id spec_panel_type spec_mode spec_node_type <<<"$spec"
      spec_panel_type="${spec_panel_type:-xboard}"
      spec_mode="${spec_mode:-machine}"
      instance_id="$(binding_instance_id "$panel_api" "$machine_id" "$spec_panel_type" "$spec_mode")"
      wanted_port=$((HEALTH_PORT + spec_index))
      shopt -s nullglob
      for other_config in "${CONFIG_DIR%/}/machines/"*.toml; do
        other_id="$(basename "$other_config" .toml)"
        [[ "$other_id" == "$instance_id" ]] && continue
        if [[ "$(health_port_for_config "$other_config")" -eq "$wanted_port" ]]; then
          shopt -u nullglob
          echo "Install aborted: health port $wanted_port is already used by instance $other_id; choose another --health-port (or 0 to disable)." >&2
          exit 1
        fi
      done
      shopt -u nullglob
      spec_index=$((spec_index + 1))
    done
  fi
  tmp_dir="$(mktemp -d)"
  chmod 700 "$tmp_dir"
  for spec in "${XBOARD_SPECS[@]:-}"; do
    [[ -n "$spec" ]] || continue
    IFS='|' read -r panel_api panel_key machine_id spec_panel_type spec_mode spec_node_type <<<"$spec"
    spec_panel_type="${spec_panel_type:-xboard}"
    spec_mode="${spec_mode:-machine}"
    instance_id="$(binding_instance_id "$panel_api" "$machine_id" "$spec_panel_type" "$spec_mode")"
    config_path="$(node_config_path "$instance_id")"
    if existing_config_matches_binding "$config_path" "$panel_api" "$panel_key" "$machine_id" "$spec_panel_type" "$spec_mode"; then
      tmp_config="$config_path"
    else
      tmp_config="$tmp_dir/${instance_id}.toml"
      render_config_file \
        "$staging_dir/config.example.toml" \
        "$tmp_config" \
        "$panel_api" \
        "$panel_key" \
        "$machine_id" \
        "$spec_panel_type" \
        65530 \
        "$(spec_allow_insecure "$panel_api")" \
        "$spec_mode" \
        "${spec_node_type:-}"
    fi
    if ! "$staging_binary" panel-check "$tmp_config"; then
      rm -rf "$tmp_dir"
      echo "Install aborted before changing anything: panel binding validation failed for $panel_api (${spec_mode}_id $machine_id)." >&2
      echo "Fix the panel address, key or ${spec_mode} id and re-run; use --skip-panel-check only for offline installs." >&2
      exit 1
    fi
  done
  rm -rf "$tmp_dir"
}

# Probe one health port. Prefers the installed binary (exact body
# check); falls back to curl/wget.
probe_health_port() {
  local port binary
  port="$1"
  binary="$(installed_runtime_binary_path)"
  if [[ -x "$binary" ]]; then
    "$binary" health --port "$port" >/dev/null 2>&1
    return
  fi
  if command -v curl >/dev/null 2>&1; then
    curl -fsS --max-time 3 "http://127.0.0.1:${port}/healthz" 2>/dev/null | grep -Fq '"status":"ok"'
    return
  fi
  if command -v wget >/dev/null 2>&1; then
    wget -q -T 3 -O - "http://127.0.0.1:${port}/healthz" 2>/dev/null | grep -Fq '"status":"ok"'
    return
  fi
  return 1
}

# Wait for a health endpoint like xbnode's installer: 30 attempts,
# 1s apart (RSNODE_HEALTH_ATTEMPTS / RSNODE_HEALTH_INTERVAL
# override for tests and slow hosts; pre-rename spellings are read
# as fallback). Port 0 (disabled) succeeds immediately.
wait_for_health_port() {
  local port label attempts interval attempt
  port="$1"
  label="${2:-instance}"
  if [[ "$port" -eq 0 ]]; then
    return 0
  fi
  attempts="${RSNODE_HEALTH_ATTEMPTS:-$(legacy_env_value HEALTH_ATTEMPTS)}"
  attempts="${attempts:-30}"
  interval="${RSNODE_HEALTH_INTERVAL:-$(legacy_env_value HEALTH_INTERVAL)}"
  interval="${interval:-1}"
  if [[ ! "$attempts" =~ ^[0-9]+$ ]] || [[ "$attempts" -lt 1 ]]; then
    attempts=30
  fi
  if [[ ! "$interval" =~ ^[0-9]+([.][0-9]+)?$ ]]; then
    interval=1
  fi
  attempt=1
  while [[ "$attempt" -le "$attempts" ]]; do
    if probe_health_port "$port"; then
      return 0
    fi
    sleep "$interval"
    attempt=$((attempt + 1))
  done
  echo "Health check failed for $label: http://127.0.0.1:${port}/healthz did not answer ok after $attempts attempts." >&2
  return 1
}

# Wait for every config written by this install to become healthy.
wait_for_generated_health() {
  local config_path instance_id port
  for config_path in "${GENERATED_CONFIGS[@]:-}"; do
    [[ -n "$config_path" ]] || continue
    instance_id="$(basename "$config_path" .toml)"
    port="$(health_port_for_config "$config_path")"
    if ! wait_for_health_port "$port" "instance $instance_id"; then
      return 1
    fi
    if [[ "$port" -gt 0 ]]; then
      echo "Health check ok: instance $instance_id (http://127.0.0.1:${port}/healthz)"
    fi
  done
  return 0
}

# Render a systemd unit with the full hardening set. Uses the bundle
# template when present; the embedded fallback is byte-equivalent in
# directives so an upgrade refresh can never silently strip the
# sandbox (the pre-parity upgrade.sh bug).
render_systemd_service_file() {
  local target config_path template shell_path service_user
  target="$1"
  config_path="$2"
  template="${3:-}"
  service_user="$(mapped_service_account "${SERVICE_USER:-}")"
  shell_path="/usr/sbin/nologin"
  if [[ ! -x "$shell_path" ]]; then
    shell_path="/sbin/nologin"
  fi
  if [[ -n "$template" && -f "$template" ]]; then
    sed \
      -e "s#__BINARY__#$(runtime_binary_path)#g" \
      -e "s#__CONFIG__#$config_path#g" \
      -e "s#__STATE_DIR__#$STATE_DIR#g" \
      -e "s#__CONFIG_DIR__#$CONFIG_DIR#g" \
      -e "s#__USER__#$service_user#g" \
      -e "s#__SHELL__#$shell_path#g" \
      "$template" > "$target"
    return
  fi
  cat > "$target" <<EOF
[Unit]
Description=RsNode service
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${service_user}
Group=${service_user}
WorkingDirectory=${STATE_DIR}
ExecStart=$(runtime_binary_path) ${config_path}
Restart=on-failure
RestartSec=5
TimeoutStopSec=300
LimitNOFILE=1048576
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
UMask=0077
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=${STATE_DIR} ${CONFIG_DIR}
ProtectHome=true

[Install]
WantedBy=multi-user.target
EOF
}

write_xboard_configs() {
  local staging_dir template_path spec panel_api panel_key machine_id instance_id config_path spec_panel_type spec_mode spec_node_type
  local index=0 health_port old_config_backup
  staging_dir="$1"
  template_path="$staging_dir/config.example.toml"

  for spec in "${XBOARD_SPECS[@]:-}"; do
    [[ -n "$spec" ]] || continue
    IFS='|' read -r panel_api panel_key machine_id spec_panel_type spec_mode spec_node_type <<<"$spec"
    spec_panel_type="${spec_panel_type:-xboard}"
    spec_mode="${spec_mode:-machine}"
    instance_id="$(binding_instance_id "$panel_api" "$machine_id" "$spec_panel_type" "$spec_mode")"
    if [[ "$spec_panel_type" == "xboard" && "$spec_mode" == "machine" ]]; then rm -f "$(legacy_node_config_path "$machine_id")"; fi
    config_path="$(node_config_path "$instance_id")"
    if existing_config_matches_binding "$config_path" "$panel_api" "$panel_key" "$machine_id" "$spec_panel_type" "$spec_mode"; then
      # Reinstall over a preserved config: reuse it byte-for-byte
      # (routing toggles, health port, allow_insecure_panel). Only an
      # explicitly requested health port is applied on top.
      chmod 600 "$config_path"
      fix_config_ownership "$config_path"
      if [[ "${HEALTH_PORT_SET:-0}" -eq 1 ]]; then
        health_port="$(allocate_health_port "$instance_id" "$index")"
        if [[ "$(health_port_for_config "$config_path")" != "$health_port" ]]; then
          set_config_health_port "$config_path" "$health_port"
        fi
      fi
      echo "Reusing existing config for instance $instance_id: $config_path"
    else
      if [[ "${HEALTH_PORT_SET:-0}" -eq 1 ]]; then
        health_port="$(allocate_health_port "$instance_id" "$index")"
      elif [[ -f "$config_path" ]] && grep -q '^[[:space:]]*health_port[[:space:]]*=' "$config_path"; then
        health_port="$(health_port_for_config "$config_path")"
      else
        health_port="$(allocate_health_port "$instance_id" "$index")"
      fi
      old_config_backup=""
      if [[ -f "$config_path" ]]; then
        old_config_backup="$(mktemp "$(dirname "$config_path")/.previous-config.XXXXXX")"
        chmod 600 "$old_config_backup"
        cp "$config_path" "$old_config_backup"
      fi
      render_config_file \
        "$template_path" \
        "$config_path" \
        "$panel_api" \
        "$panel_key" \
        "$machine_id" \
        "$spec_panel_type" \
        "$health_port" \
        "$(spec_allow_insecure "$panel_api")" \
        "$spec_mode" \
        "${spec_node_type:-}"
      if [[ -n "$old_config_backup" ]]; then
        preserve_routing_section "$old_config_backup" "$config_path"
        rm -f "$old_config_backup"
      fi
    fi
    GENERATED_CONFIGS+=("$config_path")
    index=$((index + 1))
  done
}
