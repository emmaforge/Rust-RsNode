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
# audit21 L01: normalize OPENRC_DIR once (strip ALL trailing
# slashes; "/" or empty would make runlevels a relative glob).
normalize_openrc_dir() {
  local d="${OPENRC_DIR:-}"
  while [[ "$d" == */ && "$d" != "/" ]]; do d="${d%/}"; done
  if [[ -z "$d" || "$d" == "/" || "$d" != /* ]]; then
    echo "OPENRC_DIR must be an absolute directory path other than /: ${OPENRC_DIR:-}" >&2
    return 1
  fi
  OPENRC_DIR="$d"
}
normalize_openrc_dir || exit 1
# audit23 L10: an exported deadline from the caller/environment
# is not a budget this process created; discard it at load.
unset HEALTH_WAIT_DEADLINE
HEALTH_WAIT_DEADLINE_OWNED=0
health_wait_deadline_begin() {
  export -n HEALTH_WAIT_DEADLINE 2>/dev/null || true
  # audit24 M7: re-entrant -- a budget already begun by this
  # process is shared, never extended by a later begin.
  if [[ "${HEALTH_WAIT_DEADLINE_OWNED:-0}" == "1" && "${HEALTH_WAIT_DEADLINE:-}" =~ ^[0-9]{1,10}$ ]]; then
    return 0
  fi
  HEALTH_WAIT_DEADLINE=$((SECONDS + 3600))
  HEALTH_WAIT_DEADLINE_OWNED=1
}
health_wait_deadline_end() {
  unset HEALTH_WAIT_DEADLINE
  HEALTH_WAIT_DEADLINE_OWNED=0
}
validate_absolute_dir_vars() {
  local _name _value
  for _name in PREFIX CONFIG_DIR STATE_DIR LOG_DIR RUN_DIR OPENRC_DIR; do
    _value="${!_name:-}"
    if [[ "$_value" != /* || "$_value" == "/" ]]; then
      echo "$_name must be an absolute directory path other than /: $_value" >&2
      return 1
    fi
  done
  normalize_openrc_dir
}
# audit23 L10: remove a file/symlink, never a real directory;
# a directory where a unit/config/log/pid file was expected is
# skipped with a warning instead of aborting uninstall (rm -f
# on a directory fails under set -e).
rm_file_not_dir() {
  local _path
  for _path in "$@"; do
    if [[ -d "$_path" && ! -L "$_path" ]]; then
      echo "Warning: keeping directory where a file was expected: $_path" >&2
      continue
    fi
    rm -f -- "$_path"
  done
}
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

# True when this run will defer migration cleanup (audit14
# M-H): --no-service/--no-restart, non-root, or no service
# manager. Deferred runs must not delete the legacy manager
# alias or transfer autostart (enable new / disable old)
# before finalize decides; the old layout stays fully live
# for the still-running processes.
migration_deferred_intent() {
  [[ "${MIGRATION_NEEDED:-0}" -eq 1 ]] || return 1
  [[ "${NO_SERVICE:-0}" -eq 1 || "${NO_RESTART:-0}" -eq 1 ]] && return 0
  [[ "$(id -u)" -ne 0 ]] && return 0
  [[ "${SERVICE_MANAGER:-}" == "none" ]] && return 0
  # RSNODE_SYSTEMD_RUNTIME_DIR overrides the systemd runtime
# directory probe below (audit19 L16: test hook -- setting it
# to any existing directory forces the systemd path; operator
# env only, never set it in production).
# audit15 M-E + audit16 M7: probe the manager THIS path will
  # actually use, and whether it is usable -- not "any manager
  # binary exists". install.sh delegates to OpenRC only when
  # systemctl is absent and the OpenRC trio is complete, so a
  # lone rc-service (no rc-update/start-stop-daemon) or a
  # systemctl binary with systemd not running (container)
  # must still defer, or the legacy alias is deleted before
  # finalize preserves the old layout.
  local manager="${INSTALLER_MANAGER:-${SERVICE_MANAGER:-}}"
  case "$manager" in
    systemd)
      command -v systemctl >/dev/null 2>&1 || return 0
      [[ -d "${RSNODE_SYSTEMD_RUNTIME_DIR:-/run/systemd/system}" ]] || return 0
      ;;
    openrc)
      command -v rc-service >/dev/null 2>&1 || return 0
      command -v rc-update >/dev/null 2>&1 || return 0
      command -v start-stop-daemon >/dev/null 2>&1 || return 0
      ;;
    *)
      # Manager script / unknown caller: either usable
      # manager counts, neither usable defers.
      if command -v systemctl >/dev/null 2>&1 \
          && [[ -d "${RSNODE_SYSTEMD_RUNTIME_DIR:-/run/systemd/system}" ]]; then
        return 1
      fi
      if command -v rc-service >/dev/null 2>&1 \
          && command -v rc-update >/dev/null 2>&1 \
          && command -v start-stop-daemon >/dev/null 2>&1; then
        return 1
      fi
      return 0
      ;;
  esac
  return 1
}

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
  if [[ -z "${PANEL_KEY:-}" && -n "${RSNODE_PANEL_KEY:-}" ]]; then
    PANEL_KEY="$RSNODE_PANEL_KEY"
  fi
  if [[ -z "${PANEL_KEY:-}" ]]; then
    PANEL_KEY="$(legacy_env_value PANEL_KEY)"
  fi
  # audit23 L10: environment-supplied directories get the same
  # absolute-path rule as flags; a relative root-installer path
  # would silently follow the caller's cwd.
  validate_absolute_dir_vars || exit 1
  # audit19/23 L10: single-value and boolean options must not
  # repeat (last-wins / silently idempotent), --flag=value is
  # accepted like --flag value, and -y/--yes are one flag.
  local -A seen_single=()
  local _arg _flag _value _has_value _help_seen=0
  local _machine_id_seen=0 _node_id_seen=0
  while [[ $# -gt 0 ]]; do
    _arg="$1"; _flag="$1"; _value=""; _has_value=0
    case "$_arg" in
      --*=*) _flag="${_arg%%=*}"; _value="${_arg#*=}"; _has_value=1 ;;
    esac
    case "$_flag" in
      --version|--prefix|--config-dir|--state-dir|--log-dir|--run-dir|--openrc-dir|--api|--panel-type|--key|--node-type|--health-port)
        if [[ -n "${seen_single[$_flag]:-}" ]]; then
          echo "$_flag was given more than once." >&2; exit 1
        fi
        seen_single["$_flag"]=1 ;;
      --skip-panel-check|--allow-insecure-panel|--uninstall|--all|--purge|--no-service|--no-restart)
        if [[ "$_has_value" -eq 1 ]]; then echo "$_flag takes no value." >&2; exit 1; fi
        if [[ -n "${seen_single[$_flag]:-}" ]]; then
          echo "$_flag was given more than once." >&2; exit 1
        fi
        seen_single["$_flag"]=1 ;;
      --yes|-y)
        if [[ "$_has_value" -eq 1 ]]; then echo "--yes takes no value." >&2; exit 1; fi
        if [[ -n "${seen_single[--yes]:-}" ]]; then
          echo "--yes was given more than once." >&2; exit 1
        fi
        seen_single[--yes]=1 ;;
    esac
    case "$_flag" in
      --version|--prefix|--config-dir|--state-dir|--log-dir|--run-dir|--openrc-dir|--api|--panel-type|--key|--machine-id|--node-id|--node-type|--instance-id|--health-port)
        if [[ "$_has_value" -eq 0 ]]; then
          if [[ $# -lt 2 ]]; then echo "$_flag requires a value." >&2; exit 1; fi
          _value="$2"; shift
        fi
        if [[ -z "$_value" ]]; then echo "$_flag requires a non-empty value." >&2; exit 1; fi
        # audit32 L32-5-2: separate-value --key --help is a
        # missing key; --key=--help is the explicit spelling
        # for that key, and --abc keys stay legitimate.
        if [[ "$_flag" == "--key" && "$_has_value" -eq 0 \
            && ( "$_value" == "-h" || "$_value" == "--help" ) ]]; then
          echo "--key requires a value." >&2; exit 1
        fi
        # audit33 L33-5-3: --node-type --help is a missing
        # value, not a protocol named --help.
        if [[ "$_flag" == "--node-type" \
            && ( "$_value" == "-h" || "$_value" == "--help" ) ]]; then
          echo "--node-type requires a value." >&2; exit 1
        fi
        ;;
      --machine|--node)
        if [[ "$_has_value" -eq 1 ]]; then echo "$_flag takes separate <url> <key> <id> values." >&2; exit 1; fi ;;
    esac
    case "$_flag" in
      --prefix|--config-dir|--state-dir|--log-dir|--run-dir|--openrc-dir)
        if [[ "$_value" != /* || "$_value" == "/" ]]; then
          echo "$_flag must be an absolute path other than /: $_value" >&2; exit 1
        fi ;;
    esac
    case "$_flag" in
      --version) validate_version_value "$_value"; VERSION="$_value" ;;
      --prefix) PREFIX="$_value" ;;
      --config-dir) CONFIG_DIR="$_value" ;;
      --state-dir) STATE_DIR="$_value" ;;
      --log-dir) LOG_DIR="$_value" ;;
      --run-dir) RUN_DIR="$_value" ;;
      --openrc-dir) OPENRC_DIR="$_value"; normalize_openrc_dir || exit 1 ;;
      --api) PANEL_API="$_value" ;;
      --panel-type) PANEL_TYPE="${_value,,}" ;;
      --key) PANEL_KEY="$_value" ;;
      # audit33 M33-5-2: the FIRST id is the --api/--key
      # binding component (prescan/prevalidate model);
      # further ids are uninstall glob selectors only and
      # must not overwrite the binding id (last-wins made
      # exact/glob attribution flip with argument order).
      --machine-id)
        if [[ "$_machine_id_seen" -eq 0 ]]; then
          PANEL_MACHINE_ID="$_value"; _machine_id_seen=1
        fi
        TARGET_MACHINE_IDS+=("$_value") ;;
      --node-id)
        if [[ "$_node_id_seen" -eq 0 ]]; then
          PANEL_NODE_ID="$_value"; _node_id_seen=1
        fi
        TARGET_NODE_IDS+=("$_value") ;;
      --node-type) PANEL_NODE_TYPE="$_value" ;;
      --instance-id) TARGET_INSTANCE_IDS+=("$_value") ;;
      --machine)
        if [[ $# -lt 4 || "$3" == "-h" || "$3" == "--help" ]]; then echo "--machine requires <url> <key> <id>." >&2; exit 1; fi
        XBOARD_SPECS+=("$2|$3|$4||machine|"); shift 3 ;;
      --node)
        if [[ $# -lt 4 || "$3" == "-h" || "$3" == "--help" ]]; then echo "--node requires <url> <key> <id>." >&2; exit 1; fi
        XBOARD_SPECS+=("$2|$3|$4|xboard|node|"); shift 3 ;;
      --health-port) HEALTH_PORT="$_value"; HEALTH_PORT_SET=1 ;;
      --skip-panel-check) SKIP_PANEL_CHECK=1 ;;
      --allow-insecure-panel) ALLOW_INSECURE_PANEL=1 ;;
      --uninstall) UNINSTALL=1 ;;
      --all) REMOVE_ALL=1 ;;
      --purge) PURGE=1 ;;
      --yes|-y) ASSUME_YES=1 ;;
      --no-service) NO_SERVICE=1 ;;
      --no-restart) NO_RESTART=1 ;;
      -h|--help)
        if [[ "$_has_value" -eq 1 ]]; then echo "Unknown argument: $_arg" >&2; usage >&2; exit 1; fi
        # audit32 L32-5-3: help does not mask an unknown or
        # invalid argument elsewhere; keep parsing and show
        # usage only once the whole line is valid.
        if [[ -n "${seen_single[--help]:-}" ]]; then
          echo "--help was given more than once." >&2; exit 1
        fi
        seen_single[--help]=1
        _help_seen=1 ;;
      *) echo "Unknown argument: $_arg" >&2; usage >&2; exit 1 ;;
    esac
    shift
  done
  validate_absolute_dir_vars || exit 1
  if [[ "$_help_seen" -eq 1 ]]; then
    # audit33 L33-1-3: help must not mask a combination
    # error elsewhere on the line (--help --all,
    # --help --panel-type bogus, --help --health-port
    # 99999). validate_args is the combination authority;
    # it exits on error and only a valid line shows usage.
    validate_args
    usage
    exit 0
  fi
}

# Binding values are carried as an api|key|id spec string and rendered
# into TOML with sed. Separators, quotes, backslashes, whitespace or
# control characters would corrupt the spec or inject extra TOML, so
# they are rejected up front — the same guard the interactive menu
# applies. The offending value is never echoed (it may be the key).
# Release version / tag: used in download URLs and filesystem
# paths, so path separators and traversal are refused outright.
validate_version_value() {
  local version="$1"
  if [[ ! "$version" =~ ^[A-Za-z0-9][A-Za-z0-9._+-]*$ ]] || [[ "$version" == *".."* ]]; then
    echo "Invalid version: $version" >&2
    exit 1
  fi
}

validate_binding_value() {
  local label value
  label="$1"
  value="$2"
  if [[ -z "$value" ]]; then
    echo "$label must not be empty." >&2
    exit 1
  fi
  if [[ "$value" =~ [[:space:][:cntrl:]\|\"\'\\] ]]; then
    echo "$label must not contain whitespace, |, quotes, backslashes or control characters." >&2
    exit 1
  fi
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
  # audit28 L01: non-decimal IPv4 spellings (octal/hex/integer/
  # short forms) read differently in WHATWG URL vs shell and
  # fork/collide instance ids; require plain dotted decimal.
  local _api_host="${api#*://}"; _api_host="${_api_host%%/*}"; _api_host="${_api_host##*@}"
  # audit29 L04: empty host, non-numeric/out-of-range port,
  # and reserved percent-escapes in the host (%2f etc.) are
  # rejected here instead of forking instance ids or failing
  # later inside the binary.
  local _api_port=""
  if [[ "$_api_host" == \[*\]* ]]; then
    if [[ "$_api_host" == *"]:"* ]]; then _api_port="${_api_host##*]:}"; fi
    _api_host="${_api_host%%]*}]"
  elif [[ "$_api_host" == *:* ]]; then
    _api_port="${_api_host##*:}"
    _api_host="${_api_host%:*}"
  fi
  if [[ -z "$_api_host" || "$_api_host" == "[]" ]]; then
    echo "Panel API address host must not be empty." >&2
    exit 1
  fi
  if [[ -n "$_api_port" ]]; then
    if [[ ! "$_api_port" =~ ^[0-9]+$ ]] || [[ "${#_api_port}" -gt 5 ]] \
        || [[ "$((10#$_api_port))" -lt 1 || "$((10#$_api_port))" -gt 65535 ]]; then
      echo "Panel API address port must be within 1..=65535." >&2
      exit 1
    fi
  fi
  if [[ "$_api_host" == *%* && "$_api_host" != \[* ]]; then
    local _pct_rest="$_api_host"
    while [[ "$_pct_rest" == *%* ]]; do
      _pct_rest="${_pct_rest#*%}"
      local _pct_hex="${_pct_rest:0:2}"
      if [[ ! "$_pct_hex" =~ ^[0-9a-fA-F]{2}$ ]]; then
        echo "Panel API address host has an invalid percent-escape." >&2
        exit 1
      fi
      local _pct_ch
      _pct_ch="$(printf "\x$_pct_hex")"
      case "$_pct_ch" in
        [A-Za-z0-9._~-]) ;;
        *)
          echo "Panel API address host percent-escapes must encode unreserved characters only." >&2
          exit 1
          ;;
      esac
      _pct_rest="${_pct_rest:2}"
    done
  fi
  if [[ "$_api_host" =~ ^[0-9.]+$ || "$_api_host" =~ ^0[xX][0-9a-fA-F.]+$ ]]; then
    if [[ ! "$_api_host" =~ ^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$ ]]; then
      echo "Panel API address host must be a plain dotted-decimal IPv4 address or a hostname." >&2
      exit 1
    fi
  fi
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
  local _ng_saved_1; _ng_saved_1="$(shopt -p nullglob || true)"; shopt -s nullglob
  for config_path in "${CONFIG_DIR%/}/machines/"*.toml; do
    preserved=1
    break
  done
  eval "$_ng_saved_1"
  echo "$DISPLAY_NAME 安装完成（仅安装二进制，未绑定面板）"
  if [[ "$preserved" -eq 1 ]]; then
    echo "已有实例配置已保留：${CONFIG_DIR%/}/machines/"
  fi
  echo "请运行不带参数的 rsnode 打开中文交互菜单：rsnode"
  echo "在菜单里选 1 绑定节点，或选 2 绑定机器，按提示填写面板地址、密钥和节点/机器 ID"
  echo "绑定完成后服务会自动启动"
}

validate_args() {
  # audit34: direct callers (tests, manager bind) may not
  # have run parse_args; unset selector arrays must read
  # as empty under set -u, not abort validation.
  if [[ -z "${TARGET_MACHINE_IDS+x}" ]]; then TARGET_MACHINE_IDS=(); fi
  if [[ -z "${TARGET_NODE_IDS+x}" ]]; then TARGET_NODE_IDS=(); fi
  if [[ -z "${TARGET_INSTANCE_IDS+x}" ]]; then TARGET_INSTANCE_IDS=(); fi
  if [[ -z "${XBOARD_SPECS+x}" ]]; then XBOARD_SPECS=(); fi
  PANEL_TYPE="${PANEL_TYPE:-xboard}"
  case "$PANEL_TYPE" in
    xboard) ;;
    # PxBoard compatibility was removed (2026-12-28). The
    # pxboard spelling survives only as an uninstall selector
    # for legacy instances; binding one is refused loudly.
    pxboard)
      if [[ "${UNINSTALL:-0}" -ne 1 ]]; then
        echo "--panel-type pxboard is no longer supported; RsNode supports rust-xboard (xboard) only." >&2
        exit 1
      fi
      ;;
    *) echo "--panel-type must be xboard." >&2; exit 1 ;;
  esac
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
    if [[ ! "${HEALTH_PORT:-}" =~ ^[0-9]{1,5}$ ]]; then
      echo "--health-port must be an integer between 0 and 65535 (0 disables the health endpoint)." >&2
      exit 1
    fi
    # A leading zero would render as invalid TOML (and bash
    # arithmetic reads it as octal); normalize before comparing.
    HEALTH_PORT=$((10#$HEALTH_PORT))
    if [[ "$HEALTH_PORT" -gt 65535 ]]; then
      echo "--health-port must be an integer between 0 and 65535 (0 disables the health endpoint)." >&2
      exit 1
    fi
  fi
  # audit21 L10: uninstall-only selectors must not be silently
  # ignored in install mode; a repeated --machine-id/--node-id
  # binding is ambiguous (uninstall may list several targets).
  if [[ "$UNINSTALL" -ne 1 ]]; then
    if [[ "${REMOVE_ALL:-0}" -eq 1 ]]; then
      echo "--all is only valid together with --uninstall." >&2; exit 1
    fi
    if [[ "${ASSUME_YES:-0}" -eq 1 ]]; then
      echo "--yes is only valid together with --uninstall." >&2; exit 1
    fi
    if [[ ${#TARGET_INSTANCE_IDS[@]} -gt 0 ]]; then
      echo "--instance-id is only valid together with --uninstall." >&2; exit 1
    fi
    if [[ ${#TARGET_MACHINE_IDS[@]} -gt 1 ]]; then
      echo "--machine-id was given more than once; use --machine for multiple bindings." >&2; exit 1
    fi
    if [[ ${#TARGET_NODE_IDS[@]} -gt 1 ]]; then
      echo "--node-id was given more than once; use --node for multiple bindings." >&2; exit 1
    fi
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
    case "$spec_panel_type" in
      xboard) ;;
      pxboard)
        echo "Panel type pxboard is no longer supported; RsNode supports rust-xboard (xboard) only." >&2
        exit 1
        ;;
      *) echo "Panel type must be xboard." >&2; exit 1 ;;
    esac
    case "$spec_mode" in machine|node) ;; *) echo "Binding mode must be machine or node." >&2; exit 1 ;; esac
    if [[ -n "${spec_node_type:-}" && ( "$spec_node_type" == "-h" \
        || "$spec_node_type" == "--help" \
        || ! "$spec_node_type" =~ ^[A-Za-z0-9_-]{1,32}$ ) ]]; then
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
    if [[ ! "$target_id" =~ ^[1-9][0-9]*$ ]] || [[ ${#target_id} -gt 18 ]]; then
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
    # audit31 M31-S1: --all with any instance selector used
    # to silently swallow the selector and remove the whole
    # installation. The usage form is [--all | selector];
    # combining them is refused loudly, like --purge.
    if [[ "${REMOVE_ALL:-0}" -eq 1 && ( ${#TARGET_MACHINE_IDS[@]} -gt 0 || ${#TARGET_NODE_IDS[@]} -gt 0 || ${#TARGET_INSTANCE_IDS[@]} -gt 0 || ${#XBOARD_SPECS[@]} -gt 0 ) ]]; then
      echo "--all removes the whole installation; do not combine it with instance selection (--machine-id/--node-id/--instance-id/--machine/--node/--api)." >&2
      exit 1
    fi
    if [[ "${PURGE:-0}" -eq 1 && ( ${#TARGET_MACHINE_IDS[@]} -gt 0 || ${#TARGET_NODE_IDS[@]} -gt 0 || ${#TARGET_INSTANCE_IDS[@]} -gt 0 || ${#XBOARD_SPECS[@]} -gt 0 ) ]]; then
      echo "--purge removes the whole installation; do not combine it with instance selection." >&2
      exit 1
    fi
    # audit31 M31-S1: --panel-type pxboard is a targeted
    # legacy selector only; with no selector (or --all) it
    # would silently widen to a whole-installation removal.
    if [[ "$PANEL_TYPE" == "pxboard" && ${#TARGET_MACHINE_IDS[@]} -eq 0 && ${#TARGET_NODE_IDS[@]} -eq 0 && ${#TARGET_INSTANCE_IDS[@]} -eq 0 ]]; then
      echo "--panel-type pxboard is only valid together with a targeted selector (--machine-id/--node-id/--instance-id)." >&2
      exit 1
    fi
    # audit31 L31-5-4: install-only flags must not be
    # silently ignored by uninstall.
    if [[ "${VERSION:-latest}" != "latest" ]]; then
      echo "--version is not valid together with --uninstall." >&2
      exit 1
    fi
    if [[ -n "${PANEL_NODE_TYPE:-}" ]]; then
      echo "--node-type is not valid together with --uninstall." >&2
      exit 1
    fi
    if [[ "${HEALTH_PORT_SET:-0}" -eq 1 ]]; then
      echo "--health-port is not valid together with --uninstall." >&2
      exit 1
    fi
    if [[ "${NO_SERVICE:-0}" -eq 1 ]]; then
      echo "--no-service is not valid together with --uninstall." >&2
      exit 1
    fi
    if [[ "${NO_RESTART:-0}" -eq 1 ]]; then
      echo "--no-restart is not valid together with --uninstall." >&2
      exit 1
    fi
    if [[ "${SKIP_PANEL_CHECK:-0}" -eq 1 ]]; then
      echo "--skip-panel-check is not valid together with --uninstall." >&2
      exit 1
    fi
    # audit32 L32-5-1: --allow-insecure-panel only means
    # something next to a panel address (--api binding or
    # triplet spec); otherwise it was silently swallowed.
    if [[ "${ALLOW_INSECURE_PANEL:-0}" -eq 1 && ${#XBOARD_SPECS[@]} -eq 0 ]]; then
      echo "--allow-insecure-panel is only valid together with a panel address (--api or --machine/--node)." >&2
      exit 1
    fi
    return
  fi

  # audit31 L31-5-2 + audit32 L32-5-1: --node-type only
  # applies to a single --api/--key/--node-id node binding.
  # Triplets cannot carry a node type, so next to any
  # triplet it would apply to only part of the install.
  local _api_spec_count=0
  if [[ -n "${PANEL_API:-}" && -n "${PANEL_KEY:-}" \
      && ( -n "${PANEL_MACHINE_ID:-}" || -n "${PANEL_NODE_ID:-}" ) ]]; then
    _api_spec_count=1
  fi
  if [[ -n "${PANEL_NODE_TYPE:-}" ]] \
      && { [[ -z "${PANEL_NODE_ID:-}" ]] \
        || [[ ${#XBOARD_SPECS[@]} -gt "$_api_spec_count" ]]; }; then
    echo "--node-type is only valid together with a single node binding (--api/--key/--node-id) and no --machine/--node triplets." >&2
    exit 1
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
    # audit32 L32-5-1: binding-scoped flags with no binding
    # were silently swallowed (the health port was not
    # persisted for the later menu bind either).
    if [[ "${HEALTH_PORT_SET:-0}" -eq 1 ]]; then
      echo "--health-port is only valid together with a panel binding (--api/--key with --machine-id/--node-id, or --machine/--node); it is not saved for a later menu bind." >&2
      exit 1
    fi
    if [[ "${SKIP_PANEL_CHECK:-0}" -eq 1 ]]; then
      echo "--skip-panel-check is only valid together with a panel binding (--api/--key with --machine-id/--node-id, or --machine/--node)." >&2
      exit 1
    fi
    if [[ "${ALLOW_INSECURE_PANEL:-0}" -eq 1 ]]; then
      echo "--allow-insecure-panel is only valid together with a panel binding (--api/--key with --machine-id/--node-id, or --machine/--node)." >&2
      exit 1
    fi
    INSTALL_ONLY=1
  else
    INSTALL_ONLY=0
  fi
}

sed_escape() {
  printf '%s' "$1" | sed -e 's/[\/&#]/\\&/g'
}

# audit24 L22: canonical panel URL for instance-id hashing:
# all trailing slashes stripped, scheme/host lowercased,
# default port dropped, duplicate path slashes collapsed --
# the same panel spelled differently must not fork a second
# instance. Legacy ids keep the old single-slash spelling
# (see machine_instance_id) so existing configs resolve.
normalized_panel_api() {
  local url="$1" scheme rest hostport path host port
  while [[ "$url" == */ ]]; do url="${url%/}"; done
  case "$url" in
    *://*) scheme="${url%%://*}"; rest="${url#*://}" ;;
    *) printf '%s\n' "$url"; return ;;
  esac
  scheme="${scheme,,}"
  rest="${rest%%[?#]*}"
  hostport="${rest%%/*}"
  if [[ "$rest" == */* ]]; then path="/${rest#*/}"; else path=""; fi
  # audit25 M11: userinfo is case-sensitive (keep), host is
  # not; bracketed IPv6 splits at ]:, ports numeric-normalize,
  # dot segments collapse.
  local userinfo=""
  if [[ "$hostport" == *@* ]]; then
    userinfo="${hostport%@*}@"
    [[ "$userinfo" == "@" ]] && userinfo=""
    hostport="${hostport##*@}"
  fi
  hostport="${hostport,,}"
  host="$hostport"
  port=""
  if [[ "$hostport" == \[* ]]; then
    host="${hostport%%]*}]"
    if [[ "$hostport" == *"]:"* ]]; then port="${hostport##*]:}"; fi
  elif [[ "$hostport" == *:* ]]; then
    host="${hostport%:*}"
    port="${hostport##*:}"
  fi
  # audit26 M2: multi trailing-dot host, query/fragment drop,
  # percent dot/unreserved decode, leading /../ collapse,
  # string-wise port zero-strip (no arithmetic overflow).
  while [[ "$host" == *. && "$host" != \[* ]]; do host="${host%.}"; done
  # audit27 L: IPv6 literal canonical form ([0:0::1] == [::1]).
  if [[ "$host" == \[*\] ]]; then
    local _inner="${host#[}"; _inner="${_inner%]}"
    if [[ "$_inner" != *%* && "$_inner" != *.* ]]; then
      local -a _left=() _right=() _groups=()
      local _lpart="$_inner" _rpart=""
      if [[ "$_inner" == *::* ]]; then
        _lpart="${_inner%%::*}"; _rpart="${_inner#*::}"
        [[ -n "$_lpart" ]] && IFS=: read -ra _left <<<"$_lpart"
        [[ -n "$_rpart" ]] && IFS=: read -ra _right <<<"$_rpart"
        local _missing=$((8 - ${#_left[@]} - ${#_right[@]}))
        if [[ $_missing -ge 1 ]]; then
          [[ ${#_left[@]} -gt 0 ]] && _groups=("${_left[@]}")
          local _i; for ((_i=0; _i<_missing; _i++)); do _groups+=("0"); done
          [[ ${#_right[@]} -gt 0 ]] && _groups+=("${_right[@]}")
        fi
      else
        IFS=: read -ra _groups <<<"$_inner"
      fi
      if [[ ${#_groups[@]} -eq 8 ]]; then
        local -a _norm=(); local _g _valid=1
        for _g in "${_groups[@]}"; do
          if [[ "$_g" =~ ^[0-9a-f]{1,4}$ ]]; then _norm+=("$(printf '%x' "$((16#$_g))")"); else _valid=0; fi
        done
        if [[ $_valid -eq 1 ]]; then
          local _best=-1 _bestlen=0 _cur=-1 _curlen=0 _idx
          for ((_idx=0; _idx<8; _idx++)); do
            if [[ "${_norm[_idx]}" == "0" ]]; then
              [[ $_cur -lt 0 ]] && _cur=$_idx
              _curlen=$((_curlen+1))
              if [[ $_curlen -gt $_bestlen ]]; then _best=$_cur; _bestlen=$_curlen; fi
            else _cur=-1; _curlen=0; fi
          done
          local _out=""
          if [[ $_bestlen -ge 2 ]]; then
            local _pre="" _post=""
            for ((_idx=0; _idx<_best; _idx++)); do _pre="${_pre:+$_pre:}${_norm[_idx]}"; done
            for ((_idx=_best+_bestlen; _idx<8; _idx++)); do _post="${_post:+$_post:}${_norm[_idx]}"; done
            _out="${_pre}::${_post}"
          else
            _out="$(IFS=:; echo "${_norm[*]}")"
          fi
          host="[$_out]"
        fi
      fi
    fi
  elif [[ "$host" == *%* ]]; then
    # audit27 L: host percent-encoded unreserved chars decode
    # (ex%61mple.com == example.com); reserved stays encoded.
    # audit29 L04: %45 ('E') decodes like %65; host is
    # case-insensitive so the decoded letter lowercases.
    host="$(printf '%s' "$host" | awk '{ line=$0; out=""; while (match(line, /%[0-9a-f][0-9a-f]/)) { hex=substr(line, RSTART+1, 2); code=(index("0123456789abcdef", substr(hex,1,1))-1)*16 + index("0123456789abcdef", substr(hex,2,1))-1; ch=sprintf("%c", code); if (ch ~ /[A-Za-z0-9._~-]/) repl=tolower(ch); else repl="%" toupper(hex); out=out substr(line, 1, RSTART-1) repl; line=substr(line, RSTART+3) } print out line }')"
    while [[ "$host" == *. ]]; do host="${host%.}"; done
  fi
  if [[ "$host" =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ ]]; then
    local _o1 _o2 _o3 _o4
    IFS=. read -r _o1 _o2 _o3 _o4 <<<"$host"
    host="$((10#$_o1)).$((10#$_o2)).$((10#$_o3)).$((10#$_o4))"
  fi
  if [[ "$port" =~ ^[0-9]+$ ]]; then
    while [[ "$port" == 0?* ]]; do port="${port#0}"; done
    if [[ ( "$scheme" == "https" && "$port" == "443" ) \
        || ( "$scheme" == "http" && "$port" == "80" ) ]]; then
      port=""
    fi
  fi
  path="${path%%[?#]*}"
  path="$(printf '%s' "$path" | awk '{ line=$0; out=""; while (match(line, /%[0-9a-fA-F][0-9a-fA-F]/)) { hex=tolower(substr(line, RSTART+1, 2)); code=(index("0123456789abcdef", substr(hex,1,1))-1)*16 + index("0123456789abcdef", substr(hex,2,1))-1; ch=sprintf("%c", code); if (ch ~ /[A-Za-z0-9._~-]/) repl=ch; else repl="%" toupper(hex); out=out substr(line, 1, RSTART-1) repl; line=substr(line, RSTART+3) } print out line }')"
  # audit27 M2: segment-stack dot-segment removal. The old
  # string rewrites stripped a trailing /.. without popping
  # the previous segment (different panels collided) and
  # folded only one of /././ (same panel forked).
  local -a _segs=() _parts=()
  local _seg _old_ifs="$IFS"
  IFS=/ read -ra _parts <<<"$path"
  IFS="$_old_ifs"
  for _seg in "${_parts[@]}"; do
    case "$_seg" in
      ''|.) ;;
      ..) if [[ ${#_segs[@]} -eq 1 ]]; then _segs=(); elif [[ ${#_segs[@]} -gt 1 ]]; then _segs=("${_segs[@]:0:${#_segs[@]}-1}"); fi ;;
      *) _segs+=("$_seg") ;;
    esac
  done
  if [[ ${#_segs[@]} -gt 0 ]]; then
    local _joined
    _joined="$(printf '/%s' "${_segs[@]}")"
    path="$_joined"
  else
    path=""
  fi
  if [[ -n "$port" ]]; then
    printf '%s://%s%s:%s%s\n' "$scheme" "$userinfo" "$host" "$port" "$path"
  else
    printf '%s://%s%s%s\n' "$scheme" "$userinfo" "$host" "$path"
  fi
}
legacy_normalized_panel_api() {
  printf '%s\n' "${1%/}"
}

# Panel component of an instance id: first 16 hex chars of
# SHA-256 (64 bits). The old cksum CRC32 decimal collided far
# too easily across panels sharing a machine id. Existing
# installs keep their legacy CRC32 id: resolve_instance_id
# returns it while its config file exists and the new id's
# does not, so an upgrade/reinstall never forks a second
# instance for the same binding.
panel_api_hash() {
  local panel_api="$1" hash=""
  if command -v sha256sum >/dev/null 2>&1; then
    hash="$(printf '%s' "$panel_api" | sha256sum | awk '{print substr($1, 1, 16)}')"
  elif command -v openssl >/dev/null 2>&1; then
    hash="$(printf '%s' "$panel_api" | openssl dgst -sha256 | awk '{print substr($NF, 1, 16)}')"
  fi
  if [[ ! "$hash" =~ ^[0-9a-f]{16}$ ]]; then
    hash="$(printf '%s' "$panel_api" | cksum | awk '{print $1}')"
  fi
  printf '%s\n' "$hash"
}

panel_api_hash_legacy() {
  printf '%s' "$1" | cksum | awk '{print $1}'
}

resolve_instance_id() {
  local new_id="$1" legacy_id="$2"
  if [[ "$new_id" != "$legacy_id" && -n "${CONFIG_DIR:-}" \
        && ! -f "${CONFIG_DIR%/}/machines/${new_id}.toml" \
        && -f "${CONFIG_DIR%/}/machines/${legacy_id}.toml" ]]; then
    printf '%s\n' "$legacy_id"
  else
    printf '%s\n' "$new_id"
  fi
}

machine_instance_id() {
  local panel_api machine_id
  panel_api="$(normalized_panel_api "$1")"
  machine_id="$2"
  if [[ "${3:-xboard}" == "pxboard" ]]; then
    resolve_instance_id \
      "pxboard-${machine_id}-$(panel_api_hash "$panel_api")" \
      "pxboard-${machine_id}-$(panel_api_hash_legacy "$(legacy_normalized_panel_api "$1")")"
  else
    resolve_instance_id \
      "${machine_id}-$(panel_api_hash "$panel_api")" \
      "${machine_id}-$(panel_api_hash_legacy "$(legacy_normalized_panel_api "$1")")"
  fi
}

# Node-mode instance ids are prefixed so a node and a machine with
# the same numeric id on the same panel never collide.
binding_instance_id() {
  local panel_api
  if [[ "${4:-machine}" == "node" ]]; then
    panel_api="$(normalized_panel_api "$1")"
    resolve_instance_id \
      "node-$2-$(panel_api_hash "$panel_api")" \
      "node-$2-$(panel_api_hash_legacy "$(legacy_normalized_panel_api "$1")")"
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

# audit28 M11: one identity reader for every path. systemd:
# spaces around '=', trailing space/CR, later wins (empty
# resets). OpenRC: later command_user wins, single/double/no
# quotes, spaces; value must be user[:group] with both valid.
valid_service_account() {
  # audit31 a4-L4: numeric UID/GID (systemd User=1000) and
  # domain accounts (user@domain) are legal identities an
  # operator may hand-write; rejecting them silently fell
  # back to the saved/rsnode account. Creation still only
  # ever creates the canonical rsnode account.
  # audit32 L4: numeric ids above the u32 UID range are
  # refused by systemd itself.
  # audit33 L2: a trailing dot on the bare/local part
  # (a., alice.@example.com) is refused by systemd and
  # must not be read as the running account; only the
  # domain part may carry the FQDN trailing dot
  # (alice@example.com.).
  if [[ "$1" =~ ^[0-9]{1,10}$ ]]; then
    (( 10#$1 < 4294967295 ))
    return
  fi
  [[ "$1" =~ ^[A-Za-z_]([A-Za-z0-9_.-]*[A-Za-z0-9_])?(@[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*\.?)?$ && ${#1} -le 64 ]]
}
systemd_unit_value() {
  # audit29 M12: only the [Service] section counts (a
  # User= under [Install] is ignored by systemd), leading
  # whitespace is tolerated, later assignment wins.
  # audit31 M31-C4: drop-ins override the main unit.
  # audit32 M5: systemd applies drop-ins in lexicographic
  # filename order ACROSS directories (10-a.conf in /etc
  # applies before 20-b.conf in /usr/lib, so 20 wins);
  # same-name files mask by directory priority. The old
  # directory-layered order read the /etc value instead.
  # Dash-prefix directories (rsnode-abc.service also reads
  # rsnode-.service.d), the type directory (service.d) and
  # the control directories are read too: systemctl
  # set-property writes /run/systemd/system.control/
  # <unit>.d with --runtime and /etc/systemd/
  # system.control/<unit>.d without (audit33 M4; the
  # persistent control root outranks the runtime one in
  # the load path, and prefix/type directories under both
  # control roots are searched like any other root). A
  # sibling <unit>.d directory (fixture/nonstandard unit
  # locations) has the lowest same-name masking priority;
  # its files still apply in filename order mixed with
  # the rest (audit33 L3), not last.
  local _unit="$1" _key="$2" _v="" _f _base _dir _root
  _base="$(basename -- "$_unit")"
  local -a _files=("$_unit")
  local _name
  local -a _drop_names=() _drop_files=()
  local -A _seen_dropin=()
  local _ng_saved_dropin; _ng_saved_dropin="$(shopt -p nullglob || true)"; shopt -s nullglob
  # Directory list high-to-low priority for same-name
  # masking: control, then per load-path root the unit,
  # dash-prefix (longest first) and type directories.
  local -a _dirs=()
  local _stem="${_base%.*}" _ext="${_base##*.}" _prefix
  local -a _prefixes=()
  _prefix="$_stem"
  while [[ "$_prefix" == *-* ]]; do
    _prefix="${_prefix%-*}-"
    _prefixes+=("${_prefix}.${_ext}.d")
    _prefix="${_prefix%-}"
  done
  for _root in "/etc/systemd/system.control" "/run/systemd/system.control" "/etc/systemd/system" "/run/systemd/system" "/usr/lib/systemd/system"; do
    _dirs+=("$_root/${_base}.d")
    for _name in "${_prefixes[@]:-}"; do
      [[ -n "$_name" ]] && _dirs+=("$_root/$_name")
    done
    _dirs+=("$_root/${_ext}.d")
  done
  _dirs+=("${_unit}.d")
  for _dir in "${_dirs[@]}"; do
    for _f in "$_dir"/*.conf; do
      # audit33 L3: a directory named x.conf is not a
      # drop-in and must not mask a lower-priority file.
      [[ -d "$_f" ]] && continue
      _name="$(basename -- "$_f")"
      [[ -n "${_seen_dropin[$_name]:-}" ]] && continue
      _seen_dropin["$_name"]=1
      # /dev/null (or any non-regular) masks lower dirs.
      [[ -f "$_f" ]] || continue
      _drop_names+=("$_name")
      _drop_files+=("$_f")
    done
  done
  eval "$_ng_saved_dropin"
  if (( ${#_drop_files[@]} > 0 )); then
    # audit33 L3: order by filename bytewise via a hex
    # key + index, so a tab/newline in a drop-in filename
    # cannot corrupt the reconstruction (the old
    # tab-separated entries split inside such names).
    local _entries="" _hex _idx _ci
    for _idx in "${!_drop_files[@]}"; do
      _hex=""
      for ((_ci = 0; _ci < ${#_drop_names[_idx]}; _ci++)); do
        printf -v _hex '%s%06x' "$_hex" "'${_drop_names[_idx]:_ci:1}"
      done
      _entries="${_entries}${_hex}"$'\t'"${_idx}"$'\n'
    done
    while IFS=$'\t' read -r _hex _idx; do
      [[ -n "$_idx" && -f "${_drop_files[_idx]}" ]] && _files+=("${_drop_files[_idx]}")
    done <<<"$(printf '%s' "$_entries" | LC_ALL=C sort -t "$(printf '\t')" -k1,1 -k2,2n)"
  fi
  for _f in "${_files[@]}"; do
    local _one
    _one="$(awk -v key="$_key" '
      /^[[:space:]]*\[/ {
        section = $0
        sub(/^[[:space:]]*\[[[:space:]]*/, "", section)
        sub(/[[:space:]]*\].*$/, "", section)
        next
      }
      section == "Service" {
        line = $0
        sub(/^[[:space:]]+/, "", line)
        if (index(line, key) == 1) {
          rest = substr(line, length(key) + 1)
          if (rest ~ /^[[:space:]]*=/) {
            sub(/^[[:space:]]*=[[:space:]]*/, "", rest)
            value = rest; found = 1
          }
        }
      }
      END { if (found) print value }
    ' "$_f" 2>/dev/null)"
    # Later file wins only when it actually sets the key;
    # an explicit empty assignment resets (found with "").
    if awk -v key="$_key" '
      /^[[:space:]]*\[/ { section = $0; sub(/^[[:space:]]*\[[[:space:]]*/, "", section); sub(/[[:space:]]*\].*$/, "", section); next }
      section == "Service" { line = $0; sub(/^[[:space:]]+/, "", line); if (index(line, key) == 1 && substr(line, length(key) + 1) ~ /^[[:space:]]*=/) found = 1 }
      END { exit(found ? 0 : 1) }
    ' "$_f" 2>/dev/null; then
      _v="$_one"
    fi
  done
  _v="${_v%$'\r'}"; _v="${_v%"${_v##*[![:space:]]}"}"
  _v="${_v%\\}"
  printf '%s\n' "$_v"
}
# audit31 M31-C4: shell code skeleton for identity parsing:
# strings/comments blanked, ${...}/$((...)) consumed, escaped
# chars blanked. Sets _OPENRC_SKEL and appends any heredoc
# delimiters found outside quotes/comments/arithmetic to
# _OPENRC_HEREDOCS (delimiter may contain - and . and be
# quoted: <<'EOF-1'). A `then` in a comment or string, or a
# one-line function body, no longer poisons block depth.
_openrc_scan_line() {
  local _line="$1" _out="" _i=0 _n=${#1} _c _q="" _rest
  while (( _i < _n )); do
    _c="${_line:_i:1}"
    if [[ -n "$_q" ]]; then
      if [[ "$_q" == '"' && "$_c" == '\' ]]; then _out+="  "; _i=$((_i + 2)); continue; fi
      _out+=" "
      [[ "$_c" == "$_q" ]] && _q=""
      _i=$((_i + 1)); continue
    fi
    case "$_c" in
      '"'|"'") _q="$_c"; _out+=" "; _i=$((_i + 1)) ;;
      '\') _out+="  "; _i=$((_i + 2)) ;;
      '#')
        if (( _i == 0 )) || [[ "${_line:_i-1:1}" =~ [[:space:]\;\&\|\(] ]]; then break; fi
        _out+="$_c"; _i=$((_i + 1)) ;;
      '$')
        if [[ "${_line:_i:3}" == '$((' || "${_line:_i:2}" == '${' ]]; then
          local _open _close _depth=0 _j=$_i
          if [[ "${_line:_i:3}" == '$((' ]]; then _open='('; _close=')'; else _open='{'; _close='}'; fi
          while (( _j < _n )); do
            local _d="${_line:_j:1}"
            [[ "$_d" == "$_open" ]] && _depth=$((_depth + 1))
            if [[ "$_d" == "$_close" ]]; then
              _depth=$((_depth - 1))
              if (( _depth == 0 )); then _j=$((_j + 1)); break; fi
            fi
            _j=$((_j + 1))
          done
          while (( _i < _j )); do _out+=" "; _i=$((_i + 1)); done
        else
          _out+="$_c"; _i=$((_i + 1))
        fi ;;
      '(')
        # audit32 M6: (( ... )) arithmetic command is
        # consumed like $((...)); its << shift operator is
        # not a heredoc (the real assignment after it was
        # swallowed as heredoc body).
        if [[ "${_line:_i:2}" == '((' ]]; then
          local _depth=0 _j=$_i
          while (( _j < _n )); do
            local _d="${_line:_j:1}"
            [[ "$_d" == '(' ]] && _depth=$((_depth + 1))
            if [[ "$_d" == ')' ]]; then
              _depth=$((_depth - 1))
              if (( _depth == 0 )); then _j=$((_j + 1)); break; fi
            fi
            _j=$((_j + 1))
          done
          while (( _i < _j )); do _out+=" "; _i=$((_i + 1)); done
        else
          _out+="$_c"; _i=$((_i + 1))
        fi ;;
      '<')
        if [[ "${_line:_i:3}" == '<<<' ]]; then
          _out+="<<<"; _i=$((_i + 3))
        elif [[ "${_line:_i:2}" == '<<' ]]; then
          # audit32 M6: the delimiter is a shell word --
          # <<\EOF, <<123 and <<E"O"F all delimit EOF/123.
          # Quote removal only, no expansion; the word ends
          # at whitespace or a shell operator.
          local _j=$((_i + 2)) _delim="" _q2="" _delim_found=0
          [[ "${_line:_j:1}" == '-' ]] && _j=$((_j + 1))
          while (( _j < _n )) && [[ "${_line:_j:1}" == ' ' || "${_line:_j:1}" == $'\t' ]]; do
            _j=$((_j + 1))
          done
          while (( _j < _n )); do
            local _d="${_line:_j:1}"
            if [[ -n "$_q2" ]]; then
              if [[ "$_d" == "$_q2" ]]; then _q2=""; else _delim+="$_d"; fi
              _j=$((_j + 1)); continue
            fi
            case "$_d" in
              '"'|"'") _q2="$_d"; _delim_found=1; _j=$((_j + 1)) ;;
              '\')
                _delim_found=1
                if (( _j + 1 < _n )); then _delim+="${_line:_j+1:1}"; _j=$((_j + 2)); else _j=$((_j + 1)); fi ;;
              ' '|$'\t'|';'|'&'|'|'|'<'|'>'|'('|')') break ;;
              *) _delim+="$_d"; _delim_found=1; _j=$((_j + 1)) ;;
            esac
          done
          # audit33 M5: <<'' / <<"" is a legal empty
          # delimiter (body ends at an empty line); it
          # must queue like any other, or a fake
          # command_user in the body is read as real.
          # _delim_found separates "empty word parsed"
          # from "no word at all" (bare << at line end).
          (( _delim_found )) && _OPENRC_HEREDOCS+=("$_delim")
          _out+="<<"; _i=$((_i + 2))
        else
          _out+="$_c"; _i=$((_i + 1))
        fi ;;
      *) _out+="$_c"; _i=$((_i + 1)) ;;
    esac
  done
  _OPENRC_SKEL="$_out"
}

openrc_command_user() {
  # audit29 M12: tolerate leading whitespace, an export
  # prefix, and a trailing comment -- all legal shell the
  # old anchored sed silently missed (identity fell back).
  # audit30 M30-4-5: only top-level plain assignments count.
  # Assignments inside if/function bodies or heredoc content
  # are not the effective command_user; readonly, trailing
  # ;/&& and ${VAR:-default} forms are.
  # audit31 M31-C4: block depth is counted on the code
  # skeleton (comments/strings blanked) with whole-word,
  # command-position openers/closers and balanced braces,
  # so `# if ..., then ...`, description="start then stop"
  # and depend() { need net; } no longer hide the real
  # assignment; heredoc delimiters may contain -/.
  local _v="" _line _depth=0 _brace=0 _paren=0
  # audit32 L4: declare -r / export -f style flags and a
  # simple command before ';' (true; command_user=...)
  # are top-level assignments too. The prefix segments
  # cannot cross ';', so if/then/function bodies on the
  # same line still do not match.
  # audit33 L2: declare --, leading assignments with no
  # command (FOO=1 command_user=... persists both), and
  # a one-line brace group ({ command_user=...; }) are
  # top-level too. Value is capture group 10.
  local _re="^[[:space:]]*([^;&]*;[[:space:]]*)*(\{[[:space:]]*)?((export|readonly|local|declare)([[:space:]]+(--|-[A-Za-z]+))*[[:space:]]+)?(([A-Za-z_][A-Za-z0-9_]*=(\"[^\"]*\"|'[^']*'|[^[:space:]#;&]+)[[:space:]]+)*)command_user[[:space:]]*=[[:space:]]*(\"[^\"]*\"|'[^']*'|\\\$\\{[A-Za-z_][A-Za-z0-9_]*:-[^}]*\\}|[^[:space:]#;&]+)[[:space:]]*([;&].*)?(#.*)?$"
  local -a _OPENRC_HEREDOCS=()
  local _OPENRC_SKEL=""
  while IFS= read -r _line || [[ -n "$_line" ]]; do
    if (( ${#_OPENRC_HEREDOCS[@]} > 0 )); then
      local _trimmed="$_line"
      _trimmed="${_trimmed#"${_trimmed%%[![:space:]]*}"}"
      _trimmed="${_trimmed%"${_trimmed##*[![:space:]]}"}"
      if [[ "$_trimmed" == "${_OPENRC_HEREDOCS[0]}" ]]; then
        _OPENRC_HEREDOCS=("${_OPENRC_HEREDOCS[@]:1}")
      fi
      continue
    fi
    _openrc_scan_line "$_line"
    if (( _depth == 0 && _brace == 0 && _paren == 0 )) && [[ "$_line" =~ $_re ]]; then
      _v="${BASH_REMATCH[10]}"
    fi
    # Token walk over the skeleton for block depth.
    local _rest="$_OPENRC_SKEL" _prev="start" _tok _cmd_pos=1
    while [[ -n "$_rest" ]]; do
      _rest="${_rest#"${_rest%%[![:space:]]*}"}"
      [[ -z "$_rest" ]] && break
      if [[ "$_rest" =~ ^(\&\&|\|\||\;|\&|\||\(|\)) ]]; then
        _tok="${BASH_REMATCH[1]}"; _rest="${_rest:${#_tok}}"
        [[ "$_tok" == '(' ]] && _paren=$((_paren + 1))
        if [[ "$_tok" == ')' ]]; then _paren=$((_paren - 1)); (( _paren < 0 )) && _paren=0; fi
        _prev="$_tok"; _cmd_pos=1; continue
      fi
      if [[ "$_rest" =~ ^([\{\}])([[:space:]\;\&\|]|$) ]]; then
        _tok="${BASH_REMATCH[1]}"; _rest="${_rest:1}"
        if [[ "$_tok" == '{' ]]; then _brace=$((_brace + 1)); else _brace=$((_brace - 1)); (( _brace < 0 )) && _brace=0; fi
        _prev="$_tok"; _cmd_pos=1; continue
      fi
      if [[ "$_rest" =~ ^[A-Za-z_][A-Za-z0-9_]* ]]; then
        _tok="${BASH_REMATCH[0]}"; _rest="${_rest:${#_tok}}"
        if (( _cmd_pos )); then
          case "$_tok" in
            if|for|while|until|case|select) _depth=$((_depth + 1)) ;;
            fi|done|'esac') _depth=$((_depth - 1)); (( _depth < 0 )) && _depth=0 ;;
          esac
        fi
        # then/do/else/elif are keywords only in command
        # position (`echo then if` opens nothing).
        if (( _cmd_pos )) && [[ "$_tok" =~ ^(then|do|else|elif)$ ]]; then
          _cmd_pos=1
        else
          _cmd_pos=0
        fi
        _prev="$_tok"; continue
      fi
      if [[ "${_rest:0:1}" == '!' ]]; then _cmd_pos=1; else _cmd_pos=0; fi
      _rest="${_rest:1}"; _prev="other"
    done
  done < "$1" 2>/dev/null
  # ${VAR:-default} reads as the default (the variable is
  # not set by the unit itself in the generated shape).
  if [[ "$_v" =~ ^\$\{[A-Za-z_][A-Za-z0-9_]*:-([^}]*)\}$ ]]; then
    _v="${BASH_REMATCH[1]}"
  fi
  _v="${_v%$'\r'}"
  case "$_v" in
    \"*\") _v="${_v#\"}"; _v="${_v%\"}" ;;
    \'*\') _v="${_v#\'}"; _v="${_v%\'}" ;;
  esac
  # user[:group], both valid, no extra colon segments.
  local _u="${_v%%:*}" _g=""
  if [[ "$_v" == *:* ]]; then _g="${_v#*:}"; [[ "$_g" == *:* ]] && return 0; fi
  valid_service_account "$_u" || return 0
  if [[ -n "$_g" ]]; then valid_service_account "$_g" || return 0; fi
  printf '%s\n' "$_v"
}

# First service account named by an existing unit (canonical,
# anytls-legacy or pre-rename), mapped through the rename. Sets
# SERVICE_USER / SERVICE_GROUP when one is found so a customized
# account keeps owning the migrated directories and units.
detect_existing_service_account() {
  # audit26 L04: an explicitly configured non-default account
  # is not silently overridden by the first unit found.
  if [[ -n "${SERVICE_USER:-}" && "$SERVICE_USER" != "rsnode" && "$SERVICE_USER" != "$OLD_NAME" ]]; then
    return 0
  fi
  local unit_path user group command_user _seen_users="" 
  local _ng_saved_2; _ng_saved_2="$(shopt -p nullglob || true)"; shopt -s nullglob
  for unit_path in \
    /etc/systemd/system/${SERVICE_NAME}.service \
    /etc/systemd/system/${SERVICE_NAME}-*.service \
    /etc/systemd/system/${LEGACY_SERVICE_NAME}.service \
    /etc/systemd/system/${LEGACY_SERVICE_NAME}-*.service \
    /etc/systemd/system/${OLD_SERVICE_NAME}.service \
    /etc/systemd/system/${OLD_SERVICE_NAME}-*.service \
    /etc/systemd/system/${OLD_LEGACY_SERVICE_NAME}.service \
    /etc/systemd/system/${OLD_LEGACY_SERVICE_NAME}-*.service \
    /etc/systemd/system/rsnode.service \
    /etc/systemd/system/rsnode-*.service; do
    # audit31 M31-C4: a symlinked unit is still the unit
    # (masked /dev/null is not a regular file).
    [[ -f "$unit_path" ]] || continue
    # audit27: systemd allows spaces around '=', trailing
    # space/CR, and later assignments win (empty resets).
    user="$(systemd_unit_value "$unit_path" User)"
    group="$(systemd_unit_value "$unit_path" Group)"
    if valid_service_account "$user"; then
      SERVICE_USER="$(mapped_service_account "$user")"
      if [[ -n "${SERVICE_GROUP:-}" && "$SERVICE_GROUP" != "rsnode" && "$SERVICE_GROUP" != "$OLD_NAME" ]]; then
        : # audit27: explicit group is not overridden
      elif valid_service_account "$group"; then
        SERVICE_GROUP="$(mapped_service_account "$group")"
      else
        SERVICE_GROUP="$SERVICE_USER"
      fi
      eval "$_ng_saved_2"
      return 0
    fi
  done
  for unit_path in \
    "${OPENRC_DIR:-/etc/init.d}/${SERVICE_NAME}" \
    "${OPENRC_DIR:-/etc/init.d}/${SERVICE_NAME}-"* \
    "${OPENRC_DIR:-/etc/init.d}/${LEGACY_SERVICE_NAME}" \
    "${OPENRC_DIR:-/etc/init.d}/${LEGACY_SERVICE_NAME}-"* \
    "${OPENRC_DIR:-/etc/init.d}/${OLD_SERVICE_NAME}" \
    "${OPENRC_DIR:-/etc/init.d}/${OLD_SERVICE_NAME}-"* \
    "${OPENRC_DIR:-/etc/init.d}/${OLD_LEGACY_SERVICE_NAME}" \
    "${OPENRC_DIR:-/etc/init.d}/${OLD_LEGACY_SERVICE_NAME}-"*; do
    [[ -f "$unit_path" ]] || continue
    command_user="$(openrc_command_user "$unit_path")"
    if [[ -n "$command_user" ]]; then
      IFS=':' read -r user group <<<"$command_user"
      if valid_service_account "$user"; then
        SERVICE_USER="$(mapped_service_account "$user")"
        SERVICE_GROUP="$(mapped_service_account "${group:-$user}")"
        eval "$_ng_saved_2"
        return 0
      fi
    fi
  done
  eval "$_ng_saved_2"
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
  # audit19 L01: a symlinked source root would copy a foreign
  # tree into the migration destination.
  if [[ -L "$src" ]]; then
    echo "Warning: migration source is a symlink, skipping copy: $src" >&2
    return 0
  fi
  [[ -d "$src" ]] || return 0
  # audit18 L15 + audit19 L01: destination-side symlink checks
  # at every level -- a planted link at the destination root,
  # any ancestor, or any nested component would redirect the
  # root migration copy (and install -d would chmod its
  # target). Checking only dst_path/dirname missed
  # dst/a -> elsewhere with source a/b/file.
  local ancestor="$dst"
  while [[ "$ancestor" != "/" && "$ancestor" != "." ]]; do
    if [[ -L "$ancestor" ]]; then
      echo "Warning: migration destination has a symlinked ancestor, skipping copy: $ancestor" >&2
      return 0
    fi
    ancestor="$(dirname "$ancestor")"
  done
  install -d -m "$mode" "$dst"
  # audit22 L10: find failure (unreadable subtree) inside the
  # process substitution below would silently partial-copy;
  # verify the tree is fully readable first.
  if ! (cd "$src" && find . -mindepth 1 -print0 >/dev/null 2>&1); then
    echo "Warning: migration source has unreadable entries; refusing partial copy: $src" >&2
    return 1
  fi
  while IFS= read -r -d '' rel; do
    rel="${rel#./}"
    src_path="$src/$rel"
    dst_path="$dst/$rel"
    if [[ -L "$src_path" ]]; then
      # Never carry symlinks across the rename: a planted link in
      # the old tree could redirect later root writes.
      echo "Warning: skipping symlink during migration copy: $src_path" >&2
      continue
    fi
    # Every destination component below dst must be a real
    # directory (or absent), never a symlink.
    local prefix="$dst" part rest="$rel" symlinked=0
    while [[ "$rest" == */* ]]; do
      part="${rest%%/*}"
      rest="${rest#*/}"
      prefix="$prefix/$part"
      if [[ -L "$prefix" ]]; then
        symlinked=1
        break
      fi
    done
    if [[ "$symlinked" -eq 0 ]]; then
      prefix="$prefix/$rest"
      [[ -L "$prefix" ]] && symlinked=1
    fi
    if [[ "$symlinked" -eq 1 ]]; then
      echo "Warning: skipping migration into symlinked path: $prefix" >&2
      continue
    fi
    if [[ -d "$src_path" && -e "$dst_path" && ! -d "$dst_path" ]]; then
      echo "Warning: migration type mismatch (dir vs file), skipping: $dst_path" >&2
      continue
    fi
    if [[ -d "$src_path" ]]; then
      dir_mode="$(stat -c %a "$src_path" 2>/dev/null || printf '%s' "$mode")"
      # Cap migrated directory modes: never group/other-writable.
      dir_mode="$(printf '%o' $((8#$dir_mode & 0750)))"
      install -d -m "$dir_mode" "$dst_path"
    elif [[ ! -e "$dst_path" && ! -L "$dst_path" ]]; then
      install -d -m "$mode" "$(dirname "$dst_path")"
      # Skip special files (fifo/device/socket): cp -a on a
      # fifo blocks forever.
      [[ -f "$src_path" ]] || continue
      # audit23 L01: hardlinked source content is not carried
      # (it may be a system file's other name).
      _src_links="$(stat -c %h "$src_path" 2>/dev/null || echo 0)"
      if [[ "$_src_links" != "1" ]]; then
        echo "Warning: skipping hardlinked/unstatable file during migration copy: $src_path" >&2
        continue
      fi
      if [[ -d "$dst_path" ]]; then
        echo "Warning: migration type mismatch (file vs dir), skipping: $dst_path" >&2
        continue
      fi
      cp -a "$src_path" "$dst_path"
      if [[ "$(id -u)" -eq 0 ]]; then chown 0:0 "$dst_path" 2>/dev/null || true; fi
      # Migrated files may carry the panel key: cap at 0640
      # (0750 when executable, audit23 L01 -- support binaries
      # keep +x), never group/other-writable/world-readable.
      local file_mode file_cap=0640
      file_mode="$(stat -c %a "$dst_path" 2>/dev/null || printf '600')"
      [[ -x "$dst_path" ]] && file_cap=0750
      chmod "$(printf '%o' $((8#$file_mode & file_cap)))" "$dst_path" 2>/dev/null || true
    elif [[ -f "$dst_path" && ! -L "$dst_path" \
         && "$(stat -c %h "$dst_path" 2>/dev/null || printf '1')" -le 1 ]]; then
      # audit23 L01: pre-existing destination is not overwritten
      # but its mode is still tightened to the migration cap.
      local dst_mode dst_cap=0640
      dst_mode="$(stat -c %a "$dst_path" 2>/dev/null || printf '600')"
      [[ -x "$dst_path" ]] && dst_cap=0750
      chmod "$(printf '%o' $((8#$dst_mode & dst_cap)))" "$dst_path" 2>/dev/null || true
      # audit24 L22: pre-existing destination owner is
      # tightened too, not just its mode.
      if [[ "$(id -u)" -eq 0 ]]; then
        chown 0:0 "$dst_path" 2>/dev/null || true
      fi
    fi
  done < <(cd "$src" && find . -mindepth 1 -print0)
}

# Literal string replacement in a text file (paths may contain sed
# metacharacters, so this goes through awk index/substr).
replace_literal_in_file() {
  local file="$1" from="$2" to="$3" tmp
  # audit23 L01: never read/replace through a symlink.
  [[ -f "$file" && ! -L "$file" && -n "$from" && "$from" != "$to" ]] || return 0
  ancestor_symlink_free "$file" || return 0
  grep -Fq -- "$from" "$file" 2>/dev/null || return 0
  # audit25 L18: binary/NUL content is not text-rewritten.
  # audit26 M9: $'\0' is empty in bash (grep matched every
  # file, so the rewrite never ran). tr+cmp detects a real NUL.
  if ! tr -d '\000' < "$file" | cmp -s - "$file"; then
    echo "Warning: skipping binary file in migration rewrite: $file" >&2
    return 0
  fi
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
  # Preserve missing trailing newline.
  if [[ -n "$(tail -c 1 "$file" 2>/dev/null)" ]]; then
    truncate -s -1 "$tmp" 2>/dev/null || true
  fi
  # audit27: fallback mode keeps +x; chown failure is said,
  # not swallowed (hardlink/ACL loss remains a known limit).
  if ! chmod --reference="$file" "$tmp" 2>/dev/null; then
    if [[ -x "$file" ]]; then chmod 700 "$tmp"; else chmod 600 "$tmp"; fi
  fi
  if ! chown --reference="$file" "$tmp" 2>/dev/null; then
    # audit28 M11: root-owned 0600 replacement would lock the
    # service out; keep the original file instead.
    echo "Warning: could not preserve owner on $file; leaving it unchanged" >&2
    rm -f "$tmp"; return 0
  fi
  mv "$tmp" "$file"
}

# Copy pre-rename log/pid files inside a migrated directory to
# their rsnode unit names (old files stay until final cleanup).
rename_old_prefixed_files() {
  local dir="$1" ext="$2" path base instance
  [[ -d "$dir" ]] || return 0
  local _ng_saved_3; _ng_saved_3="$(shopt -p nullglob || true)"; shopt -s nullglob
  for path in "$dir/${OLD_LEGACY_SERVICE_NAME}-"*."$ext" "$dir/${OLD_SERVICE_NAME}-"*."$ext"; do
    # audit18 L15: dangling-symlink target must not be followed
    # by cp -a, and a symlinked source is not carried either.
    [[ -f "$path" && ! -L "$path" ]] || continue
    base="$(basename "$path" ".$ext")"
    instance="$(unit_instance_id "$base")"
    [[ -n "$instance" ]] || continue
    if [[ ! -e "$dir/${SERVICE_NAME}-${instance}.$ext" && ! -L "$dir/${SERVICE_NAME}-${instance}.$ext" ]]; then
      cp -a "$path" "$dir/${SERVICE_NAME}-${instance}.$ext"
    fi
  done
  eval "$_ng_saved_3"
}

ensure_migration_backup() {
  [[ "$MIGRATION_NEEDED" -eq 1 ]] || return 0
  if [[ -n "$MIGRATION_BACKUP_DIR" && -d "$MIGRATION_BACKUP_DIR" && ! -L "$MIGRATION_BACKUP_DIR" ]]; then
    return 0
  fi
  local stamp
  stamp="$(date +%Y%m%d%H%M%S)"
  # audit18 L15: unpredictable mktemp name -- the predictable
  # stamp+PID path let a planted symlink redirect the backup
  # README/cp writes. mktemp -d creates it mode 700 atomically.
  MIGRATION_BACKUP_DIR="$(mktemp -d "${STATE_DIR%/}/.pre-rename-backup-${stamp}.XXXXXX")"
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
  if [[ -n "$MIGRATION_OLD_SUPPORT_DIR" && -f "$MIGRATION_OLD_SUPPORT_DIR/install.env" && ! -L "$MIGRATION_OLD_SUPPORT_DIR/install.env" ]]; then
    cp -a "$MIGRATION_OLD_SUPPORT_DIR/install.env" "$MIGRATION_BACKUP_DIR/install.env.old"
  fi
  local old_binary
  old_binary="$(installed_runtime_binary_path)"
  if [[ -x "$old_binary" && ! -L "$old_binary" && "$old_binary" != "$(runtime_binary_path)" \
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
  local _ng_saved_4; _ng_saved_4="$(shopt -p nullglob || true)"; shopt -s nullglob
  for config_path in "${CONFIG_DIR%/}/machines/"*.toml; do
    [[ -f "$config_path" ]] || continue
    file_name="$(basename "$config_path")"
    [[ "$file_name" =~ ^[0-9]+\.toml$ ]] || continue
    machine_id="${file_name%.toml}"
    # audit33 L4: 007.toml carries machine_id 7; the
    # reader normalises the value, so normalise the
    # filename stem the same way or it never migrates.
    while [[ "$machine_id" == 0?* ]]; do machine_id="${machine_id#0}"; done
    # audit32 L2: section/ml/depth-aware reader, not bare
    # sed/grep -- dotted/inline/quoted/CRLF forms migrate,
    # and a fake api line inside a multiline string no
    # longer renames the config to a wrong instance id.
    panel_api="$(instance_config_field "$config_path" api)"
    if [[ -z "$panel_api" ]] || [[ "$(instance_config_field "$config_path" machine_id)" != "$machine_id" ]]; then
      echo "Warning: legacy config $config_path does not contain panel.api/machine_id; leaving its name unchanged." >&2
      continue
    fi
    instance_id="$(machine_instance_id "$panel_api" "$machine_id")"
    target_path="$(node_config_path "$instance_id")"
    if [[ "$target_path" != "$config_path" ]]; then
      if [[ -e "$target_path" ]]; then
        # audit22 L10: only drop the numeric copy when it is
        # identical; a stale/different target must not eat it.
        if cmp -s "$config_path" "$target_path"; then
          rm -f "$config_path"
        else
          echo "Warning: legacy config $config_path differs from $target_path; keeping both." >&2
          continue
        fi
      else
        mv "$config_path" "$target_path"
      fi
      MIGRATION_NEEDED=1
    fi
    MIGRATED_LEGACY_INSTANCES+=("$instance_id")
  done
  eval "$_ng_saved_4"
}

# Current instance id for a numeric legacy unit: the migrated
# config whose machine_id matches, if any.
numeric_unit_instance_id() {
  local machine_id="$1" config_path
  while [[ "$machine_id" == 0?* ]]; do machine_id="${machine_id#0}"; done
  local _ng_saved_5; _ng_saved_5="$(shopt -p nullglob || true)"; shopt -s nullglob
  for config_path in "${CONFIG_DIR%/}/machines/"*.toml; do
    if [[ "$(instance_config_field "$config_path" machine_id)" == "$machine_id" ]]; then
      basename "$config_path" .toml
      eval "$_ng_saved_5"
      return 0
    fi
  done
  eval "$_ng_saved_5"
  return 1
}

chown_migrated_dirs() {
  ensure_service_account "$SERVICE_USER" "$SERVICE_GROUP"
  if [[ "$(id -u)" -eq 0 ]] && id "$SERVICE_USER" >/dev/null 2>&1; then
    local dir
    for dir in "$CONFIG_DIR" "$STATE_DIR" "$LOG_DIR" "$RUN_DIR"; do
      if [[ -d "$dir" && ! -L "$dir" ]]; then
        # audit22 M1: -h/-P never dereference planted symlinks.
        chown_tree_safe "$SERVICE_USER:$SERVICE_GROUP" "$dir"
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
    local _ng_saved_6; _ng_saved_6="$(shopt -p nullglob || true)"; shopt -s nullglob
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
        elif ! unit_file_is_ours "$unit_path" "$instance_id"; then
          echo "Warning: leaving $unit_path in place; it does not look like an RsNode service." >&2
          continue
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
      # audit22 L10: dedupe per manager -- same-name systemd
      # and OpenRC legacy units both migrate.
      local _ei
      for _ei in "${!MIGRATION_OLD_UNITS[@]}"; do
        if [[ "${MIGRATION_OLD_UNITS[$_ei]}" == "$unit_name" \
            && "${MIGRATION_UNIT_MANAGERS[$_ei]}" == "$manager" ]]; then
          unit_name=""
          break
        fi
      done
      [[ -n "$unit_name" ]] || continue
      was_active=0
      was_enabled=0
      if [[ "$manager" == "systemd" ]] && command -v systemctl >/dev/null 2>&1; then
        if systemctl is-active --quiet "$unit_name" 9>&- 7>&- >/dev/null 2>&1; then was_active=1; fi
        if systemctl is-enabled --quiet "$unit_name" 9>&- 7>&- >/dev/null 2>&1; then was_enabled=1; fi
      elif [[ "$manager" == "openrc" ]]; then
        if command -v rc-service >/dev/null 2>&1 && rc-service "$unit_name" status >/dev/null 2>&1; then was_active=1; fi
        # audit19 L16: runlevels live beside a custom
        # --openrc-dir, not always under /etc.
        normalize_openrc_dir; local openrc_dir_trimmed="$OPENRC_DIR"; if [[ -e "$(dirname "$openrc_dir_trimmed")/runlevels/default/$unit_name" || -L "$(dirname "$openrc_dir_trimmed")/runlevels/default/$unit_name" ]]; then was_enabled=1; fi
      fi
      MIGRATION_OLD_UNITS+=("$unit_name")
      MIGRATION_NEW_UNITS+=("$new_unit")
      MIGRATION_UNIT_INSTANCES+=("$instance_id")
      MIGRATION_UNIT_WAS_ACTIVE+=("$was_active")
      MIGRATION_UNIT_WAS_ENABLED+=("$was_enabled")
      MIGRATION_UNIT_MANAGERS+=("$manager")
      MIGRATION_NEEDED=1
    done
    eval "$_ng_saved_6"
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
    local _ng_saved_7; _ng_saved_7="$(shopt -p nullglob || true)"; shopt -s nullglob
    for config_path in "${CONFIG_DIR%/}/machines/"*.toml; do
      replace_literal_in_file "$config_path" "$MIGRATION_OLD_CONFIG_DIR" "$CONFIG_DIR"
      replace_literal_in_file "$config_path" "$MIGRATION_OLD_STATE_DIR" "$STATE_DIR"
      replace_literal_in_file "$config_path" "$MIGRATION_OLD_LOG_DIR" "$LOG_DIR"
      replace_literal_in_file "$config_path" "$MIGRATION_OLD_RUN_DIR" "$RUN_DIR"
      replace_literal_in_file "$config_path" "$MIGRATION_OLD_SUPPORT_DIR" "$(support_root_dir)"
    done
    eval "$_ng_saved_7"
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
  local template="${1:-}" manager_filter="${2:-all}" i old_unit new_unit instance_id config_path existing_group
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
      existing_user="$(systemd_unit_value "/etc/systemd/system/${old_unit}.service" User)"
      existing_group="$(systemd_unit_value "/etc/systemd/system/${old_unit}.service" Group)"
      valid_service_account "$existing_user" || existing_user=""
      SERVICE_USER="$(mapped_service_account "${existing_user:-$saved_user}")"
      if valid_service_account "$existing_group"; then
        SERVICE_GROUP="$(mapped_service_account "$existing_group")"
      else
        SERVICE_GROUP="$SERVICE_USER"
      fi
      ensure_service_account "$SERVICE_USER" "$SERVICE_GROUP"
      render_systemd_service_file "/etc/systemd/system/${new_unit}.service" "$config_path" "$template"
      if [[ "${MIGRATION_UNIT_WAS_ENABLED[$i]}" -eq 1 ]] && ! migration_deferred_intent \
          && command -v systemctl >/dev/null 2>&1; then
        systemctl enable "$new_unit" 9>&- 7>&- >/dev/null 2>&1 || true
        systemctl disable "$old_unit" 9>&- 7>&- >/dev/null 2>&1 || true
      fi
    else
      local command_user user group
      command_user="$(openrc_command_user "${OPENRC_DIR:-/etc/init.d}/${old_unit}")"
      IFS=':' read -r user group <<<"${command_user:-}"
      valid_service_account "${user:-}" || user=""
      valid_service_account "${group:-}" || group=""
      # audit29 M12: group defaults to the command_user
      # itself (detect/refresh/systemd口径), not saved_group.
      if [[ -n "$user" ]]; then group="${group:-$user}"; else group="${group:-$saved_group}"; fi
      user="$(mapped_service_account "${user:-$saved_user}")"
      group="$(mapped_service_account "$group")"
      ensure_service_account "$user" "$group"
      render_openrc_service_file "${OPENRC_DIR:-/etc/init.d}/${new_unit}" "$instance_id" "$config_path" "$user" "$group"
      if [[ "${MIGRATION_UNIT_WAS_ENABLED[$i]}" -eq 1 ]] && ! migration_deferred_intent \
          && command -v rc-update >/dev/null 2>&1; then
        rc-update add "$new_unit" default 9>&- 7>&- >/dev/null 2>&1 || true
        # audit21 L01: comment must not swallow the redirect/|| true.
        for _rl in default boot sysinit shutdown nonetwork; do rc-update del "$old_unit" "$_rl"; done 9>&- 7>&- >/dev/null 2>&1 || true
      fi
    fi
  done
  SERVICE_USER="$saved_user"
  SERVICE_GROUP="$saved_group"
  if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload 9>&- 7>&- >/dev/null 2>&1 || true
  fi
}

stop_unit_quietly() {
  local manager="$1" unit_name="$2"
  if [[ "$manager" == "systemd" ]]; then
    if command -v systemctl >/dev/null 2>&1; then
      systemctl stop "$unit_name" 9>&- 7>&- >/dev/null 2>&1 || true
    fi
  else
    if command -v rc-service >/dev/null 2>&1; then
      rc-service "$unit_name" stop 9>&- 7>&- >/dev/null 2>&1 || true
    fi
  fi
}

start_unit_quietly() {
  local manager="$1" unit_name="$2"
  if [[ "$manager" == "systemd" ]]; then
    command -v systemctl >/dev/null 2>&1 || return 1
    systemctl restart "$unit_name" >/dev/null 2>&1 9>&- 7>&- || systemctl start "$unit_name" >/dev/null 2>&1 9>&- 7>&-
  else
    command -v rc-service >/dev/null 2>&1 || return 1
    rc-service "$unit_name" restart >/dev/null 2>&1 9>&- 7>&- || rc-service "$unit_name" start >/dev/null 2>&1 9>&- 7>&-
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
  # audit22/23 L10: share one budget across generated +
  # migrated, but only a budget this process began counts;
  # an inherited/exported value was discarded at load.
  local _own_deadline=0
  if [[ "${HEALTH_WAIT_DEADLINE_OWNED:-0}" != "1" ]]; then
    health_wait_deadline_begin
    _own_deadline=1
  fi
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
      [[ "$_own_deadline" -eq 1 ]] && health_wait_deadline_end
      return 1
    fi
    if [[ "$port" -gt 0 ]]; then
      echo "Health check ok: ${MIGRATION_NEW_UNITS[$i]} (http://127.0.0.1:${port}/healthz)"
    fi
  done
  [[ "$_own_deadline" -eq 1 ]] && health_wait_deadline_end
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
        systemctl disable "${MIGRATION_NEW_UNITS[$i]}" 9>&- 7>&- >/dev/null 2>&1 || true
        if [[ "${MIGRATION_UNIT_WAS_ENABLED[$i]}" -eq 1 ]]; then
          systemctl enable "${MIGRATION_OLD_UNITS[$i]}" 9>&- 7>&- >/dev/null 2>&1 || true
        fi
      fi
      rm -f "/etc/systemd/system/${MIGRATION_NEW_UNITS[$i]}.service"
    else
      if command -v rc-update >/dev/null 2>&1; then
        for _rl in default boot sysinit shutdown nonetwork; do rc-update del "${MIGRATION_NEW_UNITS[$i]}" "$_rl"; done 9>&- 7>&- >/dev/null 2>&1 || true
        if [[ "${MIGRATION_UNIT_WAS_ENABLED[$i]}" -eq 1 ]]; then
          rc-update add "${MIGRATION_OLD_UNITS[$i]}" default 9>&- 7>&- >/dev/null 2>&1 || true
        fi
      fi
      rm -f "${OPENRC_DIR:-/etc/init.d}/${MIGRATION_NEW_UNITS[$i]}"
    fi
  done
  if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload 9>&- 7>&- >/dev/null 2>&1 || true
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

# Guard for every recursive delete in install/uninstall/migration:
# only a directory that recognizably belongs to this product (an
# rsnode/<old-name> path segment, at depth >= 2, not a symlink)
# may be removed. A custom CONFIG_DIR=/srv/data purge is refused
# with a warning instead of rm -rf'ing an arbitrary tree.
safe_product_dir() {
  local dir="${1%/}"
  [[ -n "$dir" && "$dir" == /* && ! -L "$dir" ]] || return 1
  # No dot segments: /etc/rsnode/../../srv must not pass the
  # name-segment check and then delete outside the product tree.
  case "/$dir/" in
    */../*|*/./*) return 1 ;;
  esac
  # Intermediate symlink escape: judge the canonical path, not
  # the spelling. /etc/rsnode -> /srv/data canonicalizes away
  # from any product segment and is refused.
  if [[ -d "$dir" ]]; then
    local canonical
    canonical="$(CDPATH='' cd -- "$dir" 2>/dev/null && pwd -P)" || return 1
    dir="$canonical"
  fi
  case "$dir" in
    /|/etc|/var|/var/lib|/var/log|/usr|/usr/local|/usr/local/lib|/run|/home|/root|/opt|/srv)
      return 1 ;;
  esac
  # At least two path segments.
  [[ "${dir#/}" == */* ]] || return 1
  path_has_name_segment "$dir" rsnode || path_has_name_segment "$dir" "$OLD_NAME"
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
  if ! safe_product_dir "$old_dir"; then
    echo "Warning: keeping $old_dir; it is not a recognizable RsNode directory, remove it manually if intended." >&2
    MIGRATION_DIRS_DEFERRED=1
    return 0
  fi
  rm -rf -- "$old_dir"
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
  if [[ "$MIGRATION_DIRS_DEFERRED" -eq 1 ]]; then
    echo "Warning: services were not restarted, so pre-rename units and directories were kept for the running processes:" >&2
    for i in "${!MIGRATION_OLD_UNITS[@]}"; do
      echo "  kept unit: ${MIGRATION_OLD_UNITS[$i]}" >&2
    done
    # Stale numeric units too (audit13 M-J): --no-service /
    # --no-restart means do not stop running services, and a
    # stale unit may still be running a process. They are
    # removed on the next non-deferred run.
    for i in "${!MIGRATION_STALE_UNITS[@]}"; do
      echo "  kept stale unit: ${MIGRATION_STALE_UNITS[$i]}" >&2
    done
    local kept
    for kept in "$MIGRATION_OLD_CONFIG_DIR" "$MIGRATION_OLD_STATE_DIR" \
        "$MIGRATION_OLD_LOG_DIR" "$MIGRATION_OLD_RUN_DIR" "$MIGRATION_OLD_SUPPORT_DIR"; do
      if [[ -n "$kept" && -d "$kept" ]]; then
        echo "  kept directory: $kept" >&2
      fi
    done
    echo "Re-run install/upgrade with service restart to finish the rename cleanup." >&2
    # Legacy manager alias also kept while deferred: running
    # processes/scripts may still call through it.
    if [[ -n "$MIGRATION_BACKUP_DIR" ]]; then
      echo "Migration backup: $MIGRATION_BACKUP_DIR"
    fi
    return 0
  fi
  # Stale numeric units (no config, no replacement): removed
  # only on the non-deferred path.
  for i in "${!MIGRATION_STALE_UNITS[@]}"; do
    stop_unit_quietly "${MIGRATION_STALE_MANAGERS[$i]}" "${MIGRATION_STALE_UNITS[$i]}"
    if [[ "${MIGRATION_STALE_MANAGERS[$i]}" == "systemd" ]]; then
      if command -v systemctl >/dev/null 2>&1; then
        systemctl disable "${MIGRATION_STALE_UNITS[$i]}" 9>&- 7>&- >/dev/null 2>&1 || true
      fi
      rm -f "/etc/systemd/system/${MIGRATION_STALE_UNITS[$i]}.service"
    else
      if command -v rc-update >/dev/null 2>&1; then
        for _rl in default boot sysinit shutdown nonetwork; do rc-update del "${MIGRATION_STALE_UNITS[$i]}" "$_rl"; done 9>&- 7>&- >/dev/null 2>&1 || true
      fi
      rm -f "${OPENRC_DIR:-/etc/init.d}/${MIGRATION_STALE_UNITS[$i]}"
    fi
  done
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
        systemctl disable "${MIGRATION_OLD_UNITS[$i]}" 9>&- 7>&- >/dev/null 2>&1 || true
      fi
      rm -f "/etc/systemd/system/${MIGRATION_OLD_UNITS[$i]}.service"
    else
      if command -v rc-update >/dev/null 2>&1; then
        for _rl in default boot sysinit shutdown nonetwork; do rc-update del "${MIGRATION_OLD_UNITS[$i]}" "$_rl"; done 9>&- 7>&- >/dev/null 2>&1 || true
      fi
      rm -f "${OPENRC_DIR:-/etc/init.d}/${MIGRATION_OLD_UNITS[$i]}"
    fi
  done
  if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload 9>&- 7>&- >/dev/null 2>&1 || true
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
  local saved_user="${SERVICE_USER:-rsnode}" saved_group="${SERVICE_GROUP:-rsnode}" existing_group
  local _ng_saved_8; _ng_saved_8="$(shopt -p nullglob || true)"; shopt -s nullglob
  for unit_path in /etc/systemd/system/${SERVICE_NAME}-*.service; do
    [[ -f "$unit_path" ]] || continue
    unit_name="$(basename "$unit_path" .service)"
    instance_id="$(unit_instance_id "$unit_name")"
    [[ -n "$instance_id" ]] || continue
    config_path="$(node_config_path "$instance_id")"
    [[ -f "$config_path" ]] || continue
    if ! unit_file_is_ours "$unit_path" "$instance_id"; then
      echo "Warning: leaving $unit_path in place; it does not look like an RsNode service." >&2
      continue
    fi
    existing_user="$(systemd_unit_value "$unit_path" User)"
    existing_group="$(systemd_unit_value "$unit_path" Group)"
    valid_service_account "$existing_user" || existing_user=""
    SERVICE_USER="$(mapped_service_account "${existing_user:-$saved_user}")"
    if valid_service_account "$existing_group"; then
      SERVICE_GROUP="$(mapped_service_account "$existing_group")"
    else
      SERVICE_GROUP="$SERVICE_USER"
    fi
    ensure_service_account "$SERVICE_USER" "$SERVICE_GROUP"
    render_systemd_service_file "$unit_path" "$config_path" "$template"
  done
  eval "$_ng_saved_8"
  SERVICE_USER="$saved_user"
  SERVICE_GROUP="$saved_group"
  systemctl daemon-reload 9>&- 7>&- >/dev/null 2>&1 || true
}

# OpenRC twin of refresh_existing_systemd_units.
refresh_existing_openrc_units() {
  local service_path unit_name instance_id config_path
  local service_user="${SERVICE_USER:-rsnode}" service_group="${SERVICE_GROUP:-rsnode}" command_user
  [[ "$(id -u)" -eq 0 ]] || return 0
  render_migrated_units "" openrc
  local _ng_saved_9; _ng_saved_9="$(shopt -p nullglob || true)"; shopt -s nullglob
  for service_path in \
    "${OPENRC_DIR:-/etc/init.d}/${SERVICE_NAME}" \
    "${OPENRC_DIR:-/etc/init.d}/${SERVICE_NAME}-"* \
    "${OPENRC_DIR:-/etc/init.d}/${OLD_SERVICE_NAME}" \
    "${OPENRC_DIR:-/etc/init.d}/${OLD_SERVICE_NAME}-"* \
    "${OPENRC_DIR:-/etc/init.d}/${OLD_LEGACY_SERVICE_NAME}" \
    "${OPENRC_DIR:-/etc/init.d}/${OLD_LEGACY_SERVICE_NAME}-"*; do
    [[ -f "$service_path" ]] || continue
    command_user="$(openrc_command_user "$service_path")"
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
    if ! unit_file_is_ours "$service_path" "$instance_id"; then
      echo "Warning: leaving $service_path in place; it does not look like an RsNode service." >&2
      continue
    fi
    local unit_user="$service_user" unit_group="$service_group" unit_command_user
    unit_command_user="$(openrc_command_user "$service_path")"
    if [[ -n "$unit_command_user" ]]; then
      IFS=':' read -r unit_user unit_group <<<"$unit_command_user"
      unit_user="$(mapped_service_account "$unit_user")"
      unit_group="$(mapped_service_account "${unit_group:-$unit_user}")"
    fi
    ensure_service_account "$unit_user" "$unit_group"
    render_openrc_service_file "$service_path" "$instance_id" "$config_path" "$unit_user" "$unit_group"
  done
  eval "$_ng_saved_9"
}


# The manager/installer runs as root but the service runs as
# $SERVICE_USER. Every config write must hand the file (0600) and
# its directories under CONFIG_DIR (0700) to the service account,
# or the service crash-loops with "Permission denied" loading it.
# Also self-heals installs broken before this fix when called
# before service start/restart.
# audit23 M1: ancestor-symlink guard for root writes into the
# service-writable config tree. Checking only the final
# component missed machines -> /etc (root then writes/chowns
# inside the target). Full ancestor chain, like geo download.
ancestor_symlink_free() {
  local ancestor
  ancestor="$(dirname -- "$1")"
  while [[ "$ancestor" != "/" && "$ancestor" != "." ]]; do
    [[ -L "$ancestor" ]] && return 1
    ancestor="$(dirname -- "$ancestor")"
  done
  return 0
}

# audit23 M1/L01: recursive chown that never follows symlinks
# and skips hardlinked files (a planted hardlink to a system
# file must not change owner; protected_hardlinks usually
# prevents planting, this is depth).
chown_tree_safe() {
  local owner="$1" root="$2"
  [[ -d "$root" && ! -L "$root" ]] || return 0
  find "$root" -xdev \( -type d -o \( -type f -links 1 \) \) \
    -exec chown -h "$owner" {} + 2>/dev/null || true
}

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
  # audit22 M1 + audit23 M1: config tree is service-writable;
  # never let root chown/chmod follow a planted symlink or
  # symlinked ancestor (machines -> /etc), and skip hardlinks.
  # Ancestors are verified BEFORE touching the target file.
  case "$target" in */../*|*/..) return 0 ;; esac
  if ! ancestor_symlink_free "$target"; then
    return 0
  fi
  if [[ -f "$target" && ! -L "$target" \
     && "$(stat -c %h "$target" 2>/dev/null || printf '1')" -le 1 ]]; then
    chown "$owner" "$target" 2>/dev/null || true
    chmod 600 "$target" 2>/dev/null || true
  fi
  # Never walk (or chmod) outside a real config root: an empty or
  # "/" CONFIG_DIR would otherwise match every ancestor.
  [[ -n "$config_root" && "$config_root" != "/" ]] || return 0
  dir="$(dirname "$target")"
  while [[ "$dir" == "$config_root" || "$dir" == "$config_root/"* ]]; do
    # audit22 M1: a symlinked ancestor (machines -> /etc) must
    # not be chowned/chmodded through; stop the walk there.
    [[ -L "$dir" ]] && break
    [[ -d "$dir" ]] || break
    chown "$owner" "$dir" 2>/dev/null || true
    chmod 700 "$dir" 2>/dev/null || true
    [[ "$dir" == "$config_root" ]] && break
    dir="$(dirname "$dir")"
  done
  # Parent of CONFIG_DIR (e.g. /etc/rsnode) only needs traversal;
  # never loosen /etc itself for a shallow custom CONFIG_DIR.
  case "$config_root" in
    /etc/*/*) [[ -L "$(dirname "$config_root")" ]] || chmod 755 "$(dirname "$config_root")" 2>/dev/null || true ;;
  esac
}

fix_all_config_ownership() {
  local config_path config_root="${CONFIG_DIR:-}"
  config_root="${config_root%/}"
  [[ -n "$config_root" && "$config_root" != "/" ]] || return 0
  [[ -L "$config_root" || -L "$config_root/machines" ]] && return 0
  local _ng_saved_10; _ng_saved_10="$(shopt -p nullglob || true)"; shopt -s nullglob
  for config_path in "$config_root/machines/"*.toml; do
    [[ -L "$config_path" ]] && continue
    fix_config_ownership "$config_path"
  done
  eval "$_ng_saved_10"
}

render_config_file() {
  local template_path target_path panel_api panel_key machine_id escaped_api escaped_machine_id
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

  # Re-validate here, not only upstream: panel_type/node_type/
  # health_port go into sed replacements unescaped, so a caller
  # that skipped validation must not inject sed/TOML syntax.
  case "$panel_type" in
    xboard) ;;
    *) echo "render_config_file: invalid panel type: $panel_type" >&2; return 1 ;;
  esac
  case "$node_type" in
    ""|*[!A-Za-z0-9_-]*) [[ -z "$node_type" ]] || { echo "render_config_file: invalid node type" >&2; return 1; } ;;
  esac
  case "$health_port" in
    ""|*[!0-9]*) echo "render_config_file: invalid health port" >&2; return 1 ;;
  esac
  if (( ${#health_port} > 5 || 10#$health_port > 65535 )); then
    echo "render_config_file: health port out of range" >&2; return 1
  fi
  case "$machine_id" in
    ""|*[!0-9]*|0|0?*) echo "render_config_file: invalid machine/node id" >&2; return 1 ;;
  esac
  # audit21 L10: leading-zero health_port would render invalid TOML.
  health_port=$((10#$health_port))
  case "$panel_api" in
    https://*) ;;
    http://*)
      [[ "$allow_insecure_panel" -eq 1 ]] || {
        echo "render_config_file: http panel api without allow-insecure" >&2; return 1; } ;;
    *) echo "render_config_file: invalid panel api" >&2; return 1 ;;
  esac
  case "$panel_api" in
    *'"'*|*'\'*|*' '*|*'?'*|*'#'*|*'|'*|*[[:cntrl:]]*)
      echo "render_config_file: panel api contains quote/backslash/whitespace/query" >&2; return 1 ;;
  esac
  case "$panel_key" in
    *'"'*|*'\'*|*[[:cntrl:]]*) echo "render_config_file: panel key contains quote/backslash/control" >&2; return 1 ;;
  esac
  if [[ -L "$template_path" || ! -f "$template_path" \
      || "$(stat -c %h "$template_path" 2>/dev/null || echo 0)" != "1" ]]; then
    echo "render_config_file: template is symlinked/hardlinked/missing" >&2; return 1
  fi

  # audit23 M1: refuse symlinked target/ancestors before mktemp.
  if [[ -L "$target_path" ]] || ! ancestor_symlink_free "$target_path"; then
    echo "Refusing to write config through a symlinked path: $target_path" >&2
    return 1
  fi
  escaped_api="$(sed_escape "$panel_api")"
  escaped_machine_id="$(sed_escape "$machine_id")"

  # Render fully to a temp file and rename once: a failed render
  # must not truncate or half-edit the existing instance config.
  # The panel key never enters any child argv (ps-visible): it
  # reaches awk through the environment only.
  local tmp_path
  tmp_path="$(mktemp "$(dirname "$target_path")/.rsnode-config.XXXXXX")" || return 1
  chmod 600 "$tmp_path"
  if ! sed \
    -e "s#type = \"xboard\"#type = \"$panel_type\"#g" \
    -e "s#api = \"https://xboard.example.com\"#api = \"$escaped_api\"#g" \
    -e "s#machine_id = 1#machine_id = $escaped_machine_id#g" \
    -e "s#^health_port = 65530#health_port = $health_port#g" \
    "$template_path" > "$tmp_path"; then
    rm -f "$tmp_path"
    return 1
  fi
  # Placeholder check BEFORE inserting the key, so a key that
  # itself contains "replace-me" is not a false reject.
  # audit22 L10: machine_id placeholder must actually have
  # been replaced (template drift left machine_id = 1).
  if grep -q 'xboard\.example\.com' "$tmp_path" \
    || ! grep -q 'key = "replace-me"' "$tmp_path" \
    || ! grep -Eq "^machine_id = ${machine_id}([[:space:]]|#|$)" "$tmp_path"; then
    echo "Config template placeholders were not replaced; refusing to write $target_path" >&2
    rm -f "$tmp_path"
    return 1
  fi
  local key_tmp
  key_tmp="$(mktemp "$(dirname "$target_path")/.rsnode-config.XXXXXX")" || { rm -f "$tmp_path"; return 1; }
  chmod 600 "$key_tmp"
  if ! RSNODE_RENDER_KEY="$panel_key" awk '
    $0 == "key = \"replace-me\"" {
      print "key = \"" ENVIRON["RSNODE_RENDER_KEY"] "\""
      next
    }
    { print }
  ' "$tmp_path" > "$key_tmp"; then
    rm -f "$tmp_path" "$key_tmp"
    return 1
  fi
  mv "$key_tmp" "$tmp_path"
  if [[ "$mode" == "node" ]]; then
    # Node mode binds by node_id (+ server_token as key) instead
    # of machine_id. node_type was charset-validated upstream.
    sed -i "s#^machine_id = .*#node_id = $escaped_machine_id#" "$tmp_path"
    # audit22 L10: node-mode conversion must have happened.
    if ! grep -Eq "^node_id = ${machine_id}([[:space:]]|#|$)" "$tmp_path" \
      || grep -Eq '^machine_id = ' "$tmp_path"; then
      echo "Config template node_id conversion failed; refusing to write $target_path" >&2
      rm -f "$tmp_path"
      return 1
    fi
    if [[ -n "$node_type" ]]; then
      sed -i "/^node_id = /a node_type = \"$node_type\"" "$tmp_path"
    fi
  fi
  if ! grep -Eq '^[[:space:]]*type[[:space:]]*=[[:space:]]*"' "$tmp_path"; then
    sed -i "/^\[panel\]/a type = \"$panel_type\"" "$tmp_path"
  fi
  if ! grep -Eq '^[[:space:]]*health_port[[:space:]]*=[[:space:]]*[0-9]' "$tmp_path"; then
    sed -i "1i health_port = $health_port" "$tmp_path"
  fi
  if [[ "$allow_insecure_panel" -eq 1 ]] && ! grep -q '^[[:space:]]*allow_insecure_panel[[:space:]]*=' "$tmp_path"; then
    sed -i -e "/^machine_id = /a allow_insecure_panel = true" -e "/^node_id = /a allow_insecure_panel = true" "$tmp_path"
  fi
  chmod 600 "$tmp_path"
  if [[ -d "$target_path" ]]; then
    rm -f "$tmp_path"
    echo "Refusing to write config onto a directory: $target_path" >&2
    return 1
  fi
  mv "$tmp_path" "$target_path"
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
  # audit29 M13: regular, non-empty, non-symlink only; a
  # directory/empty shadow must not hide the real binary.
  if [[ -f "$1/rsnode" && -x "$1/rsnode" && -s "$1/rsnode" && ! -L "$1/rsnode" ]]; then
    printf '%s\n' "$1/rsnode"
  elif [[ -f "$1/${OLD_NAME}" && -x "$1/${OLD_NAME}" && -s "$1/${OLD_NAME}" && ! -L "$1/${OLD_NAME}" ]]; then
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
    "$PREFIX/bin/${OLD_NAME}" \
    "$PREFIX/bin/${OLD_LEGACY_SERVICE_NAME}" \
    "$PREFIX/bin/${SERVICE_NAME}-anytls"; do
    # audit28 M12 + audit29 M13: directory/symlink/empty
    # shadows must not hide a later real binary.
    if [[ -f "$candidate" && -x "$candidate" && -s "$candidate" && ! -L "$candidate" ]]; then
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
  local runtime_binary installed_binary _preseed_tmp
  runtime_binary="$(runtime_binary_path)"
  # audit26 M4: a symlinked leaf is never trusted or written
  # through (dangling or executable).
  if [[ -L "$runtime_binary" ]]; then
    echo "Refusing symlinked runtime binary: $runtime_binary" >&2
    return 1
  fi
  # audit27: a directory is -x too; only a regular file counts.
  # audit29 M13: an empty canonical is a shadow, not a binary;
  # fall through and seed over it from the old binary.
  [[ -f "$runtime_binary" && -x "$runtime_binary" && -s "$runtime_binary" ]] && return 0
  if [[ -e "$runtime_binary" && ! -f "$runtime_binary" ]]; then
    echo "Refusing non-regular runtime binary path: $runtime_binary" >&2
    return 1
  fi
  installed_binary="$(installed_runtime_binary_path)"
  if [[ "$installed_binary" == "$runtime_binary" && ! -f "$runtime_binary" ]]; then
    echo "Warning: no installed runtime binary found to preseed $runtime_binary" >&2
  fi
  if [[ -f "$installed_binary" && -x "$installed_binary" && -s "$installed_binary" && ! -L "$installed_binary" && "$installed_binary" != "$runtime_binary" ]]; then
    if [[ -L "$(support_root_dir)" ]] || ! ancestor_symlink_free "$runtime_binary"; then
      echo "Refusing symlinked support directory: $(support_root_dir)" >&2
      return 1
    fi
    install -d "$(support_root_dir)"
    _preseed_tmp="$(mktemp "$(support_root_dir)/.rsnode-preseed.XXXXXX")" || return 1
    if install -m 0755 "$installed_binary" "$_preseed_tmp" && [[ ! -L "$runtime_binary" ]]; then
      mv -f "$_preseed_tmp" "$runtime_binary"
    else
      rm -f "$_preseed_tmp"
      return 1
    fi
  fi
}

# Remove pre-rename binaries after a successful install/upgrade.
# If some unit/service script still references an old path (e.g. a
# unit we could not rewrite), keep it and say so instead of
# breaking that service on its next restart.
remove_legacy_runtime_binary() {
  # audit25 L20: deferred migration (no-restart/non-root/no
  # manager) keeps old binaries for still-running processes.
  if migration_deferred_intent; then
    return 0
  fi
  # Even when migration cleanup is deferred, a pre-rename
  # binary that no unit references any more is removed; one
  # still referenced by a kept old unit stays (checked below),
  # so running processes and rollback keep their binary.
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
    local _ng_saved_11; _ng_saved_11="$(shopt -p nullglob || true)"; shopt -s nullglob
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
    eval "$_ng_saved_11"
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
  [[ -n "$dir" && -e "$dir" ]] || return 0
  if ! safe_product_dir "$dir"; then
    echo "Warning: keeping $dir; it is not a recognizable RsNode directory, remove it manually if intended." >&2
    return 0
  fi
  rm -rf -- "$dir"
  parent="$(dirname "$dir")"
  case "$(basename "$parent")" in
    rsnode|"$OLD_NAME") rmdir "$parent" >/dev/null 2>&1 || true ;;
  esac
}

write_manager_install_env() {
  local target tmp_target
  target="$1"

  if [[ -L "$target" || -d "$target" ]] || ! ancestor_symlink_free "$target"; then
    echo "Refusing to write install.env onto a directory: $target" >&2
    return 1
  fi
  # audit16 L08: write beside + rename, so a symlink/hardlink
  # swapped in after the check is replaced, not written through.
  tmp_target="$(mktemp "$(dirname -- "$target")/.install-env.XXXXXX")" || return 1
  {
    printf 'PREFIX=%q\n' "$PREFIX"
    printf 'CONFIG_DIR=%q\n' "$CONFIG_DIR"
    printf 'STATE_DIR=%q\n' "$STATE_DIR"
    printf 'SERVICE_NAME=%q\n' "$SERVICE_NAME"
    printf 'LEGACY_SERVICE_NAME=%q\n' "$LEGACY_SERVICE_NAME"
    printf 'SERVICE_USER=%q\n' "${SERVICE_USER:-rsnode}"
    printf 'SERVICE_GROUP=%q\n' "${SERVICE_GROUP:-${SERVICE_USER:-rsnode}}"
    if [[ -n "${LOG_DIR:-}" ]]; then
      printf 'LOG_DIR=%q\n' "$LOG_DIR"
    fi
    if [[ -n "${RUN_DIR:-}" ]]; then
      printf 'RUN_DIR=%q\n' "$RUN_DIR"
    fi
    if [[ -n "${OPENRC_DIR:-}" ]]; then
      printf 'OPENRC_DIR=%q\n' "$OPENRC_DIR"
    fi
  } > "$tmp_target" || { rm -f "$tmp_target"; return 1; }
  if [[ -L "$target" || -d "$target" ]]; then
    rm -f "$tmp_target"
    echo "Refusing to write install.env onto a directory: $target" >&2
    return 1
  fi
  # audit21 L10: paths only, no secrets -- readable by a
  # non-root manager invocation.
  chmod 644 "$tmp_target"
  mv -f "$tmp_target" "$target"
}

write_management_script() {
  local target tmp_target
  target="$1"
  if [[ -d "$target" ]] || ! ancestor_symlink_free "$target"; then
    echo "Refusing to write manager script through symlinked path: $target" >&2
    return 1
  fi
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

SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# Command name is lowercase rsnode. OLD_NAME is the
# pre-rename spelling,
# kept only so a not-yet-migrated install (old units, support dir
# or binary) stays manageable until install/upgrade migrates it;
# the placeholder is filled in by write_management_script.
PROG_NAME="rsnode"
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
(xbnode-style, items 0-16) on a terminal.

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

  uninstall [--all] [--purge] [--yes]
      Remove the whole installation. Without --purge the instance
      configs and state are preserved for a later reinstall; with
      --purge they are deleted too. Asks for confirmation unless
      --yes is given.
  uninstall [--panel-type xboard|pxboard] [--machine-id <id> | --node-id <id> | --instance-id <id> | --machine <url> <key> <id> | --node <url> <key> <id>]
      Remove one instance.

  bind add-node --panel-url <url> --token <server_token> --node-id <id> [--node-type <type>]
      Bind a single node (node mode); validates against the panel,
      writes the instance config and (re)starts its service.
  bind add-machine --panel-url <url> --token <key> --machine-id <id> [--panel-type xboard]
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
  - Legacy PxBoard machine (uninstall/cleanup only), for example: pxboard-1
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
  if [[ -f "$SCRIPT_DIR/install.sh" && -f "$SCRIPT_DIR/lib/install-common.sh" \
      && ! -L "$SCRIPT_DIR/install.sh" && ! -L "$SCRIPT_DIR/lib/install-common.sh" ]]; then
    if (( EUID != 0 )) \
        || [[ "$(stat -c %u "$SCRIPT_DIR/install.sh" 2>/dev/null || echo x)" == "0" ]]; then
      SUPPORT_DIR="$SCRIPT_DIR"
      return
    fi
  fi

  local prefix_candidate candidate
  # audit24 L22: physical path -- a symlinked manager
  # location must resolve to the real support tree.
  prefix_candidate="$(CDPATH='' cd -- "$SCRIPT_DIR/.." && pwd -P)"
  for candidate in \
    "$prefix_candidate/lib/rsnode" \
    "$prefix_candidate/lib/${OLD_NAME}" \
    "$DEFAULT_PREFIX/lib/rsnode" \
    "$DEFAULT_PREFIX/lib/${OLD_NAME}"; do
    if [[ -f "$candidate/install.sh" && -f "$candidate/lib/install-common.sh" \
        && ! -L "$candidate/install.sh" && ! -L "$candidate/lib/install-common.sh" ]]; then
      if (( EUID == 0 )) \
          && [[ "$(stat -c %u "$candidate/install.sh" 2>/dev/null || echo x)" != "0" ]]; then
        continue
      fi
      SUPPORT_DIR="$candidate"
      return
    fi
  done

  SUPPORT_DIR="$SCRIPT_DIR"
}

# install.env is data, not code: it is written with printf %q
# by write_manager_install_env, but it must never be sourced —
# a writable support dir would otherwise turn the next root
# manager run into code execution. Decode the %q forms
# (backslash escapes, $'...' with \n/\t/octal escapes, '' for
# empty) plus plain hand-written values, without eval/source
# and without any expansion. Anything that is not a plain
# value (unescaped shell metacharacters, $(...), backticks)
# is rejected line-by-line. Result in INSTALL_ENV_DECODED.
decode_install_env_value() {
  local raw="$1" out="" ch next i digits value
  INSTALL_ENV_DECODED=""
  case "$raw" in
    *'\x00'*|*'\000'*|*'\0'*) return 1 ;;
  esac
  if [[ "${raw:0:2}" == "\$'" && "${raw: -1}" == "'" && ${#raw} -ge 3 ]]; then
    raw="${raw:2:${#raw}-3}"
    i=0
    while (( i < ${#raw} )); do
      ch="${raw:i:1}"
      if [[ "$ch" != '\' ]]; then
        out+="$ch"
        i=$((i + 1))
        continue
      fi
      i=$((i + 1))
      (( i < ${#raw} )) || return 1
      next="${raw:i:1}"
      case "$next" in
        n) out+=$'\n' ;;
        t) out+=$'\t' ;;
        r) out+=$'\r' ;;
        a) out+=$'\a' ;;
        b) out+=$'\b' ;;
        e|E) out+=$'\e' ;;
        f) out+=$'\f' ;;
        v) out+=$'\v' ;;
        '\'|"'"|'"'|'?') out+="$next" ;;
        x)
          digits="${raw:i+1:1}"
          [[ "$digits" =~ ^[0-9A-Fa-f]$ ]] || return 1
          if [[ "${raw:i+2:1}" =~ ^[0-9A-Fa-f]$ ]]; then
            digits+="${raw:i+2:1}"
          fi
          value=$((16#$digits))
          printf -v ch "$(printf '\\%03o' "$value")"
          out+="$ch"
          i=$((i + ${#digits}))
          ;;
        [0-7])
          digits="$next"
          while (( ${#digits} < 3 )) && [[ "${raw:i+1:1}" =~ [0-7] ]]; do
            digits+="${raw:i+1:1}"
            i=$((i + 1))
          done
          value=$((8#$digits))
          (( value <= 255 )) || return 1
          printf -v ch "$(printf '\\%03o' "$value")"
          out+="$ch"
          ;;
        *) return 1 ;;
      esac
      i=$((i + 1))
    done
  elif [[ "${raw:0:1}" == "'" && "${raw: -1}" == "'" && ${#raw} -ge 2 ]]; then
    out="${raw:1:${#raw}-2}"
  elif [[ "${raw:0:1}" == '"' && "${raw: -1}" == '"' && ${#raw} -ge 2 ]]; then
    raw="${raw:1:${#raw}-2}"
    i=0
    while (( i < ${#raw} )); do
      ch="${raw:i:1}"
      case "$ch" in
        '\')
          next="${raw:i+1:1}"
          case "$next" in
            '$'|'`'|'"'|'\') out+="$next"; i=$((i + 2)) ;;
            *) out+="$ch"; i=$((i + 1)) ;;
          esac
          ;;
        '$'|'`') return 1 ;;
        *) out+="$ch"; i=$((i + 1)) ;;
      esac
    done
  else
    i=0
    while (( i < ${#raw} )); do
      ch="${raw:i:1}"
      case "$ch" in
        '\')
          (( i + 1 < ${#raw} )) || return 1
          out+="${raw:i+1:1}"
          i=$((i + 2))
          ;;
        ';'|'|'|'&'|'$'|'`'|'('|')'|'<'|'>') return 1 ;;
        *) out+="$ch"; i=$((i + 1)) ;;
      esac
    done
  fi
  INSTALL_ENV_DECODED="$out"
}

parse_install_env() {
  local env_path="$1" line key raw owner
  if [[ -L "$env_path" ]]; then
    echo "Warning: ignoring symlinked install.env: $env_path" >&2
    return 0
  fi
  [[ -f "$env_path" ]] || return 0
  if (( EUID == 0 )); then
    # audit24 L22: stat failure, non-root owner, group/other
    # writable mode, or an ACL write grant all fail closed --
    # a root-owned 666 install.env let the service user
    # rewrite PREFIX/CONFIG_DIR for the next root manager run.
    if [[ -L "$(dirname -- "$env_path")" ]]; then
      echo "Warning: ignoring install.env under symlinked directory" >&2
      return 0
    fi
    owner="$(stat -c %u "$env_path" 2>/dev/null || stat -f %u "$env_path" 2>/dev/null || true)"
    local _env_mode
    _env_mode="$(stat -c %a "$env_path" 2>/dev/null || stat -f %Lp "$env_path" 2>/dev/null || true)"
    if [[ "$owner" != "0" ]]; then
      echo "Warning: ignoring install.env not owned by root: $env_path" >&2
      return 0
    fi
    if [[ ! "$_env_mode" =~ ^[0-7]+$ ]] || (( (8#$_env_mode & 8#022) != 0 )); then
      echo "Warning: ignoring group/other-writable install.env: $env_path" >&2
      return 0
    fi
    if command -v getfacl >/dev/null 2>&1; then
      local _env_acl
      if ! _env_acl="$(getfacl -cp "$env_path" 2>/dev/null)" \
          || printf '%s\n' "$_env_acl" | grep -Eq '^(user|group):[^:]+:.*w'; then
        echo "Warning: ignoring install.env with an ACL write grant: $env_path" >&2
        return 0
      fi
    fi
  fi
  local _seen_env_keys=" "
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    if [[ "$line" =~ ^[[:space:]]*$ || "$line" =~ ^[[:space:]]*# ]]; then
      continue
    fi
    if [[ ! "$line" =~ ^([A-Z_][A-Z0-9_]*)=(.*)$ ]]; then
      echo "Warning: ignoring malformed install.env line" >&2
      continue
    fi
    key="${BASH_REMATCH[1]}"
    raw="${BASH_REMATCH[2]}"
    case "$key" in
      PREFIX|CONFIG_DIR|STATE_DIR|SERVICE_NAME|LEGACY_SERVICE_NAME|SERVICE_USER|SERVICE_GROUP|LOG_DIR|RUN_DIR|OPENRC_DIR) ;;
      *)
        echo "Warning: ignoring unknown install.env key: $key" >&2
        continue
        ;;
    esac
    case "$_seen_env_keys" in
      *" $key "*)
        echo "Warning: ignoring duplicate install.env key: $key" >&2
        continue ;;
    esac
    _seen_env_keys+=" $key "
    if ! decode_install_env_value "$raw"; then
      echo "Warning: ignoring install.env $key with unsafe value" >&2
      continue
    fi
    printf -v "$key" '%s' "$INSTALL_ENV_DECODED"
  done < "$env_path"
}

load_install_env() {
  local env_path
  env_path="$SUPPORT_DIR/install.env"
  parse_install_env "$env_path"

  if [[ -z "$PREFIX" ]]; then
    if [[ "$SUPPORT_DIR" == */lib/rsnode || "$SUPPORT_DIR" == */lib/${OLD_NAME} ]]; then
      PREFIX="$(CDPATH='' cd -- "$SUPPORT_DIR/../.." && pwd)"
    else
      PREFIX="$DEFAULT_PREFIX"
    fi
  fi
  CONFIG_DIR="${CONFIG_DIR:-$DEFAULT_CONFIG_DIR}"
  STATE_DIR="${STATE_DIR:-$DEFAULT_STATE_DIR}"
  LOG_DIR="${LOG_DIR:-$DEFAULT_LOG_DIR}"
  RUN_DIR="${RUN_DIR:-$DEFAULT_RUN_DIR}"
  OPENRC_DIR="${OPENRC_DIR:-/etc/init.d}"
  # audit22 L10: install.env paths must be absolute (root
  # manager must not depend on cwd) and OPENRC_DIR normalized.
  local _dir_var
  for _dir_var in PREFIX CONFIG_DIR STATE_DIR LOG_DIR RUN_DIR; do
    if [[ "${!_dir_var}" != /* || "${!_dir_var}" == "/" ]]; then
      echo "Warning: install.env $_dir_var is not absolute; using default." >&2
      case "$_dir_var" in
        PREFIX) PREFIX="$DEFAULT_PREFIX" ;;
        CONFIG_DIR) CONFIG_DIR="$DEFAULT_CONFIG_DIR" ;;
        STATE_DIR) STATE_DIR="$DEFAULT_STATE_DIR" ;;
        LOG_DIR) LOG_DIR="$DEFAULT_LOG_DIR" ;;
        RUN_DIR) RUN_DIR="$DEFAULT_RUN_DIR" ;;
      esac
    fi
  done
  while [[ "$OPENRC_DIR" == */ && "$OPENRC_DIR" != "/" ]]; do OPENRC_DIR="${OPENRC_DIR%/}"; done
  if [[ -z "$OPENRC_DIR" || "$OPENRC_DIR" == "/" || "$OPENRC_DIR" != /* ]]; then
    OPENRC_DIR="/etc/init.d"
  fi
  # A pre-rename install.env names the old service; canonicalize
  # it (discovery below still finds the old units until migrated).
  # audit24 L22: SERVICE_NAME enters unit globs/selectors;
  # only a plain unit-name shape is accepted.
  if [[ -n "${SERVICE_NAME:-}" && ! "$SERVICE_NAME" =~ ^[A-Za-z0-9]([A-Za-z0-9_-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9_-]*[A-Za-z0-9])?)*$ ]]; then
    echo "Warning: ignoring invalid SERVICE_NAME in install.env." >&2
    SERVICE_NAME=""
  fi
  if [[ -n "${LEGACY_SERVICE_NAME:-}" && ! "$LEGACY_SERVICE_NAME" =~ ^[A-Za-z0-9]([A-Za-z0-9_-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9_-]*[A-Za-z0-9])?)*$ ]]; then
    LEGACY_SERVICE_NAME=""
  fi
  if [[ -z "${SERVICE_NAME:-}" || "$SERVICE_NAME" == "$OLD_SERVICE_NAME" ]]; then
    SERVICE_NAME="rsnode"
  fi
  if [[ -z "${LEGACY_SERVICE_NAME:-}" || "$LEGACY_SERVICE_NAME" == "$OLD_LEGACY_SERVICE_NAME" ]]; then
    LEGACY_SERVICE_NAME="${SERVICE_NAME}-anytls"
  fi
  # audit27: trailing '-' / overlong names are not valid
  # account names on common useradd implementations.
  if [[ ! "${SERVICE_USER:-}" =~ ^[A-Za-z_]([A-Za-z0-9_.-]*[A-Za-z0-9_])?$ ]] || [[ ${#SERVICE_USER} -gt 32 ]]; then SERVICE_USER="rsnode"; fi
  if [[ ! "${SERVICE_GROUP:-}" =~ ^[A-Za-z_]([A-Za-z0-9_.-]*[A-Za-z0-9_])?$ ]] || [[ ${#SERVICE_GROUP} -gt 32 ]]; then SERVICE_GROUP="$SERVICE_USER"; fi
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
    "$PREFIX/lib/${OLD_NAME}/${OLD_NAME}" \
    "$PREFIX/bin/rsnode" \
    "$PREFIX/bin/${OLD_NAME}" \
    "$PREFIX/bin/${OLD_LEGACY_SERVICE_NAME}" \
    "$PREFIX/bin/${SERVICE_NAME}-anytls"; do
    if [[ -f "$candidate" && -x "$candidate" && -s "$candidate" && ! -L "$candidate" ]]; then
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

  local _ng_saved_12; _ng_saved_12="$(shopt -p nullglob || true)"; shopt -s nullglob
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
  eval "$_ng_saved_12"
  return "$found"
}

discover_openrc_units() {
  local service_path unit_name found=1
  if ! command -v rc-service >/dev/null 2>&1; then
    return 1
  fi

  local _ng_saved_13; _ng_saved_13="$(shopt -p nullglob || true)"; shopt -s nullglob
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
  eval "$_ng_saved_13"
  return "$found"
}

# audit18 M1: usable = binary + actually running, matching
# upgrade.sh. A systemctl binary on an OpenRC host (systemd
# package installed, systemd not init) used to shadow the
# real OpenRC instances in every manager action.
systemd_usable() {
  command -v systemctl >/dev/null 2>&1 \
    && [[ -d "${RSNODE_SYSTEMD_RUNTIME_DIR:-/run/systemd/system}" ]]
}

openrc_usable() {
  command -v rc-service >/dev/null 2>&1 \
    && command -v rc-update >/dev/null 2>&1 \
    && command -v start-stop-daemon >/dev/null 2>&1
}

discover_units() {
  local -a systemd_units=() openrc_units=()
  DISCOVERED_UNITS=()
  discover_systemd_units || true
  systemd_units=("${DISCOVERED_UNITS[@]}")
  DISCOVERED_UNITS=()
  discover_openrc_units || true
  openrc_units=("${DISCOVERED_UNITS[@]}")
  DISCOVERED_UNITS=()

  if systemd_usable && [[ ${#systemd_units[@]} -gt 0 ]]; then
    SERVICE_MANAGER="systemd"
  elif openrc_usable && [[ ${#openrc_units[@]} -gt 0 ]]; then
    SERVICE_MANAGER="openrc"
  elif systemd_usable; then
    SERVICE_MANAGER="systemd"
  elif openrc_usable; then
    SERVICE_MANAGER="openrc"
  elif [[ ${#openrc_units[@]} -gt 0 && ${#systemd_units[@]} -eq 0 ]]; then
    SERVICE_MANAGER="openrc"
  elif [[ ${#systemd_units[@]} -gt 0 ]]; then
    SERVICE_MANAGER="systemd"
  elif command -v systemctl >/dev/null 2>&1; then
    SERVICE_MANAGER="systemd"
  elif command -v rc-service >/dev/null 2>&1; then
    SERVICE_MANAGER="openrc"
  else
    SERVICE_MANAGER="none"
  fi

  # audit18 M1/L15: both managers have units -- the other
  # side is not discovered/restarted, say so instead of
  # silently shadowing it.
  if [[ ${#systemd_units[@]} -gt 0 && ${#openrc_units[@]} -gt 0 ]]; then
    echo "Warning: RsNode units exist for both systemd (${systemd_units[*]}) and OpenRC (${openrc_units[*]}); using ${SERVICE_MANAGER} only." >&2
  fi

  case "$SERVICE_MANAGER" in
    systemd) DISCOVERED_UNITS=("${systemd_units[@]}") ;;
    openrc) DISCOVERED_UNITS=("${openrc_units[@]}") ;;
  esac
  dedupe_discovered_units
}

selector_matches_unit() {
  local selector unit
  selector="$1"
  unit="$2"
  [[ -n "$selector" ]] || return 1
  # Pure-numeric selector must not prefix-match any panel's
  # instance for that id; prefix forms need a dash.
  if [[ "$selector" =~ ^[0-9]+$ ]]; then
    [[ "$unit" == "$selector" \
      || "$unit" == "${SERVICE_NAME}-${selector}" \
      || "$unit" == "${LEGACY_SERVICE_NAME}-${selector}" \
      || "$unit" == "${OLD_SERVICE_NAME}-${selector}" \
      || "$unit" == "${OLD_LEGACY_SERVICE_NAME}-${selector}" ]]
    return
  fi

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
  # audit24 L22: the manager executes this as root; a
  # symlinked / foreign-owned / group-other-writable helper
  # (or symlinked ancestor) is refused.
  if [[ -L "$helper" ]] || ! ancestor_symlink_free "$helper"; then
    echo "Refusing symlinked helper script: $helper" >&2
    exit 1
  fi
  if (( EUID == 0 )); then
    local _h_owner _h_mode
    _h_owner="$(stat -c %u "$helper" 2>/dev/null || stat -f %u "$helper" 2>/dev/null || true)"
    _h_mode="$(stat -c %a "$helper" 2>/dev/null || stat -f %Lp "$helper" 2>/dev/null || true)"
    if [[ "$_h_owner" != "0" ]] \
        || [[ ! "$_h_mode" =~ ^[0-7]+$ ]] \
        || (( (8#$_h_mode & 8#022) != 0 )); then
      echo "Refusing helper script not root-owned/protected: $helper" >&2
      exit 1
    fi
    # audit25 L19: ancestor dirs too (non-root-owned or
    # group/other-writable non-sticky ancestor can swap the
    # helper after this check).
    local _h_dir _h_downer _h_dmode
    _h_dir="$(dirname -- "$helper")"
    while [[ "$_h_dir" != "/" && "$_h_dir" != "." ]]; do
      _h_downer="$(stat -c %u "$_h_dir" 2>/dev/null || stat -f %u "$_h_dir" 2>/dev/null || echo x)"
      _h_dmode="$(stat -c %a "$_h_dir" 2>/dev/null || stat -f %Lp "$_h_dir" 2>/dev/null || echo x)"
      if [[ "$_h_downer" != "0" ]] \
          || { [[ "$_h_dmode" =~ ^[0-7]+$ ]] && (( (8#$_h_dmode & 8#022) != 0 )) && (( (8#$_h_dmode & 8#1000) == 0 )); }; then
        echo "Refusing helper under unprotected ancestor $_h_dir: $helper" >&2
        exit 1
      fi
      _h_dir="$(dirname -- "$_h_dir")"
    done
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
  # Lock here so every entry point (CLI, interactive menu,
  # bind) serializes against concurrent install/upgrade/
  # uninstall. Subshell: the lock fd closes when the helper
  # returns, so a menu session does not hold it afterwards.
  # When the CLI path already acquired it, the HELD guard
  # makes the subshell acquisition a no-op.
  (
    acquire_install_lock
    # shellcheck disable=SC2097,SC2098 # group default reads parent SERVICE_USER; prefix vars reach helper only
    SERVICE_NAME="$SERVICE_NAME" LEGACY_SERVICE_NAME="$LEGACY_SERVICE_NAME" SERVICE_USER="${SERVICE_USER:-rsnode}" SERVICE_GROUP="${SERVICE_GROUP:-${SERVICE_USER:-rsnode}}" bash "$helper" --prefix "$PREFIX" --config-dir "$CONFIG_DIR" --state-dir "$STATE_DIR" --log-dir "$LOG_DIR" --run-dir "$RUN_DIR" --openrc-dir "$OPENRC_DIR" "$@"
  )
}

run_uninstall() {
  local helper
  helper="$(preferred_install_helper)"
  require_helper_script "$helper"
  (
    acquire_install_lock
    # shellcheck disable=SC2097,SC2098 # group default reads parent SERVICE_USER; prefix vars reach helper only
    SERVICE_NAME="$SERVICE_NAME" LEGACY_SERVICE_NAME="$LEGACY_SERVICE_NAME" SERVICE_USER="${SERVICE_USER:-rsnode}" SERVICE_GROUP="${SERVICE_GROUP:-${SERVICE_USER:-rsnode}}" bash "$helper" --prefix "$PREFIX" --config-dir "$CONFIG_DIR" --state-dir "$STATE_DIR" --log-dir "$LOG_DIR" --run-dir "$RUN_DIR" --openrc-dir "$OPENRC_DIR" --uninstall "$@"
  )
}

# Manager copy of the installer's fix_config_ownership (the
# manager script is generated from this heredoc and cannot see
# installer-section functions). Keep in sync; the manager never
# creates the service account, that is the installer's job.
# audit23 M1: ancestor-symlink guard for root writes into the
# service-writable config tree. Checking only the final
# component missed machines -> /etc (root then writes/chowns
# inside the target). Full ancestor chain, like geo download.
ancestor_symlink_free() {
  local ancestor
  ancestor="$(dirname -- "$1")"
  while [[ "$ancestor" != "/" && "$ancestor" != "." ]]; do
    [[ -L "$ancestor" ]] && return 1
    ancestor="$(dirname -- "$ancestor")"
  done
  return 0
}

# audit23 M1/L01: recursive chown that never follows symlinks
# and skips hardlinked files (a planted hardlink to a system
# file must not change owner; protected_hardlinks usually
# prevents planting, this is depth).
chown_tree_safe() {
  local owner="$1" root="$2"
  [[ -d "$root" && ! -L "$root" ]] || return 0
  find "$root" -xdev \( -type d -o \( -type f -links 1 \) \) \
    -exec chown -h "$owner" {} + 2>/dev/null || true
}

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
  # audit22 M1 + audit23 M1: config tree is service-writable;
  # never let root chown/chmod follow a planted symlink or
  # symlinked ancestor (machines -> /etc), and skip hardlinks.
  # Ancestors are verified BEFORE touching the target file.
  case "$target" in */../*|*/..) return 0 ;; esac
  if ! ancestor_symlink_free "$target"; then
    return 0
  fi
  if [[ -f "$target" && ! -L "$target" \
     && "$(stat -c %h "$target" 2>/dev/null || printf '1')" -le 1 ]]; then
    chown "$owner" "$target" 2>/dev/null || true
    chmod 600 "$target" 2>/dev/null || true
  fi
  [[ -n "$config_root" && "$config_root" != "/" ]] || return 0
  dir="$(dirname "$target")"
  while [[ "$dir" == "$config_root" || "$dir" == "$config_root/"* ]]; do
    # audit22 M1: a symlinked ancestor (machines -> /etc) must
    # not be chowned/chmodded through; stop the walk there.
    [[ -L "$dir" ]] && break
    [[ -d "$dir" ]] || break
    chown "$owner" "$dir" 2>/dev/null || true
    chmod 700 "$dir" 2>/dev/null || true
    [[ "$dir" == "$config_root" ]] && break
    dir="$(dirname "$dir")"
  done
  case "$config_root" in
    /etc/*/*) [[ -L "$(dirname "$config_root")" ]] || chmod 755 "$(dirname "$config_root")" 2>/dev/null || true ;;
  esac
}

fix_all_config_ownership() {
  local config_path config_root="${CONFIG_DIR:-}"
  config_root="${config_root%/}"
  [[ -n "$config_root" && "$config_root" != "/" ]] || return 0
  [[ -L "$config_root" || -L "$config_root/machines" ]] && return 0
  local _ng_saved_14; _ng_saved_14="$(shopt -p nullglob || true)"; shopt -s nullglob
  for config_path in "$config_root/machines/"*.toml; do
    [[ -L "$config_path" ]] && continue
    fix_config_ownership "$config_path"
  done
  eval "$_ng_saved_14"
}

perform_service_action_locked() {
  local action unit
  action="$1"
  shift
  # audit31 M31-S3: resolve first -- a typo'd selector
  # must not rewrite every instance config's owner/mode
  # before failing.
  resolve_targets "$@"
  if [[ "$action" == "start" || "$action" == "restart" ]]; then
    fix_all_config_ownership
  fi

  case "$SERVICE_MANAGER" in
    systemd)
      systemctl "$action" "${RESOLVED_UNITS[@]}" 9>&- 7>&-
      ;;
    openrc)
      for unit in "${RESOLVED_UNITS[@]}"; do
        rc-service "$unit" "$action" 9>&- 7>&-
      done
      ;;
    *)
      echo "No supported service manager was detected on this host." >&2
      exit 1
      ;;
  esac
}

show_logs() {
  local follow lines unit log_path lines_set="" help_seen=0
  follow=0
  lines=100
  local -a selectors=()
  local -a log_files=()

  while [[ $# -gt 0 ]]; do
    case "$1" in
      -h|--help)
        # audit32 L32-5-4: help does not mask an unknown
        # flag or bogus selector elsewhere on the line.
        if [[ "$help_seen" -eq 1 ]]; then
          echo "--help was given more than once" >&2; exit 1
        fi
        help_seen=1
        shift
        ;;
      -f|--follow)
        [[ "$follow" -eq 0 ]] || { echo "duplicate flag: $1" >&2; exit 1; }
        follow=1
        shift
        ;;
      -n|--lines)
        if [[ $# -lt 2 ]]; then
          echo "Missing value for $1" >&2
          exit 1
        fi
        [[ -z "${lines_set:-}" ]] || { echo "duplicate flag: $1" >&2; exit 1; }
        lines_set=1
        lines="$2"
        shift 2
        ;;
      -n=*|--lines=*)
        [[ -z "${lines_set:-}" ]] || { echo "duplicate flag: ${1%%=*}" >&2; exit 1; }
        lines_set=1
        lines="${1#*=}"
        shift
        ;;
      -*)
        echo "unknown logs flag: $1" >&2
        exit 1
        ;;
      "")
        echo "empty selector argument" >&2
        exit 1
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
  # audit18 L15: clamp by digit count before arithmetic --
  # an overlong digit string overflowed the -gt test.
  lines="${lines#"${lines%%[!0]*}"}"
  [[ -n "$lines" ]] || lines=0
  if [[ "${#lines}" -gt 6 || "$lines" -gt 100000 ]]; then
    echo "Log line count is capped at 100000." >&2
    exit 1
  fi

  if [[ "$help_seen" -eq 1 && ${#selectors[@]} -eq 0 ]]; then
    action_usage
    return 0
  fi
  resolve_targets "${selectors[@]}"
  if [[ "$help_seen" -eq 1 ]]; then
    action_usage
    return 0
  fi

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
  # shellcheck disable=SC2034 # read writes through the nameref to caller var
  if ! IFS= read -r -p "$prompt" menu_read_ref; then
    return 1
  fi
  return 0
}

# audit24 L22: key/token prompts must not echo to the
# terminal (shoulder-surfing / scrollback).
menu_read_secret() {
  local prompt="$1"
  local -n menu_read_secret_ref="$2"
  # shellcheck disable=SC2034 # read writes through the nameref to caller var
  if ! IFS= read -r -s -p "$prompt" menu_read_secret_ref; then
    echo >&2
    return 1
  fi
  echo >&2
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
      state="$(systemctl is-active "$unit" 9>&- 7>&- 2>/dev/null || true)"
      ;;
    openrc)
      if rc-service "$unit" status 9>&- 7>&- >/dev/null 2>&1; then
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
      state="$(systemctl is-enabled "$unit" 9>&- 7>&- 2>/dev/null || true)"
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
  printf '  %2d. %s%s\n' 15 "更新广告规则    " "强制重新下载广告规则数据（仅已开启去广告的实例，规则变了才重启）"
  printf '  %2d. %s%s\n' 16 "路由禁止规则    " "多选批量开关路由禁止规则，含去广告（需重启）"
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
  # audit30 M30-4-1/M30-4-4 + audit31 M31-C1/C2: section-,
  # multiline-string- and array-depth-aware reader. health_port
  # is top-level; api/machine_id/node_id/type/key live in
  # [panel]. Section headers with trailing comments or quoted
  # names, quoted dotted keys, inline panel tables and ml
  # values all read as the binary reads them; lines inside a
  # multiline array/inline table are data, never keys.
  local _want_section=""
  case "$2" in
    api|machine_id|node_id|type|key) _want_section="panel" ;;
  esac
  awk -v key="$2" -v want="$_want_section" -v mode="field" '
    function trim(s) { sub(/^[[:space:]]+/, "", s); sub(/[[:space:]]+$/, "", s); return s }
    function ltrim(s) { sub(/^[[:space:]]+/, "", s); return s }
    function utf8(cp) {
      if (cp < 128) return sprintf("%c", cp)
      if (cp < 2048) return sprintf("%c%c", 192 + int(cp / 64), 128 + (cp % 64))
      if (cp < 65536) return sprintf("%c%c%c", 224 + int(cp / 4096), 128 + (int(cp / 64) % 64), 128 + (cp % 64))
      return sprintf("%c%c%c%c", 240 + int(cp / 262144), 128 + (int(cp / 4096) % 64), 128 + (int(cp / 64) % 64), 128 + (cp % 64))
    }
    function hexval(h,   v, i, c) { v = 0; for (i = 1; i <= length(h); i++) { c = tolower(substr(h, i, 1)); v = v * 16 + (index("0123456789abcdef", c) - 1) } return v }
    function decode_basic(s,   out, i, c, n, nd, hex) {
      out = ""; i = 1
      while (i <= length(s)) {
        c = substr(s, i, 1)
        if (c == "\\" && i < length(s)) {
          n = substr(s, i + 1, 1)
          if (n == "n") { out = out "\n"; i += 2 }
          else if (n == "t") { out = out "\t"; i += 2 }
          else if (n == "r") { out = out "\r"; i += 2 }
          else if (n == "b") { out = out sprintf("%c", 8); i += 2 }
          else if (n == "f") { out = out sprintf("%c", 12); i += 2 }
          else if (n == "e") { out = out sprintf("%c", 27); i += 2 }
          else if (n == "\n") { i += 2; while (i <= length(s) && substr(s, i, 1) ~ /[ \t\r\n]/) i++ }
          else if (n == "u" || n == "U") {
            nd = (n == "u") ? 4 : 8; hex = substr(s, i + 2, nd)
            if (length(hex) == nd && hex !~ /[^0-9A-Fa-f]/) { out = out utf8(hexval(hex)); i += 2 + nd }
            else { out = out n; i += 2 }
          } else { out = out n; i += 2 }
        } else { out = out c; i++ }
      }
      return out
    }
    # audit31 M31-C2: one consumption scanner. _skel is the code
    # skeleton (string/ml contents and comments removed, escape
    # parity by consuming the escaped char); _db/_dc are the
    # bracket/brace depth deltas on the skeleton, so a comment
    # bracket (`[ # ]`) or a string bracket never moves depth.
    # Returns 1 when the line started inside a multiline string.
    function scan(line,   i, c, q, bs, j, extra) {
      _ml_started = (ml_type != ""); _skel = ""; i = 1
      while (i <= length(line)) {
        if (ml_type != "") {
          if (substr(line, i, 3) == ml_type) {
            if (ml_type == "\"\"\"") {
              bs = 0; j = i - 1
              while (j >= 1 && substr(line, j, 1) == "\\") { bs++; j-- }
              if (bs % 2 == 1) { i += 3; continue }
            }
            q = substr(ml_type, 1, 1); ml_type = ""; i += 3
            extra = 0
            while (extra < 2 && substr(line, i, 1) == q) { i++; extra++ }
            continue
          }
          i++; continue
        }
        c = substr(line, i, 1)
        if (c == "#") break
        if (c == "\"" || c == "\047") {
          if (substr(line, i, 3) == c c c) { ml_type = c c c; _skel = _skel "\"\""; i += 3; continue }
          q = c; i++
          while (i <= length(line)) {
            if (q == "\"" && substr(line, i, 1) == "\\") { i += 2; continue }
            if (substr(line, i, 1) == q) { i++; break }
            i++
          }
          _skel = _skel "\"\""; continue
        }
        _skel = _skel c; i++
      }
      _db = 0; _dc = 0
      for (i = 1; i <= length(_skel); i++) {
        c = substr(_skel, i, 1)
        if (c == "[") _db++; else if (c == "]") _db--
        else if (c == "{") _dc++; else if (c == "}") _dc--
      }
      return _ml_started
    }
    # audit32 M1: a UTF-8 BOM at file start (binary strips
    # it) must not hide the first section/key. Byte locales
    # see 3 bytes, UTF-8 locales one char; accept both.
    function strip_bom(s) {
      if (substr(s, 1, 3) == "\357\273\277") return substr(s, 4)
      if (substr(s, 1, 1) == sprintf("%c", 65279)) return substr(s, 2)
      return s
    }
    # audit32 M3: ml-aware comment blanking. A # inside a
    # multiline string (panel={api="""a " # b""",...}) is
    # data; the old single-quote toggle truncated the line
    # there and dropped every following inline field.
    # _bc_ml persists across calls so collecting_inline
    # continuation lines stay ml-aware.
    function blank_comment(line,   out, i, c, q, bs, j) {
      out = ""; q = ""
      for (i = 1; i <= length(line); i++) {
        c = substr(line, i, 1)
        if (_bc_ml != "") {
          out = out c
          if (substr(line, i, 3) == _bc_ml) {
            bs = 0; j = i - 1
            while (j >= 1 && substr(line, j, 1) == "\\") { bs++; j-- }
            if (!(_bc_ml == "\"\"\"" && bs % 2 == 1)) {
              out = out substr(line, i + 1, 2); i += 2
              while (substr(line, i + 1, 1) == substr(_bc_ml, 1, 1) && substr(line, i + 1, 3) != _bc_ml) {
                out = out substr(line, i + 1, 1); i++
              }
              _bc_ml = ""
            }
          }
          continue
        }
        if (q == "\"") {
          out = out c
          if (c == "\\") { out = out substr(line, i + 1, 1); i++ }
          else if (c == "\"") q = ""
          continue
        }
        if (q == "\047") { out = out c; if (c == "\047") q = ""; continue }
        if ((c == "\"" || c == "\047") && substr(line, i, 3) == c c c) {
          _bc_ml = c c c; out = out c c c; i += 2; continue
        }
        if (c == "\"" || c == "\047") { q = c; out = out c; continue }
        if (c == "#") { out = out sprintf("%*s", length(line) - i + 1, ""); break }
        out = out c
      }
      return out
    }
    # audit32 M2 + audit33 M2: a header-shaped line whose
    # path does not parse still ends the previous section;
    # following keys are not panel/routing keys just
    # because the header was unrecognised. Callers only
    # reach here at depth 0 outside ml strings after
    # parse_section failed, so any line whose first
    # non-space char is [ is a header attempt -- quoted
    # ] inside the name (["a]b..."]) and trailing junk
    # ([x]junk) end the section too. Array continuations
    # start at depth > 0 and never reach here.
    function header_like(line,   t) {
      t = strip_bom(line)
      sub(/^[ \t]+/, "", t)
      return (substr(t, 1, 1) == "[")
    }
    # Parse a dotted key path starting at pos: bare or quoted
    # segments (`"panel"."api"`, panel.\047machine_id\047). Sets
    # _path (SEP-joined, quotes decoded) and _path_end.
    function parse_path_from(s, pos,   i, c, seg, q, start, nseg) {
      _path = ""; _path_nseg = 0; nseg = 0; i = pos
      if (pos == 1) i = length(s) - length(strip_bom(s)) + 1
      while (i <= length(s) && substr(s, i, 1) ~ /[ \t]/) i++
      while (i <= length(s)) {
        c = substr(s, i, 1); seg = ""
        if (c == "\"" || c == "\047") {
          q = c; i++; start = i
          while (i <= length(s)) {
            if (q == "\"" && substr(s, i, 1) == "\\") { i += 2; continue }
            if (substr(s, i, 1) == q) break
            i++
          }
          if (i > length(s)) return 0
          seg = substr(s, start, i - start)
          if (q == "\"") seg = decode_basic(seg)
          # audit32 M2: a decoded SEP inside one segment
          # ("panel\u001fapi") must not forge a section
          # boundary in the SEP-joined path.
          if (index(seg, SEP)) return 0
          i++
        } else {
          start = i
          while (i <= length(s) && substr(s, i, 1) ~ /[A-Za-z0-9_-]/) i++
          if (i == start) return 0
          seg = substr(s, start, i - start)
        }
        # audit33 M1: join by segment count, not by
        # _path emptiness -- an empty first segment
        # ("".panel.api) used to vanish and forge the
        # panel table the binary does not see.
        _path = (nseg == 0 ? seg : _path SEP seg); nseg++
        while (i <= length(s) && substr(s, i, 1) ~ /[ \t]/) i++
        if (substr(s, i, 1) == ".") {
          i++
          while (i <= length(s) && substr(s, i, 1) ~ /[ \t]/) i++
          continue
        }
        break
      }
      _path_end = i; _path_nseg = nseg
      return (nseg > 0)
    }
    # Section header at depth 0: [panel] # comment, ["panel"],
    # [ panel ], [[routing.x]] all parse; an array element line
    # ([1],) does not (trailing comma is not a comment).
    function parse_section(line,   i) {
      _sec_ok = 0; _sec_aot = 0; _sec_path = ""
      i = length(line) - length(strip_bom(line)) + 1
      while (i <= length(line) && substr(line, i, 1) ~ /[ \t]/) i++
      if (substr(line, i, 1) != "[") return 0
      if (substr(line, i, 2) == "[[") { _sec_aot = 1; i += 2 } else i++
      if (!parse_path_from(line, i)) return 0
      _sec_path = _path; i = _path_end
      # audit33 M1: [""] is its own table, not top level.
      if (_path_nseg == 1 && _sec_path == "") _sec_path = SEP
      while (i <= length(line) && substr(line, i, 1) ~ /[ \t]/) i++
      if (_sec_aot) { if (substr(line, i, 2) != "]]") return 0; i += 2 }
      else { if (substr(line, i, 1) != "]") return 0; i++ }
      while (i <= length(line) && substr(line, i, 1) ~ /[ \t\r]/) i++
      if (i <= length(line) && substr(line, i, 1) != "#") return 0
      _sec_ok = 1; return 1
    }
    function extract_ml(s,   delim, i, run, inner) {
      delim = substr(s, 1, 3); i = 4
      while (i <= length(s)) {
        if (delim == "\"\"\"" && substr(s, i, 1) == "\\") { i += 2; continue }
        if (substr(s, i, 3) == delim) {
          run = 3
          while (run < 5 && substr(s, i + run, 1) == substr(delim, 1, 1)) run++
          inner = substr(s, 4, i - 4)
          if (run > 3) inner = inner substr(delim, 1, run - 3)
          sub(/^\r\n/, "", inner); sub(/^\n/, "", inner)
          gsub(/\r\n/, "\n", inner)
          if (delim == "\"\"\"") return decode_basic(inner)
          return inner
        }
        i++
      }
      return ""
    }
    function normalize_bare(t,   sign, body, v, i, c, base) {
      if (t ~ /^[+-]?[0-9][0-9_]*$/) {
        gsub(/_/, "", t)
        sign = ""
        if (substr(t, 1, 1) == "-") { sign = "-"; t = substr(t, 2) }
        else if (substr(t, 1, 1) == "+") t = substr(t, 2)
        while (length(t) > 1 && substr(t, 1, 1) == "0") t = substr(t, 2)
        if (t == "0") sign = ""
        return sign t
      }
      if (t ~ /^0[xX][0-9A-Fa-f_]+$/ || t ~ /^0[oO][0-7_]+$/ || t ~ /^0[bB][01_]+$/) {
        base = (substr(t, 2, 1) ~ /[xX]/) ? 16 : ((substr(t, 2, 1) ~ /[oO]/) ? 8 : 2)
        body = substr(t, 3); gsub(/_/, "", body); v = 0
        for (i = 1; i <= length(body); i++) {
          c = tolower(substr(body, i, 1))
          v = v * base + (index("0123456789abcdef", c) - 1)
        }
        return sprintf("%d", v)
      }
      return t
    }
    # Decoded scalar value of a value rest (string/ml/bare).
    function value_string(rest,   s, q, i) {
      s = ltrim(rest)
      if (substr(s, 1, 3) == "\"\"\"" || substr(s, 1, 3) == "\047\047\047") return extract_ml(s)
      if (substr(s, 1, 1) == "\"" || substr(s, 1, 1) == "\047") {
        q = substr(s, 1, 1); i = 2
        while (i <= length(s)) {
          if (q == "\"" && substr(s, i, 1) == "\\") { i += 2; continue }
          if (substr(s, i, 1) == q) break
          i++
        }
        if (q == "\"") return decode_basic(substr(s, 2, i - 2))
        return substr(s, 2, i - 2)
      }
      sub(/[ \t\r#].*$/, "", s)
      return normalize_bare(s)
    }
    # Raw first token of a value rest (routing bool reading).
    function value_raw(rest,   s, q, i) {
      s = ltrim(rest)
      if (substr(s, 1, 3) == "\"\"\"" || substr(s, 1, 3) == "\047\047\047") return substr(s, 1, 3)
      if (substr(s, 1, 1) == "\"" || substr(s, 1, 1) == "\047") {
        q = substr(s, 1, 1); i = 2
        while (i <= length(s)) {
          if (q == "\"" && substr(s, i, 1) == "\\") { i += 2; continue }
          if (substr(s, i, 1) == q) { i++; break }
          i++
        }
        return substr(s, 1, i - 1)
      }
      sub(/[ \t\r#].*$/, "", s)
      return s
    }

    # audit32 M3: ml-aware inline scan (a ,/}/# inside a
    # multiline string value is data, not structure) and
    # quoted keys compare after escape decoding
    # (panel={"\\u0061pi"=...} is panel.api).
    function find_inline(line, key,   i, c, q, ml, depth, prev, after, j, d2, br, seg, start, bs, was) {
      _ik_start = 0; _ik_eq = 0; _ik_close = 0; _ik_val_end = 0
      _ik_count = 0; _ik_dotted = 0
      q = ""; ml = ""; depth = 0
      for (i = 1; i <= length(line); i++) {
        c = substr(line, i, 1)
        if (ml != "") {
          if (substr(line, i, 3) == ml) {
            bs = 0; j = i - 1
            while (j >= 1 && substr(line, j, 1) == "\\") { bs++; j-- }
            if (!(ml == "\"\"\"" && bs % 2 == 1)) {
              i += 2
              while (substr(line, i + 1, 1) == substr(ml, 1, 1) && substr(line, i + 1, 3) != ml) i++
              ml = ""
            } else i += 2
          }
          continue
        }
        if (q == "\"") {
          if (c == "\\") i++
          else if (c == "\"") q = ""
          continue
        }
        if (q == "\047") { if (c == "\047") q = ""; continue }
        if ((c == "\"" || c == "\047") && substr(line, i, 3) == c c c) {
          ml = c c c; i += 2; continue
        }
        if (depth == 1) {
          was = _ik_start
          prev = (i > 1) ? substr(line, i - 1, 1) : "{"
          if (prev ~ /[{, \t\r\n]/) {
            if (c == "\"" || c == "\047") {
              start = i + 1; j = start
              while (j <= length(line)) {
                if (c == "\"" && substr(line, j, 1) == "\\") { j += 2; continue }
                if (substr(line, j, 1) == c) break
                j++
              }
              if (j <= length(line)) {
                seg = substr(line, start, j - start)
                if (c == "\"") seg = decode_basic(seg)
                after = substr(line, j + 1)
                # audit33 M3: count every exact target and
                # dotted-prefix target (block_ads.x) at
                # this level; a duplicate or subtable
                # target is invalid TOML, not first-wins.
                if (seg == key && after ~ /^[ \t\r\n]*=/) {
                  _ik_count++
                  if (_ik_start == 0) {
                    _ik_start = i
                    _ik_eq = j + index(after, "=")
                  }
                } else if (seg == key && after ~ /^[ \t\r\n]*\./) {
                  _ik_dotted++
                }
              }
            } else if (substr(line, i, length(key)) == key \
                && substr(line, i + length(key), 1) !~ /[A-Za-z0-9_-]/) {
              after = substr(line, i + length(key))
              if (after ~ /^[ \t\r\n]*=/) {
                _ik_count++
                if (_ik_start == 0) {
                  _ik_start = i
                  _ik_eq = i + length(key) - 1 + index(after, "=")
                }
              } else if (after ~ /^[ \t\r\n]*\./) {
                _ik_dotted++
              }
            }
            if (_ik_start > 0 && was == 0) {
              d2 = 1; br = 0; q = ""; ml = ""
              for (j = _ik_eq + 1; j <= length(line); j++) {
                c = substr(line, j, 1)
                if (ml != "") {
                  if (substr(line, j, 3) == ml) {
                    bs = 0; start = j - 1
                    while (start >= 1 && substr(line, start, 1) == "\\") { bs++; start-- }
                    if (!(ml == "\"\"\"" && bs % 2 == 1)) {
                      j += 2
                      while (substr(line, j + 1, 1) == substr(ml, 1, 1) && substr(line, j + 1, 3) != ml) j++
                      ml = ""
                    } else j += 2
                  }
                  continue
                }
                if (q == "\"") {
                  if (c == "\\") j++
                  else if (c == "\"") q = ""
                  continue
                }
                if (q == "\047") { if (c == "\047") q = ""; continue }
                if ((c == "\"" || c == "\047") && substr(line, j, 3) == c c c) {
                  ml = c c c; j += 2; continue
                }
                if (c == "\"" || c == "\047") { q = c; continue }
                if (c == "{") d2++
                else if (c == "[") br++
                else if (c == "]") br--
                else if (c == "}") {
                  if (d2 == 1 && br == 0) { _ik_val_end = j; break }
                  d2--
                } else if (c == "," && d2 == 1 && br == 0) { _ik_val_end = j; break }
              }
              if (_ik_val_end == 0) _ik_val_end = length(line) + 1
              q = ""; ml = ""
            }
          }
        }
        c = substr(line, i, 1)
        if (q == "" && (c == "\"" || c == "\047")) { q = c; continue }
        if (c == "{") depth++
        else if (c == "}") {
          if (depth == 1) _ik_close = i
          depth--
        }
      }
      return _ik_start
    }

    BEGIN {
      SEP = sprintf("%c", 31); section = ""; depth_b = 0; depth_c = 0
      target = (want == "" ? key : want SEP key)
      want_eff = (want == "" ? key : want)
      found = 0; dup = 0; want_sections = 0; want_inlines = 0; dotted_target = 0
      want_aot = 0; want_dotted = 0; want_subsections = 0; target_sub = 0
    }
    # audit32 L1: the reader scans the whole file instead
    # of exiting at the first match. A duplicated target
    # key, a repeated [want] section, an inline want table
    # beside a [want] section or a dotted target, or an
    # unbalanced tail is invalid TOML the binary rejects;
    # reading the first value reused it as a matching
    # binding. Such configs now read empty (fail-closed).
    collecting_ml {
      line = $0; sub(/\r$/, "", line)
      buf = buf "\n" line; scan($0)
      if (ml_type == "") {
        collecting_ml = 0
        if (found) dup = 1
        found = 1; found_val = value_string(buf)
      }
      next
    }
    collecting_inline {
      buf = buf "\n" blank_comment($0)
      scan($0); depth_b += _db; depth_c += _dc
      if (depth_c <= 0) {
        if (find_inline(buf, key) > 0) {
          if (_ik_count > 1 || _ik_dotted > 0) dup = 1
          v = substr(buf, _ik_eq + 1, _ik_val_end - _ik_eq - 1)
          if (found) dup = 1
          found = 1
          found_val = (mode == "routing" ? value_raw(v) : value_string(v))
        }
        collecting_inline = 0
      }
      next
    }
    {
      dstart_b = depth_b; dstart_c = depth_c
      started = scan($0); depth_b += _db; depth_c += _dc
      if (depth_b < 0) depth_b = 0
      if (depth_c < 0) depth_c = 0
      if (started) next
      if (dstart_b > 0 || dstart_c > 0) next
      if (parse_section($0)) {
        section = _sec_aot ? (SEP "aot" SEP _sec_path) : _sec_path
        # audit33 M3: dotted/AoT先行定义 -- panel.other
        # then [panel], [[panel]] beside [panel]/inline/
        # dotted, inline beside [panel.sub] are all
        # invalid TOML the binary rejects; track every
        # definition shape of want/target, not only the
        # target key itself (END combines them).
        if (want != "" && !_sec_aot && _sec_path == want) want_sections++
        if (_sec_aot && _sec_path == want_eff) want_aot++
        if (substr(_sec_path, 1, length(want_eff SEP)) == want_eff SEP) want_subsections++
        if (_sec_path == target || substr(_sec_path, 1, length(target SEP)) == target SEP) target_sub++
        next
      }
      if (header_like($0)) { section = SEP "other"; next }
      if (!parse_path_from($0, 1)) next
      i = _path_end
      while (i <= length($0) && substr($0, i, 1) ~ /[ \t]/) i++
      if (substr($0, i, 1) != "=") next
      rest = substr($0, i + 1)
      full = (section == "" ? _path : section SEP _path)
      if (section == "" && substr(_path, 1, length(want_eff SEP)) == want_eff SEP) want_dotted++
      if (substr(full, 1, length(target SEP)) == target SEP) target_sub++
      if (full == target) {
        if (section == "" && want != "") dotted_target = 1
        s = ltrim(rest)
        sub(/\r$/, "", s)
        if ((substr(s, 1, 3) == "\"\"\"" || substr(s, 1, 3) == "\047\047\047") && ml_type != "") {
          collecting_ml = 1; buf = s; next
        }
        if (found) dup = 1
        found = 1
        found_val = (mode == "routing" ? value_raw(rest) : value_string(rest))
        next
      }
      if (want != "" && full == want && ltrim(rest) ~ /^\{/) {
        want_inlines++
        if (depth_c > 0) { collecting_inline = 1; buf = blank_comment(ltrim(rest)); next }
        line = blank_comment(ltrim(rest))
        if (find_inline(line, key) > 0) {
          if (_ik_count > 1 || _ik_dotted > 0) dup = 1
          v = substr(line, _ik_eq + 1, _ik_val_end - _ik_eq - 1)
          if (found) dup = 1
          found = 1
          found_val = (mode == "routing" ? value_raw(v) : value_string(v))
        }
      }
    }
    END {
      if (want_sections > 1 || want_inlines > 1) dup = 1
      if (want_inlines > 0 && (want_sections > 0 || want_dotted > 0 || want_aot > 0 || want_subsections > 0)) dup = 1
      if (want_sections > 0 && (want_dotted > 0 || want_aot > 0)) dup = 1
      if (want_aot > 0 && (want_dotted > 0 || found)) dup = 1
      if (target_sub > 0 && found) dup = 1
      if (ml_type != "" || depth_b > 0 || depth_c > 0) dup = 1
      if (found && !dup) print found_val
    }
  ' "$1" 2>/dev/null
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
  # audit18 L15: digit-count clamp before 10# conversion;
  # an overlong config value overflowed to a wrong port.
  if [[ "$port" =~ ^[0-9]{1,5}$ ]] && [[ "$((10#$port))" -le 65535 ]]; then
    printf '%s\n' "$((10#$port))"
  else
    if [[ -n "$port" ]]; then
      echo "Warning: invalid health_port in config, using 65530: ${port:0:32}" >&2
    fi
    printf '65530\n'
  fi
}

# audit21 L03: run a probe with a hard 3s bound even when the
# timeout(1) command is absent (background + poll + kill).
run_bounded_3() {
  # audit23 L10: total bound is 3s including the TERM grace,
  # and cleanup targets only a process group we created.
  local _pid _waited=0 _own_group=0 _status=0
  if command -v setsid >/dev/null 2>&1; then
    setsid "$@" 9>&- 7>&- &
    _own_group=1
  else
    "$@" 9>&- 7>&- &
  fi
  _pid=$!
  while kill -0 "$_pid" 2>/dev/null; do
    if [[ $_waited -ge 20 ]]; then
      if [[ "$_own_group" -eq 1 ]]; then
        kill -TERM -- "-$_pid" 2>/dev/null || true
      else
        kill -TERM "$_pid" 2>/dev/null || true
      fi
      sleep 0.5
      if [[ "$_own_group" -eq 1 ]]; then
        kill -KILL -- "-$_pid" 2>/dev/null || true
      else
        kill -KILL "$_pid" 2>/dev/null || true
      fi
      # Bounded reap: a D-state process must not hang the
      # caller past the budget (audit25 L06).
      local _reap=0
      while kill -0 "$_pid" 2>/dev/null && [[ $_reap -lt 5 ]]; do
        sleep 0.1; _reap=$((_reap + 1))
      done
      # audit26 L04: still alive after KILL grace (D state):
      # do not wait unbounded; the killed group is reaped by
      # init / the shell job table.
      if ! kill -0 "$_pid" 2>/dev/null; then
        wait "$_pid" 2>/dev/null || true
      fi
      return 124
    fi
    sleep 0.1
    _waited=$((_waited + 1))
  done
  wait "$_pid" || _status=$?
  return "$_status"
}

probe_health_port() {
  local port="$1" binary
  binary="$(manager_binary_path)"
  if [[ -f "$binary" && -x "$binary" && -s "$binary" && ! -L "$binary" ]]; then
    run_bounded_3 "$binary" health --port "$port" >/dev/null 2>&1
    return
  fi
  local _body=""
  if command -v curl >/dev/null 2>&1; then
    _body="$(run_bounded_3 curl -fsS --max-time 3 "http://127.0.0.1:${port}/healthz" 2>/dev/null | head -c 4096)" || return 1
    [[ "$_body" == *'"status":"ok"'* ]]
    return
  fi
  if command -v wget >/dev/null 2>&1; then
    _body="$(run_bounded_3 wget -q -T 3 -O - "http://127.0.0.1:${port}/healthz" 2>/dev/null | head -c 4096)" || return 1
    [[ "$_body" == *'"status":"ok"'* ]]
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
sanitize_terminal() {
  printf '%s' "$1" | tr -d '\000-\010\013-\037\177'
}

list_instances() {
  local output="${1:-text}" only_id="${2:-}"
  local config_path instance_id panel_api machine_id node_id mode panel_type unit state health found=0 first=1
  local -a matched_ids=()
  if [[ -n "$only_id" ]]; then
    local _ng_saved_15; _ng_saved_15="$(shopt -p nullglob || true)"; shopt -s nullglob
    for config_path in "${CONFIG_DIR%/}/machines/"*.toml; do
      [[ -L "$config_path" ]] && continue
      instance_id="$(basename "$config_path" .toml)"
      machine_id="$(config_field "$config_path" machine_id)"
      node_id="$(config_field "$config_path" node_id)"
      if [[ "$only_id" == "$instance_id" || "$only_id" == "$machine_id" || "$only_id" == "$node_id" || ( -n "$node_id" && "$only_id" == "node-$node_id" ) ]]; then
        matched_ids+=("$instance_id")
      fi
    done
    eval "$_ng_saved_15"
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
  local _ng_saved_16; _ng_saved_16="$(shopt -p nullglob || true)"; shopt -s nullglob
  for config_path in "${CONFIG_DIR%/}/machines/"*.toml; do
    [[ -L "$config_path" ]] && continue
    instance_id="$(basename "$config_path" .toml)"
    panel_api="$(sanitize_terminal "$(config_field "$config_path" api)")"
    machine_id="$(config_field "$config_path" machine_id)"
    node_id="$(config_field "$config_path" node_id)"
    panel_type="$(config_field "$config_path" type)"
    if [[ -n "$node_id" ]]; then mode="node"; else mode="machine"; fi
    if [[ -n "$only_id" && "$only_id" != "$instance_id" && "$only_id" != "$machine_id" && "$only_id" != "$node_id" && ! ( -n "$node_id" && "$only_id" == "node-$node_id" ) ]]; then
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
  eval "$_ng_saved_16"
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
# output format. Unknown arguments are an error. Help in flag
# position returns 2 after validating the whole line; callers
# print usage (a --help consumed as the --output value is not
# help, it fails the text|json check).

parse_output_option() {
  local output="text" output_seen=0 help_seen=0
  while [[ $# -gt 0 ]]; do
    case "$1" in
      -h|--help)
        # audit31 L31-5-3 + audit32 L32-5-4: help is not
        # an unknown argument, but it does not mask one
        # elsewhere either. Validate the whole line, then
        # return 2; callers print usage (this runs inside
        # a command substitution, so printing here would
        # be captured).
        if [[ "$help_seen" -eq 1 ]]; then
          echo "--help was given more than once" >&2
          return 1
        fi
        help_seen=1
        shift
        ;;
      --output)
        if [[ $# -lt 2 ]]; then
          echo "--output requires a value (text or json)" >&2
          return 1
        fi
        [[ "$output_seen" -eq 0 ]] || { echo "--output was given more than once" >&2; return 1; }
        output_seen=1
        output="$2"
        shift 2
        ;;
      --output=*)
        [[ "$output_seen" -eq 0 ]] || { echo "--output was given more than once" >&2; return 1; }
        output_seen=1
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
    text|json) ;;
    *)
      echo "--output must be text or json" >&2
      return 1
      ;;
  esac
  if [[ "$help_seen" -eq 1 ]]; then
    return 2
  fi
  printf '%s\n' "$output"
}

cmd_list() {
  local output _po_rc=0
  output="$(parse_output_option "$@")" || _po_rc=$?
  if [[ "$_po_rc" -eq 2 ]]; then
    action_usage
    return 0
  elif [[ "$_po_rc" -ne 0 ]]; then
    return 1
  fi
  list_instances "$output"
}

cmd_instance() {
  local subcommand="${1:-list}"
  case "$subcommand" in
    -h|--help)
      if [[ $# -gt 1 ]]; then
        echo "unexpected argument: $2" >&2
        return 1
      fi
      action_usage
      return 0
      ;;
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
      case "$1" in
        -h|--help)
          if [[ $# -gt 1 ]]; then
            echo "unexpected argument: $2" >&2
            return 1
          fi
          action_usage
          return 0
          ;;
      esac
      local instance_id="$1"
      shift
      local output _po_rc=0
      output="$(parse_output_option "$@")" || _po_rc=$?
      if [[ "$_po_rc" -eq 2 ]]; then
        action_usage
        return 0
      elif [[ "$_po_rc" -ne 0 ]]; then
        return 1
      fi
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
  local config_path instance_id machine_id node_id port state found=0 failed=0 selector matched total=0
  local help_seen=0
  local -a selectors=()
  # audit31 L31-5-3 + audit32 L32-5-4: --help is help, not
  # a selector that matches nothing; other dash arguments
  # are unknown, an empty selector is an error, and help
  # does not mask a bogus selector elsewhere on the line.
  for selector in "$@"; do
    case "$selector" in
      -h|--help)
        if [[ "$help_seen" -eq 1 ]]; then
          echo "--help was given more than once" >&2
          return 1
        fi
        help_seen=1
        ;;
      -*)
        echo "unknown health argument: $selector" >&2
        return 1
        ;;
      "")
        echo "empty selector argument" >&2
        return 1
        ;;
      *)
        selectors+=("$selector")
        ;;
    esac
  done
  if [[ "$help_seen" -eq 1 ]]; then
    if [[ ${#selectors[@]} -gt 0 ]]; then
      local _ng_saved_18; _ng_saved_18="$(shopt -p nullglob || true)"; shopt -s nullglob
      local _health_total=0 _health_matched
      for selector in "${selectors[@]}"; do
        _health_matched=0
        for config_path in "${CONFIG_DIR%/}/machines/"*.toml; do
          _health_total=$((_health_total + 1))
          instance_id="$(basename "$config_path" .toml)"
          machine_id="$(config_field "$config_path" machine_id)"
          node_id="$(config_field "$config_path" node_id)"
          if [[ "$selector" == "$instance_id" || "$selector" == "$machine_id" \
              || "$selector" == "$node_id" || "$selector" == "node-$node_id" \
              || "$selector" == "all" ]]; then
            _health_matched=1
            break
          fi
        done
        if [[ "$_health_matched" -ne 1 ]]; then
          eval "$_ng_saved_18"
          echo "no bound instance matched selector: $selector" >&2
          return 1
        fi
      done
      eval "$_ng_saved_18"
    fi
    action_usage
    return 0
  fi
  local _ng_saved_17; _ng_saved_17="$(shopt -p nullglob || true)"; shopt -s nullglob
  for config_path in "${CONFIG_DIR%/}/machines/"*.toml; do
    total=$((total + 1))
    instance_id="$(basename "$config_path" .toml)"
    machine_id="$(config_field "$config_path" machine_id)"
    node_id="$(config_field "$config_path" node_id)"
    if [[ ${#selectors[@]} -gt 0 ]]; then
      matched=0
      for selector in "${selectors[@]}"; do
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
  eval "$_ng_saved_17"
  if [[ "$found" -eq 0 ]]; then
    if [[ "$total" -gt 0 && ${#selectors[@]} -gt 0 ]]; then
      echo "no bound instance matched selector: ${selectors[*]}" >&2
    else
      echo "no bound instances found; nothing to health-check" >&2
    fi
    return 1
  fi
  [[ "$failed" -eq 0 ]]
}

show_version() {
  local binary
  binary="$(manager_binary_path)"
  if [[ -f "$binary" && -x "$binary" && -s "$binary" && ! -L "$binary" ]]; then
    "$binary" --version
  else
    echo "未找到 RsNode 二进制：$binary（尚未安装？）" >&2
    return 1
  fi
}

set_autostart_locked() {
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
      systemctl "$action" "${RESOLVED_UNITS[@]}" 9>&- 7>&-
      ;;
    openrc)
      for unit in "${RESOLVED_UNITS[@]}"; do
        if [[ "$action" == "enable" ]]; then
          rc-update add "$unit" default 9>&- 7>&-
        else
          for _rl in default boot sysinit shutdown nonetwork; do rc-update del "$unit" "$_rl"; done 9>&- 7>&- >/dev/null 2>&1 || true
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
    -h|--help)
      if [[ $# -gt 1 ]]; then
        echo "unexpected argument: $2" >&2
        return 1
      fi
      action_usage
      return 0
      ;;
    status)
      shift
      # audit32 L32-5-4: same selector caliber as start:
      # empty selector is an error (was: resolve_targets
      # no-match), and help does not mask a bogus selector.
      local _svc_arg _svc_help=0 _svc_rc=0
      local -a _svc_selectors=()
      for _svc_arg in "$@"; do
        case "$_svc_arg" in
          -h|--help)
            if [[ "$_svc_help" -eq 1 ]]; then
              echo "--help was given more than once" >&2
              return 1
            fi
            _svc_help=1
            ;;
          -*)
            echo "unknown selector argument: $_svc_arg" >&2
            return 1
            ;;
          "")
            echo "empty selector argument" >&2
            return 1
            ;;
          *)
            _svc_selectors+=("$_svc_arg")
            ;;
        esac
      done
      if [[ "$_svc_help" -eq 1 ]]; then
        if [[ ${#_svc_selectors[@]} -gt 0 ]]; then
          precheck_service_selectors service "${_svc_selectors[@]}" || _svc_rc=$?
          if [[ "$_svc_rc" -ne 0 ]]; then
            return "$_svc_rc"
          fi
        fi
        action_usage
        return 0
      fi
      service_status "${_svc_selectors[@]}"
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
          -f|--follow|-n|--lines|-n=*|--lines=*) has_log_option=1 ;;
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
  # Key is masked in the confirmation summary below.
  if ! menu_read_secret "请输入节点密钥 server_token：" panel_key; then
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
  printf '  面板地址：%s\n  节点密钥：********\n  节点 ID：%s\n' "$panel_api" "$node_id"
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
  # shellcheck disable=SC2097,SC2098 # group default reads parent SERVICE_USER; prefix vars reach helper only
  SERVICE_NAME="$SERVICE_NAME" LEGACY_SERVICE_NAME="$LEGACY_SERVICE_NAME" SERVICE_USER="${SERVICE_USER:-rsnode}" SERVICE_GROUP="${SERVICE_GROUP:-${SERVICE_USER:-rsnode}}" RSNODE_PANEL_KEY="$panel_key" bash "$helper" "${bind_args[@]}" || status=$?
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
  # Key is masked in the confirmation summary below.
  if ! menu_read_secret "请输入机器密钥：" panel_key; then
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
  printf '  面板地址：%s\n  机器密钥：********\n  机器 ID：%s\n' "$panel_api" "$machine_id"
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
  # shellcheck disable=SC2097,SC2098 # group default reads parent SERVICE_USER; prefix vars reach helper only
  SERVICE_NAME="$SERVICE_NAME" LEGACY_SERVICE_NAME="$LEGACY_SERVICE_NAME" SERVICE_USER="${SERVICE_USER:-rsnode}" SERVICE_GROUP="${SERVICE_GROUP:-${SERVICE_USER:-rsnode}}" RSNODE_PANEL_KEY="$panel_key" bash "$helper" \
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
  local binary output rsnode_version aerion_version
  binary="$(manager_binary_path)"
  if [[ ! -f "$binary" || ! -x "$binary" || ! -s "$binary" || -L "$binary" ]]; then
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
  local _ng_saved_18; _ng_saved_18="$(shopt -p nullglob || true)"; shopt -s nullglob
  configs=("${CONFIG_DIR%/}/machines/"*.toml)
  eval "$_ng_saved_18"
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
  # audit23 M1: machines symlink must not glob a foreign tree.
  # audit24 M3: ancestors of CONFIG_DIR included.
  if [[ -L "${CONFIG_DIR%/}" || -L "${CONFIG_DIR%/}/machines" ]] \
      || ! ancestor_symlink_free "${CONFIG_DIR%/}/machines/x"; then
    return 1
  fi
  local _ng_saved_19; _ng_saved_19="$(shopt -p nullglob || true)"; shopt -s nullglob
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
  eval "$_ng_saved_19"
  [[ "$found" -eq 1 ]]
}


# audit28 M09: decode \uXXXX/\UXXXXXXXX inside identifier-like
# quoted TOML keys ("rout\u0069ng" == routing) so readers see
# the same key the binary sees. Path/value strings (containing
# /, ., spaces) are left untouched.
toml_decode_key_escapes() {
  awk '
    function hexval(h,   v,i,c) { v=0; for(i=1;i<=length(h);i++){c=tolower(substr(h,i,1)); v=v*16+(index("0123456789abcdef",c)-1)} return v }
    function decode_id(content,   out,i,e,nd,hex,cp) {
      out=""
      for (i=1;i<=length(content);i++) {
        if (substr(content,i,1)=="\\" && (substr(content,i+1,1)=="u" || substr(content,i+1,1)=="U")) {
          nd=(substr(content,i+1,1)=="u")?4:8; hex=substr(content,i+2,nd)
          if (length(hex)!=nd || hex ~ /[^0-9A-Fa-f]/) return content
          cp=hexval(hex)
          # audit30 M30-4-4: a decoded "." (or any non-
          # identifier char) must not turn one quoted key
          # into a dotted path the readers then misread.
          if (!((cp>=48 && cp<=57) || (cp>=65 && cp<=90) || (cp>=97 && cp<=122) || cp==95 || cp==45)) return content
          out=out sprintf("%c",cp); i+=1+nd
        } else out=out substr(content,i,1)
      }
      return out
    }
    {
      line=$0; out=""; i=1
      while (i<=length(line)) {
        c=substr(line,i,1)
        if (c=="\"") {
          j=i+1; content=""
          while (j<=length(line)) {
            d=substr(line,j,1)
            if (d=="\\" && j<length(line)) { content=content d substr(line,j+1,1); j+=2; continue }
            if (d=="\"") break
            content=content d; j++
          }
          if (j<=length(line) && content ~ /^([A-Za-z0-9_-]|\\u[0-9A-Fa-f]{4}|\\U[0-9A-Fa-f]{8})+$/ && content ~ /\\[uU]/) {
            out=out "\"" decode_id(content) "\""
          } else {
            out=out substr(line,i,j-i+1)
          }
          i=j+1; continue
        }
        out=out c; i++
      }
      print out
    }'
}

# audit28: write-then-validate兜底. When python3+tomllib is
# available the edited config must parse as TOML before it
# replaces the original; failure is loud and nothing lands.
toml_validate_file() {
  command -v python3 >/dev/null 2>&1 || return 0
  python3 - "$1" <<'PYEOF' 2>/dev/null
import sys
try:
    import tomllib
except ModuleNotFoundError:
    sys.exit(0)
try:
    with open(sys.argv[1], "rb") as f:
        tomllib.load(f)
except Exception:
    sys.exit(1)
PYEOF
}

# routing_value <config> <key>: print true/false from [routing].
routing_value() {
  # audit31 M31-C2: same depth/ml/section-aware reader as
  # config_field (target routing.<key>); nested-array lines
  # are data, so a block_ads after a custom_routes array
  # still reads, and one inside the array never does.
  awk -v key="$2" -v want="routing" -v mode="routing" '
    function trim(s) { sub(/^[[:space:]]+/, "", s); sub(/[[:space:]]+$/, "", s); return s }
    function ltrim(s) { sub(/^[[:space:]]+/, "", s); return s }
    function utf8(cp) {
      if (cp < 128) return sprintf("%c", cp)
      if (cp < 2048) return sprintf("%c%c", 192 + int(cp / 64), 128 + (cp % 64))
      if (cp < 65536) return sprintf("%c%c%c", 224 + int(cp / 4096), 128 + (int(cp / 64) % 64), 128 + (cp % 64))
      return sprintf("%c%c%c%c", 240 + int(cp / 262144), 128 + (int(cp / 4096) % 64), 128 + (int(cp / 64) % 64), 128 + (cp % 64))
    }
    function hexval(h,   v, i, c) { v = 0; for (i = 1; i <= length(h); i++) { c = tolower(substr(h, i, 1)); v = v * 16 + (index("0123456789abcdef", c) - 1) } return v }
    function decode_basic(s,   out, i, c, n, nd, hex) {
      out = ""; i = 1
      while (i <= length(s)) {
        c = substr(s, i, 1)
        if (c == "\\" && i < length(s)) {
          n = substr(s, i + 1, 1)
          if (n == "n") { out = out "\n"; i += 2 }
          else if (n == "t") { out = out "\t"; i += 2 }
          else if (n == "r") { out = out "\r"; i += 2 }
          else if (n == "b") { out = out sprintf("%c", 8); i += 2 }
          else if (n == "f") { out = out sprintf("%c", 12); i += 2 }
          else if (n == "e") { out = out sprintf("%c", 27); i += 2 }
          else if (n == "\n") { i += 2; while (i <= length(s) && substr(s, i, 1) ~ /[ \t\r\n]/) i++ }
          else if (n == "u" || n == "U") {
            nd = (n == "u") ? 4 : 8; hex = substr(s, i + 2, nd)
            if (length(hex) == nd && hex !~ /[^0-9A-Fa-f]/) { out = out utf8(hexval(hex)); i += 2 + nd }
            else { out = out n; i += 2 }
          } else { out = out n; i += 2 }
        } else { out = out c; i++ }
      }
      return out
    }
    # audit31 M31-C2: one consumption scanner. _skel is the code
    # skeleton (string/ml contents and comments removed, escape
    # parity by consuming the escaped char); _db/_dc are the
    # bracket/brace depth deltas on the skeleton, so a comment
    # bracket (`[ # ]`) or a string bracket never moves depth.
    # Returns 1 when the line started inside a multiline string.
    function scan(line,   i, c, q, bs, j, extra) {
      _ml_started = (ml_type != ""); _skel = ""; i = 1
      while (i <= length(line)) {
        if (ml_type != "") {
          if (substr(line, i, 3) == ml_type) {
            if (ml_type == "\"\"\"") {
              bs = 0; j = i - 1
              while (j >= 1 && substr(line, j, 1) == "\\") { bs++; j-- }
              if (bs % 2 == 1) { i += 3; continue }
            }
            q = substr(ml_type, 1, 1); ml_type = ""; i += 3
            extra = 0
            while (extra < 2 && substr(line, i, 1) == q) { i++; extra++ }
            continue
          }
          i++; continue
        }
        c = substr(line, i, 1)
        if (c == "#") break
        if (c == "\"" || c == "\047") {
          if (substr(line, i, 3) == c c c) { ml_type = c c c; _skel = _skel "\"\""; i += 3; continue }
          q = c; i++
          while (i <= length(line)) {
            if (q == "\"" && substr(line, i, 1) == "\\") { i += 2; continue }
            if (substr(line, i, 1) == q) { i++; break }
            i++
          }
          _skel = _skel "\"\""; continue
        }
        _skel = _skel c; i++
      }
      _db = 0; _dc = 0
      for (i = 1; i <= length(_skel); i++) {
        c = substr(_skel, i, 1)
        if (c == "[") _db++; else if (c == "]") _db--
        else if (c == "{") _dc++; else if (c == "}") _dc--
      }
      return _ml_started
    }
    # audit32 M1: a UTF-8 BOM at file start (binary strips
    # it) must not hide the first section/key. Byte locales
    # see 3 bytes, UTF-8 locales one char; accept both.
    function strip_bom(s) {
      if (substr(s, 1, 3) == "\357\273\277") return substr(s, 4)
      if (substr(s, 1, 1) == sprintf("%c", 65279)) return substr(s, 2)
      return s
    }
    # audit32 M3: ml-aware comment blanking. A # inside a
    # multiline string (panel={api="""a " # b""",...}) is
    # data; the old single-quote toggle truncated the line
    # there and dropped every following inline field.
    # _bc_ml persists across calls so collecting_inline
    # continuation lines stay ml-aware.
    function blank_comment(line,   out, i, c, q, bs, j) {
      out = ""; q = ""
      for (i = 1; i <= length(line); i++) {
        c = substr(line, i, 1)
        if (_bc_ml != "") {
          out = out c
          if (substr(line, i, 3) == _bc_ml) {
            bs = 0; j = i - 1
            while (j >= 1 && substr(line, j, 1) == "\\") { bs++; j-- }
            if (!(_bc_ml == "\"\"\"" && bs % 2 == 1)) {
              out = out substr(line, i + 1, 2); i += 2
              while (substr(line, i + 1, 1) == substr(_bc_ml, 1, 1) && substr(line, i + 1, 3) != _bc_ml) {
                out = out substr(line, i + 1, 1); i++
              }
              _bc_ml = ""
            }
          }
          continue
        }
        if (q == "\"") {
          out = out c
          if (c == "\\") { out = out substr(line, i + 1, 1); i++ }
          else if (c == "\"") q = ""
          continue
        }
        if (q == "\047") { out = out c; if (c == "\047") q = ""; continue }
        if ((c == "\"" || c == "\047") && substr(line, i, 3) == c c c) {
          _bc_ml = c c c; out = out c c c; i += 2; continue
        }
        if (c == "\"" || c == "\047") { q = c; out = out c; continue }
        if (c == "#") { out = out sprintf("%*s", length(line) - i + 1, ""); break }
        out = out c
      }
      return out
    }
    # audit32 M2 + audit33 M2: a header-shaped line whose
    # path does not parse still ends the previous section;
    # following keys are not panel/routing keys just
    # because the header was unrecognised. Callers only
    # reach here at depth 0 outside ml strings after
    # parse_section failed, so any line whose first
    # non-space char is [ is a header attempt -- quoted
    # ] inside the name (["a]b..."]) and trailing junk
    # ([x]junk) end the section too. Array continuations
    # start at depth > 0 and never reach here.
    function header_like(line,   t) {
      t = strip_bom(line)
      sub(/^[ \t]+/, "", t)
      return (substr(t, 1, 1) == "[")
    }
    # Parse a dotted key path starting at pos: bare or quoted
    # segments (`"panel"."api"`, panel.\047machine_id\047). Sets
    # _path (SEP-joined, quotes decoded) and _path_end.
    function parse_path_from(s, pos,   i, c, seg, q, start, nseg) {
      _path = ""; _path_nseg = 0; nseg = 0; i = pos
      if (pos == 1) i = length(s) - length(strip_bom(s)) + 1
      while (i <= length(s) && substr(s, i, 1) ~ /[ \t]/) i++
      while (i <= length(s)) {
        c = substr(s, i, 1); seg = ""
        if (c == "\"" || c == "\047") {
          q = c; i++; start = i
          while (i <= length(s)) {
            if (q == "\"" && substr(s, i, 1) == "\\") { i += 2; continue }
            if (substr(s, i, 1) == q) break
            i++
          }
          if (i > length(s)) return 0
          seg = substr(s, start, i - start)
          if (q == "\"") seg = decode_basic(seg)
          # audit32 M2: a decoded SEP inside one segment
          # ("panel\u001fapi") must not forge a section
          # boundary in the SEP-joined path.
          if (index(seg, SEP)) return 0
          i++
        } else {
          start = i
          while (i <= length(s) && substr(s, i, 1) ~ /[A-Za-z0-9_-]/) i++
          if (i == start) return 0
          seg = substr(s, start, i - start)
        }
        # audit33 M1: join by segment count, not by
        # _path emptiness -- an empty first segment
        # ("".panel.api) used to vanish and forge the
        # panel table the binary does not see.
        _path = (nseg == 0 ? seg : _path SEP seg); nseg++
        while (i <= length(s) && substr(s, i, 1) ~ /[ \t]/) i++
        if (substr(s, i, 1) == ".") {
          i++
          while (i <= length(s) && substr(s, i, 1) ~ /[ \t]/) i++
          continue
        }
        break
      }
      _path_end = i; _path_nseg = nseg
      return (nseg > 0)
    }
    # Section header at depth 0: [panel] # comment, ["panel"],
    # [ panel ], [[routing.x]] all parse; an array element line
    # ([1],) does not (trailing comma is not a comment).
    function parse_section(line,   i) {
      _sec_ok = 0; _sec_aot = 0; _sec_path = ""
      i = length(line) - length(strip_bom(line)) + 1
      while (i <= length(line) && substr(line, i, 1) ~ /[ \t]/) i++
      if (substr(line, i, 1) != "[") return 0
      if (substr(line, i, 2) == "[[") { _sec_aot = 1; i += 2 } else i++
      if (!parse_path_from(line, i)) return 0
      _sec_path = _path; i = _path_end
      # audit33 M1: [""] is its own table, not top level.
      if (_path_nseg == 1 && _sec_path == "") _sec_path = SEP
      while (i <= length(line) && substr(line, i, 1) ~ /[ \t]/) i++
      if (_sec_aot) { if (substr(line, i, 2) != "]]") return 0; i += 2 }
      else { if (substr(line, i, 1) != "]") return 0; i++ }
      while (i <= length(line) && substr(line, i, 1) ~ /[ \t\r]/) i++
      if (i <= length(line) && substr(line, i, 1) != "#") return 0
      _sec_ok = 1; return 1
    }
    function extract_ml(s,   delim, i, run, inner) {
      delim = substr(s, 1, 3); i = 4
      while (i <= length(s)) {
        if (delim == "\"\"\"" && substr(s, i, 1) == "\\") { i += 2; continue }
        if (substr(s, i, 3) == delim) {
          run = 3
          while (run < 5 && substr(s, i + run, 1) == substr(delim, 1, 1)) run++
          inner = substr(s, 4, i - 4)
          if (run > 3) inner = inner substr(delim, 1, run - 3)
          sub(/^\r\n/, "", inner); sub(/^\n/, "", inner)
          gsub(/\r\n/, "\n", inner)
          if (delim == "\"\"\"") return decode_basic(inner)
          return inner
        }
        i++
      }
      return ""
    }
    function normalize_bare(t,   sign, body, v, i, c, base) {
      if (t ~ /^[+-]?[0-9][0-9_]*$/) {
        gsub(/_/, "", t)
        sign = ""
        if (substr(t, 1, 1) == "-") { sign = "-"; t = substr(t, 2) }
        else if (substr(t, 1, 1) == "+") t = substr(t, 2)
        while (length(t) > 1 && substr(t, 1, 1) == "0") t = substr(t, 2)
        if (t == "0") sign = ""
        return sign t
      }
      if (t ~ /^0[xX][0-9A-Fa-f_]+$/ || t ~ /^0[oO][0-7_]+$/ || t ~ /^0[bB][01_]+$/) {
        base = (substr(t, 2, 1) ~ /[xX]/) ? 16 : ((substr(t, 2, 1) ~ /[oO]/) ? 8 : 2)
        body = substr(t, 3); gsub(/_/, "", body); v = 0
        for (i = 1; i <= length(body); i++) {
          c = tolower(substr(body, i, 1))
          v = v * base + (index("0123456789abcdef", c) - 1)
        }
        return sprintf("%d", v)
      }
      return t
    }
    # Decoded scalar value of a value rest (string/ml/bare).
    function value_string(rest,   s, q, i) {
      s = ltrim(rest)
      if (substr(s, 1, 3) == "\"\"\"" || substr(s, 1, 3) == "\047\047\047") return extract_ml(s)
      if (substr(s, 1, 1) == "\"" || substr(s, 1, 1) == "\047") {
        q = substr(s, 1, 1); i = 2
        while (i <= length(s)) {
          if (q == "\"" && substr(s, i, 1) == "\\") { i += 2; continue }
          if (substr(s, i, 1) == q) break
          i++
        }
        if (q == "\"") return decode_basic(substr(s, 2, i - 2))
        return substr(s, 2, i - 2)
      }
      sub(/[ \t\r#].*$/, "", s)
      return normalize_bare(s)
    }
    # Raw first token of a value rest (routing bool reading).
    function value_raw(rest,   s, q, i) {
      s = ltrim(rest)
      if (substr(s, 1, 3) == "\"\"\"" || substr(s, 1, 3) == "\047\047\047") return substr(s, 1, 3)
      if (substr(s, 1, 1) == "\"" || substr(s, 1, 1) == "\047") {
        q = substr(s, 1, 1); i = 2
        while (i <= length(s)) {
          if (q == "\"" && substr(s, i, 1) == "\\") { i += 2; continue }
          if (substr(s, i, 1) == q) { i++; break }
          i++
        }
        return substr(s, 1, i - 1)
      }
      sub(/[ \t\r#].*$/, "", s)
      return s
    }

    # audit32 M3: ml-aware inline scan (a ,/}/# inside a
    # multiline string value is data, not structure) and
    # quoted keys compare after escape decoding
    # (panel={"\\u0061pi"=...} is panel.api).
    function find_inline(line, key,   i, c, q, ml, depth, prev, after, j, d2, br, seg, start, bs, was) {
      _ik_start = 0; _ik_eq = 0; _ik_close = 0; _ik_val_end = 0
      _ik_count = 0; _ik_dotted = 0
      q = ""; ml = ""; depth = 0
      for (i = 1; i <= length(line); i++) {
        c = substr(line, i, 1)
        if (ml != "") {
          if (substr(line, i, 3) == ml) {
            bs = 0; j = i - 1
            while (j >= 1 && substr(line, j, 1) == "\\") { bs++; j-- }
            if (!(ml == "\"\"\"" && bs % 2 == 1)) {
              i += 2
              while (substr(line, i + 1, 1) == substr(ml, 1, 1) && substr(line, i + 1, 3) != ml) i++
              ml = ""
            } else i += 2
          }
          continue
        }
        if (q == "\"") {
          if (c == "\\") i++
          else if (c == "\"") q = ""
          continue
        }
        if (q == "\047") { if (c == "\047") q = ""; continue }
        if ((c == "\"" || c == "\047") && substr(line, i, 3) == c c c) {
          ml = c c c; i += 2; continue
        }
        if (depth == 1) {
          was = _ik_start
          prev = (i > 1) ? substr(line, i - 1, 1) : "{"
          if (prev ~ /[{, \t\r\n]/) {
            if (c == "\"" || c == "\047") {
              start = i + 1; j = start
              while (j <= length(line)) {
                if (c == "\"" && substr(line, j, 1) == "\\") { j += 2; continue }
                if (substr(line, j, 1) == c) break
                j++
              }
              if (j <= length(line)) {
                seg = substr(line, start, j - start)
                if (c == "\"") seg = decode_basic(seg)
                after = substr(line, j + 1)
                # audit33 M3: count every exact target and
                # dotted-prefix target (block_ads.x) at
                # this level; a duplicate or subtable
                # target is invalid TOML, not first-wins.
                if (seg == key && after ~ /^[ \t\r\n]*=/) {
                  _ik_count++
                  if (_ik_start == 0) {
                    _ik_start = i
                    _ik_eq = j + index(after, "=")
                  }
                } else if (seg == key && after ~ /^[ \t\r\n]*\./) {
                  _ik_dotted++
                }
              }
            } else if (substr(line, i, length(key)) == key \
                && substr(line, i + length(key), 1) !~ /[A-Za-z0-9_-]/) {
              after = substr(line, i + length(key))
              if (after ~ /^[ \t\r\n]*=/) {
                _ik_count++
                if (_ik_start == 0) {
                  _ik_start = i
                  _ik_eq = i + length(key) - 1 + index(after, "=")
                }
              } else if (after ~ /^[ \t\r\n]*\./) {
                _ik_dotted++
              }
            }
            if (_ik_start > 0 && was == 0) {
              d2 = 1; br = 0; q = ""; ml = ""
              for (j = _ik_eq + 1; j <= length(line); j++) {
                c = substr(line, j, 1)
                if (ml != "") {
                  if (substr(line, j, 3) == ml) {
                    bs = 0; start = j - 1
                    while (start >= 1 && substr(line, start, 1) == "\\") { bs++; start-- }
                    if (!(ml == "\"\"\"" && bs % 2 == 1)) {
                      j += 2
                      while (substr(line, j + 1, 1) == substr(ml, 1, 1) && substr(line, j + 1, 3) != ml) j++
                      ml = ""
                    } else j += 2
                  }
                  continue
                }
                if (q == "\"") {
                  if (c == "\\") j++
                  else if (c == "\"") q = ""
                  continue
                }
                if (q == "\047") { if (c == "\047") q = ""; continue }
                if ((c == "\"" || c == "\047") && substr(line, j, 3) == c c c) {
                  ml = c c c; j += 2; continue
                }
                if (c == "\"" || c == "\047") { q = c; continue }
                if (c == "{") d2++
                else if (c == "[") br++
                else if (c == "]") br--
                else if (c == "}") {
                  if (d2 == 1 && br == 0) { _ik_val_end = j; break }
                  d2--
                } else if (c == "," && d2 == 1 && br == 0) { _ik_val_end = j; break }
              }
              if (_ik_val_end == 0) _ik_val_end = length(line) + 1
              q = ""; ml = ""
            }
          }
        }
        c = substr(line, i, 1)
        if (q == "" && (c == "\"" || c == "\047")) { q = c; continue }
        if (c == "{") depth++
        else if (c == "}") {
          if (depth == 1) _ik_close = i
          depth--
        }
      }
      return _ik_start
    }

    BEGIN {
      SEP = sprintf("%c", 31); section = ""; depth_b = 0; depth_c = 0
      target = (want == "" ? key : want SEP key)
      want_eff = (want == "" ? key : want)
      found = 0; dup = 0; want_sections = 0; want_inlines = 0; dotted_target = 0
      want_aot = 0; want_dotted = 0; want_subsections = 0; target_sub = 0
    }
    # audit32 L1: the reader scans the whole file instead
    # of exiting at the first match. A duplicated target
    # key, a repeated [want] section, an inline want table
    # beside a [want] section or a dotted target, or an
    # unbalanced tail is invalid TOML the binary rejects;
    # reading the first value reused it as a matching
    # binding. Such configs now read empty (fail-closed).
    collecting_ml {
      line = $0; sub(/\r$/, "", line)
      buf = buf "\n" line; scan($0)
      if (ml_type == "") {
        collecting_ml = 0
        if (found) dup = 1
        found = 1; found_val = value_string(buf)
      }
      next
    }
    collecting_inline {
      buf = buf "\n" blank_comment($0)
      scan($0); depth_b += _db; depth_c += _dc
      if (depth_c <= 0) {
        if (find_inline(buf, key) > 0) {
          if (_ik_count > 1 || _ik_dotted > 0) dup = 1
          v = substr(buf, _ik_eq + 1, _ik_val_end - _ik_eq - 1)
          if (found) dup = 1
          found = 1
          found_val = (mode == "routing" ? value_raw(v) : value_string(v))
        }
        collecting_inline = 0
      }
      next
    }
    {
      dstart_b = depth_b; dstart_c = depth_c
      started = scan($0); depth_b += _db; depth_c += _dc
      if (depth_b < 0) depth_b = 0
      if (depth_c < 0) depth_c = 0
      if (started) next
      if (dstart_b > 0 || dstart_c > 0) next
      if (parse_section($0)) {
        section = _sec_aot ? (SEP "aot" SEP _sec_path) : _sec_path
        # audit33 M3: dotted/AoT先行定义 -- panel.other
        # then [panel], [[panel]] beside [panel]/inline/
        # dotted, inline beside [panel.sub] are all
        # invalid TOML the binary rejects; track every
        # definition shape of want/target, not only the
        # target key itself (END combines them).
        if (want != "" && !_sec_aot && _sec_path == want) want_sections++
        if (_sec_aot && _sec_path == want_eff) want_aot++
        if (substr(_sec_path, 1, length(want_eff SEP)) == want_eff SEP) want_subsections++
        if (_sec_path == target || substr(_sec_path, 1, length(target SEP)) == target SEP) target_sub++
        next
      }
      if (header_like($0)) { section = SEP "other"; next }
      if (!parse_path_from($0, 1)) next
      i = _path_end
      while (i <= length($0) && substr($0, i, 1) ~ /[ \t]/) i++
      if (substr($0, i, 1) != "=") next
      rest = substr($0, i + 1)
      full = (section == "" ? _path : section SEP _path)
      if (section == "" && substr(_path, 1, length(want_eff SEP)) == want_eff SEP) want_dotted++
      if (substr(full, 1, length(target SEP)) == target SEP) target_sub++
      if (full == target) {
        if (section == "" && want != "") dotted_target = 1
        s = ltrim(rest)
        sub(/\r$/, "", s)
        if ((substr(s, 1, 3) == "\"\"\"" || substr(s, 1, 3) == "\047\047\047") && ml_type != "") {
          collecting_ml = 1; buf = s; next
        }
        if (found) dup = 1
        found = 1
        found_val = (mode == "routing" ? value_raw(rest) : value_string(rest))
        next
      }
      if (want != "" && full == want && ltrim(rest) ~ /^\{/) {
        want_inlines++
        if (depth_c > 0) { collecting_inline = 1; buf = blank_comment(ltrim(rest)); next }
        line = blank_comment(ltrim(rest))
        if (find_inline(line, key) > 0) {
          if (_ik_count > 1 || _ik_dotted > 0) dup = 1
          v = substr(line, _ik_eq + 1, _ik_val_end - _ik_eq - 1)
          if (found) dup = 1
          found = 1
          found_val = (mode == "routing" ? value_raw(v) : value_string(v))
        }
      }
    }
    END {
      if (want_sections > 1 || want_inlines > 1) dup = 1
      if (want_inlines > 0 && (want_sections > 0 || want_dotted > 0 || want_aot > 0 || want_subsections > 0)) dup = 1
      if (want_sections > 0 && (want_dotted > 0 || want_aot > 0)) dup = 1
      if (want_aot > 0 && (want_dotted > 0 || found)) dup = 1
      if (target_sub > 0 && found) dup = 1
      if (ml_type != "" || depth_b > 0 || depth_c > 0) dup = 1
      if (found && !dup) print found_val
    }
  ' < <(toml_decode_key_escapes < "$1")
}

# set_routing_value <config> <key> <true|false>: edit [routing] in
# place, preserving the rest of the file byte-for-byte. The config
# holds the machine key, so the temp file is 0600 and the result is
# chmod 600; the key itself is never read or echoed here.
set_routing_value() {
  local config_path="$1" key="$2" value="$3" tmp
  # audit22 M1: root must not read/rewrite through a planted link.
  [[ -L "$config_path" ]] && { echo "Refusing to edit symlinked config: $config_path" >&2; return 1; }
  ancestor_symlink_free "$config_path" || { echo "Refusing to edit config through symlinked ancestor: $config_path" >&2; return 1; }
  # audit28 M09: escaped routing/key forms are refused loudly
  # (readers decode them; rewriting them textually would
  # duplicate the key). Nothing is modified. Per-line compare
  # of raw vs key-decoded text catches mixed forms too.
  # audit31 M31-C2: the check is array/ml/section-aware, so an
  # escaped lookalike inside an array or another section does
  # not block the edit.
  if awk -v key="$key" '
    function trim(s) { sub(/^[[:space:]]+/, "", s); sub(/[[:space:]]+$/, "", s); return s }
    function ltrim(s) { sub(/^[[:space:]]+/, "", s); return s }
    function utf8(cp) {
      if (cp < 128) return sprintf("%c", cp)
      if (cp < 2048) return sprintf("%c%c", 192 + int(cp / 64), 128 + (cp % 64))
      if (cp < 65536) return sprintf("%c%c%c", 224 + int(cp / 4096), 128 + (int(cp / 64) % 64), 128 + (cp % 64))
      return sprintf("%c%c%c%c", 240 + int(cp / 262144), 128 + (int(cp / 4096) % 64), 128 + (int(cp / 64) % 64), 128 + (cp % 64))
    }
    function hexval(h,   v, i, c) { v = 0; for (i = 1; i <= length(h); i++) { c = tolower(substr(h, i, 1)); v = v * 16 + (index("0123456789abcdef", c) - 1) } return v }
    function decode_basic(s,   out, i, c, n, nd, hex) {
      out = ""; i = 1
      while (i <= length(s)) {
        c = substr(s, i, 1)
        if (c == "\\" && i < length(s)) {
          n = substr(s, i + 1, 1)
          if (n == "n") { out = out "\n"; i += 2 }
          else if (n == "t") { out = out "\t"; i += 2 }
          else if (n == "r") { out = out "\r"; i += 2 }
          else if (n == "b") { out = out sprintf("%c", 8); i += 2 }
          else if (n == "f") { out = out sprintf("%c", 12); i += 2 }
          else if (n == "e") { out = out sprintf("%c", 27); i += 2 }
          else if (n == "\n") { i += 2; while (i <= length(s) && substr(s, i, 1) ~ /[ \t\r\n]/) i++ }
          else if (n == "u" || n == "U") {
            nd = (n == "u") ? 4 : 8; hex = substr(s, i + 2, nd)
            if (length(hex) == nd && hex !~ /[^0-9A-Fa-f]/) { out = out utf8(hexval(hex)); i += 2 + nd }
            else { out = out n; i += 2 }
          } else { out = out n; i += 2 }
        } else { out = out c; i++ }
      }
      return out
    }
    # audit31 M31-C2: one consumption scanner. _skel is the code
    # skeleton (string/ml contents and comments removed, escape
    # parity by consuming the escaped char); _db/_dc are the
    # bracket/brace depth deltas on the skeleton, so a comment
    # bracket (`[ # ]`) or a string bracket never moves depth.
    # Returns 1 when the line started inside a multiline string.
    function scan(line,   i, c, q, bs, j, extra) {
      _ml_started = (ml_type != ""); _skel = ""; i = 1
      while (i <= length(line)) {
        if (ml_type != "") {
          if (substr(line, i, 3) == ml_type) {
            if (ml_type == "\"\"\"") {
              bs = 0; j = i - 1
              while (j >= 1 && substr(line, j, 1) == "\\") { bs++; j-- }
              if (bs % 2 == 1) { i += 3; continue }
            }
            q = substr(ml_type, 1, 1); ml_type = ""; i += 3
            extra = 0
            while (extra < 2 && substr(line, i, 1) == q) { i++; extra++ }
            continue
          }
          i++; continue
        }
        c = substr(line, i, 1)
        if (c == "#") break
        if (c == "\"" || c == "\047") {
          if (substr(line, i, 3) == c c c) { ml_type = c c c; _skel = _skel "\"\""; i += 3; continue }
          q = c; i++
          while (i <= length(line)) {
            if (q == "\"" && substr(line, i, 1) == "\\") { i += 2; continue }
            if (substr(line, i, 1) == q) { i++; break }
            i++
          }
          _skel = _skel "\"\""; continue
        }
        _skel = _skel c; i++
      }
      _db = 0; _dc = 0
      for (i = 1; i <= length(_skel); i++) {
        c = substr(_skel, i, 1)
        if (c == "[") _db++; else if (c == "]") _db--
        else if (c == "{") _dc++; else if (c == "}") _dc--
      }
      return _ml_started
    }
    # audit32 M1: a UTF-8 BOM at file start (binary strips
    # it) must not hide the first section/key. Byte locales
    # see 3 bytes, UTF-8 locales one char; accept both.
    function strip_bom(s) {
      if (substr(s, 1, 3) == "\357\273\277") return substr(s, 4)
      if (substr(s, 1, 1) == sprintf("%c", 65279)) return substr(s, 2)
      return s
    }
    # audit32 M3: ml-aware comment blanking. A # inside a
    # multiline string (panel={api="""a " # b""",...}) is
    # data; the old single-quote toggle truncated the line
    # there and dropped every following inline field.
    # _bc_ml persists across calls so collecting_inline
    # continuation lines stay ml-aware.
    function blank_comment(line,   out, i, c, q, bs, j) {
      out = ""; q = ""
      for (i = 1; i <= length(line); i++) {
        c = substr(line, i, 1)
        if (_bc_ml != "") {
          out = out c
          if (substr(line, i, 3) == _bc_ml) {
            bs = 0; j = i - 1
            while (j >= 1 && substr(line, j, 1) == "\\") { bs++; j-- }
            if (!(_bc_ml == "\"\"\"" && bs % 2 == 1)) {
              out = out substr(line, i + 1, 2); i += 2
              while (substr(line, i + 1, 1) == substr(_bc_ml, 1, 1) && substr(line, i + 1, 3) != _bc_ml) {
                out = out substr(line, i + 1, 1); i++
              }
              _bc_ml = ""
            }
          }
          continue
        }
        if (q == "\"") {
          out = out c
          if (c == "\\") { out = out substr(line, i + 1, 1); i++ }
          else if (c == "\"") q = ""
          continue
        }
        if (q == "\047") { out = out c; if (c == "\047") q = ""; continue }
        if ((c == "\"" || c == "\047") && substr(line, i, 3) == c c c) {
          _bc_ml = c c c; out = out c c c; i += 2; continue
        }
        if (c == "\"" || c == "\047") { q = c; out = out c; continue }
        if (c == "#") { out = out sprintf("%*s", length(line) - i + 1, ""); break }
        out = out c
      }
      return out
    }
    # audit32 M2 + audit33 M2: a header-shaped line whose
    # path does not parse still ends the previous section;
    # following keys are not panel/routing keys just
    # because the header was unrecognised. Callers only
    # reach here at depth 0 outside ml strings after
    # parse_section failed, so any line whose first
    # non-space char is [ is a header attempt -- quoted
    # ] inside the name (["a]b..."]) and trailing junk
    # ([x]junk) end the section too. Array continuations
    # start at depth > 0 and never reach here.
    function header_like(line,   t) {
      t = strip_bom(line)
      sub(/^[ \t]+/, "", t)
      return (substr(t, 1, 1) == "[")
    }
    # Parse a dotted key path starting at pos: bare or quoted
    # segments (`"panel"."api"`, panel.\047machine_id\047). Sets
    # _path (SEP-joined, quotes decoded) and _path_end.
    function parse_path_from(s, pos,   i, c, seg, q, start, nseg) {
      _path = ""; _path_nseg = 0; nseg = 0; i = pos
      if (pos == 1) i = length(s) - length(strip_bom(s)) + 1
      while (i <= length(s) && substr(s, i, 1) ~ /[ \t]/) i++
      while (i <= length(s)) {
        c = substr(s, i, 1); seg = ""
        if (c == "\"" || c == "\047") {
          q = c; i++; start = i
          while (i <= length(s)) {
            if (q == "\"" && substr(s, i, 1) == "\\") { i += 2; continue }
            if (substr(s, i, 1) == q) break
            i++
          }
          if (i > length(s)) return 0
          seg = substr(s, start, i - start)
          if (q == "\"") seg = decode_basic(seg)
          # audit32 M2: a decoded SEP inside one segment
          # ("panel\u001fapi") must not forge a section
          # boundary in the SEP-joined path.
          if (index(seg, SEP)) return 0
          i++
        } else {
          start = i
          while (i <= length(s) && substr(s, i, 1) ~ /[A-Za-z0-9_-]/) i++
          if (i == start) return 0
          seg = substr(s, start, i - start)
        }
        # audit33 M1: join by segment count, not by
        # _path emptiness -- an empty first segment
        # ("".panel.api) used to vanish and forge the
        # panel table the binary does not see.
        _path = (nseg == 0 ? seg : _path SEP seg); nseg++
        while (i <= length(s) && substr(s, i, 1) ~ /[ \t]/) i++
        if (substr(s, i, 1) == ".") {
          i++
          while (i <= length(s) && substr(s, i, 1) ~ /[ \t]/) i++
          continue
        }
        break
      }
      _path_end = i; _path_nseg = nseg
      return (nseg > 0)
    }
    # Section header at depth 0: [panel] # comment, ["panel"],
    # [ panel ], [[routing.x]] all parse; an array element line
    # ([1],) does not (trailing comma is not a comment).
    function parse_section(line,   i) {
      _sec_ok = 0; _sec_aot = 0; _sec_path = ""
      i = length(line) - length(strip_bom(line)) + 1
      while (i <= length(line) && substr(line, i, 1) ~ /[ \t]/) i++
      if (substr(line, i, 1) != "[") return 0
      if (substr(line, i, 2) == "[[") { _sec_aot = 1; i += 2 } else i++
      if (!parse_path_from(line, i)) return 0
      _sec_path = _path; i = _path_end
      # audit33 M1: [""] is its own table, not top level.
      if (_path_nseg == 1 && _sec_path == "") _sec_path = SEP
      while (i <= length(line) && substr(line, i, 1) ~ /[ \t]/) i++
      if (_sec_aot) { if (substr(line, i, 2) != "]]") return 0; i += 2 }
      else { if (substr(line, i, 1) != "]") return 0; i++ }
      while (i <= length(line) && substr(line, i, 1) ~ /[ \t\r]/) i++
      if (i <= length(line) && substr(line, i, 1) != "#") return 0
      _sec_ok = 1; return 1
    }
    function extract_ml(s,   delim, i, run, inner) {
      delim = substr(s, 1, 3); i = 4
      while (i <= length(s)) {
        if (delim == "\"\"\"" && substr(s, i, 1) == "\\") { i += 2; continue }
        if (substr(s, i, 3) == delim) {
          run = 3
          while (run < 5 && substr(s, i + run, 1) == substr(delim, 1, 1)) run++
          inner = substr(s, 4, i - 4)
          if (run > 3) inner = inner substr(delim, 1, run - 3)
          sub(/^\r\n/, "", inner); sub(/^\n/, "", inner)
          gsub(/\r\n/, "\n", inner)
          if (delim == "\"\"\"") return decode_basic(inner)
          return inner
        }
        i++
      }
      return ""
    }
    function normalize_bare(t,   sign, body, v, i, c, base) {
      if (t ~ /^[+-]?[0-9][0-9_]*$/) {
        gsub(/_/, "", t)
        sign = ""
        if (substr(t, 1, 1) == "-") { sign = "-"; t = substr(t, 2) }
        else if (substr(t, 1, 1) == "+") t = substr(t, 2)
        while (length(t) > 1 && substr(t, 1, 1) == "0") t = substr(t, 2)
        if (t == "0") sign = ""
        return sign t
      }
      if (t ~ /^0[xX][0-9A-Fa-f_]+$/ || t ~ /^0[oO][0-7_]+$/ || t ~ /^0[bB][01_]+$/) {
        base = (substr(t, 2, 1) ~ /[xX]/) ? 16 : ((substr(t, 2, 1) ~ /[oO]/) ? 8 : 2)
        body = substr(t, 3); gsub(/_/, "", body); v = 0
        for (i = 1; i <= length(body); i++) {
          c = tolower(substr(body, i, 1))
          v = v * base + (index("0123456789abcdef", c) - 1)
        }
        return sprintf("%d", v)
      }
      return t
    }
    # Decoded scalar value of a value rest (string/ml/bare).
    function value_string(rest,   s, q, i) {
      s = ltrim(rest)
      if (substr(s, 1, 3) == "\"\"\"" || substr(s, 1, 3) == "\047\047\047") return extract_ml(s)
      if (substr(s, 1, 1) == "\"" || substr(s, 1, 1) == "\047") {
        q = substr(s, 1, 1); i = 2
        while (i <= length(s)) {
          if (q == "\"" && substr(s, i, 1) == "\\") { i += 2; continue }
          if (substr(s, i, 1) == q) break
          i++
        }
        if (q == "\"") return decode_basic(substr(s, 2, i - 2))
        return substr(s, 2, i - 2)
      }
      sub(/[ \t\r#].*$/, "", s)
      return normalize_bare(s)
    }
    # Raw first token of a value rest (routing bool reading).
    function value_raw(rest,   s, q, i) {
      s = ltrim(rest)
      if (substr(s, 1, 3) == "\"\"\"" || substr(s, 1, 3) == "\047\047\047") return substr(s, 1, 3)
      if (substr(s, 1, 1) == "\"" || substr(s, 1, 1) == "\047") {
        q = substr(s, 1, 1); i = 2
        while (i <= length(s)) {
          if (q == "\"" && substr(s, i, 1) == "\\") { i += 2; continue }
          if (substr(s, i, 1) == q) { i++; break }
          i++
        }
        return substr(s, 1, i - 1)
      }
      sub(/[ \t\r#].*$/, "", s)
      return s
    }

      BEGIN { SEP = sprintf("%c", 31); section = ""; depth_b = 0; depth_c = 0 }
      NR == FNR { raw[FNR] = $0; next }
      {
        dstart_b = depth_b; dstart_c = depth_c
        started = scan(raw[FNR]); depth_b += _db; depth_c += _dc
        if (started || dstart_b > 0 || dstart_c > 0) next
        if (parse_section($0)) {
          section = _sec_aot ? (SEP "aot" SEP _sec_path) : _sec_path
          in_routing = (!_sec_aot && _sec_path == "routing"); seen = 1; next
        }
        if (header_like($0)) { section = SEP "other"; in_routing = 0; seen = 1; next }
        if ($0 != raw[FNR] && ((section == "" && $0 ~ "^[[:space:]]*[\\047\"]?routing[\\047\"]?[[:space:]]*[.=]") \
            || ((in_routing || section == "") && $0 ~ "^[[:space:]]*[\\047\"]?" key "[\\047\"]?[[:space:]]*=") \
            || (section == "" && $0 ~ "[{,][[:space:]]*[\\047\"]?" key "[\\047\"]?[[:space:]]*="))) { bad = 1 }
      }
      END { exit !bad }' "$config_path" <(toml_decode_key_escapes < "$config_path"); then
    echo "Refusing to edit config with escaped routing keys: $config_path (rewrite the key unescaped first)" >&2
    return 1
  fi
  tmp="$(mktemp "$(dirname "$config_path")/.routing.XXXXXX")" || return 1
  chmod 600 "$tmp"
  # audit31 M31-C2: section headers are only recognised at
  # array/inline depth 0 outside multiline strings, and the
  # cross-line value check counts brackets on the comment/
  # string-blanked skeleton (`[ # ]` no longer cancels the
  # opening bracket). Without python3 validation this is what
  # keeps the edit from landing invalid TOML.
  if ! awk -v key="$key" -v value="$value" '
    function trim(s) { sub(/^[[:space:]]+/, "", s); sub(/[[:space:]]+$/, "", s); return s }
    function ltrim(s) { sub(/^[[:space:]]+/, "", s); return s }
    function utf8(cp) {
      if (cp < 128) return sprintf("%c", cp)
      if (cp < 2048) return sprintf("%c%c", 192 + int(cp / 64), 128 + (cp % 64))
      if (cp < 65536) return sprintf("%c%c%c", 224 + int(cp / 4096), 128 + (int(cp / 64) % 64), 128 + (cp % 64))
      return sprintf("%c%c%c%c", 240 + int(cp / 262144), 128 + (int(cp / 4096) % 64), 128 + (int(cp / 64) % 64), 128 + (cp % 64))
    }
    function hexval(h,   v, i, c) { v = 0; for (i = 1; i <= length(h); i++) { c = tolower(substr(h, i, 1)); v = v * 16 + (index("0123456789abcdef", c) - 1) } return v }
    function decode_basic(s,   out, i, c, n, nd, hex) {
      out = ""; i = 1
      while (i <= length(s)) {
        c = substr(s, i, 1)
        if (c == "\\" && i < length(s)) {
          n = substr(s, i + 1, 1)
          if (n == "n") { out = out "\n"; i += 2 }
          else if (n == "t") { out = out "\t"; i += 2 }
          else if (n == "r") { out = out "\r"; i += 2 }
          else if (n == "b") { out = out sprintf("%c", 8); i += 2 }
          else if (n == "f") { out = out sprintf("%c", 12); i += 2 }
          else if (n == "e") { out = out sprintf("%c", 27); i += 2 }
          else if (n == "\n") { i += 2; while (i <= length(s) && substr(s, i, 1) ~ /[ \t\r\n]/) i++ }
          else if (n == "u" || n == "U") {
            nd = (n == "u") ? 4 : 8; hex = substr(s, i + 2, nd)
            if (length(hex) == nd && hex !~ /[^0-9A-Fa-f]/) { out = out utf8(hexval(hex)); i += 2 + nd }
            else { out = out n; i += 2 }
          } else { out = out n; i += 2 }
        } else { out = out c; i++ }
      }
      return out
    }
    # audit31 M31-C2: one consumption scanner. _skel is the code
    # skeleton (string/ml contents and comments removed, escape
    # parity by consuming the escaped char); _db/_dc are the
    # bracket/brace depth deltas on the skeleton, so a comment
    # bracket (`[ # ]`) or a string bracket never moves depth.
    # Returns 1 when the line started inside a multiline string.
    function scan(line,   i, c, q, bs, j, extra) {
      _ml_started = (ml_type != ""); _skel = ""; i = 1
      while (i <= length(line)) {
        if (ml_type != "") {
          if (substr(line, i, 3) == ml_type) {
            if (ml_type == "\"\"\"") {
              bs = 0; j = i - 1
              while (j >= 1 && substr(line, j, 1) == "\\") { bs++; j-- }
              if (bs % 2 == 1) { i += 3; continue }
            }
            q = substr(ml_type, 1, 1); ml_type = ""; i += 3
            extra = 0
            while (extra < 2 && substr(line, i, 1) == q) { i++; extra++ }
            continue
          }
          i++; continue
        }
        c = substr(line, i, 1)
        if (c == "#") break
        if (c == "\"" || c == "\047") {
          if (substr(line, i, 3) == c c c) { ml_type = c c c; _skel = _skel "\"\""; i += 3; continue }
          q = c; i++
          while (i <= length(line)) {
            if (q == "\"" && substr(line, i, 1) == "\\") { i += 2; continue }
            if (substr(line, i, 1) == q) { i++; break }
            i++
          }
          _skel = _skel "\"\""; continue
        }
        _skel = _skel c; i++
      }
      _db = 0; _dc = 0
      for (i = 1; i <= length(_skel); i++) {
        c = substr(_skel, i, 1)
        if (c == "[") _db++; else if (c == "]") _db--
        else if (c == "{") _dc++; else if (c == "}") _dc--
      }
      return _ml_started
    }
    # audit32 M1: a UTF-8 BOM at file start (binary strips
    # it) must not hide the first section/key. Byte locales
    # see 3 bytes, UTF-8 locales one char; accept both.
    function strip_bom(s) {
      if (substr(s, 1, 3) == "\357\273\277") return substr(s, 4)
      if (substr(s, 1, 1) == sprintf("%c", 65279)) return substr(s, 2)
      return s
    }
    # audit32 M3: ml-aware comment blanking. A # inside a
    # multiline string (panel={api="""a " # b""",...}) is
    # data; the old single-quote toggle truncated the line
    # there and dropped every following inline field.
    # _bc_ml persists across calls so collecting_inline
    # continuation lines stay ml-aware.
    function blank_comment(line,   out, i, c, q, bs, j) {
      out = ""; q = ""
      for (i = 1; i <= length(line); i++) {
        c = substr(line, i, 1)
        if (_bc_ml != "") {
          out = out c
          if (substr(line, i, 3) == _bc_ml) {
            bs = 0; j = i - 1
            while (j >= 1 && substr(line, j, 1) == "\\") { bs++; j-- }
            if (!(_bc_ml == "\"\"\"" && bs % 2 == 1)) {
              out = out substr(line, i + 1, 2); i += 2
              while (substr(line, i + 1, 1) == substr(_bc_ml, 1, 1) && substr(line, i + 1, 3) != _bc_ml) {
                out = out substr(line, i + 1, 1); i++
              }
              _bc_ml = ""
            }
          }
          continue
        }
        if (q == "\"") {
          out = out c
          if (c == "\\") { out = out substr(line, i + 1, 1); i++ }
          else if (c == "\"") q = ""
          continue
        }
        if (q == "\047") { out = out c; if (c == "\047") q = ""; continue }
        if ((c == "\"" || c == "\047") && substr(line, i, 3) == c c c) {
          _bc_ml = c c c; out = out c c c; i += 2; continue
        }
        if (c == "\"" || c == "\047") { q = c; out = out c; continue }
        if (c == "#") { out = out sprintf("%*s", length(line) - i + 1, ""); break }
        out = out c
      }
      return out
    }
    # audit32 M2 + audit33 M2: a header-shaped line whose
    # path does not parse still ends the previous section;
    # following keys are not panel/routing keys just
    # because the header was unrecognised. Callers only
    # reach here at depth 0 outside ml strings after
    # parse_section failed, so any line whose first
    # non-space char is [ is a header attempt -- quoted
    # ] inside the name (["a]b..."]) and trailing junk
    # ([x]junk) end the section too. Array continuations
    # start at depth > 0 and never reach here.
    function header_like(line,   t) {
      t = strip_bom(line)
      sub(/^[ \t]+/, "", t)
      return (substr(t, 1, 1) == "[")
    }
    # Parse a dotted key path starting at pos: bare or quoted
    # segments (`"panel"."api"`, panel.\047machine_id\047). Sets
    # _path (SEP-joined, quotes decoded) and _path_end.
    function parse_path_from(s, pos,   i, c, seg, q, start, nseg) {
      _path = ""; _path_nseg = 0; nseg = 0; i = pos
      if (pos == 1) i = length(s) - length(strip_bom(s)) + 1
      while (i <= length(s) && substr(s, i, 1) ~ /[ \t]/) i++
      while (i <= length(s)) {
        c = substr(s, i, 1); seg = ""
        if (c == "\"" || c == "\047") {
          q = c; i++; start = i
          while (i <= length(s)) {
            if (q == "\"" && substr(s, i, 1) == "\\") { i += 2; continue }
            if (substr(s, i, 1) == q) break
            i++
          }
          if (i > length(s)) return 0
          seg = substr(s, start, i - start)
          if (q == "\"") seg = decode_basic(seg)
          # audit32 M2: a decoded SEP inside one segment
          # ("panel\u001fapi") must not forge a section
          # boundary in the SEP-joined path.
          if (index(seg, SEP)) return 0
          i++
        } else {
          start = i
          while (i <= length(s) && substr(s, i, 1) ~ /[A-Za-z0-9_-]/) i++
          if (i == start) return 0
          seg = substr(s, start, i - start)
        }
        # audit33 M1: join by segment count, not by
        # _path emptiness -- an empty first segment
        # ("".panel.api) used to vanish and forge the
        # panel table the binary does not see.
        _path = (nseg == 0 ? seg : _path SEP seg); nseg++
        while (i <= length(s) && substr(s, i, 1) ~ /[ \t]/) i++
        if (substr(s, i, 1) == ".") {
          i++
          while (i <= length(s) && substr(s, i, 1) ~ /[ \t]/) i++
          continue
        }
        break
      }
      _path_end = i; _path_nseg = nseg
      return (nseg > 0)
    }
    # Section header at depth 0: [panel] # comment, ["panel"],
    # [ panel ], [[routing.x]] all parse; an array element line
    # ([1],) does not (trailing comma is not a comment).
    function parse_section(line,   i) {
      _sec_ok = 0; _sec_aot = 0; _sec_path = ""
      i = length(line) - length(strip_bom(line)) + 1
      while (i <= length(line) && substr(line, i, 1) ~ /[ \t]/) i++
      if (substr(line, i, 1) != "[") return 0
      if (substr(line, i, 2) == "[[") { _sec_aot = 1; i += 2 } else i++
      if (!parse_path_from(line, i)) return 0
      _sec_path = _path; i = _path_end
      # audit33 M1: [""] is its own table, not top level.
      if (_path_nseg == 1 && _sec_path == "") _sec_path = SEP
      while (i <= length(line) && substr(line, i, 1) ~ /[ \t]/) i++
      if (_sec_aot) { if (substr(line, i, 2) != "]]") return 0; i += 2 }
      else { if (substr(line, i, 1) != "]") return 0; i++ }
      while (i <= length(line) && substr(line, i, 1) ~ /[ \t\r]/) i++
      if (i <= length(line) && substr(line, i, 1) != "#") return 0
      _sec_ok = 1; return 1
    }
    function extract_ml(s,   delim, i, run, inner) {
      delim = substr(s, 1, 3); i = 4
      while (i <= length(s)) {
        if (delim == "\"\"\"" && substr(s, i, 1) == "\\") { i += 2; continue }
        if (substr(s, i, 3) == delim) {
          run = 3
          while (run < 5 && substr(s, i + run, 1) == substr(delim, 1, 1)) run++
          inner = substr(s, 4, i - 4)
          if (run > 3) inner = inner substr(delim, 1, run - 3)
          sub(/^\r\n/, "", inner); sub(/^\n/, "", inner)
          gsub(/\r\n/, "\n", inner)
          if (delim == "\"\"\"") return decode_basic(inner)
          return inner
        }
        i++
      }
      return ""
    }
    function normalize_bare(t,   sign, body, v, i, c, base) {
      if (t ~ /^[+-]?[0-9][0-9_]*$/) {
        gsub(/_/, "", t)
        sign = ""
        if (substr(t, 1, 1) == "-") { sign = "-"; t = substr(t, 2) }
        else if (substr(t, 1, 1) == "+") t = substr(t, 2)
        while (length(t) > 1 && substr(t, 1, 1) == "0") t = substr(t, 2)
        if (t == "0") sign = ""
        return sign t
      }
      if (t ~ /^0[xX][0-9A-Fa-f_]+$/ || t ~ /^0[oO][0-7_]+$/ || t ~ /^0[bB][01_]+$/) {
        base = (substr(t, 2, 1) ~ /[xX]/) ? 16 : ((substr(t, 2, 1) ~ /[oO]/) ? 8 : 2)
        body = substr(t, 3); gsub(/_/, "", body); v = 0
        for (i = 1; i <= length(body); i++) {
          c = tolower(substr(body, i, 1))
          v = v * base + (index("0123456789abcdef", c) - 1)
        }
        return sprintf("%d", v)
      }
      return t
    }
    # Decoded scalar value of a value rest (string/ml/bare).
    function value_string(rest,   s, q, i) {
      s = ltrim(rest)
      if (substr(s, 1, 3) == "\"\"\"" || substr(s, 1, 3) == "\047\047\047") return extract_ml(s)
      if (substr(s, 1, 1) == "\"" || substr(s, 1, 1) == "\047") {
        q = substr(s, 1, 1); i = 2
        while (i <= length(s)) {
          if (q == "\"" && substr(s, i, 1) == "\\") { i += 2; continue }
          if (substr(s, i, 1) == q) break
          i++
        }
        if (q == "\"") return decode_basic(substr(s, 2, i - 2))
        return substr(s, 2, i - 2)
      }
      sub(/[ \t\r#].*$/, "", s)
      return normalize_bare(s)
    }
    # Raw first token of a value rest (routing bool reading).
    function value_raw(rest,   s, q, i) {
      s = ltrim(rest)
      if (substr(s, 1, 3) == "\"\"\"" || substr(s, 1, 3) == "\047\047\047") return substr(s, 1, 3)
      if (substr(s, 1, 1) == "\"" || substr(s, 1, 1) == "\047") {
        q = substr(s, 1, 1); i = 2
        while (i <= length(s)) {
          if (q == "\"" && substr(s, i, 1) == "\\") { i += 2; continue }
          if (substr(s, i, 1) == q) { i++; break }
          i++
        }
        return substr(s, 1, i - 1)
      }
      sub(/[ \t\r#].*$/, "", s)
      return s
    }

    # audit32 M3: ml-aware inline scan (a ,/}/# inside a
    # multiline string value is data, not structure) and
    # quoted keys compare after escape decoding
    # (panel={"\\u0061pi"=...} is panel.api).
    function find_inline(line, key,   i, c, q, ml, depth, prev, after, j, d2, br, seg, start, bs, was) {
      _ik_start = 0; _ik_eq = 0; _ik_close = 0; _ik_val_end = 0
      _ik_count = 0; _ik_dotted = 0
      q = ""; ml = ""; depth = 0
      for (i = 1; i <= length(line); i++) {
        c = substr(line, i, 1)
        if (ml != "") {
          if (substr(line, i, 3) == ml) {
            bs = 0; j = i - 1
            while (j >= 1 && substr(line, j, 1) == "\\") { bs++; j-- }
            if (!(ml == "\"\"\"" && bs % 2 == 1)) {
              i += 2
              while (substr(line, i + 1, 1) == substr(ml, 1, 1) && substr(line, i + 1, 3) != ml) i++
              ml = ""
            } else i += 2
          }
          continue
        }
        if (q == "\"") {
          if (c == "\\") i++
          else if (c == "\"") q = ""
          continue
        }
        if (q == "\047") { if (c == "\047") q = ""; continue }
        if ((c == "\"" || c == "\047") && substr(line, i, 3) == c c c) {
          ml = c c c; i += 2; continue
        }
        if (depth == 1) {
          was = _ik_start
          prev = (i > 1) ? substr(line, i - 1, 1) : "{"
          if (prev ~ /[{, \t\r\n]/) {
            if (c == "\"" || c == "\047") {
              start = i + 1; j = start
              while (j <= length(line)) {
                if (c == "\"" && substr(line, j, 1) == "\\") { j += 2; continue }
                if (substr(line, j, 1) == c) break
                j++
              }
              if (j <= length(line)) {
                seg = substr(line, start, j - start)
                if (c == "\"") seg = decode_basic(seg)
                after = substr(line, j + 1)
                # audit33 M3: count every exact target and
                # dotted-prefix target (block_ads.x) at
                # this level; a duplicate or subtable
                # target is invalid TOML, not first-wins.
                if (seg == key && after ~ /^[ \t\r\n]*=/) {
                  _ik_count++
                  if (_ik_start == 0) {
                    _ik_start = i
                    _ik_eq = j + index(after, "=")
                  }
                } else if (seg == key && after ~ /^[ \t\r\n]*\./) {
                  _ik_dotted++
                }
              }
            } else if (substr(line, i, length(key)) == key \
                && substr(line, i + length(key), 1) !~ /[A-Za-z0-9_-]/) {
              after = substr(line, i + length(key))
              if (after ~ /^[ \t\r\n]*=/) {
                _ik_count++
                if (_ik_start == 0) {
                  _ik_start = i
                  _ik_eq = i + length(key) - 1 + index(after, "=")
                }
              } else if (after ~ /^[ \t\r\n]*\./) {
                _ik_dotted++
              }
            }
            if (_ik_start > 0 && was == 0) {
              d2 = 1; br = 0; q = ""; ml = ""
              for (j = _ik_eq + 1; j <= length(line); j++) {
                c = substr(line, j, 1)
                if (ml != "") {
                  if (substr(line, j, 3) == ml) {
                    bs = 0; start = j - 1
                    while (start >= 1 && substr(line, start, 1) == "\\") { bs++; start-- }
                    if (!(ml == "\"\"\"" && bs % 2 == 1)) {
                      j += 2
                      while (substr(line, j + 1, 1) == substr(ml, 1, 1) && substr(line, j + 1, 3) != ml) j++
                      ml = ""
                    } else j += 2
                  }
                  continue
                }
                if (q == "\"") {
                  if (c == "\\") j++
                  else if (c == "\"") q = ""
                  continue
                }
                if (q == "\047") { if (c == "\047") q = ""; continue }
                if ((c == "\"" || c == "\047") && substr(line, j, 3) == c c c) {
                  ml = c c c; j += 2; continue
                }
                if (c == "\"" || c == "\047") { q = c; continue }
                if (c == "{") d2++
                else if (c == "[") br++
                else if (c == "]") br--
                else if (c == "}") {
                  if (d2 == 1 && br == 0) { _ik_val_end = j; break }
                  d2--
                } else if (c == "," && d2 == 1 && br == 0) { _ik_val_end = j; break }
              }
              if (_ik_val_end == 0) _ik_val_end = length(line) + 1
              q = ""; ml = ""
            }
          }
        }
        c = substr(line, i, 1)
        if (q == "" && (c == "\"" || c == "\047")) { q = c; continue }
        if (c == "{") depth++
        else if (c == "}") {
          if (depth == 1) _ik_close = i
          depth--
        }
      }
      return _ik_start
    }

    BEGIN { SEP = sprintf("%c", 31); section = ""; depth_b = 0; depth_c = 0; done = 0; pending_dotted = 0; in_routing = 0; routing_def = 0 }
    {
      if (NR == 1) $0 = strip_bom($0)
      dstart_b = depth_b; dstart_c = depth_c
      started = scan($0); depth_b += _db; depth_c += _dc
      if (depth_b < 0 || depth_c < 0) bad_shape = "unbalanced brackets in config"
      if (started || dstart_b > 0 || dstart_c > 0) { print; next }
      if (parse_section($0)) {
        if (_sec_aot && _sec_path == "routing") {
          bad_shape = "[[routing]] array-of-tables"; print; next
        }
        # audit32 M4: an empty [routing.<key>] subtable or
        # [[routing.<key>]] AoT header alone (no key lines
        # for the prefix check below to see) still makes
        # the target a table; inserting key=value beside it
        # landed invalid TOML without python3 validation.
        if (_sec_path == "routing" SEP key \
            || substr(_sec_path, 1, length("routing" SEP key SEP)) == "routing" SEP key SEP) {
          bad_shape = "routing target key is a subtable"; print; next
        }
        # audit33 M3: a second routing definition shape
        # ([routing] after dotted/inline, duplicate
        # [routing]) is invalid TOML; refuse loudly
        # instead of landing it without python3.
        if (routing_def == 2 && (_sec_path == "routing" || substr(_sec_path, 1, length("routing" SEP)) == "routing" SEP)) {
          bad_shape = "duplicate routing table definition"; print; next
        }
        if (!_sec_aot && _sec_path == "routing") {
          if (routing_def != 0) {
            bad_shape = "duplicate routing table definition"; print; next
          }
          routing_def = 1
        }
        if (!done && (in_routing || pending_dotted)) {
          print (pending_dotted ? "routing." key " = " value : key " = " value)
          done = 1; pending_dotted = 0
        }
        section = _sec_aot ? (SEP "aot" SEP _sec_path) : _sec_path
        in_routing = (!_sec_aot && _sec_path == "routing")
        print; next
      }
      if (header_like($0)) {
        if (!done && (in_routing || pending_dotted)) {
          print (pending_dotted ? "routing." key " = " value : key " = " value)
          done = 1; pending_dotted = 0
        }
        section = SEP "other"; in_routing = 0
        print; next
      }
      if (parse_path_from($0, 1)) {
        i = _path_end
        while (i <= length($0) && substr($0, i, 1) ~ /[ \t]/) i++
        if (substr($0, i, 1) == "=") {
          rest = substr($0, i + 1); s = ltrim(rest)
          full = (section == "" ? _path : section SEP _path)
          if (full == "routing" SEP key) {
            if (done) { bad_shape = "duplicate routing target key"; print; next }
            if (ml_type != "" || (s ~ /^[[{]/ && (depth_b > 0 || depth_c > 0))) {
              bad_shape = "routing target value spans multiple lines"; print; next
            }
            print (section == "" ? "routing." key " = " value : key " = " value)
            if (section == "") routing_def = 3
            done = 1; pending_dotted = 0; next
          }
          if (substr(full, 1, length("routing" SEP key SEP)) == "routing" SEP key SEP) {
            bad_shape = "routing target key is a subtable"; print; next
          }
          if (section == "" && _path == "routing") {
            if (routing_def != 0) { bad_shape = "duplicate routing table definition"; print; next }
            routing_def = 2
            if (s !~ /^\{/) { bad_shape = "routing is not a table"; print; next }
            if (done) { bad_shape = "duplicate routing table"; print; next }
            if (depth_c > 0) { bad_inline = 1; done = 1; print; next }
            blanked = blank_comment($0)
            find_inline(blanked, key)
            if (_ik_close == 0) { bad_inline = 1; done = 1; print; next }
            # audit33 M3: duplicate inline target and
            # inline dotted subtable (block_ads.x) --
            # inserting/replacing one copy lands invalid
            # TOML without python3 validation.
            if (_ik_count > 1) { bad_shape = "duplicate routing target key in inline table"; print; next }
            if (_ik_dotted > 0) { bad_shape = "routing target key is a subtable"; print; next }
            if (_ik_start > 0) {
              print substr($0, 1, _ik_eq) " " value substr($0, _ik_val_end)
            } else {
              _pre = substr($0, 1, _ik_close - 1)
              _pre_blanked = substr(blanked, 1, _ik_close - 1)
              if (_pre_blanked ~ /[{][[:space:]]*$/) {
                print _pre key " = " value " }" substr($0, _ik_close + 1)
              } else if (_pre_blanked ~ /,[[:space:]]*$/) {
                sub(/[[:space:]]*$/, " ", _pre)
                print _pre key " = " value " }" substr($0, _ik_close + 1)
              } else {
                print _pre ", " key " = " value " }" substr($0, _ik_close + 1)
              }
            }
            done = 1; next
          }
          if (section == "" && substr(_path, 1, length("routing" SEP)) == "routing" SEP) {
            if (routing_def == 2) { bad_shape = "duplicate routing table definition"; print; next }
            if (routing_def == 0) routing_def = 3
            if (!done) pending_dotted = 1
            print; next
          }
        }
      }
      print
    }
    END {
      if (bad_shape != "") { print "set_routing_value: " bad_shape " is not editable; refusing" > "/dev/stderr"; exit 1 }
      if (ml_type != "") { print "set_routing_value: unterminated multiline string in config; refusing" > "/dev/stderr"; exit 1 }
      if (depth_b > 0 || depth_c > 0) { print "set_routing_value: unterminated array/inline table in config; refusing" > "/dev/stderr"; exit 1 }
      if (bad_inline) { print "set_routing_value: multi-line inline [routing] table is not editable; refusing" > "/dev/stderr"; exit 1 }
      if (!done) {
        if (pending_dotted) print "routing." key " = " value
        else if (in_routing) print key " = " value
        else { print "[routing]"; print key " = " value }
      }
    }
  ' "$config_path" > "$tmp"; then
    rm -f "$tmp"
    return 1
  fi
  chmod 600 "$tmp"
  if [[ -d "$config_path" ]]; then
    rm -f "$tmp"
    echo "Refusing to edit config onto a directory: $config_path" >&2
    return 1
  fi
  if ! toml_validate_file "$tmp"; then
    rm -f "$tmp"
    echo "Refusing to write invalid TOML to $config_path (routing edit aborted, file unchanged)" >&2
    return 1
  fi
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

# restart_instances_quietly [stem...]: with stems, restart only
# those instances' units; without, every discovered unit.
restart_instances_quietly() {
  local unit stem
  local -a targets=()
  discover_units
  if [[ "$SERVICE_MANAGER" == "none" || ${#DISCOVERED_UNITS[@]} -eq 0 ]]; then
    echo "未发现运行中的服务管理器/实例，配置已保存，服务下次启动时生效。"
    return 0
  fi
  if [[ $# -eq 0 ]]; then
    targets=("${DISCOVERED_UNITS[@]}")
  else
    for unit in "${DISCOVERED_UNITS[@]}"; do
      for stem in "$@"; do
        if [[ "$unit" == "$stem" \
          || "$unit" == "${SERVICE_NAME}-${stem}" \
          || "$unit" == "${LEGACY_SERVICE_NAME}-${stem}" \
          || "$unit" == "${OLD_SERVICE_NAME}-${stem}" \
          || "$unit" == "${OLD_LEGACY_SERVICE_NAME}-${stem}" ]]; then
          targets+=("$unit")
          break
        fi
      done
    done
  fi
  if [[ ${#targets[@]} -eq 0 ]]; then
    echo "未发现对应实例的服务，配置已保存，服务下次启动时生效。"
    return 0
  fi
  case "$SERVICE_MANAGER" in
    systemd) systemctl restart "${targets[@]}" 9>&- 7>&- ;;
    openrc)
      for unit in "${targets[@]}"; do
        rc-service "$unit" restart 9>&- 7>&-
      done
      ;;
  esac
}

# apply_block_rules <selector> <on|off|toggle> <rule>...
# Batch form: every selected rule is written first, then the
# services restart exactly once (not once per rule).
apply_block_rules_locked() {
  local selector="$1" state="$2" rule key config_path current target
  local changed=0 found=0
  local -a changed_stems=()
  shift 2
  case "$state" in
    on|off|toggle) ;;
    *)
      echo "状态必须是 on 或 off。" >&2
      return 1
      ;;
  esac
  # audit32 L32-5-4: de-duplicate rules preserving order;
  # a repeated toggle rule used to flip twice (net zero)
  # instead of toggling once.
  local -a _rules=()
  local _seen_rules=" "
  for rule in "$@"; do
    block_rule_key "$rule" >/dev/null || {
      echo "未知规则：$rule（可选：ads bt-proto pt-tracker smtp antivirus competitor abuse）" >&2
      return 1
    }
    case "$_seen_rules" in
      *" $rule "*) ;;
      *)
        _seen_rules="${_seen_rules}$rule "
        _rules+=("$rule")
        ;;
    esac
  done
  while IFS= read -r config_path; do
    found=1
    for rule in "${_rules[@]}"; do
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
        changed_stems+=("$(basename "$config_path" .toml)")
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
    restart_instances_quietly "${changed_stems[@]}"
  fi
}

# set_block_rule <rule> <selector> <on|off|toggle>
set_block_rule() {
  apply_block_rules "$2" "$3" "$1"
}

# Geo data dir for an instance config: [routing] geo_data_dir if set,
# else <machines>/<stem>.geo (matches the binary's default).
# audit22 L01: TOML string value from [routing] -- spaces and
# # inside quotes are part of the path; single-quoted literal
# and double-quoted escapes decoded.
routing_string_value() {
  # audit32 M8: same depth/ml/section-aware scanner as
  # routing_value (mode=field decodes the string). The old
  # regex scan read empty after a nested array, a top-level
  # array before dotted routing.key, or a BOM, so the
  # manager geo dir diverged from the binary's.
  awk -v key="$2" -v want="routing" -v mode="field" '
    function trim(s) { sub(/^[[:space:]]+/, "", s); sub(/[[:space:]]+$/, "", s); return s }
    function ltrim(s) { sub(/^[[:space:]]+/, "", s); return s }
    function utf8(cp) {
      if (cp < 128) return sprintf("%c", cp)
      if (cp < 2048) return sprintf("%c%c", 192 + int(cp / 64), 128 + (cp % 64))
      if (cp < 65536) return sprintf("%c%c%c", 224 + int(cp / 4096), 128 + (int(cp / 64) % 64), 128 + (cp % 64))
      return sprintf("%c%c%c%c", 240 + int(cp / 262144), 128 + (int(cp / 4096) % 64), 128 + (int(cp / 64) % 64), 128 + (cp % 64))
    }
    function hexval(h,   v, i, c) { v = 0; for (i = 1; i <= length(h); i++) { c = tolower(substr(h, i, 1)); v = v * 16 + (index("0123456789abcdef", c) - 1) } return v }
    function decode_basic(s,   out, i, c, n, nd, hex) {
      out = ""; i = 1
      while (i <= length(s)) {
        c = substr(s, i, 1)
        if (c == "\\" && i < length(s)) {
          n = substr(s, i + 1, 1)
          if (n == "n") { out = out "\n"; i += 2 }
          else if (n == "t") { out = out "\t"; i += 2 }
          else if (n == "r") { out = out "\r"; i += 2 }
          else if (n == "b") { out = out sprintf("%c", 8); i += 2 }
          else if (n == "f") { out = out sprintf("%c", 12); i += 2 }
          else if (n == "e") { out = out sprintf("%c", 27); i += 2 }
          else if (n == "\n") { i += 2; while (i <= length(s) && substr(s, i, 1) ~ /[ \t\r\n]/) i++ }
          else if (n == "u" || n == "U") {
            nd = (n == "u") ? 4 : 8; hex = substr(s, i + 2, nd)
            if (length(hex) == nd && hex !~ /[^0-9A-Fa-f]/) { out = out utf8(hexval(hex)); i += 2 + nd }
            else { out = out n; i += 2 }
          } else { out = out n; i += 2 }
        } else { out = out c; i++ }
      }
      return out
    }
    # audit31 M31-C2: one consumption scanner. _skel is the code
    # skeleton (string/ml contents and comments removed, escape
    # parity by consuming the escaped char); _db/_dc are the
    # bracket/brace depth deltas on the skeleton, so a comment
    # bracket (`[ # ]`) or a string bracket never moves depth.
    # Returns 1 when the line started inside a multiline string.
    function scan(line,   i, c, q, bs, j, extra) {
      _ml_started = (ml_type != ""); _skel = ""; i = 1
      while (i <= length(line)) {
        if (ml_type != "") {
          if (substr(line, i, 3) == ml_type) {
            if (ml_type == "\"\"\"") {
              bs = 0; j = i - 1
              while (j >= 1 && substr(line, j, 1) == "\\") { bs++; j-- }
              if (bs % 2 == 1) { i += 3; continue }
            }
            q = substr(ml_type, 1, 1); ml_type = ""; i += 3
            extra = 0
            while (extra < 2 && substr(line, i, 1) == q) { i++; extra++ }
            continue
          }
          i++; continue
        }
        c = substr(line, i, 1)
        if (c == "#") break
        if (c == "\"" || c == "\047") {
          if (substr(line, i, 3) == c c c) { ml_type = c c c; _skel = _skel "\"\""; i += 3; continue }
          q = c; i++
          while (i <= length(line)) {
            if (q == "\"" && substr(line, i, 1) == "\\") { i += 2; continue }
            if (substr(line, i, 1) == q) { i++; break }
            i++
          }
          _skel = _skel "\"\""; continue
        }
        _skel = _skel c; i++
      }
      _db = 0; _dc = 0
      for (i = 1; i <= length(_skel); i++) {
        c = substr(_skel, i, 1)
        if (c == "[") _db++; else if (c == "]") _db--
        else if (c == "{") _dc++; else if (c == "}") _dc--
      }
      return _ml_started
    }
    # audit32 M1: a UTF-8 BOM at file start (binary strips
    # it) must not hide the first section/key. Byte locales
    # see 3 bytes, UTF-8 locales one char; accept both.
    function strip_bom(s) {
      if (substr(s, 1, 3) == "\357\273\277") return substr(s, 4)
      if (substr(s, 1, 1) == sprintf("%c", 65279)) return substr(s, 2)
      return s
    }
    # audit32 M3: ml-aware comment blanking. A # inside a
    # multiline string (panel={api="""a " # b""",...}) is
    # data; the old single-quote toggle truncated the line
    # there and dropped every following inline field.
    # _bc_ml persists across calls so collecting_inline
    # continuation lines stay ml-aware.
    function blank_comment(line,   out, i, c, q, bs, j) {
      out = ""; q = ""
      for (i = 1; i <= length(line); i++) {
        c = substr(line, i, 1)
        if (_bc_ml != "") {
          out = out c
          if (substr(line, i, 3) == _bc_ml) {
            bs = 0; j = i - 1
            while (j >= 1 && substr(line, j, 1) == "\\") { bs++; j-- }
            if (!(_bc_ml == "\"\"\"" && bs % 2 == 1)) {
              out = out substr(line, i + 1, 2); i += 2
              while (substr(line, i + 1, 1) == substr(_bc_ml, 1, 1) && substr(line, i + 1, 3) != _bc_ml) {
                out = out substr(line, i + 1, 1); i++
              }
              _bc_ml = ""
            }
          }
          continue
        }
        if (q == "\"") {
          out = out c
          if (c == "\\") { out = out substr(line, i + 1, 1); i++ }
          else if (c == "\"") q = ""
          continue
        }
        if (q == "\047") { out = out c; if (c == "\047") q = ""; continue }
        if ((c == "\"" || c == "\047") && substr(line, i, 3) == c c c) {
          _bc_ml = c c c; out = out c c c; i += 2; continue
        }
        if (c == "\"" || c == "\047") { q = c; out = out c; continue }
        if (c == "#") { out = out sprintf("%*s", length(line) - i + 1, ""); break }
        out = out c
      }
      return out
    }
    # audit32 M2 + audit33 M2: a header-shaped line whose
    # path does not parse still ends the previous section;
    # following keys are not panel/routing keys just
    # because the header was unrecognised. Callers only
    # reach here at depth 0 outside ml strings after
    # parse_section failed, so any line whose first
    # non-space char is [ is a header attempt -- quoted
    # ] inside the name (["a]b..."]) and trailing junk
    # ([x]junk) end the section too. Array continuations
    # start at depth > 0 and never reach here.
    function header_like(line,   t) {
      t = strip_bom(line)
      sub(/^[ \t]+/, "", t)
      return (substr(t, 1, 1) == "[")
    }
    # Parse a dotted key path starting at pos: bare or quoted
    # segments (`"panel"."api"`, panel.\047machine_id\047). Sets
    # _path (SEP-joined, quotes decoded) and _path_end.
    function parse_path_from(s, pos,   i, c, seg, q, start, nseg) {
      _path = ""; _path_nseg = 0; nseg = 0; i = pos
      if (pos == 1) i = length(s) - length(strip_bom(s)) + 1
      while (i <= length(s) && substr(s, i, 1) ~ /[ \t]/) i++
      while (i <= length(s)) {
        c = substr(s, i, 1); seg = ""
        if (c == "\"" || c == "\047") {
          q = c; i++; start = i
          while (i <= length(s)) {
            if (q == "\"" && substr(s, i, 1) == "\\") { i += 2; continue }
            if (substr(s, i, 1) == q) break
            i++
          }
          if (i > length(s)) return 0
          seg = substr(s, start, i - start)
          if (q == "\"") seg = decode_basic(seg)
          # audit32 M2: a decoded SEP inside one segment
          # ("panel\u001fapi") must not forge a section
          # boundary in the SEP-joined path.
          if (index(seg, SEP)) return 0
          i++
        } else {
          start = i
          while (i <= length(s) && substr(s, i, 1) ~ /[A-Za-z0-9_-]/) i++
          if (i == start) return 0
          seg = substr(s, start, i - start)
        }
        # audit33 M1: join by segment count, not by
        # _path emptiness -- an empty first segment
        # ("".panel.api) used to vanish and forge the
        # panel table the binary does not see.
        _path = (nseg == 0 ? seg : _path SEP seg); nseg++
        while (i <= length(s) && substr(s, i, 1) ~ /[ \t]/) i++
        if (substr(s, i, 1) == ".") {
          i++
          while (i <= length(s) && substr(s, i, 1) ~ /[ \t]/) i++
          continue
        }
        break
      }
      _path_end = i; _path_nseg = nseg
      return (nseg > 0)
    }
    # Section header at depth 0: [panel] # comment, ["panel"],
    # [ panel ], [[routing.x]] all parse; an array element line
    # ([1],) does not (trailing comma is not a comment).
    function parse_section(line,   i) {
      _sec_ok = 0; _sec_aot = 0; _sec_path = ""
      i = length(line) - length(strip_bom(line)) + 1
      while (i <= length(line) && substr(line, i, 1) ~ /[ \t]/) i++
      if (substr(line, i, 1) != "[") return 0
      if (substr(line, i, 2) == "[[") { _sec_aot = 1; i += 2 } else i++
      if (!parse_path_from(line, i)) return 0
      _sec_path = _path; i = _path_end
      # audit33 M1: [""] is its own table, not top level.
      if (_path_nseg == 1 && _sec_path == "") _sec_path = SEP
      while (i <= length(line) && substr(line, i, 1) ~ /[ \t]/) i++
      if (_sec_aot) { if (substr(line, i, 2) != "]]") return 0; i += 2 }
      else { if (substr(line, i, 1) != "]") return 0; i++ }
      while (i <= length(line) && substr(line, i, 1) ~ /[ \t\r]/) i++
      if (i <= length(line) && substr(line, i, 1) != "#") return 0
      _sec_ok = 1; return 1
    }
    function extract_ml(s,   delim, i, run, inner) {
      delim = substr(s, 1, 3); i = 4
      while (i <= length(s)) {
        if (delim == "\"\"\"" && substr(s, i, 1) == "\\") { i += 2; continue }
        if (substr(s, i, 3) == delim) {
          run = 3
          while (run < 5 && substr(s, i + run, 1) == substr(delim, 1, 1)) run++
          inner = substr(s, 4, i - 4)
          if (run > 3) inner = inner substr(delim, 1, run - 3)
          sub(/^\r\n/, "", inner); sub(/^\n/, "", inner)
          gsub(/\r\n/, "\n", inner)
          if (delim == "\"\"\"") return decode_basic(inner)
          return inner
        }
        i++
      }
      return ""
    }
    function normalize_bare(t,   sign, body, v, i, c, base) {
      if (t ~ /^[+-]?[0-9][0-9_]*$/) {
        gsub(/_/, "", t)
        sign = ""
        if (substr(t, 1, 1) == "-") { sign = "-"; t = substr(t, 2) }
        else if (substr(t, 1, 1) == "+") t = substr(t, 2)
        while (length(t) > 1 && substr(t, 1, 1) == "0") t = substr(t, 2)
        if (t == "0") sign = ""
        return sign t
      }
      if (t ~ /^0[xX][0-9A-Fa-f_]+$/ || t ~ /^0[oO][0-7_]+$/ || t ~ /^0[bB][01_]+$/) {
        base = (substr(t, 2, 1) ~ /[xX]/) ? 16 : ((substr(t, 2, 1) ~ /[oO]/) ? 8 : 2)
        body = substr(t, 3); gsub(/_/, "", body); v = 0
        for (i = 1; i <= length(body); i++) {
          c = tolower(substr(body, i, 1))
          v = v * base + (index("0123456789abcdef", c) - 1)
        }
        return sprintf("%d", v)
      }
      return t
    }
    # Decoded scalar value of a value rest (string/ml/bare).
    function value_string(rest,   s, q, i) {
      s = ltrim(rest)
      if (substr(s, 1, 3) == "\"\"\"" || substr(s, 1, 3) == "\047\047\047") return extract_ml(s)
      if (substr(s, 1, 1) == "\"" || substr(s, 1, 1) == "\047") {
        q = substr(s, 1, 1); i = 2
        while (i <= length(s)) {
          if (q == "\"" && substr(s, i, 1) == "\\") { i += 2; continue }
          if (substr(s, i, 1) == q) break
          i++
        }
        if (q == "\"") return decode_basic(substr(s, 2, i - 2))
        return substr(s, 2, i - 2)
      }
      sub(/[ \t\r#].*$/, "", s)
      return normalize_bare(s)
    }
    # Raw first token of a value rest (routing bool reading).
    function value_raw(rest,   s, q, i) {
      s = ltrim(rest)
      if (substr(s, 1, 3) == "\"\"\"" || substr(s, 1, 3) == "\047\047\047") return substr(s, 1, 3)
      if (substr(s, 1, 1) == "\"" || substr(s, 1, 1) == "\047") {
        q = substr(s, 1, 1); i = 2
        while (i <= length(s)) {
          if (q == "\"" && substr(s, i, 1) == "\\") { i += 2; continue }
          if (substr(s, i, 1) == q) { i++; break }
          i++
        }
        return substr(s, 1, i - 1)
      }
      sub(/[ \t\r#].*$/, "", s)
      return s
    }

    # audit32 M3: ml-aware inline scan (a ,/}/# inside a
    # multiline string value is data, not structure) and
    # quoted keys compare after escape decoding
    # (panel={"\\u0061pi"=...} is panel.api).
    function find_inline(line, key,   i, c, q, ml, depth, prev, after, j, d2, br, seg, start, bs, was) {
      _ik_start = 0; _ik_eq = 0; _ik_close = 0; _ik_val_end = 0
      _ik_count = 0; _ik_dotted = 0
      q = ""; ml = ""; depth = 0
      for (i = 1; i <= length(line); i++) {
        c = substr(line, i, 1)
        if (ml != "") {
          if (substr(line, i, 3) == ml) {
            bs = 0; j = i - 1
            while (j >= 1 && substr(line, j, 1) == "\\") { bs++; j-- }
            if (!(ml == "\"\"\"" && bs % 2 == 1)) {
              i += 2
              while (substr(line, i + 1, 1) == substr(ml, 1, 1) && substr(line, i + 1, 3) != ml) i++
              ml = ""
            } else i += 2
          }
          continue
        }
        if (q == "\"") {
          if (c == "\\") i++
          else if (c == "\"") q = ""
          continue
        }
        if (q == "\047") { if (c == "\047") q = ""; continue }
        if ((c == "\"" || c == "\047") && substr(line, i, 3) == c c c) {
          ml = c c c; i += 2; continue
        }
        if (depth == 1) {
          was = _ik_start
          prev = (i > 1) ? substr(line, i - 1, 1) : "{"
          if (prev ~ /[{, \t\r\n]/) {
            if (c == "\"" || c == "\047") {
              start = i + 1; j = start
              while (j <= length(line)) {
                if (c == "\"" && substr(line, j, 1) == "\\") { j += 2; continue }
                if (substr(line, j, 1) == c) break
                j++
              }
              if (j <= length(line)) {
                seg = substr(line, start, j - start)
                if (c == "\"") seg = decode_basic(seg)
                after = substr(line, j + 1)
                # audit33 M3: count every exact target and
                # dotted-prefix target (block_ads.x) at
                # this level; a duplicate or subtable
                # target is invalid TOML, not first-wins.
                if (seg == key && after ~ /^[ \t\r\n]*=/) {
                  _ik_count++
                  if (_ik_start == 0) {
                    _ik_start = i
                    _ik_eq = j + index(after, "=")
                  }
                } else if (seg == key && after ~ /^[ \t\r\n]*\./) {
                  _ik_dotted++
                }
              }
            } else if (substr(line, i, length(key)) == key \
                && substr(line, i + length(key), 1) !~ /[A-Za-z0-9_-]/) {
              after = substr(line, i + length(key))
              if (after ~ /^[ \t\r\n]*=/) {
                _ik_count++
                if (_ik_start == 0) {
                  _ik_start = i
                  _ik_eq = i + length(key) - 1 + index(after, "=")
                }
              } else if (after ~ /^[ \t\r\n]*\./) {
                _ik_dotted++
              }
            }
            if (_ik_start > 0 && was == 0) {
              d2 = 1; br = 0; q = ""; ml = ""
              for (j = _ik_eq + 1; j <= length(line); j++) {
                c = substr(line, j, 1)
                if (ml != "") {
                  if (substr(line, j, 3) == ml) {
                    bs = 0; start = j - 1
                    while (start >= 1 && substr(line, start, 1) == "\\") { bs++; start-- }
                    if (!(ml == "\"\"\"" && bs % 2 == 1)) {
                      j += 2
                      while (substr(line, j + 1, 1) == substr(ml, 1, 1) && substr(line, j + 1, 3) != ml) j++
                      ml = ""
                    } else j += 2
                  }
                  continue
                }
                if (q == "\"") {
                  if (c == "\\") j++
                  else if (c == "\"") q = ""
                  continue
                }
                if (q == "\047") { if (c == "\047") q = ""; continue }
                if ((c == "\"" || c == "\047") && substr(line, j, 3) == c c c) {
                  ml = c c c; j += 2; continue
                }
                if (c == "\"" || c == "\047") { q = c; continue }
                if (c == "{") d2++
                else if (c == "[") br++
                else if (c == "]") br--
                else if (c == "}") {
                  if (d2 == 1 && br == 0) { _ik_val_end = j; break }
                  d2--
                } else if (c == "," && d2 == 1 && br == 0) { _ik_val_end = j; break }
              }
              if (_ik_val_end == 0) _ik_val_end = length(line) + 1
              q = ""; ml = ""
            }
          }
        }
        c = substr(line, i, 1)
        if (q == "" && (c == "\"" || c == "\047")) { q = c; continue }
        if (c == "{") depth++
        else if (c == "}") {
          if (depth == 1) _ik_close = i
          depth--
        }
      }
      return _ik_start
    }

    BEGIN {
      SEP = sprintf("%c", 31); section = ""; depth_b = 0; depth_c = 0
      target = (want == "" ? key : want SEP key)
      want_eff = (want == "" ? key : want)
      found = 0; dup = 0; want_sections = 0; want_inlines = 0; dotted_target = 0
      want_aot = 0; want_dotted = 0; want_subsections = 0; target_sub = 0
    }
    # audit32 L1: the reader scans the whole file instead
    # of exiting at the first match. A duplicated target
    # key, a repeated [want] section, an inline want table
    # beside a [want] section or a dotted target, or an
    # unbalanced tail is invalid TOML the binary rejects;
    # reading the first value reused it as a matching
    # binding. Such configs now read empty (fail-closed).
    collecting_ml {
      line = $0; sub(/\r$/, "", line)
      buf = buf "\n" line; scan($0)
      if (ml_type == "") {
        collecting_ml = 0
        if (found) dup = 1
        found = 1; found_val = value_string(buf)
      }
      next
    }
    collecting_inline {
      buf = buf "\n" blank_comment($0)
      scan($0); depth_b += _db; depth_c += _dc
      if (depth_c <= 0) {
        if (find_inline(buf, key) > 0) {
          if (_ik_count > 1 || _ik_dotted > 0) dup = 1
          v = substr(buf, _ik_eq + 1, _ik_val_end - _ik_eq - 1)
          if (found) dup = 1
          found = 1
          found_val = (mode == "routing" ? value_raw(v) : value_string(v))
        }
        collecting_inline = 0
      }
      next
    }
    {
      dstart_b = depth_b; dstart_c = depth_c
      started = scan($0); depth_b += _db; depth_c += _dc
      if (depth_b < 0) depth_b = 0
      if (depth_c < 0) depth_c = 0
      if (started) next
      if (dstart_b > 0 || dstart_c > 0) next
      if (parse_section($0)) {
        section = _sec_aot ? (SEP "aot" SEP _sec_path) : _sec_path
        # audit33 M3: dotted/AoT先行定义 -- panel.other
        # then [panel], [[panel]] beside [panel]/inline/
        # dotted, inline beside [panel.sub] are all
        # invalid TOML the binary rejects; track every
        # definition shape of want/target, not only the
        # target key itself (END combines them).
        if (want != "" && !_sec_aot && _sec_path == want) want_sections++
        if (_sec_aot && _sec_path == want_eff) want_aot++
        if (substr(_sec_path, 1, length(want_eff SEP)) == want_eff SEP) want_subsections++
        if (_sec_path == target || substr(_sec_path, 1, length(target SEP)) == target SEP) target_sub++
        next
      }
      if (header_like($0)) { section = SEP "other"; next }
      if (!parse_path_from($0, 1)) next
      i = _path_end
      while (i <= length($0) && substr($0, i, 1) ~ /[ \t]/) i++
      if (substr($0, i, 1) != "=") next
      rest = substr($0, i + 1)
      full = (section == "" ? _path : section SEP _path)
      if (section == "" && substr(_path, 1, length(want_eff SEP)) == want_eff SEP) want_dotted++
      if (substr(full, 1, length(target SEP)) == target SEP) target_sub++
      if (full == target) {
        if (section == "" && want != "") dotted_target = 1
        s = ltrim(rest)
        sub(/\r$/, "", s)
        if ((substr(s, 1, 3) == "\"\"\"" || substr(s, 1, 3) == "\047\047\047") && ml_type != "") {
          collecting_ml = 1; buf = s; next
        }
        if (found) dup = 1
        found = 1
        found_val = (mode == "routing" ? value_raw(rest) : value_string(rest))
        next
      }
      if (want != "" && full == want && ltrim(rest) ~ /^\{/) {
        want_inlines++
        if (depth_c > 0) { collecting_inline = 1; buf = blank_comment(ltrim(rest)); next }
        line = blank_comment(ltrim(rest))
        if (find_inline(line, key) > 0) {
          if (_ik_count > 1 || _ik_dotted > 0) dup = 1
          v = substr(line, _ik_eq + 1, _ik_val_end - _ik_eq - 1)
          if (found) dup = 1
          found = 1
          found_val = (mode == "routing" ? value_raw(v) : value_string(v))
        }
      }
    }
    END {
      if (want_sections > 1 || want_inlines > 1) dup = 1
      if (want_inlines > 0 && (want_sections > 0 || want_dotted > 0 || want_aot > 0 || want_subsections > 0)) dup = 1
      if (want_sections > 0 && (want_dotted > 0 || want_aot > 0)) dup = 1
      if (want_aot > 0 && (want_dotted > 0 || found)) dup = 1
      if (target_sub > 0 && found) dup = 1
      if (ml_type != "" || depth_b > 0 || depth_c > 0) dup = 1
      if (found && !dup) print found_val
    }
  ' "$1" 2>/dev/null
}

# audit24 M2: lexical path normalization (collapse //, . and
# .. without touching the filesystem / following symlinks).
normalize_lexical_path() {
  local _p="$1" _part _out=""
  local -a _parts=() _stack=()
  IFS='/' read -r -a _parts <<<"$_p"
  for _part in "${_parts[@]}"; do
    case "$_part" in
      ""|.) ;;
      ..)
        if [[ ${#_stack[@]} -gt 0 ]]; then
          unset '_stack[${#_stack[@]}-1]'
          _stack=("${_stack[@]}")
        fi
        ;;
      *) _stack+=("$_part") ;;
    esac
  done
  local _joined=""
  local _i
  for _i in "${_stack[@]}"; do _joined="${_joined}/${_i}"; done
  printf '%s\n' "${_joined:-/}"
}

geo_dir_for_config() {
  local config_path="$1" configured stem
  configured="$(routing_string_value "$config_path" geo_data_dir)"
  if [[ -n "$configured" ]]; then
    printf '%s\n' "$configured"
    return
  fi
  stem="$(basename "$config_path" .toml)"
  printf '%s\n' "$(dirname "$config_path")/${stem}.geo"
}

download_geo_file() {
  # $1 = url, $2 = dest. Fixed upstream URLs only; size-capped;
  # validates the SRS magic and the sha256 sidecar when one is
  # published (404 = none published; a present-but-invalid
  # sidecar fails closed); keeps the old file on any failure.
  # Echoes "changed" or "same".
  local url="$1" dest="$2" tmp magic
  case "$url" in
    https://raw.githubusercontent.com/SagerNet/sing-geosite/rule-set/*.srs|\
    https://raw.githubusercontent.com/razaxq/dns-blocklists-sing-box/rule-set/*.srs) ;;
    *)
      echo "规则数据 URL 不在固定白名单内，拒绝下载：$url" >&2
      return 1
      ;;
  esac
  # audit17 L27 + audit18 L15: the glob tail must be a bare
  # filename -- no subdirectory, query, fragment or percent
  # encoding hiding in the *.srs glob.
  if [[ ! "$url" =~ ^https://raw\.githubusercontent\.com/(SagerNet/sing-geosite|razaxq/dns-blocklists-sing-box)/rule-set/[A-Za-z0-9._-]+\.srs$ ]]; then
    echo "规则数据 URL 不在固定白名单内，拒绝下载：$url" >&2
    return 1
  fi
  if [[ -L "$dest" || -d "$dest" ]]; then
    echo "规则数据路径是符号链接，拒绝写入：$dest" >&2
    return 1
  fi
  local ancestor
  ancestor="$(dirname "$dest")"
  while [[ "$ancestor" != "/" && "$ancestor" != "." ]]; do
    if [[ -L "$ancestor" ]]; then
      echo "规则数据路径含符号链接目录，拒绝写入：$dest" >&2
      return 1
    fi
    ancestor="$(dirname "$ancestor")"
  done
  tmp="$(mktemp "$(dirname "$dest")/.geo-download.XXXXXX")" || return 1
  if command -v curl >/dev/null 2>&1; then
    local _geo_effective
    _geo_effective="$(curl -fsSL --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 120 --max-filesize 67108864 -w '%{url_effective}' -o "$tmp" "$url")" || {
      rm -f "$tmp"
      return 1
    }
    case "$_geo_effective" in
      https://raw.githubusercontent.com/*) ;;
      *) echo "规则数据重定向到白名单外主机，拒绝：$_geo_effective" >&2; rm -f "$tmp"; return 1 ;;
    esac
    # Sidecar: capture the status so 404 (none published) is
    # distinguishable from a broken/hostile sidecar response.
    local sidecar_tmp sidecar_code expected actual
    sidecar_tmp="$(mktemp "$(dirname "$dest")/.geo-sidecar.XXXXXX")" || { rm -f "$tmp"; return 1; }
    sidecar_code="$(curl -sSL --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 60 --max-filesize 4096 -w '%{http_code}' -o "$sidecar_tmp" "${url}.sha256" 2>/dev/null)" || sidecar_code="000"
    case "$sidecar_code" in
      404) ;;
      200)
        expected="$(awk '{print $1; exit}' "$sidecar_tmp")"
        if [[ ! "$expected" =~ ^[0-9a-fA-F]{64}$ ]]; then
          echo "规则数据 sha256 校验文件无效，已保留旧文件：$dest" >&2
          rm -f "$tmp" "$sidecar_tmp"
          return 1
        fi
        actual="$(sha256sum "$tmp" | awk '{print $1}')"
        if [[ "${actual,,}" != "${expected,,}" ]]; then
          echo "规则数据 sha256 校验不通过，已保留旧文件：$dest" >&2
          rm -f "$tmp" "$sidecar_tmp"
          return 1
        fi
        ;;
      *)
        echo "规则数据 sha256 校验文件下载失败（HTTP $sidecar_code），已保留旧文件：$dest" >&2
        rm -f "$tmp" "$sidecar_tmp"
        return 1
        ;;
    esac
    rm -f "$sidecar_tmp"
  elif command -v wget >/dev/null 2>&1; then
    # Match the curl path: HTTPS only (including redirects),
    # bounded redirects/retries/timeout, and a streaming size
    # cap — pipe through head so an oversize body cannot fill
    # the disk before the post-download size check. head
    # closing the pipe makes wget die with SIGPIPE on oversize
    # bodies, so judge by the capped size first, then by
    # wget's own status for in-cap downloads.
    local -a pipe_status=()
    # audit22 L01: -T is idle-only; bound total time too.
    local -a _wget_main=( wget -q --https-only --max-redirect=5 --tries=1 -T 120 -O - "$url" )
    if command -v timeout >/dev/null 2>&1; then
      _wget_main=( timeout -k 5 180 "${_wget_main[@]}" )
    fi
    if "${_wget_main[@]}" | head -c 67108865 > "$tmp"; then
      pipe_status=(0 0)
    else
      pipe_status=("${PIPESTATUS[@]}")
    fi
    if [[ "$(wc -c < "$tmp")" -gt 67108864 ]]; then
      echo "规则数据超过大小上限，已保留旧文件：$dest" >&2
      rm -f "$tmp"
      return 1
    fi
    if [[ "${pipe_status[0]}" -ne 0 ]]; then
      rm -f "$tmp"
      return 1
    fi
    # audit16 L25: head itself failing (disk full) truncated
    # the body; only the SRS magic check remained.
    if [[ "${pipe_status[1]:-0}" -ne 0 ]]; then
      rm -f "$tmp"
      return 1
    fi
    # audit18 L15: wget exit 8 is a server error response
    # (404 = no sidecar published, accept like curl); any
    # other failure is network/TLS and fails closed instead
    # of silently skipping the hash check.
    local sidecar_tmp expected actual sidecar_rc=0 sidecar_log sidecar_code
    sidecar_tmp="$(mktemp "$(dirname "$dest")/.geo-sidecar.XXXXXX")" || { rm -f "$tmp"; return 1; }
    # audit19 L01: wget exit 8 covers every server error, not
    # just 404; read the status line so 403/500 fail closed
    # like the curl path instead of skipping the hash check.
    # audit20 L03: stream the sidecar through head (size cap
    # like curl --max-filesize) and cap the header log; status
    # lines are anchored so a header VALUE containing "HTTP/ 404"
    # cannot forge the status.
    local sidecar_log_tmp
    sidecar_log_tmp="$(mktemp "$(dirname "$dest")/.geo-sidecar-log.XXXXXX")" || { rm -f "$tmp" "$sidecar_tmp"; return 1; }
    # audit21 L02: cap the header log WHILE streaming (process
    # substitution through head), not after it lands on disk;
    # status line must be wget's exact two-space indent shape.
    local -a _wget_side=( wget -S --https-only --max-redirect=5 --tries=1 -T 60 -O - "${url}.sha256" )
    if command -v timeout >/dev/null 2>&1; then
      _wget_side=( timeout -k 5 90 "${_wget_side[@]}" )
    fi
    # audit22 L01: pipefail + set -e aborted the manager on a
    # normal sidecar 404; capture PIPESTATUS inside a tested
    # group so the failure is data, not an exit.
    local -a sidecar_pipe=(0 0)
    if { "${_wget_side[@]}" \
        2> >(head -c 65537 > "$sidecar_log_tmp") | head -c 4097 > "$sidecar_tmp"
      sidecar_pipe=("${PIPESTATUS[@]}")
    }; then :; fi
    sidecar_rc="${sidecar_pipe[0]}"
    # audit22 L01: body head failure (disk full) fails closed.
    if [[ "${sidecar_pipe[1]:-0}" -ne 0 ]]; then
      echo "规则数据 sha256 校验文件写入失败，已保留旧文件：$dest" >&2
      rm -f "$tmp" "$sidecar_tmp" "$sidecar_log_tmp"
      return 1
    fi
    # Process-substitution writer may lag the pipeline; wait for
    # the capped log to settle (bounded: head exits at cap/EOF).
    # audit22 L01: slow-drip headers -- wait (bounded 5s) for
    # the status line to actually arrive and size to settle,
    # not just one stable 20ms sample.
    local _settle=0 _stable=0
    while [[ $_settle -lt 250 ]]; do
      local _sz1 _sz2
      _sz1="$(wc -c < "$sidecar_log_tmp" 2>/dev/null || echo 0)"
      sleep 0.02
      _sz2="$(wc -c < "$sidecar_log_tmp" 2>/dev/null || echo 0)"
      if [[ "$_sz1" == "$_sz2" ]] && grep -q '^  HTTP/' "$sidecar_log_tmp" 2>/dev/null; then
        _stable=$((_stable + 1))
        [[ $_stable -ge 3 ]] && break
      else
        _stable=0
      fi
      _settle=$((_settle + 1))
    done
    sidecar_log="$(head -c 65536 "$sidecar_log_tmp")"
    rm -f "$sidecar_log_tmp"
    # audit22 L01: FIRST status line -- a forged header
    # continuation later in the log must not override the
    # real status (redirect-then-404 fails closed instead).
    sidecar_code="$(printf '%s\n' "$sidecar_log" | awk '/^  HTTP\// {print $2; exit}')"
    if [[ "$(wc -c < "$sidecar_tmp")" -gt 4096 ]]; then
      echo "规则数据 sha256 校验文件超过大小上限，已保留旧文件：$dest" >&2
      rm -f "$tmp" "$sidecar_tmp"
      return 1
    fi
    if [[ "$sidecar_rc" -ne 0 && ! ( "$sidecar_rc" -eq 8 && "$sidecar_code" == "404" ) ]]; then
      echo "规则数据 sha256 校验文件下载失败（wget $sidecar_rc HTTP ${sidecar_code:-?}），已保留旧文件：$dest" >&2
      rm -f "$tmp" "$sidecar_tmp"
      return 1
    fi
    if [[ "$sidecar_rc" -eq 0 ]]; then
      if [[ ! -s "$sidecar_tmp" ]]; then
        echo "规则数据 sha256 校验文件为空，已保留旧文件：$dest" >&2
        rm -f "$tmp" "$sidecar_tmp"
        return 1
      fi
      expected="$(awk '{print $1; exit}' "$sidecar_tmp")"
      actual="$(sha256sum "$tmp" | awk '{print $1}')"
      if [[ ! "$expected" =~ ^[0-9a-fA-F]{64}$ || "${actual,,}" != "${expected,,}" ]]; then
        echo "规则数据 sha256 校验不通过，已保留旧文件：$dest" >&2
        rm -f "$tmp" "$sidecar_tmp"
        return 1
      fi
    fi
    rm -f "$sidecar_tmp"
  else
    echo "未找到 curl 或 wget，无法下载规则数据。" >&2
    rm -f "$tmp"
    return 1
  fi
  magic="$(head -c 3 "$tmp" 2>/dev/null)"
  if [[ "$magic" != "SRS" ]]; then
    echo "下载的规则数据格式不正确，已保留旧文件：$dest" >&2
    rm -f "$tmp"
    return 1
  fi
  # Public rule data read by the service user: mktemp's 0600
  # root-owned file would be unreadable after the rename.
  chmod 644 "$tmp"
  if [[ -f "$dest" ]] && cmp -s "$tmp" "$dest"; then
    rm -f "$tmp"
    [[ -L "$dest" ]] && return 1
    touch -h "$dest" 2>/dev/null || touch "$dest"
    echo "same"
    return 0
  fi
  if [[ -L "$dest" || -d "$dest" ]]; then
    rm -f "$tmp"
    echo "规则数据路径是符号链接/目录，拒绝写入：$dest" >&2
    return 1
  fi
  mv "$tmp" "$dest"
  echo "changed"
}

update_ads_data_locked() {
  local selector="${1:-}" config_path geo_dir result changed=0 failed=0 found=0 enabled_any=0
  local -a changed_stems=()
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
    # audit18 L15: check before mkdir -- geo_data_dir comes
    # from the service-writable config; a planted symlink
    # ancestor or a relative path must not make root create
    # directories through the link / under the manager cwd.
    if [[ "$geo_dir" != /* || -L "$geo_dir" ]]; then
      echo "规则数据目录必须是绝对路径且不能是符号链接：$geo_dir" >&2
      return 1
    fi
    # audit24 M2: judge the lexically normalized path --
    # //etc, /var/lib/../../etc and /etc/./x spelled around
    # the old literal case match. Ancestor symlinks are
    # checked on BOTH spellings (kernel .. resolution
    # through a symlink differs from lexical).
    local geo_ancestor="$geo_dir"
    while [[ "$geo_ancestor" != "/" ]]; do
      if [[ -L "$geo_ancestor" ]]; then
        echo "规则数据路径含符号链接目录，拒绝写入：$geo_dir" >&2
        return 1
      fi
      geo_ancestor="$(dirname "$geo_ancestor")"
    done
    geo_dir="$(normalize_lexical_path "$geo_dir")"
    # Allowlist: the config tree (default <config>.geo lives
    # under /etc/rsnode/...), the state tree, and the
    # config's own directory tree. Anything else -- system
    # dirs included -- is refused: geo_data_dir is
    # service-writable and root does the writing.
    if [[ "$geo_dir" == *$'\n'* ]]; then
      echo "规则数据目录含换行，拒绝写入" >&2
      return 1
    fi
    local _geo_ok=0 _root
    for _root in "${CONFIG_DIR:-/etc/rsnode/anytls}" \
        "${STATE_DIR:-/var/lib/rsnode/anytls}" \
        "$(dirname "$config_path")"; do
      # audit25 L05: relative or over-wide roots (/etc, /var)
      # are not allowlist roots; geo dir must be a proper
      # subdirectory, not the root itself.
      [[ "$_root" == /* ]] || continue
      _root="$(normalize_lexical_path "$_root")"
      case "$_root" in
        /|/etc|/var|/usr|/home|/root|/opt|/srv|/tmp) continue ;;
      esac
      if [[ "$geo_dir" == "$_root"/* ]]; then
        _geo_ok=1
        break
      fi
    done
    if [[ "$_geo_ok" -ne 1 ]]; then
      echo "规则数据目录必须位于配置目录或状态目录内：$geo_dir" >&2
      return 1
    fi
    geo_ancestor="$geo_dir"
    while [[ "$geo_ancestor" != "/" ]]; do
      if [[ -L "$geo_ancestor" ]]; then
        echo "规则数据路径含符号链接目录，拒绝写入：$geo_dir" >&2
        return 1
      fi
      geo_ancestor="$(dirname "$geo_ancestor")"
    done
    mkdir -p "$geo_dir" || return 1
    echo "实例 $(basename "$config_path" .toml)：更新广告规则数据到 $geo_dir"
    local entry file url
    for entry in "${ads_files[@]}"; do
      file="${entry%% *}"
      url="${entry#* }"
      if result="$(download_geo_file "$url" "$geo_dir/$file")"; then
        echo "  $file：$([[ "$result" == "changed" ]] && echo 已更新 || echo 无变化)"
        if [[ "$result" == "changed" ]]; then
          changed=1
          changed_stems+=("$(basename "$config_path" .toml)")
        fi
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
    echo "没有已开启去广告的实例，跳过更新（先用菜单 16 路由禁止规则或 block-ads on 开启）。"
    return 0
  fi
  if [[ "$changed" -eq 1 ]]; then
    echo "规则数据已变化，正在重启服务……"
    restart_instances_quietly "${changed_stems[@]}"
  fi
  [[ "$failed" -eq 0 ]]
}

# CLI: block-ads [id] [on|off]
cmd_block_ads() {
  local selector="" state="" help_seen=0 selector_seen=0
  local arg
  for arg in "$@"; do
    case "$arg" in
      "")
        # audit33 L33-5-2: an explicit empty selector (the
        # classic unexpanded-variable shape) must not widen
        # to all instances.
        echo "empty selector argument" >&2; return 1 ;;
      -h|--help)
        # audit32 L32-5-4: help does not mask a bogus
        # selector/state elsewhere on the line.
        if [[ "$help_seen" -eq 1 ]]; then
          echo "--help was given more than once" >&2; return 1
        fi
        help_seen=1
        ;;
      -*)
        echo "unknown block-ads argument: $arg" >&2; return 1 ;;
      on|off)
        [[ -z "$state" ]] || { echo "duplicate state: $arg" >&2; return 1; }
        state="$arg" ;;
      *)
        [[ "$selector_seen" -eq 0 ]] || { echo "duplicate selector: $arg" >&2; return 1; }
        selector_seen=1
        selector="$arg" ;;
    esac
  done
  if [[ "$help_seen" -eq 1 ]]; then
    if [[ -n "$selector" ]] && ! select_instance_configs "$selector" >/dev/null; then
      echo "未找到实例：$selector。请先用菜单 1 绑定节点或菜单 2 绑定机器。" >&2
      return 1
    fi
    action_usage
    return 0
  fi
  if [[ -z "$state" ]]; then
    print_block_rule_status "$selector" ads
  else
    set_block_rule ads "$selector" "$state"
  fi
}

# CLI: block-rules [id] <rule> [on|off]; bare lists everything.
cmd_block_rules() {
  local selector="" rule="" state="" help_seen=0 selector_seen=0
  local arg
  for arg in "$@"; do
    case "$arg" in
      "")
        echo "empty selector argument" >&2; return 1 ;;
      -h|--help)
        if [[ "$help_seen" -eq 1 ]]; then
          echo "--help was given more than once" >&2; return 1
        fi
        help_seen=1
        ;;
      -*)
        echo "unknown block-rules argument: $arg" >&2; return 1 ;;
      on|off)
        [[ -z "$state" ]] || { echo "duplicate state: $arg" >&2; return 1; }
        state="$arg" ;;
      *)
        if is_block_rule "$arg" && [[ -z "$rule" ]]; then
          rule="$arg"
        elif [[ "$selector_seen" -eq 0 ]]; then
          selector_seen=1
          selector="$arg"
        else
          echo "未知参数：$arg" >&2
          return 1
        fi
        ;;
    esac
  done
  if [[ "$help_seen" -eq 1 ]]; then
    if [[ -n "$selector" ]] && ! select_instance_configs "$selector" >/dev/null; then
      echo "未找到实例：$selector。请先用菜单 1 绑定节点或菜单 2 绑定机器。" >&2
      return 1
    fi
    action_usage
    return 0
  fi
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
  local _ng_saved_20; _ng_saved_20="$(shopt -p nullglob || true)"; shopt -s nullglob
  configs=("${CONFIG_DIR%/}/machines/"*.toml)
  eval "$_ng_saved_20"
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
        # shellcheck disable=SC2034 # nameref assignment to caller var
        selector_ref="$stem"
        return 0
      fi
    done
    echo "输入无效，请输入列表中的编号。"
  done
}

menu_update_ads() {
  local selector
  prompt_instance_selector selector || return 0
  update_ads_data "$selector"
}

# Menu order for the block-rule multi-select; index+1 is the number
# shown to the user. Ads rides along as 7 so "all on/off" really
# covers every routing toggle; menu 16 is the only ads entry.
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
  local _ng_saved_block; _ng_saved_block="$(shopt -p nullglob || true)"
  set -f
  # shellcheck disable=SC2206
  tokens=($input)
  set +f
  eval "$_ng_saved_block"
  if [[ ${#tokens[@]} -eq 0 ]]; then
    return 1
  fi
  for token in "${tokens[@]}"; do
    case "$token" in
      on|开|开启) [[ -z "$BLOCK_RULE_ACTION" ]] || return 1; BLOCK_RULE_ACTION="on" ;;
      off|关|关闭) [[ -z "$BLOCK_RULE_ACTION" ]] || return 1; BLOCK_RULE_ACTION="off" ;;
      toggle|切换) [[ -z "$BLOCK_RULE_ACTION" ]] || return 1; BLOCK_RULE_ACTION="toggle" ;;
      all|a|A|全部)
        for n in "${!BLOCK_RULE_MENU[@]}"; do
          picked[$n]=1
        done
        ;;
      [0-9]*-[0-9]*)
        [[ "$token" =~ ^[0-9]+-[0-9]+$ ]] || return 1
        start="${token%%-*}"
        end="${token##*-}"
        if ! [[ "$start" =~ ^[0-9]+$ && "$end" =~ ^[0-9]+$ ]] \
           || (( 10#$start < 1 || 10#$end > ${#BLOCK_RULE_MENU[@]} || 10#$start > 10#$end )); then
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
        if (( 10#$token < 1 || 10#$token > ${#BLOCK_RULE_MENU[@]} )); then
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
  printf '  %d. %s%s（当前：%s）\n' 7 "去广告        " "拦截广告域名" "$(block_rule_aggregate_state ads "$selector")"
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
    15) menu_update_ads ;;
    16) menu_block_rules ;;
    *)
      echo "无效的选择，请输入 0-16 的编号。"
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
    if ! menu_read "请输入选项编号 [0-16]：" choice; then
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

# Same instance-id derivation as the installer (binding_instance_id):
# SHA-256 panel hash for new instances, legacy CRC32 id kept while
# its config file exists.
manager_panel_hash() {
  local panel_api="$1" hash=""
  if command -v sha256sum >/dev/null 2>&1; then
    hash="$(printf '%s' "$panel_api" | sha256sum | awk '{print substr($1, 1, 16)}')"
  elif command -v openssl >/dev/null 2>&1; then
    hash="$(printf '%s' "$panel_api" | openssl dgst -sha256 | awk '{print substr($NF, 1, 16)}')"
  fi
  if [[ ! "$hash" =~ ^[0-9a-f]{16}$ ]]; then
    hash="$(printf '%s' "$panel_api" | cksum | awk '{print $1}')"
  fi
  printf '%s\n' "$hash"
}

manager_resolve_instance_id() {
  local new_id="$1" legacy_id="$2"
  if [[ "$new_id" != "$legacy_id" && -n "${CONFIG_DIR:-}" \
        && ! -f "${CONFIG_DIR%/}/machines/${new_id}.toml" \
        && -f "${CONFIG_DIR%/}/machines/${legacy_id}.toml" ]]; then
    printf '%s\n' "$legacy_id"
  else
    printf '%s\n' "$new_id"
  fi
}

manager_instance_id() {
  local panel_api="$1" binding_id="$2" mode="${3:-machine}" panel_type="${4:-xboard}"
  # audit24 L22: same canonicalization as the installer;
  # legacy CRC keeps the old single-slash spelling.
  local legacy_hash
  legacy_hash="$(printf '%s' "${panel_api%/}" | cksum | awk '{print $1}')"
  local _url="$panel_api" _scheme _rest _hostport _path _host _port
  while [[ "$_url" == */ ]]; do _url="${_url%/}"; done
  case "$_url" in
    *://*)
      _scheme="${_url%%://*}"; _scheme="${_scheme,,}"
      _rest="${_url#*://}"
      _rest="${_rest%%[?#]*}"
      _hostport="${_rest%%/*}"
      if [[ "$_rest" == */* ]]; then _path="/${_rest#*/}"; else _path=""; fi
      local _userinfo=""
      if [[ "$_hostport" == *@* ]]; then
        _userinfo="${_hostport%@*}@"
        [[ "$_userinfo" == "@" ]] && _userinfo=""
        _hostport="${_hostport##*@}"
      fi
      _hostport="${_hostport,,}"
      _host="$_hostport"; _port=""
      if [[ "$_hostport" == \[* ]]; then
        _host="${_hostport%%]*}]"
        if [[ "$_hostport" == *"]:"* ]]; then _port="${_hostport##*]:}"; fi
      elif [[ "$_hostport" == *:* ]]; then
        _host="${_hostport%:*}"; _port="${_hostport##*:}"
      fi
      while [[ "$_host" == *. && "$_host" != \[* ]]; do _host="${_host%.}"; done
      # audit27 L: IPv6 literal canonical form ([0:0::1] == [::1]).
      if [[ "$_host" == \[*\] ]]; then
        local _inner="${_host#[}"; _inner="${_inner%]}"
        if [[ "$_inner" != *%* && "$_inner" != *.* ]]; then
          local -a _left=() _right=() _groups=()
          local _lpart="$_inner" _rpart=""
          if [[ "$_inner" == *::* ]]; then
            _lpart="${_inner%%::*}"; _rpart="${_inner#*::}"
            [[ -n "$_lpart" ]] && IFS=: read -ra _left <<<"$_lpart"
            [[ -n "$_rpart" ]] && IFS=: read -ra _right <<<"$_rpart"
            local _missing=$((8 - ${#_left[@]} - ${#_right[@]}))
            if [[ $_missing -ge 1 ]]; then
              [[ ${#_left[@]} -gt 0 ]] && _groups=("${_left[@]}")
              local _i; for ((_i=0; _i<_missing; _i++)); do _groups+=("0"); done
              [[ ${#_right[@]} -gt 0 ]] && _groups+=("${_right[@]}")
            fi
          else
            IFS=: read -ra _groups <<<"$_inner"
          fi
          if [[ ${#_groups[@]} -eq 8 ]]; then
            local -a _norm=(); local _g _valid=1
            for _g in "${_groups[@]}"; do
              if [[ "$_g" =~ ^[0-9a-f]{1,4}$ ]]; then _norm+=("$(printf '%x' "$((16#$_g))")"); else _valid=0; fi
            done
            if [[ $_valid -eq 1 ]]; then
              local _best=-1 _bestlen=0 _cur=-1 _curlen=0 _idx
              for ((_idx=0; _idx<8; _idx++)); do
                if [[ "${_norm[_idx]}" == "0" ]]; then
                  [[ $_cur -lt 0 ]] && _cur=$_idx
                  _curlen=$((_curlen+1))
                  if [[ $_curlen -gt $_bestlen ]]; then _best=$_cur; _bestlen=$_curlen; fi
                else _cur=-1; _curlen=0; fi
              done
              local _out=""
              if [[ $_bestlen -ge 2 ]]; then
                local _pre="" _post=""
                for ((_idx=0; _idx<_best; _idx++)); do _pre="${_pre:+$_pre:}${_norm[_idx]}"; done
                for ((_idx=_best+_bestlen; _idx<8; _idx++)); do _post="${_post:+$_post:}${_norm[_idx]}"; done
                _out="${_pre}::${_post}"
              else
                _out="$(IFS=:; echo "${_norm[*]}")"
              fi
              _host="[$_out]"
            fi
          fi
        fi
      elif [[ "$_host" == *%* ]]; then
        # audit27 L: host percent-encoded unreserved chars decode
        # (ex%61mple.com == example.com); reserved stays encoded.
        _host="$(printf '%s' "$_host" | awk '{ line=$0; out=""; while (match(line, /%[0-9a-f][0-9a-f]/)) { hex=substr(line, RSTART+1, 2); code=(index("0123456789abcdef", substr(hex,1,1))-1)*16 + index("0123456789abcdef", substr(hex,2,1))-1; ch=sprintf("%c", code); if (ch ~ /[a-z0-9._~-]/) repl=ch; else repl="%" toupper(hex); out=out substr(line, 1, RSTART-1) repl; line=substr(line, RSTART+3) } print out line }')"
        while [[ "$_host" == *. ]]; do _host="${_host%.}"; done
      fi
      if [[ "$_host" =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$ ]]; then
        local _o1 _o2 _o3 _o4
        IFS=. read -r _o1 _o2 _o3 _o4 <<<"$_host"
        _host="$((10#$_o1)).$((10#$_o2)).$((10#$_o3)).$((10#$_o4))"
      fi
      if [[ "$_port" =~ ^[0-9]+$ ]]; then
        while [[ "$_port" == 0?* ]]; do _port="${_port#0}"; done
        if [[ ( "$_scheme" == "https" && "$_port" == "443" ) \
            || ( "$_scheme" == "http" && "$_port" == "80" ) ]]; then
          _port=""
        fi
      fi
      _path="${_path%%[?#]*}"
      _path="$(printf '%s' "$_path" | awk '{ line=$0; out=""; while (match(line, /%[0-9a-fA-F][0-9a-fA-F]/)) { hex=tolower(substr(line, RSTART+1, 2)); code=(index("0123456789abcdef", substr(hex,1,1))-1)*16 + index("0123456789abcdef", substr(hex,2,1))-1; ch=sprintf("%c", code); if (ch ~ /[A-Za-z0-9._~-]/) repl=ch; else repl="%" toupper(hex); out=out substr(line, 1, RSTART-1) repl; line=substr(line, RSTART+3) } print out line }')"
      # audit27 M2: segment-stack, identical to installer.
      local -a _segs=() _parts=()
      local _seg _old_ifs="$IFS"
      IFS=/ read -ra _parts <<<"$_path"
      IFS="$_old_ifs"
      for _seg in "${_parts[@]}"; do
        case "$_seg" in
          ''|.) ;;
          ..) if [[ ${#_segs[@]} -eq 1 ]]; then _segs=(); elif [[ ${#_segs[@]} -gt 1 ]]; then _segs=("${_segs[@]:0:${#_segs[@]}-1}"); fi ;;
          *) _segs+=("$_seg") ;;
        esac
      done
      if [[ ${#_segs[@]} -gt 0 ]]; then
        _path="$(printf '/%s' "${_segs[@]}")"
      else
        _path=""
      fi
      if [[ -n "$_port" ]]; then
        panel_api="${_scheme}://${_userinfo}${_host}:${_port}${_path}"
      else
        panel_api="${_scheme}://${_userinfo}${_host}${_path}"
      fi
      ;;
    *) panel_api="$_url" ;;
  esac
  if [[ "$mode" == "node" ]]; then
    manager_resolve_instance_id \
      "node-${binding_id}-$(manager_panel_hash "$panel_api")" \
      "node-${binding_id}-${legacy_hash}"
  elif [[ "$panel_type" == "pxboard" ]]; then
    manager_resolve_instance_id \
      "pxboard-${binding_id}-$(manager_panel_hash "$panel_api")" \
      "pxboard-${binding_id}-${legacy_hash}"
  else
    manager_resolve_instance_id \
      "${binding_id}-$(manager_panel_hash "$panel_api")" \
      "${binding_id}-${legacy_hash}"
  fi
}

cmd_bind() {
  local subcommand="${1:-}"
  case "$subcommand" in
    -h|--help)
      if [[ $# -gt 1 ]]; then
        echo "unexpected argument: $2" >&2
        return 1
      fi
      action_usage
      return 0
      ;;
    add-node|add-machine|remove|remove-node|remove-machine) ;;
    *)
      echo "usage: $PROG_NAME bind <add-node|add-machine|remove|remove-node|remove-machine> [flags]" >&2
      return 1
      ;;
  esac
  shift
  local panel_url="" token="" node_id="" machine_id="" node_type="" panel_type="xboard"
  local allow_insecure=0 skip_panel_check=0 health_port="" positional="" positional_seen=0 help_seen=0
  # audit21 L10: duplicate single-value flags must not last-win.
  local -A seen_bind=()
  while [[ $# -gt 0 ]]; do
    local _canon=""
    case "$1" in
      --panel-url|--panel|--api|--panel-url=*|--panel=*|--api=*) _canon=panel-url ;;
      --token|--key|--token=*|--key=*|--token-env|--token-env=*) _canon=token ;;
      --node-id|--node-id=*) _canon=node-id ;;
      --machine-id|--machine-id=*) _canon=machine-id ;;
      --node-type|--node-type=*) _canon=node-type ;;
      --panel-type|--panel-type=*) _canon=panel-type ;;
      --kernel|--kernel=*) _canon=kernel ;;
      --health-port|--health-port=*) _canon='health-port' ;;
      --allow-insecure-panel) _canon=allow-insecure-panel ;;
      --skip-panel-check) _canon=skip-panel-check ;;
      -h|--help) _canon=help ;;
    esac
    if [[ -n "$_canon" ]]; then
      if [[ -n "${seen_bind[$_canon]:-}" ]]; then
        echo "bind flag --$_canon was given more than once" >&2
        return 1
      fi
      seen_bind["$_canon"]=1
    fi
    case "$1" in
      --panel-url|--panel|--api)
        [[ $# -ge 2 ]] || { echo "$1 requires a value" >&2; return 1; }
        panel_url="$2"; shift 2 ;;
      --panel-url=*|--panel=*|--api=*) panel_url="${1#*=}"; shift ;;
      --token|--key)
        # audit32 L32-5-2: separate-value --token --help is
        # a missing token; --token=--help stays explicit
        # and a token starting with -- stays legitimate.
        [[ $# -ge 2 && "$2" != "-h" && "$2" != "--help" ]] || { echo "$1 requires a value" >&2; return 1; }
        token="$2"
        [[ -n "$token" ]] || { echo "$1 requires a non-empty value" >&2; return 1; }
        shift 2 ;;
      --token=*|--key=*)
        token="${1#*=}"
        [[ -n "$token" ]] || { echo "${1%%=*} requires a non-empty value" >&2; return 1; }
        shift ;;
      --token-env|--token-env=*)
        local _env_name=""
        if [[ "$1" == --token-env=* ]]; then
          _env_name="${1#*=}"
        else
          [[ $# -ge 2 ]] || { echo "$1 requires a value" >&2; return 1; }
          _env_name="$2"
        fi
        if [[ ! "$_env_name" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
          echo "--token-env requires a valid environment variable name" >&2
          return 1
        fi
        token="${!_env_name:-}"
        if [[ -z "$token" ]]; then
          echo "--token-env names environment variable $_env_name, which is unset or empty" >&2
          return 1
        fi
        if [[ "$1" == --token-env=* ]]; then shift; else shift 2; fi ;;
      --node-id)
        [[ $# -ge 2 ]] || { echo "$1 requires a value" >&2; return 1; }
        node_id="$2"; shift 2 ;;
      --node-id=*) node_id="${1#*=}"; shift ;;
      --machine-id)
        [[ $# -ge 2 ]] || { echo "$1 requires a value" >&2; return 1; }
        machine_id="$2"; shift 2 ;;
      --machine-id=*) machine_id="${1#*=}"; shift ;;
      --node-type)
        [[ $# -ge 2 && "$2" != "-h" && "$2" != "--help" ]] || { echo "$1 requires a value" >&2; return 1; }
        node_type="$2"; shift 2 ;;
      --node-type=*) node_type="${1#*=}"; shift ;;
      --panel-type)
        [[ $# -ge 2 ]] || { echo "$1 requires a value" >&2; return 1; }
        panel_type="${2,,}"; shift 2 ;;
      --panel-type=*) panel_type="${1#*=}"; panel_type="${panel_type,,}"; shift ;;
      --kernel|--kernel=*)
        local _kernel_val=""
        if [[ "$1" == --kernel=* ]]; then _kernel_val="${1#*=}";
        else [[ $# -ge 2 ]] || { echo "$1 requires a value" >&2; return 1; }; _kernel_val="$2"; fi
        case "${_kernel_val,,}" in
          aerion) ;;
          *) echo "--kernel $_kernel_val is not supported: RsNode runs the Aerion kernel only" >&2; return 1 ;;
        esac
        if [[ "$1" == --kernel=* ]]; then shift; else shift 2; fi ;;
      --health-port|--health-port=*)
        if [[ "$1" == --health-port=* ]]; then health_port="${1#*=}"; shift;
        else [[ $# -ge 2 ]] || { echo "$1 requires a value" >&2; return 1; }; health_port="$2"; shift 2; fi
        # audit22 L10: empty/invalid health port rejects here,
        # not silently skipped later.
        if [[ ! "$health_port" =~ ^[0-9]{1,5}$ ]] || [[ "$((10#$health_port))" -gt 65535 ]]; then
          echo "--health-port must be an integer between 0 and 65535" >&2
          return 1
        fi
        health_port="$((10#$health_port))" ;;
      --allow-insecure-panel) allow_insecure=1; shift ;;
      --skip-panel-check) skip_panel_check=1; shift ;;
      -h|--help)
        # audit32 L32-5-3: help does not mask an unknown
        # flag elsewhere; keep parsing, usage afterwards.
        help_seen=1
        shift ;;
      --*)
        echo "unknown bind flag: $1" >&2
        return 1 ;;
      *)
        if [[ "$positional_seen" -eq 1 ]]; then
          echo "unexpected argument: $1" >&2
          return 1
        fi
        positional_seen=1
        positional="$1"; shift ;;
    esac
  done
  # audit33 L33-5-3: help is shown only after relevance
  # and value validation below (bind remove --token x
  # --help and bind add-node --panel-url notaurl --help
  # used to succeed); the help return sits after those
  # checks, before any required-field/execution step.

  # audit22 L10: flags irrelevant to the subcommand reject
  # instead of being silently ignored.
  case "$subcommand" in
    remove|remove-node|remove-machine)
      local _irr
      for _irr in kernel health-port allow-insecure-panel skip-panel-check node-type panel-type token; do
        if [[ -n "${seen_bind[$_irr]:-}" ]]; then
          echo "bind $subcommand does not accept --$_irr" >&2
          return 1
        fi
      done
      ;;
  esac
  if [[ "$subcommand" == "remove" ]]; then
    local _irr2
    for _irr2 in panel-url node-id machine-id; do
      if [[ -n "${seen_bind[$_irr2]:-}" ]]; then
        echo "bind remove does not accept --$_irr2" >&2
        return 1
      fi
    done
  fi
  case "$subcommand" in
    add-node)
      [[ -z "${seen_bind[machine-id]:-}" ]] || { echo "bind add-node does not accept --machine-id" >&2; return 1; }
      ;;
    add-machine)
      [[ -z "${seen_bind[node-id]:-}" && -z "${seen_bind[node-type]:-}" ]] || { echo "bind add-machine does not accept --node-id/--node-type" >&2; return 1; }
      ;;
    remove-node)
      [[ -z "${seen_bind[machine-id]:-}" && "$positional_seen" -eq 0 ]] || { echo "bind remove-node takes no positional/--machine-id" >&2; return 1; }
      ;;
    remove-machine)
      [[ -z "${seen_bind[node-id]:-}" && "$positional_seen" -eq 0 ]] || { echo "bind remove-machine takes no positional/--node-id" >&2; return 1; }
      ;;
  esac
  # audit31 L31-5-3: panel-url shape, node-type shape and
  # token characters fail here, before the helper queues
  # behind the install lock; an empty --node-type= used to
  # be silently dropped instead of refused.
  if [[ -n "${seen_bind[panel-url]:-}" ]]; then
    local _bind_allow_http=0
    case "$subcommand" in
      remove-node|remove-machine) _bind_allow_http=1 ;;
      *) [[ "$allow_insecure" -eq 1 ]] && _bind_allow_http=1 ;;
    esac
    manager_validate_panel_api "$panel_url" "$_bind_allow_http" || return 1
  fi
  if [[ -n "${seen_bind[node-type]:-}" && ( "$node_type" == "-h" \
      || "$node_type" == "--help" \
      || ! "$node_type" =~ ^[A-Za-z0-9_-]{1,32}$ ) ]]; then
    echo "node_type must be a short protocol name (letters, digits, - or _)." >&2
    return 1
  fi
  if [[ -n "$token" && "$token" =~ [[:space:][:cntrl:]\|\"\'\\] ]]; then
    echo "Binding key must not contain whitespace, |, quotes, backslashes or control characters." >&2
    return 1
  fi
  if [[ ${#node_id} -gt 18 || ${#machine_id} -gt 18 ]]; then
    echo "bind id must be a positive decimal integer of at most 18 digits" >&2
    return 1
  fi
  if [[ -n "${seen_bind[node-id]:-}" && ! "$node_id" =~ ^[1-9][0-9]*$ ]]; then
    echo "bind --node-id must be a positive id" >&2
    return 1
  fi
  if [[ -n "${seen_bind[machine-id]:-}" && ! "$machine_id" =~ ^[1-9][0-9]*$ ]]; then
    echo "bind --machine-id must be a positive id" >&2
    return 1
  fi
  if [[ -n "${seen_bind[panel-type]:-}" ]]; then
    case "$panel_type" in
      xboard) ;;
      pxboard)
        if [[ "$subcommand" == "add-node" || "$subcommand" == "add-machine" ]]; then
          echo "--panel-type pxboard is no longer supported; RsNode supports rust-xboard (xboard) only" >&2
          return 1
        fi
        ;;
      *) echo "--panel-type must be xboard" >&2; return 1 ;;
    esac
  fi
  if [[ "$positional_seen" -eq 1 ]]; then
    case "$subcommand" in
      add-node|add-machine)
        echo "unexpected argument: $positional" >&2
        return 1
        ;;
      remove)
        if [[ -z "$positional" || ! "$positional" =~ ^[A-Za-z0-9][A-Za-z0-9_-]*$ ]]; then
          echo "invalid instance id: $positional" >&2
          return 1
        fi
        ;;
    esac
  fi
  if [[ "$help_seen" -eq 1 ]]; then
    action_usage
    return 0
  fi
  case "$subcommand" in
    add-node|add-machine)
      if [[ "$positional_seen" -eq 1 ]]; then
        echo "unexpected argument: $positional" >&2
        return 1
      fi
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
        case "$panel_type" in
          xboard) ;;
          pxboard)
            echo "--panel-type pxboard is no longer supported; RsNode supports rust-xboard (xboard) only" >&2
            return 1 ;;
          *) echo "--panel-type must be xboard" >&2; return 1 ;;
        esac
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
          xboard) ;;
          pxboard)
            echo "--panel-type pxboard is no longer supported; RsNode supports rust-xboard (xboard) only" >&2
            return 1
            ;;
          *) echo "--panel-type must be xboard" >&2; return 1 ;;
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
      # shellcheck disable=SC2097,SC2098 # group default reads parent SERVICE_USER; prefix vars reach helper only
      SERVICE_NAME="$SERVICE_NAME" LEGACY_SERVICE_NAME="$LEGACY_SERVICE_NAME" SERVICE_USER="${SERVICE_USER:-rsnode}" SERVICE_GROUP="${SERVICE_GROUP:-${SERVICE_USER:-rsnode}}" RSNODE_PANEL_KEY="$token" bash "$helper" "${bind_args[@]}" || status=$?
      unset token
      return "$status"
      ;;
    remove)
      if [[ "$positional_seen" -eq 0 || -z "$positional" ]]; then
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
  local binary
  binary="$(manager_binary_path)"
  case "$subcommand" in
    -h|--help)
      action_usage
      return 0
      ;;
    init)
      shift
      local _init_arg
      # audit30 L30-5-1: help scan skips value positions
      # (--protocol --help is a missing value, not help).
      local _skip_next=0
      for _init_arg in "$@"; do
        if [[ $_skip_next -eq 1 ]]; then _skip_next=0; continue; fi
        case "$_init_arg" in
          -h|--help) action_usage; return 0 ;;
          --mode|--panel-url|--api|--panel|--token|--key|--token-env|--node-id|--machine-id|--panel-type|--output|--config|--node-type|--protocol|--server-port|--uuid|--tls|--health-port|--kernel)
            _skip_next=1 ;;
        esac
      done
      if [[ ! -f "$binary" || ! -x "$binary" || ! -s "$binary" || -L "$binary" ]]; then
        echo "RsNode binary not found: $binary (not installed?)" >&2
        return 1
      fi
      # Peek at mode/ids/output to place the config under the
      # managed directory when no --output is given; the binary
      # validates everything and never echoes the token. The token
      # is forwarded via environment, not argv.
      local mode="" panel_url="" token="" node_id="" machine_id="" output="" panel_type="xboard" uuid_seen=0 allow_insecure_init=0
      local -a passthrough=()
      local -A seen_init=()
      while [[ $# -gt 0 ]]; do
        local _canon=""
        case "$1" in
          --mode|--mode=*) _canon=mode ;;
          --panel-url|--api|--panel|--panel-url=*|--api=*|--panel=*) _canon=panel-url ;;
          --token|--key|--token=*|--key=*|--token-env|--token-env=*) _canon=token ;;
          --node-id|--node-id=*) _canon=node-id ;;
          --machine-id|--machine-id=*) _canon=machine-id ;;
          --panel-type|--panel-type=*) _canon=panel-type ;;
          --output|--config|--output=*|--config=*) _canon=output ;;
          # audit29 M17: the binary's remaining flags were
          # unreachable through the manager whitelist.
          --node-type|--node-type=*) _canon=node-type ;;
          --protocol|--protocol=*) _canon=protocol ;;
          --server-port|--server-port=*) _canon=server-port ;;
          --tls|--tls=*) _canon=tls ;;
          --health-port|--health-port=*) _canon='health-port' ;;
          --allow-insecure-panel|--allow-insecure-panel=*) _canon=allow-insecure-panel ;;
          --force|--force=*) _canon=force ;;
          --kernel|--kernel=*) _canon=kernel ;;
        esac
        if [[ -n "$_canon" ]]; then
          if [[ -n "${seen_init[$_canon]:-}" ]]; then
            echo "config init flag --$_canon was given more than once" >&2
            return 1
          fi
          seen_init["$_canon"]=1
        fi
        # audit17 L27: value flags at end-of-args fail clearly.
        # audit31 L31-5-1: a help token in value position is
        # a missing value, not a value (--output --help used
        # to write a config file literally named --help).
        case "$1" in
          --mode|--panel-url|--api|--panel|--token|--key|--token-env|--node-id|--machine-id|--panel-type|--output|--config|--node-type|--protocol|--server-port|--uuid|--tls|--health-port|--kernel)
            if [[ $# -lt 2 || -z "$2" || "$2" == "-h" || "$2" == "--help" ]]; then
              echo "config init $1 requires a non-empty value" >&2
              return 1
            fi
            ;;
        esac
        case "$1" in
          --mode) mode="${2:-}"; passthrough+=("$1" "${2:-}"); shift 2 ;;
          --mode=*) mode="${1#*=}"; passthrough+=("$1"); shift ;;
          --panel-url|--api|--panel) panel_url="${2:-}"; passthrough+=("$1" "${2:-}"); shift 2 ;;
          --panel-url=*|--api=*|--panel=*) panel_url="${1#*=}"; passthrough+=("$1"); shift ;;
          --token|--key) token="${2:-}"; shift 2 ;;
          --token=*|--key=*)
            token="${1#*=}"
            [[ -n "$token" ]] || { echo "${1%%=*} requires a non-empty value" >&2; return 1; }
            shift ;;
          --token-env|--token-env=*)
            local _init_env_name=""
            if [[ "$1" == --token-env=* ]]; then _init_env_name="${1#*=}"; else _init_env_name="${2:-}"; fi
            if [[ ! "$_init_env_name" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]]; then
              echo "--token-env requires a valid environment variable name" >&2
              return 1
            fi
            token="${!_init_env_name:-}"
            if [[ -z "$token" ]]; then
              echo "--token-env names environment variable $_init_env_name, which is unset or empty" >&2
              return 1
            fi
            if [[ "$1" == --token-env=* ]]; then shift; else shift 2; fi ;;
          --node-id) node_id="${2:-}"; passthrough+=("$1" "${2:-}"); shift 2 ;;
          --node-id=*) node_id="${1#*=}"; passthrough+=("$1"); shift ;;
          --machine-id) machine_id="${2:-}"; passthrough+=("$1" "${2:-}"); shift 2 ;;
          --machine-id=*) machine_id="${1#*=}"; passthrough+=("$1"); shift ;;
          --panel-type) panel_type="${2:-xboard}"; passthrough+=("$1" "${2:-}"); shift 2 ;;
          --panel-type=*) panel_type="${1#*=}"; passthrough+=("$1"); shift ;;
          --output|--config) output="${2:-}"; passthrough+=("$1" "${2:-}"); shift 2 ;;
          --output=*|--config=*) output="${1#*=}"; passthrough+=("$1"); shift ;;
          --uuid) uuid_seen=1; passthrough+=("$1" "${2:-}"); shift 2 ;;
          --uuid=*) uuid_seen=1; passthrough+=("$1"); shift ;;
          --node-type|--protocol|--server-port|--tls|--health-port|--kernel)
            passthrough+=("$1" "${2:-}"); shift 2 ;;
          --node-type=*|--protocol=*|--server-port=*|--tls=*|--health-port=*|--kernel=*)
            passthrough+=("$1"); shift ;;
          --allow-insecure-panel|--force)
            if [[ "$1" == "--allow-insecure-panel" ]]; then allow_insecure_init=1; fi
            passthrough+=("$1"); shift ;;
          --allow-insecure-panel=*|--force=*)
            # audit31 L31-5-1: the binary trims bool values
            # (--force=" true" is true there); match it.
            local _bool_val="${1#*=}"
            _bool_val="${_bool_val#"${_bool_val%%[![:space:]]*}"}"
            _bool_val="${_bool_val%"${_bool_val##*[![:space:]]}"}"
            case "${_bool_val,,}" in
              true|1|yes)
                if [[ "${1%%=*}" == "--allow-insecure-panel" ]]; then allow_insecure_init=1; fi
                ;;
              false|0|no) ;;
              *) echo "config init ${1%%=*} must be true or false" >&2; return 1 ;;
            esac
            passthrough+=("$1"); shift ;;
          *)
            echo "unknown config init argument: $1" >&2
            return 1 ;;
        esac
      done
      local instance_id=""
      # audit23 L10: ids are path components in the managed
      # instance name; validate the positive-integer shape and
      # mode/flag combinations before any mkdir or hashing.
      # audit31 L31-5-1: the binary accepts 007/+7 (trim +
      # i64 parse); accept the same spellings here and
      # normalize for the managed instance id, instead of
      # rejecting what the binary would take.
      local _id_val
      if [[ -n "${seen_init[node-id]:-}" ]]; then
        _id_val="${node_id#"${node_id%%[![:space:]]*}"}"; _id_val="${_id_val%"${_id_val##*[![:space:]]}"}"
        _id_val="${_id_val#+}"
        while [[ "$_id_val" == 0?* ]]; do _id_val="${_id_val#0}"; done
        # shellcheck disable=SC2071 # equal-length digit strings: lexicographic == numeric (i64 max)
        if [[ ! "$_id_val" =~ ^[1-9][0-9]*$ ]] || [[ ${#_id_val} -gt 19 ]] \
            || { [[ ${#_id_val} -eq 19 ]] && [[ "$_id_val" > "9223372036854775807" ]]; }; then
          echo "config init --node-id must be a positive integer" >&2; return 1
        fi
        node_id="$_id_val"
      fi
      if [[ -n "${seen_init[machine-id]:-}" ]]; then
        _id_val="${machine_id#"${machine_id%%[![:space:]]*}"}"; _id_val="${_id_val%"${_id_val##*[![:space:]]}"}"
        _id_val="${_id_val#+}"
        while [[ "$_id_val" == 0?* ]]; do _id_val="${_id_val#0}"; done
        # shellcheck disable=SC2071 # equal-length digit strings: lexicographic == numeric (i64 max)
        if [[ ! "$_id_val" =~ ^[1-9][0-9]*$ ]] || [[ ${#_id_val} -gt 19 ]] \
            || { [[ ${#_id_val} -eq 19 ]] && [[ "$_id_val" > "9223372036854775807" ]]; }; then
          echo "config init --machine-id must be a positive integer" >&2; return 1
        fi
        machine_id="$_id_val"
      fi
      if [[ -n "${seen_init[panel-url]:-}" && -z "$panel_url" ]]; then
        echo "config init --panel-url requires a non-empty value" >&2; return 1
      fi
      if [[ -n "${seen_init[mode]:-}" && -z "$mode" ]]; then
        echo "config init --mode requires a non-empty value" >&2; return 1
      fi
      case "${panel_type,,}" in
        xboard) ;;
        pxboard)
          echo "--panel-type pxboard is no longer supported; RsNode supports rust-xboard (xboard) only" >&2; return 1 ;;
        *) echo "--panel-type must be xboard" >&2; return 1 ;;
      esac
      case "${mode,,}" in
        node)
          [[ -z "${seen_init[machine-id]:-}" ]] || { echo "config init --mode node does not accept --machine-id" >&2; return 1; }
          local _irr1
          [[ "$uuid_seen" -eq 0 ]] || { echo "config init --mode node does not accept --uuid" >&2; return 1; }
          for _irr1 in protocol server-port tls; do
            if [[ -n "${seen_init[$_irr1]:-}" ]]; then
              echo "config init --mode node does not accept --$_irr1" >&2; return 1
            fi
          done ;;
        machine)
          [[ -z "${seen_init[node-id]:-}" ]] || { echo "config init --mode machine does not accept --node-id" >&2; return 1; }
          local _irr2
          [[ "$uuid_seen" -eq 0 ]] || { echo "config init --mode machine does not accept --uuid" >&2; return 1; }
          for _irr2 in node-type protocol server-port tls; do
            if [[ -n "${seen_init[$_irr2]:-}" ]]; then
              echo "config init --mode machine does not accept --$_irr2" >&2; return 1
            fi
          done ;;
        standalone)
          local _irr3
          for _irr3 in panel-url token node-id machine-id panel-type node-type allow-insecure-panel; do
            if [[ -n "${seen_init[$_irr3]:-}" ]]; then
              echo "config init --mode standalone does not accept --$_irr3" >&2; return 1
            fi
          done ;;
        *)
          echo "config init requires --mode node|machine|standalone" >&2; return 1 ;;
      esac
      # audit22 L10: empty --output / panel / ids fail before
      # creating managed dirs or hashing empty values.
      if [[ -n "${seen_init[output]:-}" && -z "$output" ]]; then
        echo "config init --output requires a non-empty path" >&2
        return 1
      fi
      # audit31 L31-5-1: remaining binary refusals fail
      # before the lock, not after queueing for it.
      if [[ -n "${seen_init[panel-url]:-}" ]]; then
        manager_validate_panel_api "$panel_url" "$allow_insecure_init" || return 1
      fi
      if [[ -n "${seen_init[output]:-}" ]]; then
        local _out_base="${output##*/}"
        case "${_out_base,,}" in
          ?*.yaml|?*.yml)
            echo "config init writes TOML; choose a .toml --output path (YAML configs are read, not generated)" >&2
            return 1
            ;;
        esac
      fi
      case "${mode,,}" in
        node)
          if [[ -z "$panel_url" || -z "$node_id" ]]; then
            echo "config init --mode node requires --panel-url and --node-id" >&2
            return 1
          fi
          ;;
        machine)
          if [[ -z "$panel_url" || -z "$machine_id" ]]; then
            echo "config init --mode machine requires --panel-url and --machine-id" >&2
            return 1
          fi
          ;;
      esac
      # audit30 L30-5-1: required fields and value ranges
      # fail before the lock/mkdir, not after queueing.
      case "${mode,,}" in
        standalone)
          if [[ -z "${seen_init[protocol]:-}" || -z "${seen_init[server-port]:-}" || $uuid_seen -eq 0 ]]; then
            echo "config init --mode standalone requires --protocol, --server-port and --uuid" >&2
            return 1
          fi ;;
        node|machine)
          if [[ -z "${token//[[:space:]]/}" ]]; then
            echo "config init --mode ${mode,,} requires --token" >&2
            return 1
          fi ;;
      esac
      local _pv_i _pv_flag _pv_val _seen_uuids=" "
      for ((_pv_i = 0; _pv_i < ${#passthrough[@]}; _pv_i++)); do
        _pv_flag="${passthrough[$_pv_i]}"; _pv_val=""
        case "$_pv_flag" in
          --server-port|--health-port|--tls|--kernel|--protocol|--uuid|--node-type)
            _pv_val="${passthrough[$((_pv_i + 1))]:-}" ;;
          --server-port=*|--health-port=*|--tls=*|--kernel=*|--protocol=*|--uuid=*|--node-type=*)
            _pv_val="${_pv_flag#*=}"; _pv_flag="${_pv_flag%%=*}" ;;
          *) continue ;;
        esac
        case "$_pv_flag" in
          --server-port)
            [[ "$_pv_val" =~ ^[0-9]{1,5}$ ]] && (( 10#$_pv_val >= 1 && 10#$_pv_val <= 65535 )) || { echo "config init --server-port must be 1-65535" >&2; return 1; } ;;
          --health-port)
            [[ "$_pv_val" =~ ^[0-9]{1,5}$ ]] && (( 10#$_pv_val <= 65535 )) || { echo "config init --health-port must be 0-65535" >&2; return 1; } ;;
          --tls)
            [[ "$_pv_val" =~ ^[0-2]$ ]] || { echo "config init --tls must be 0, 1 or 2" >&2; return 1; } ;;
          --kernel)
            [[ "${_pv_val,,}" == "aerion" ]] || { echo "config init --kernel must be aerion" >&2; return 1; } ;;
          --protocol)
            # audit31 L31-5-1: supported-protocol list
            # mirrors ProtocolKind::parse (trim, [-_] are
            # spelling separators, case-insensitive).
            local _proto_norm="${_pv_val#"${_pv_val%%[![:space:]]*}"}"; _proto_norm="${_proto_norm%"${_proto_norm##*[![:space:]]}"}"
            if [[ ! "$_proto_norm" =~ ^[A-Za-z0-9_-]+$ ]]; then
              echo "config init --protocol is not a supported protocol" >&2; return 1
            fi
            _proto_norm="${_proto_norm//[-_]/}"
            case "${_proto_norm,,}" in
              anytls|flux|hysteria2|hy2|hysteria|hysteria1|hy1|sudoku|mieru|naive|naiveproxy|naivehttps|shadowsocks|ss|shadowsocks2022|ss2022|socks|socks5|http|trojan|tuic|vless|vmess) ;;
              *)
                echo "config init --protocol is not a supported protocol" >&2; return 1
                ;;
            esac
            ;;
          --node-type)
            [[ "$_pv_val" =~ ^[A-Za-z0-9_-]{1,32}$ ]] || { echo "config init --node-type must be a short protocol name (letters, digits, - or _)" >&2; return 1; } ;;
          --uuid)
            [[ "$_pv_val" =~ ^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$ ]] || { echo "config init --uuid must be a UUID" >&2; return 1; }
            if [[ "$_seen_uuids" == *" ${_pv_val,,} "* ]]; then
              echo "config init --uuid was given more than once with the same value" >&2; return 1
            fi
            _seen_uuids="${_seen_uuids}${_pv_val,,} "
            ;;
        esac
      done
      # config init writes a managed config file: serialize
      # against install/upgrade like other mutations (after
      # validation above, before mkdir/write).
      acquire_install_lock
      if [[ -z "$output" ]]; then
        case "${mode,,}" in
          node)
            instance_id="$(manager_instance_id "$panel_url" "$node_id" node xboard)" ;;
          machine)
            instance_id="$(manager_instance_id "$panel_url" "$machine_id" machine "${panel_type,,}")" ;;
          standalone)
            instance_id="standalone" ;;
          *)
            echo "config init requires --mode node|machine|standalone" >&2
            return 1 ;;
        esac
        if [[ -L "${CONFIG_DIR%/}" || -L "${CONFIG_DIR%/}/machines" ]] \
            || { command -v ancestor_symlink_free >/dev/null 2>&1 && ! ancestor_symlink_free "${CONFIG_DIR%/}/machines"; }; then
          echo "config init: refusing symlinked config directory" >&2
          return 1
        fi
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
        # audit24 L22: only for managed locations -- an
        # arbitrary --output path must not get chowned.
        case "$output" in
          *)
            # audit25 L19: lexical normalization first --
            # $CONFIG_DIR/../../etc/x is not in the tree.
            local _norm_out _norm_cfg
            _norm_out="$(normalize_lexical_path "$output")"
            _norm_cfg="$(normalize_lexical_path "${CONFIG_DIR%/}")"
            case "$_norm_out" in
              "$_norm_cfg"/*) fix_config_ownership "$_norm_out" ;;
            esac
            ;;
        esac
      fi
      if [[ "$status" -eq 0 && -n "$instance_id" ]]; then
        printf 'INSTANCE_ID=%s\n' "$instance_id"
      fi
      return "$status"
      ;;
    check)
      shift
      case "${1:-}" in
        -h|--help)
          action_usage
          return 0
          ;;
      esac
      if [[ ! -f "$binary" || ! -x "$binary" || ! -s "$binary" || -L "$binary" ]]; then
        echo "RsNode binary not found: $binary (not installed?)" >&2
        return 1
      fi
      if [[ $# -gt 1 ]]; then
        echo "usage: $PROG_NAME config check [path]" >&2
        return 1
      fi
      if [[ -n "${1:-}" ]]; then
        # audit22 L10: leading-dash path must not parse as a
        # flag in the binary.
        if [[ "$1" == -* && -f "./$1" ]]; then
          "$binary" config check "./$1"
        elif [[ "$1" == -* ]]; then
          echo "config check path must not start with '-': $1 (use ./$1)" >&2
          return 1
        else
          "$binary" config check "$1"
        fi
      else
        "$binary" config check
      fi
      ;;
    health-port)
      shift
      if [[ ! -f "$binary" || ! -x "$binary" || ! -s "$binary" || -L "$binary" ]]; then
        echo "RsNode binary not found: $binary (not installed?)" >&2
        return 1
      fi
      local config_path="" config_seen=0
      while [[ $# -gt 0 ]]; do
        case "$1" in
          -h|--help)
            action_usage
            return 0
            ;;
          --config)
            if [[ $# -lt 2 || -z "${2:-}" ]]; then
              echo "config health-port --config requires a path" >&2
              return 1
            fi
            if [[ "$config_seen" -eq 1 ]]; then
              echo "config health-port config was given more than once" >&2
              return 1
            fi
            config_seen=1
            config_path="$2"; shift 2 ;;
          --config=*)
            if [[ -z "${1#*=}" || "$config_seen" -eq 1 ]]; then
              echo "config health-port --config requires one path" >&2
              return 1
            fi
            config_seen=1
            config_path="${1#*=}"; shift ;;
          --*)
            echo "unknown config health-port flag: $1" >&2
            return 1 ;;
          *)
            if [[ -z "$1" || "$config_seen" -eq 1 ]]; then
              echo "unexpected argument: $1" >&2
              return 1
            fi
            config_seen=1
            config_path="$1"; shift ;;
        esac
      done
      if [[ -z "$config_path" ]]; then
        local -a configs=()
        local _ng_saved_21; _ng_saved_21="$(shopt -p nullglob || true)"; shopt -s nullglob
        configs=("${CONFIG_DIR%/}/machines/"*.toml)
        eval "$_ng_saved_21"
        if [[ ${#configs[@]} -eq 0 ]]; then
          echo "no bound instances found; pass --config <path>" >&2
          return 1
        fi
        # audit22 L10: never silently pick the first of many.
        if [[ ${#configs[@]} -gt 1 ]]; then
          echo "multiple bound instances; pass --config <path>" >&2
          return 1
        fi
        config_path="${configs[0]}"
      fi
      # audit24 L22: leading-dash path is not a flag.
      if [[ "$config_path" == -* ]]; then
        if [[ -f "./$config_path" ]]; then
          config_path="./$config_path"
        else
          echo "config health-port path must not start with '-': $config_path (use ./$config_path)" >&2
          return 1
        fi
      fi
      "$binary" config health-port "$config_path"
      ;;
    *)
      echo "usage: $PROG_NAME config <init|check|health-port> [flags]" >&2
      return 1
      ;;
  esac
}

# Config/service-changing manager actions serialize against
# concurrent install/upgrade/uninstall through the same lock.
# The subshell scopes the lock fd to the action, so an
# interactive menu session does not hold it between actions.
# Nested acquisition (apply -> restart) is a no-op via the
# HELD marker + inherited fd.
# audit31 M31-S3: selector/help pre-validation for the
# service/block/update-ads entries, before the install
# lock. A typo'd selector or --help used to queue behind
# the lock (default wait 1300s) before resolve_targets /
# select_instance_configs refused it inside the locked
# body. Existence is re-checked inside the lock, so a
# race between precheck and lock still fails safe.
# Returns 0 to proceed, 2 when help was shown, 1 invalid.
precheck_service_selectors() {
  local style="$1"; shift
  local selector unit matched help_seen=0
  local -a selectors=()
  # audit32 L32-5-4: help anywhere used to mask a bogus
  # selector elsewhere on the line (start bogus --help
  # showed usage rc 0). Validate every selector first;
  # usage (rc 2) only once the whole line is valid.
  for selector in "$@"; do
    case "$selector" in
      -h|--help)
        if [[ "$help_seen" -eq 1 ]]; then
          echo "--help was given more than once" >&2
          return 1
        fi
        help_seen=1
        ;;
      -*)
        echo "unknown selector argument: $selector" >&2
        return 1
        ;;
      "")
        echo "empty selector argument" >&2
        return 1
        ;;
      *)
        selectors+=("$selector")
        ;;
    esac
  done
  if [[ "$help_seen" -eq 1 && ${#selectors[@]} -eq 0 ]]; then
    action_usage
    return 2
  fi
  discover_units
  if [[ "$SERVICE_MANAGER" == "none" ]]; then
    echo "No supported service manager was detected on this host." >&2
    return 1
  fi
  if [[ ${#DISCOVERED_UNITS[@]} -eq 0 ]]; then
    if [[ "$style" == "autostart" ]]; then
      echo "尚未发现已绑定的实例，请先用菜单 1 绑定节点或菜单 2 绑定机器。" >&2
    else
      echo "No RsNode services were discovered." >&2
    fi
    return 1
  fi
  if [[ ${#selectors[@]} -eq 0 \
      || ( ${#selectors[@]} -eq 1 && "${selectors[0]}" == "all" ) ]]; then
    if [[ "$help_seen" -eq 1 ]]; then
      action_usage
      return 2
    fi
    return 0
  fi
  for selector in "${selectors[@]}"; do
    matched=1
    for unit in "${DISCOVERED_UNITS[@]}"; do
      if selector_matches_unit "$selector" "$unit"; then
        matched=0
        break
      fi
    done
    if [[ "$matched" -ne 0 ]]; then
      echo "No RsNode service matched selector: $selector" >&2
      print_discovered_units >&2
      return 1
    fi
  done
  if [[ "$help_seen" -eq 1 ]]; then
    action_usage
    return 2
  fi
  return 0
}

precheck_instance_selector() {
  local selector="${1:-}"
  case "$selector" in
    -h|--help)
      action_usage
      return 2
      ;;
    -*)
      echo "unknown selector argument: $selector" >&2
      return 1
      ;;
  esac
  if ! select_instance_configs "$selector" >/dev/null; then
    echo "未找到实例${selector:+：$selector}。请先用菜单 1 绑定节点或菜单 2 绑定机器。" >&2
    return 1
  fi
  return 0
}

precheck_block_rules() {
  local selector="${1:-}" state="${2:-}" rule
  shift 2 || true
  case "$state" in
    on|off|toggle) ;;
    *)
      echo "状态必须是 on 或 off。" >&2
      return 1
      ;;
  esac
  for rule in "$@"; do
    if ! block_rule_key "$rule" >/dev/null; then
      echo "未知规则：$rule（可选：ads bt-proto pt-tracker smtp antivirus competitor abuse）" >&2
      return 1
    fi
  done
  precheck_instance_selector "$selector"
}

with_install_lock() {
  (
    acquire_install_lock
    "$@"
  )
}
perform_service_action() {
  local action="$1" _pc_rc=0
  shift
  precheck_service_selectors service "$@" || _pc_rc=$?
  if [[ "$_pc_rc" -eq 2 ]]; then return 0; elif [[ "$_pc_rc" -ne 0 ]]; then return "$_pc_rc"; fi
  with_install_lock perform_service_action_locked "$action" "$@"
}
set_autostart() {
  local action="$1" _pc_rc=0
  shift
  precheck_service_selectors autostart "$@" || _pc_rc=$?
  if [[ "$_pc_rc" -eq 2 ]]; then return 0; elif [[ "$_pc_rc" -ne 0 ]]; then return "$_pc_rc"; fi
  with_install_lock set_autostart_locked "$action" "$@"
}
apply_block_rules() {
  local _pc_rc=0
  precheck_block_rules "$@" || _pc_rc=$?
  if [[ "$_pc_rc" -eq 2 ]]; then return 0; elif [[ "$_pc_rc" -ne 0 ]]; then return "$_pc_rc"; fi
  with_install_lock apply_block_rules_locked "$@"
}
update_ads_data() {
  local _pc_rc=0
  precheck_instance_selector "${1:-}" || _pc_rc=$?
  if [[ "$_pc_rc" -eq 2 ]]; then return 0; elif [[ "$_pc_rc" -ne 0 ]]; then return "$_pc_rc"; fi
  with_install_lock update_ads_data_locked "$@"
}

acquire_install_lock() {
  # Re-entry via bootstrap exec / manager helper: the lock fd
  # is inherited, re-locking the same file would self-deadlock.
  # Trust the HELD marker only when fd 9 resolves to one of
  # the lock files this script would use (audit14 M-I: the
  # basename check trusted any same-named file, and a missing
  # /proc trusted the marker blindly).
  local lock_file="${RSNODE_LOCK_FILE:-/run/rsnode-install.lock}"
  # audit17 L09: fallback override for tests (absolute only),
  # so guard tests never touch the real /tmp lock.
  local fallback_lock="${RSNODE_LOCK_FALLBACK_FILE:-/tmp/rsnode-install.lock}"
  [[ "$fallback_lock" == /* ]] || fallback_lock="/tmp/rsnode-install.lock"
  if [[ "$lock_file" != /* ]]; then
    echo "Warning: RSNODE_LOCK_FILE must be an absolute path; ignoring '$lock_file'." >&2
    lock_file="/run/rsnode-install.lock"
  fi
  if [[ "${RSNODE_INSTALL_LOCK_HELD:-0}" == "1" ]]; then
    local held_target="" candidate candidate_target=""
    # audit30 L30-2: /dev/fd fallback like the post-open
    # recheck; without it a no-/proc bootstrap re-entry
    # re-acquired against its own inherited flock.
    local _held_fd=""
    if [[ -e /proc/self/fd/9 ]]; then _held_fd=/proc/self/fd/9
    elif [[ -e /dev/fd/9 ]]; then _held_fd=/dev/fd/9; fi
    if [[ -n "$_held_fd" ]]; then
      held_target="$(readlink "$_held_fd" 2>/dev/null || true)"
      # audit28 M14: a deleted lock inode is not held trust.
      case "$held_target" in *" (deleted)") held_target="" ;; esac
    fi
    # audit15 L-06: verify fd 9 is a regular file owned by us,
    # not just a matching path.
    if [[ -n "$held_target" ]] \
        && { [[ ! -f "$_held_fd" ]] \
          || [[ "$(stat -L -c '%u' "$_held_fd" 2>/dev/null || echo '')" != "$(id -u)" ]]; }; then
      held_target=""
    fi
    # audit23 L10: a read-only fd 9 can flock EX but is not
    # the append fd this installer hands to children; require
    # a writable access mode (flags low bits 1=WRONLY,2=RDWR).
    if [[ -n "$held_target" ]]; then
      local _fd_flags=""
      if [[ -r /proc/self/fdinfo/9 ]]; then
        _fd_flags="$(awk '/^flags:/ {print $2}' /proc/self/fdinfo/9 2>/dev/null || true)"
        if [[ ! "$_fd_flags" =~ ^[0-7]+$ ]] || (( (8#$_fd_flags & 3) == 0 )); then
          held_target=""
        fi
      fi
    fi
    if [[ -n "$held_target" ]]; then
      for candidate in "$lock_file" /run/rsnode-install.lock "$fallback_lock"; do
        candidate_target="$(readlink -f "$candidate" 2>/dev/null || true)"
        if [[ -f "$candidate" && ! -L "$candidate" && -n "$candidate_target" && "$candidate_target" == "$held_target" \
            && "$(stat -c '%d:%i' "$candidate" 2>/dev/null || true)" == "$(stat -L -c '%d:%i' "$_held_fd" 2>/dev/null || true)" ]]; then
          # audit22 L10: verify the flock is actually held on
          # fd 9 (acquiring it here is equally good); if a
          # peer holds it, fall through to the wait path.
          if ! command -v flock >/dev/null 2>&1; then
            echo "Warning: flock not found; cannot verify the inherited install lock, continuing WITHOUT lock verification." >&2
            return 0
          fi
          if flock -n 9 2>/dev/null; then
            return 0
          fi
          break
        fi
      done
    fi
    echo "Warning: RSNODE_INSTALL_LOCK_HELD=1 but fd 9 is not the install lock; acquiring the install lock." >&2
  fi
  if ! command -v flock >/dev/null 2>&1; then
    echo "Warning: flock not found; continuing WITHOUT the install lock (concurrent install/update runs can corrupt the tree)." >&2
    return 0
  fi
  # Validate a lock path before opening: regular file (never
  # symlink/FIFO/device) owned by the effective user, so a
  # pre-planted file cannot redirect or pre-hold the lock
  # (audit14 M-I). Primary problems fall back to /tmp with a
  # warning; fallback problems fail closed. Continuing
  # without any lock is reserved for missing flock above.
  local euid lock_owner=""
  euid="$(id -u)"
  if [[ -L "$lock_file" ]] || { [[ -e "$lock_file" ]] && [[ ! -f "$lock_file" ]]; }; then
    echo "Warning: install lock path $lock_file is not a regular file; using $fallback_lock instead." >&2
    lock_file="$fallback_lock"
  elif [[ -e "$lock_file" ]]; then
    lock_owner="$(stat -c '%u' "$lock_file" 2>/dev/null || echo '')"
    if [[ "$lock_owner" != "$euid" ]]; then
      echo "Warning: install lock $lock_file is owned by uid ${lock_owner:-unknown}, not $euid; using $fallback_lock instead." >&2
      lock_file="$fallback_lock"
    fi
  fi
  # audit24 L21: a hardlinked lock file shares its inode
  # (and our chmod 600) with another name; never use it.
  if [[ -f "$lock_file" && "$(stat -c '%h' "$lock_file" 2>/dev/null || echo 1)" -gt 1 ]]; then
    echo "Warning: install lock $lock_file is hardlinked; using $fallback_lock instead." >&2
    lock_file="$fallback_lock"
  fi
  if [[ "$lock_file" == "$fallback_lock" && -f "$lock_file" \
      && "$(stat -c '%h' "$lock_file" 2>/dev/null || echo 1)" -gt 1 ]]; then
    echo "Install lock path $lock_file is hardlinked; refusing to open it." >&2
    exit 1
  fi
  if [[ "$lock_file" == "$fallback_lock" ]] \
      && { [[ -L "$lock_file" ]] || { [[ -e "$lock_file" ]] && [[ ! -f "$lock_file" ]]; }; }; then
    echo "Install lock path $lock_file is not a regular file; refusing to open it." >&2
    exit 1
  fi
  if [[ "$lock_file" == "$fallback_lock" && -e "$lock_file" ]]; then
    lock_owner="$(stat -c '%u' "$lock_file" 2>/dev/null || echo '')"
    if [[ "$lock_owner" != "$euid" ]]; then
      echo "Install lock $lock_file is owned by uid ${lock_owner:-unknown}, not $euid; refusing to use it." >&2
      exit 1
    fi
  fi
  # audit23 L10: tighten an existing owned lock file and
  # create a new one 0600 regardless of umask, so a non-root
  # user cannot pre-open/pre-hold the root install lock.
  # audit24 L10: chmod does not revoke an already-open fd on
  # a pre-existing wide-mode (e.g. legacy 644) lock file; a
  # non-root holder could flock EX and make root wait the
  # full timeout. Remember wide mode: below, such a lock is
  # only taken non-blocking, never waited on.
  local lock_was_wide=0 _lock_mode=""
  if [[ -f "$lock_file" && ! -L "$lock_file" ]]; then
    _lock_mode="$(stat -c '%a' "$lock_file" 2>/dev/null || echo '')"
    if [[ "$_lock_mode" =~ ^[0-7]+$ ]] && (( (8#$_lock_mode & 8#077) != 0 )); then
      lock_was_wide=1
    fi
    if command -v getfacl >/dev/null 2>&1; then
      _lock_acl="$(getfacl -cp "$lock_file" 2>/dev/null)" || _lock_acl="user:unknown:rw-"
      if printf '%s\n' "$_lock_acl" | grep -Eq '^(user|group):[^:]+:.*[rw]'; then
        lock_was_wide=1
      fi
    fi
  fi
  # audit31 L31-1-1: no chmod before the open + TOCTOU
  # recheck below. A hardlink swapped in after the pre-open
  # checks would otherwise have its shared inode (a victim
  # file) tightened to 600 before the link-count recheck
  # rejects it. Tightening happens after the recheck.
  local _saved_umask
  _saved_umask="$(umask)"
  umask 077
  # Grouped exec: a bare `exec 9>>file 2>/dev/null` would
  # redirect the whole script's stderr to /dev/null for the
  # rest of the run, silencing every later warning.
  if ! { exec 9>>"$lock_file"; } 2>/dev/null; then
    if [[ "$lock_file" != "$fallback_lock" ]]; then
      lock_file="$fallback_lock"
      lock_was_wide=0
      if [[ -L "$lock_file" ]] || { [[ -e "$lock_file" ]] && [[ ! -f "$lock_file" ]]; }; then
        echo "Install lock path $lock_file is not a regular file; refusing to open it." >&2
        exit 1
      fi
      if [[ -e "$lock_file" ]]; then
        lock_owner="$(stat -c '%u' "$lock_file" 2>/dev/null || echo '')"
        if [[ "$lock_owner" != "$euid" ]]; then
          echo "Install lock $lock_file is owned by uid ${lock_owner:-unknown}, not $euid; refusing to use it." >&2
          exit 1
        fi
      fi
      # audit29 L02: the open-failure fallback switch skipped
      # the hardlink check the initial path has.
      if [[ -f "$lock_file" && "$(stat -c '%h' "$lock_file" 2>/dev/null || echo 1)" -gt 1 ]]; then
        echo "Install lock path $lock_file is hardlinked; refusing to open it." >&2
        exit 1
      fi
      if ! { exec 9>>"$lock_file"; } 2>/dev/null; then
        echo "Cannot open any install lock file; refusing to continue without the install lock." >&2
        exit 1
      fi
      echo "Warning: cannot open the primary install lock; using $fallback_lock (a different lock file than root runs use)." >&2
    else
      echo "Cannot open the install lock file; refusing to continue without the install lock." >&2
      exit 1
    fi
  fi
  umask "$_saved_umask"
  if [[ "$lock_was_wide" -eq 0 && -f "$lock_file" && ! -L "$lock_file" ]]; then
    _lock_mode="$(stat -c '%a' "$lock_file" 2>/dev/null || echo '')"
    if [[ "$_lock_mode" =~ ^[0-7]+$ ]] && (( (8#$_lock_mode & 8#077) != 0 )); then
      lock_was_wide=1
    fi
    # audit26 M5/L04: fallback switch rechecks ACL too, not
    # just mode (a 600 fallback with a named-user grant is wide).
    if command -v getfacl >/dev/null 2>&1; then
      _lock_acl="$(getfacl -cp "$lock_file" 2>/dev/null)" || _lock_acl="user:unknown:rw-"
      if printf '%s\n' "$_lock_acl" | grep -Eq '^(user|group):[^:]+:.*[rw]'; then
        lock_was_wide=1
      fi
    fi
  fi
  # TOCTOU recheck (audit14 M-I): if the path was swapped
  # between the checks above and the open, fd 9 resolves to
  # a different canonical path than the lock path now names.
  # (Device/inode via /proc/self/fd is not comparable across
  # overlay/proc mounts; canonical path + owner is.)
  # audit29 L02: /dev/fd fallback when /proc is absent, so
  # the fd/path identity checks are not silently skipped.
  local _fd9_path=""
  if [[ -e /proc/self/fd/9 ]]; then _fd9_path=/proc/self/fd/9
  elif [[ -e /dev/fd/9 ]]; then _fd9_path=/dev/fd/9; fi
  if [[ -n "$_fd9_path" ]]; then
    local fd_target path_target fd_owner
    fd_target="$(readlink "$_fd9_path" 2>/dev/null || true)"
    case "$fd_target" in *" (deleted)") fd_target="" ;; esac
    path_target="$(readlink -f "$lock_file" 2>/dev/null || true)"
    fd_owner="$(stat -L -c '%u' "$_fd9_path" 2>/dev/null || true)"
    # audit15 L-06: a symlink swapped in after the pre-open
    # checks makes fd and path canonicalize to the same
    # target; the lock path being a symlink at all is the tell.
    # audit30 L30-1: a hardlink/FIFO swapped in between the
    # pre-open checks and the open must not be trusted --
    # recheck regular-file and link count on the fd itself.
    if [[ -L "$lock_file" || -z "$fd_target" || "$fd_target" != "$path_target" || "$fd_owner" != "$euid" \
        || ! -f "$_fd9_path" \
        || "$(stat -L -c '%h' "$_fd9_path" 2>/dev/null || echo 0)" != "1" ]]; then
      echo "Install lock fd does not match $lock_file; refusing to continue." >&2
      exit 1
    fi
  fi
  # audit31 L31-1-1: tighten only now that the fd identity,
  # owner, regular-file and link-count rechecks passed (or,
  # without /proc//dev/fd, after a fresh path link-count and
  # owner check), so a swapped-in hardlink's shared inode is
  # never chmodded before being refused.
  # audit32 L32-1-1: chmod through fd 9, never through the
  # path, when an fd path exists. The inode recheck below
  # proves whether the lock path still names the fd inode;
  # if the path was swapped after the TOCTOU recheck, the
  # swapped-in name (symlink/hardlink to a victim) is not
  # touched at all, and the post-flock rotation check
  # re-queues on the current path inode. Without /proc or
  # /dev/fd there is no fd handle to chmod, so fall back to
  # one single-stat path check (inode+links+owner together)
  # immediately before the path chmod.
  local _lock_links="" _lock_fd_inode="" _lock_path_inode=""
  if [[ -n "${_fd9_path:-}" ]]; then
    _lock_links="$(stat -L -c '%h' "$_fd9_path" 2>/dev/null || echo 0)"
    _lock_fd_inode="$(stat -L -c '%d:%i' "$_fd9_path" 2>/dev/null || true)"
    _lock_path_inode="$(stat -c '%d:%i' "$lock_file" 2>/dev/null || true)"
    if [[ -f "$_fd9_path" && "$_lock_links" == "1" && -n "$_lock_fd_inode" \
        && "$(stat -L -c '%u' "$_fd9_path" 2>/dev/null || echo '')" == "$euid" ]]; then
      # Inode recheck: tighten only when the lock path
      # still names the fd inode (and is not a symlink).
      # A mismatch means the path was swapped after the
      # TOCTOU recheck; the swapped-in name is never
      # followed or tightened, and the post-flock rotation
      # check re-queues on the current path inode, whose
      # own pass performs the tightening.
      if [[ "$_lock_path_inode" == "$_lock_fd_inode" && ! -L "$lock_file" ]]; then
        # audit33 L33-1-5: a failed tightening is not silent:
        # warn and force the post-flock rotation below (the
        # wide check after this block re-reads the mode).
        if ! chmod 600 "$_fd9_path" 2>/dev/null; then
          echo "Warning: could not tighten install lock $lock_file to 600; will rotate it to a fresh inode." >&2
          lock_was_wide=1
        fi
      fi
    fi
  else
    local _lock_path_stat=""
    _lock_path_stat="$(stat -c '%d:%i %h %u' "$lock_file" 2>/dev/null || true)"
    _lock_path_inode="${_lock_path_stat%% *}"
    _lock_links="$(printf '%s' "$_lock_path_stat" | awk '{print $2}')"
    if [[ -f "$lock_file" && ! -L "$lock_file" && -n "$_lock_path_inode" \
        && "$_lock_links" == "1" \
        && "$(printf '%s' "$_lock_path_stat" | awk '{print $3}')" == "$euid" ]]; then
      if ! chmod 600 "$lock_file" 2>/dev/null; then
        echo "Warning: could not tighten install lock $lock_file to 600; will rotate it to a fresh inode." >&2
        lock_was_wide=1
      fi
    fi
  fi
  # Default wait covers a peer's bootstrap download (600s x2
  # attempts) so a second run queues instead of erroring
  # mid-download (audit13 L-16). Clamped (audit14 L-35): an
  # absurd RSNODE_LOCK_WAIT must not hang the installer for
  # days behind a dead peer.
  local lock_wait="${RSNODE_LOCK_WAIT:-1300}"
  [[ "$lock_wait" =~ ^[0-9]+$ ]] || lock_wait=1300
  # Clamp by digit count BEFORE arithmetic (audit15 L-06): a
  # huge digit string overflowed 10# conversion and wrapped
  # past the >86400 clamp.
  lock_wait="${lock_wait#"${lock_wait%%[!0]*}"}"
  [[ -n "$lock_wait" ]] || lock_wait=0
  if [[ "${#lock_wait}" -gt 5 ]]; then
    lock_wait=86400
  else
    lock_wait=$((10#$lock_wait))
    if [[ "$lock_wait" -gt 86400 ]]; then
      lock_wait=86400
    fi
  fi
  # audit28 L21 + audit29 L02: re-queues (and bootstrap
  # exec hops, via export) share one total wait deadline.
  # A stale/past or far-future preset is clamped to this
  # run's wait instead of failing instantly or extending
  # every re-queue to a full wait.
  # audit31 L31-1-2: a deadline this run created (owned
  # marker, exported across exec hops and kept across
  # in-process re-queues) is NOT a stale preset: once it
  # passes, the re-queue gets a zero (non-blocking) wait
  # instead of a fresh full wait per rotation.
  local _lock_now; _lock_now="$(date +%s 2>/dev/null || echo 0)"
  # audit33 L33-5-4: clamp the preset deadline by digit
  # count BEFORE any arithmetic/comparison (a 19+ digit
  # value overflowed signed arithmetic and read as already
  # expired). Epoch seconds are 10 digits; anything longer
  # is not a deadline this run could have created, so it
  # is discarded and a fresh one is minted below.
  if [[ "${_RSNODE_LOCK_DEADLINE:-}" =~ ^[0-9]+$ ]]; then
    _RSNODE_LOCK_DEADLINE="${_RSNODE_LOCK_DEADLINE#"${_RSNODE_LOCK_DEADLINE%%[!0]*}"}"
    [[ -n "$_RSNODE_LOCK_DEADLINE" ]] || _RSNODE_LOCK_DEADLINE=0
    if [[ "${#_RSNODE_LOCK_DEADLINE}" -gt 10 ]]; then
      unset _RSNODE_LOCK_DEADLINE _RSNODE_LOCK_DEADLINE_OWNED
    fi
  fi
  if [[ "$_lock_now" =~ ^[0-9]{1,10}$ && "$_lock_now" -gt 0 ]]; then
    if [[ "${_RSNODE_LOCK_DEADLINE_OWNED:-0}" == "1" \
        && "${_RSNODE_LOCK_DEADLINE:-}" =~ ^[0-9]+$ ]]; then
      if [[ "$_RSNODE_LOCK_DEADLINE" -le "$_lock_now" ]]; then
        lock_wait=0
      elif [[ $((_RSNODE_LOCK_DEADLINE - _lock_now)) -lt "$lock_wait" ]]; then
        lock_wait=$((_RSNODE_LOCK_DEADLINE - _lock_now))
      else
        _RSNODE_LOCK_DEADLINE=$((_lock_now + lock_wait))
      fi
    elif [[ "${_RSNODE_LOCK_DEADLINE:-}" =~ ^[0-9]+$ ]] \
        && [[ "$_RSNODE_LOCK_DEADLINE" -gt "$_lock_now" ]] \
        && [[ $((_RSNODE_LOCK_DEADLINE - _lock_now)) -le "$lock_wait" ]]; then
      lock_wait=$((_RSNODE_LOCK_DEADLINE - _lock_now))
    else
      _RSNODE_LOCK_DEADLINE=$((_lock_now + lock_wait))
    fi
    _RSNODE_LOCK_DEADLINE_OWNED=1
    export _RSNODE_LOCK_DEADLINE _RSNODE_LOCK_DEADLINE_OWNED
  fi
  # audit23 L10: RSNODE_LOCK_WAIT=0 means non-blocking
  # (fail immediately if held), not default/infinite.
  if [[ "$lock_was_wide" -eq 1 ]]; then
    # Wide-mode pre-existing lock: take it only if free right
    # now (a pre-opened non-root fd cannot then block us);
    # if held, fail fast instead of waiting out the timeout
    # behind a possible pre-holder.
    if ! flock -n 9; then
      echo "Install lock $lock_file had group/other permissions and is currently held; refusing to wait on it. If no RsNode install/update is running, remove $lock_file and retry." >&2
      exit 1
    fi
  elif [[ "$lock_wait" -eq 0 ]]; then
    if ! flock -n 9; then
      echo "Another RsNode install/update is running (it may be downloading); try again later." >&2
      exit 1
    fi
  elif ! flock -w "$lock_wait" 9; then
    echo "Another RsNode install/update is running (it may be downloading); try again later." >&2
    exit 1
  fi
  # audit27 M5: a waiter queued on the pre-rotation inode
  # acquires that old lock the moment the rotator exits --
  # at the same instant a waiter on the new inode acquires
  # the new lock. Two installers would run in parallel.
  # After acquiring, verify fd 9 is still the inode the lock
  # path names; if the path was rotated under us, release
  # and re-queue on the current inode (bounded retries).
  if [[ -n "${_fd9_path:-}" ]]; then
    local _fd_inode _path_inode
    _fd_inode="$(stat -L -c '%d:%i' "$_fd9_path" 2>/dev/null || true)"
    _path_inode="$(stat -c '%d:%i' "$lock_file" 2>/dev/null || true)"
    # audit28 M14: stat failure / deleted path is a mismatch,
    # never a pass -- a waiter on a deleted inode must re-queue
    # on the current path inode or two installers run parallel.
    if [[ -z "$_fd_inode" || -z "$_path_inode" || "$_fd_inode" != "$_path_inode" ]]; then
      exec 9>&- 7>&-
      local _retries="${RSNODE_LOCK_REQUEUE:-0}"
      [[ "$_retries" =~ ^[0-9]+$ ]] || _retries=0
      _retries="${_retries#"${_retries%%[!0]*}"}"; [[ -n "$_retries" ]] || _retries=0
      if [[ "${#_retries}" -gt 2 ]]; then _retries=10; else _retries=$((10#$_retries)); fi
      if [[ "$_retries" -ge 10 ]]; then
        echo "Install lock $lock_file kept rotating; refusing to continue." >&2
        exit 1
      fi
      RSNODE_LOCK_REQUEUE=$((_retries + 1))
      acquire_install_lock
      local _requeue_rc=$?
      unset RSNODE_LOCK_REQUEUE
      return "$_requeue_rc"
    fi
  fi
  if [[ -z "${_fd9_path:-}" ]]; then
    echo "Warning: no /proc or /dev/fd; install lock inode rotation check unavailable." >&2
  fi
  if [[ "$lock_was_wide" -eq 1 ]]; then
    # audit26 M5: rotate to a fresh inode WITHOUT releasing
    # the old lock: a waiter already queued on the old inode
    # must stay blocked until this run ends, and a new opener
    # must land on the new inode. Create+flock the replacement
    # under an unpredictable name, rename it over the lock
    # path atomically (no mv-away gap, no symlink race), keep
    # the old fd as fd 7 for the process lifetime, and only
    # then point fd 9 at the new inode. Any failure keeps the
    # old lock/path untouched.
    _saved_umask="$(umask)"; umask 077
    _lock_new="$(mktemp "${lock_file}.new.XXXXXX" 2>/dev/null || true)"
    if [[ -n "$_lock_new" && -f "$_lock_new" && ! -L "$_lock_new" ]] \
        && { exec 8>>"$_lock_new"; } 2>/dev/null; then
      # audit32 L32-1-1: tighten the replacement through
      # fd 8 when possible, not through its path name.
      # audit33 L33-1-5: a replacement that cannot be
      # tightened (or is still wide) is never renamed over
      # the lock path.
      # The mode re-read below is the verdict: mktemp
      # under umask 077 already creates 600, so a chmod
      # failure on an already-tight replacement is safe,
      # while a still-wide replacement never rotates in.
      local _lock_new_chmod_ok=1
      if [[ -e /proc/self/fd/8 ]]; then
        chmod 600 /proc/self/fd/8 2>/dev/null || true
      elif [[ -e /dev/fd/8 ]]; then
        chmod 600 /dev/fd/8 2>/dev/null || true
      else
        chmod 600 "$_lock_new" 2>/dev/null || true
      fi
      local _lock_new_mode=""
      _lock_new_mode="$(stat -c '%a' "$_lock_new" 2>/dev/null || echo '')"
      if [[ ! "$_lock_new_mode" =~ ^[0-7]+$ ]] \
          || (( (8#$_lock_new_mode & 8#077) != 0 )); then
        _lock_new_chmod_ok=0
      fi
      if [[ "$_lock_new_chmod_ok" -eq 1 ]] && flock -n 8 \
          && mv -f "$_lock_new" "$lock_file" 2>/dev/null; then
        exec 7>&9
        exec 9>&8
        exec 8>&-
        lock_was_wide=0
      else
        exec 8>&-
        rm -f "$_lock_new"
      fi
    elif [[ -n "$_lock_new" ]]; then
      rm -f "$_lock_new"
    fi
    umask "$_saved_umask"
    # audit33 L33-1-5: rotation was the remedy for a wide
    # lock; if it failed and the held inode is still
    # group/other-accessible (mode or ACL), refuse loudly
    # instead of holding a wide lock for the whole run (a
    # non-root user could pre-open it and queue behind us).
    if [[ "$lock_was_wide" -eq 1 ]]; then
      local _lock_held_mode="" _lock_still_wide=0
      if [[ -n "${_fd9_path:-}" && -e "$_fd9_path" ]]; then
        _lock_held_mode="$(stat -L -c '%a' "$_fd9_path" 2>/dev/null || echo '')"
      else
        _lock_held_mode="$(stat -c '%a' "$lock_file" 2>/dev/null || echo '')"
      fi
      if [[ ! "$_lock_held_mode" =~ ^[0-7]+$ ]] \
          || (( (8#$_lock_held_mode & 8#077) != 0 )); then
        _lock_still_wide=1
      fi
      if command -v getfacl >/dev/null 2>&1; then
        _lock_acl="$(getfacl -cp "$lock_file" 2>/dev/null)" || _lock_acl="user:unknown:rw-"
        if printf '%s\n' "$_lock_acl" | grep -Eq '^(user|group):[^:]+:.*[rw]'; then
          _lock_still_wide=1
        fi
      fi
      if [[ "$_lock_still_wide" -eq 1 ]]; then
        echo "Install lock $lock_file is group/other-accessible and could not be rotated to a fresh 600 inode; refusing to hold a wide lock. Remove $lock_file and retry." >&2
        exit 1
      fi
    fi
  fi
  export RSNODE_INSTALL_LOCK_HELD=1
}


# audit31 M31-S2: panel address validation for manager
# pre-validation (bind/config/uninstall), mirroring
# validate_panel_api_value in the installer section.
# Returns 1 instead of exiting; $2=1 allows http://
# (uninstall identification / --allow-insecure-panel).
manager_validate_panel_api() {
  local api="$1" allow_http="$2"
  if [[ -z "$api" ]]; then
    echo "Panel API address must not be empty." >&2
    return 1
  fi
  if [[ "$api" =~ [[:space:][:cntrl:]\|\"\'\\] ]]; then
    echo "Panel API address must not contain whitespace, |, quotes, backslashes or control characters." >&2
    return 1
  fi
  case "$api" in
    *@*|*\?*|*\#*)
      echo "Panel API address must be a plain address without credentials, query or fragment." >&2
      return 1
      ;;
  esac
  local _api_host="${api#*://}"
  _api_host="${_api_host%%/*}"
  _api_host="${_api_host##*@}"
  local _api_port=""
  if [[ "$_api_host" == \[*\]* ]]; then
    if [[ "$_api_host" == *"]:"* ]]; then _api_port="${_api_host##*]:}"; fi
    _api_host="${_api_host%%]*}]"
  elif [[ "$_api_host" == *:* ]]; then
    _api_port="${_api_host##*:}"
    _api_host="${_api_host%:*}"
  fi
  if [[ -z "$_api_host" || "$_api_host" == "[]" ]]; then
    echo "Panel API address host must not be empty." >&2
    return 1
  fi
  if [[ -n "$_api_port" ]]; then
    if [[ ! "$_api_port" =~ ^[0-9]+$ ]] || [[ "${#_api_port}" -gt 5 ]] \
        || [[ "$((10#$_api_port))" -lt 1 || "$((10#$_api_port))" -gt 65535 ]]; then
      echo "Panel API address port must be within 1..=65535." >&2
      return 1
    fi
  fi
  if [[ "$_api_host" == *%* && "$_api_host" != \[* ]]; then
    local _pct_rest="$_api_host"
    while [[ "$_pct_rest" == *%* ]]; do
      _pct_rest="${_pct_rest#*%}"
      local _pct_hex="${_pct_rest:0:2}"
      if [[ ! "$_pct_hex" =~ ^[0-9a-fA-F]{2}$ ]]; then
        echo "Panel API address host has an invalid percent-escape." >&2
        return 1
      fi
      local _pct_ch
      _pct_ch="$(printf "\\x$_pct_hex")"
      case "$_pct_ch" in
        [A-Za-z0-9._~-]) ;;
        *)
          echo "Panel API address host percent-escapes must encode unreserved characters only." >&2
          return 1
          ;;
      esac
      _pct_rest="${_pct_rest:2}"
    done
  fi
  if [[ "$_api_host" =~ ^[0-9.]+$ || "$_api_host" =~ ^0[xX][0-9a-fA-F.]+$ ]]; then
    if [[ ! "$_api_host" =~ ^(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})\.(0|[1-9][0-9]{0,2})$ ]]; then
      echo "Panel API address host must be a plain dotted-decimal IPv4 address or a hostname." >&2
      return 1
    fi
  fi
  case "$api" in
    https://?*) ;;
    http://?*)
      if [[ "$allow_http" -ne 1 ]]; then
        echo "Panel API address must use https:// (the machine key and user credentials are sent over it). Pass --allow-insecure-panel only for local testing." >&2
        return 1
      fi
      ;;
    *)
      echo "Panel API address must start with https://." >&2
      return 1
      ;;
  esac
}

# audit29 L03: argument pre-validation for update/uninstall
# so help/unknown flags fail fast instead of after the
# install lock. Returns 0 to proceed, 2 when help was shown
# (caller returns it), 1 on an invalid argument.
# audit30 M30-5-1/M30-5-2: align with what run_update/
# run_uninstall forward. The six directory flags and
# --uninstall are prepended by the manager, so a user copy
# always duplicates in the helper -- reject here instead
# of after the lock. --machine/--node consume their
# documented <url> <key> <id> triple. Duplicates (incl.
# -y/--yes), empty values and flag-as-value fail fast.
# audit31 M31-S1/S2 + L31-5-4: value ranges and
# combinations too (version shape, positive ids,
# instance-id shape, panel-type enum, api/key/id
# three-piece rule, --all/--purge vs selectors, duplicate
# instance, install-only flags silently ignored by
# uninstall), mirroring validate_args in the helper.
prevalidate_helper_args() {
  local kind="$1"; shift
  local arg name value seen=" "
  local remove_all=0 purge=0 panel_type="xboard"
  local api="" api_set=0 key_set=0 help_seen=0 allow_insecure=0
  local -a machine_ids=() node_ids=() instance_ids=()
  local -a spec_modes=() spec_apis=() spec_ids=()
  # The helper fills its key from RSNODE_PANEL_KEY when
  # --key is absent; combination rules must see it too.
  local env_key="${RSNODE_PANEL_KEY:-}"
  if [[ -z "$env_key" ]]; then
    local _legacy_key_var="${OLD_ENV_PREFIX}_PANEL_KEY"
    env_key="${!_legacy_key_var:-}"
  fi
  while [[ $# -gt 0 ]]; do
    arg="$1"; shift
    case "$arg" in
      -h|--help)
        # audit32 L32-5-3: help does not mask an unknown or
        # invalid argument elsewhere; keep validating and
        # show usage (rc 2) only once the line is valid.
        [[ "$seen" != *" help "* ]] || { echo "duplicate $kind argument: --help" >&2; return 1; }
        seen="${seen}help "
        help_seen=1
        ;;
      -y)
        [[ "$kind" == "uninstall" ]] || { echo "unknown $kind argument: $arg" >&2; return 1; }
        [[ "$seen" != *" yes "* ]] || { echo "duplicate $kind argument: --yes" >&2; return 1; }
        seen="${seen}yes "
        ;;
      --machine|--node)
        [[ "$kind" == "uninstall" ]] || { echo "unknown $kind argument: $arg" >&2; return 1; }
        [[ $# -ge 3 ]] || { echo "$kind $arg requires <url> <key> <id>" >&2; return 1; }
        local _t_url="$1" _t_key="$2" _t_id="$3"
        shift 3
        # audit32 L32-1-4/L32-5-2: the triplet key may
        # legitimately start with -- (charset-valid); only
        # a help token in the key position is a missing key.
        if [[ -z "$_t_url" || "$_t_url" == --* || -z "$_t_key" \
            || "$_t_key" == "-h" || "$_t_key" == "--help" \
            || -z "$_t_id" || "$_t_id" == --* ]]; then
          echo "$kind $arg requires <url> <key> <id>" >&2
          return 1
        fi
        if [[ "$_t_key" =~ [[:space:][:cntrl:]\|\"\'\\] ]]; then
          echo "Binding key must not contain whitespace, |, quotes, backslashes or control characters." >&2
          return 1
        fi
        if [[ ! "$_t_id" =~ ^[1-9][0-9]*$ ]] || [[ ${#_t_id} -gt 18 ]]; then
          printf '%s_id must be a positive decimal integer: %q\n' "${arg#--}" "$_t_id" >&2
          return 1
        fi
        spec_modes+=("${arg#--}")
        spec_apis+=("$_t_url")
        spec_ids+=("$_t_id")
        ;;
      --machine=*|--node=*)
        echo "$kind ${arg%%=*} takes <url> <key> <id>, not =value" >&2
        return 1
        ;;
      --*)
        name="${arg%%=*}"; name="${name#--}"
        # audit31 L31-5-4: install-only flags are refused
        # by name instead of silently ignored by uninstall.
        # audit32 L32-1-3: --version is value-checked below
        # instead: latest is the allowed default spelling.
        if [[ "$kind" == "uninstall" ]]; then
          case "$name" in
            node-type|health-port|no-service|no-restart|skip-panel-check)
              echo "uninstall does not accept --$name" >&2
              return 1
              ;;
          esac
        fi
        case "$name" in
          machine-id|node-id|instance-id) ;;
          *)
            [[ "$seen" != *" $name "* ]] || { echo "duplicate $kind argument: --$name" >&2; return 1; }
            seen="${seen}$name "
            ;;
        esac
        local is_value=0 is_bool=0
        if [[ "$kind" == "update" ]]; then
          case "$name" in
            version) is_value=1 ;;
            no-restart) is_bool=1 ;;
          esac
        else
          case "$name" in
            api|key|node-id|machine-id|panel-type|instance-id|version) is_value=1 ;;
            all|purge|yes|allow-insecure-panel) is_bool=1 ;;
          esac
        fi
        if [[ "$is_value" -eq 1 ]]; then
          if [[ "$arg" == *=* ]]; then
            value="${arg#*=}"
            [[ -n "$value" ]] || { echo "$kind --$name requires a non-empty value" >&2; return 1; }
          else
            # audit32 L32-1-4/L32-5-2: a binding key may
            # legitimately start with --; only -h/--help in
            # the separate-value position is a missing key
            # (--key=--help stays explicit). Other values
            # keep the flag-as-value refusal.
            if [[ "$name" == "key" ]]; then
              [[ $# -ge 1 && -n "$1" && "$1" != "-h" && "$1" != "--help" ]] \
                || { echo "$kind $arg requires a value" >&2; return 1; }
            else
              [[ $# -ge 1 && -n "$1" && "$1" != --* ]] || { echo "$kind $arg requires a value" >&2; return 1; }
            fi
            value="$1"; shift
          fi
          case "$name" in
            version)
              if [[ ! "$value" =~ ^[A-Za-z0-9][A-Za-z0-9._+-]*$ ]] || [[ "$value" == *".."* ]]; then
                echo "Invalid version: $value" >&2
                return 1
              fi
              if [[ "$kind" == "uninstall" && "$value" != "latest" ]]; then
                echo "uninstall does not accept --version $value" >&2
                return 1
              fi
              ;;
            api) api="$value"; api_set=1 ;;
            key)
              key_set=1
              if [[ "$value" =~ [[:space:][:cntrl:]\|\"\'\\] ]]; then
                echo "Binding key must not contain whitespace, |, quotes, backslashes or control characters." >&2
                return 1
              fi
              ;;
            machine-id|node-id)
              if [[ ! "$value" =~ ^[1-9][0-9]*$ ]] || [[ ${#value} -gt 18 ]]; then
                printf 'binding id must be a positive decimal integer: %q\n' "$value" >&2
                return 1
              fi
              if [[ "$name" == "machine-id" ]]; then
                machine_ids+=("$value")
              else
                node_ids+=("$value")
              fi
              ;;
            instance-id)
              if [[ ! "$value" =~ ^[A-Za-z0-9][A-Za-z0-9_-]*$ ]]; then
                printf 'instance id is invalid: %q\n' "$value" >&2
                return 1
              fi
              instance_ids+=("$value")
              ;;
            panel-type) panel_type="${value,,}" ;;
          esac
        elif [[ "$is_bool" -eq 1 ]]; then
          if [[ "$arg" == *=* ]]; then
            echo "$kind --$name takes no value" >&2
            return 1
          fi
          case "$name" in
            all) remove_all=1 ;;
            purge) purge=1 ;;
            allow-insecure-panel) allow_insecure=1 ;;
          esac
        else
          echo "unknown $kind argument: $arg" >&2
          return 1
        fi
        ;;
      *)
        echo "unknown $kind argument: $arg" >&2
        return 1
        ;;
    esac
  done
  if [[ "$kind" == "update" ]]; then
    if [[ "$help_seen" -eq 1 ]]; then
      action_usage
      return 2
    fi
    return 0
  fi

  case "$panel_type" in
    xboard|pxboard) ;;
    *)
      echo "--panel-type must be xboard." >&2
      return 1
      ;;
  esac
  local key_present=0
  if [[ "$key_set" -eq 1 || -n "$env_key" ]]; then
    key_present=1
  fi
  if [[ "$key_set" -eq 0 && -n "$env_key" \
      && "$env_key" =~ [[:space:][:cntrl:]\|\"\'\\] ]]; then
    echo "Binding key must not contain whitespace, |, quotes, backslashes or control characters." >&2
    return 1
  fi
  local binding_mode="" binding_id=""
  if [[ "$api_set" -eq 1 || "$key_present" -eq 1 ]]; then
    if [[ "$api_set" -ne 1 || "$key_present" -ne 1 ]]; then
      echo "--api and --key must be provided together with --machine-id or --node-id." >&2
      if [[ "$key_set" -eq 0 && -n "$env_key" && "$api_set" -ne 1 ]]; then
        echo "(RSNODE_PANEL_KEY is set in the environment; unset it or pass --api with --machine-id/--node-id.)" >&2
      fi
      return 1
    fi
    if [[ ${#machine_ids[@]} -gt 0 && ${#node_ids[@]} -gt 0 ]]; then
      echo "--machine-id and --node-id are mutually exclusive (machine mode vs node mode)." >&2
      return 1
    fi
    if [[ ${#node_ids[@]} -gt 0 ]]; then
      binding_mode="node"; binding_id="${node_ids[0]}"
    elif [[ ${#machine_ids[@]} -gt 0 ]]; then
      binding_mode="machine"; binding_id="${machine_ids[0]}"
    else
      echo "--api and --key must be provided together with --machine-id or --node-id." >&2
      return 1
    fi
    if [[ ${#binding_id} -gt 18 ]]; then
      printf '%s_id must be a positive decimal integer: %q\n' "$binding_mode" "$binding_id" >&2
      return 1
    fi
  fi
  local selector_count=$(( ${#machine_ids[@]} + ${#node_ids[@]} + ${#instance_ids[@]} + ${#spec_ids[@]} ))
  if [[ -n "$binding_mode" ]]; then
    selector_count=$((selector_count + 1))
  fi
  if [[ "$remove_all" -eq 1 && "$selector_count" -gt 0 ]]; then
    echo "--all removes the whole installation; do not combine it with instance selection (--machine-id/--node-id/--instance-id/--machine/--node/--api)." >&2
    return 1
  fi
  if [[ "$purge" -eq 1 && "$selector_count" -gt 0 ]]; then
    echo "--purge removes the whole installation; do not combine it with instance selection." >&2
    return 1
  fi
  if [[ "$panel_type" == "pxboard" ]]; then
    if [[ ${#machine_ids[@]} -eq 0 && ${#node_ids[@]} -eq 0 && ${#instance_ids[@]} -eq 0 ]]; then
      echo "--panel-type pxboard is only valid together with a targeted selector (--machine-id/--node-id/--instance-id)." >&2
      return 1
    fi
    if [[ ${#spec_ids[@]} -gt 0 || -n "$binding_mode" ]]; then
      echo "--panel-type pxboard cannot be combined with --machine/--node/--api instance selection." >&2
      return 1
    fi
  fi
  # Uninstall identifies instances by address, so a legacy
  # http:// binding can still be removed.
  if [[ "$api_set" -eq 1 ]]; then
    manager_validate_panel_api "$api" 1 || return 1
  fi
  local i
  for i in "${!spec_apis[@]}"; do
    manager_validate_panel_api "${spec_apis[$i]}" 1 || return 1
  done
  # Duplicate instance across --api binding and triplets.
  local -a instance_keys=()
  if [[ -n "$binding_mode" ]]; then
    instance_keys+=("$(manager_instance_id "$api" "$binding_id" "$binding_mode" "$panel_type")")
  fi
  for i in "${!spec_ids[@]}"; do
    local _spec_panel_type="xboard"
    if [[ "${spec_modes[$i]}" == "machine" ]]; then
      _spec_panel_type="$panel_type"
    fi
    instance_keys+=("$(manager_instance_id "${spec_apis[$i]}" "${spec_ids[$i]}" "${spec_modes[$i]}" "$_spec_panel_type")")
  done
  local j
  for i in "${!instance_keys[@]}"; do
    for ((j = i + 1; j < ${#instance_keys[@]}; j++)); do
      if [[ "${instance_keys[$i]}" == "${instance_keys[$j]}" ]]; then
        echo "The same instance was given more than once: ${instance_keys[$i]}" >&2
        return 1
      fi
    done
  done
  # audit32 L32-5-1: --allow-insecure-panel only means
  # something next to a panel address; otherwise it was
  # silently swallowed by uninstall.
  if [[ "$allow_insecure" -eq 1 && "$api_set" -ne 1 && ${#spec_ids[@]} -eq 0 ]]; then
    echo "--allow-insecure-panel is only valid together with a panel address (--api or --machine/--node)." >&2
    return 1
  fi
  if [[ "$help_seen" -eq 1 ]]; then
    action_usage
    return 2
  fi
  return 0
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
      [[ $# -le 1 ]] || { echo "unexpected argument: $2" >&2; exit 1; }
      action_usage
      ;;
    menu)
      if [[ "${2:-}" == "-h" || "${2:-}" == "--help" ]]; then
        [[ $# -le 2 ]] || { echo "unexpected argument: $3" >&2; exit 1; }
        action_usage
        return 0
      fi
      [[ $# -le 1 ]] || { echo "unexpected argument: $2" >&2; exit 1; }
      interactive_menu
      ;;
    update|upgrade)
      shift
      # audit29 L03: validate before taking the install
      # lock; --help/unknown flags must not queue for up to
      # the full lock wait behind a peer.
      local _pv_rc=0
      prevalidate_helper_args update "$@" || _pv_rc=$?
      if [[ "$_pv_rc" -eq 2 ]]; then return 0; elif [[ "$_pv_rc" -ne 0 ]]; then return "$_pv_rc"; fi
      acquire_install_lock
      run_update "$@"
      ;;
    uninstall)
      shift
      local _pv_rc=0
      prevalidate_helper_args uninstall "$@" || _pv_rc=$?
      if [[ "$_pv_rc" -eq 2 ]]; then return 0; elif [[ "$_pv_rc" -ne 0 ]]; then return "$_pv_rc"; fi
      acquire_install_lock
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
      if [[ "${2:-}" == "-h" || "${2:-}" == "--help" ]]; then
        [[ $# -le 2 ]] || { echo "unexpected argument: $3" >&2; exit 1; }
        action_usage
        return 0
      fi
      [[ $# -le 1 ]] || { echo "unexpected argument: $2" >&2; exit 1; }
      show_status
      ;;
    list)
      shift
      cmd_list "$@"
      ;;
    version|--version|-V)
      if [[ "${2:-}" == "-h" || "${2:-}" == "--help" ]]; then
        [[ $# -le 2 ]] || { echo "unexpected argument: $3" >&2; exit 1; }
        action_usage
        return 0
      fi
      [[ $# -le 1 ]] || { echo "unexpected argument: $2" >&2; exit 1; }
      show_version
      ;;
    kernel)
      if [[ "${2:-}" == "-h" || "${2:-}" == "--help" ]]; then
        [[ $# -le 2 ]] || { echo "unexpected argument: $3" >&2; exit 1; }
        action_usage
        return 0
      fi
      [[ $# -le 1 ]] || { echo "unexpected argument: $2" >&2; exit 1; }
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
      # audit29 L03: cmd_config init acquires the lock after
      # argument validation, so --help/invalid flags do not
      # queue behind a peer's install lock.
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
      [[ $# -le 1 ]] || { echo "unexpected argument: $2" >&2; exit 1; }
      # audit33 L33-5-2: explicit "" is not "no selector".
      if [[ $# -eq 1 && -z "$1" ]]; then
        echo "empty selector argument" >&2; exit 1
      fi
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
  if [[ -d "$target" ]]; then
    rm -f "$tmp_target"
    echo "Refusing to write manager script onto a directory: $target" >&2
    return 1
  fi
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
  if [[ -d "$dst" ]]; then
    rm -f "$tmp_dst"
    echo "Refusing to install support file onto a directory: $dst" >&2
    return 1
  fi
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
  # Marker + generated structure + owner (audit25 L18: a
  # foreign file merely quoting the marker is not ours).
  [[ -f "$1" && ! -L "$1" ]] || return 1
  head -n 5 "$1" 2>/dev/null | grep -Fq 'RsNode manager script' || return 1
  grep -Fq 'PROG_NAME="rsnode"' "$1" 2>/dev/null || return 1
  grep -Fq 'acquire_install_lock()' "$1" 2>/dev/null || return 1
  if [[ "$(id -u)" -eq 0 ]]; then
    [[ "$(stat -c %u "$1" 2>/dev/null || echo x)" == "0" ]] || return 1
  fi
}

# Pre-marker manager script (real file, no header marker yet).
legacy_manager_script_is_managed() {
  [[ -f "$1" && ! -L "$1" ]] || return 1
  grep -Fq 'PROG_NAME="rsnode"' "$1" 2>/dev/null || return 1
  grep -Fq 'acquire_install_lock()' "$1" 2>/dev/null || return 1
  if [[ "$(id -u)" -eq 0 ]]; then
    [[ "$(stat -c %u "$1" 2>/dev/null || echo x)" == "0" ]] || return 1
  fi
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

  # audit24 M3: refuse symlinked ancestors before install -d
  # chmods/creates through them.
  local _d
  for _d in "$PREFIX/bin" "$support_dir" "$support_dir/lib" "$support_dir/packaging/systemd"; do
    if [[ -L "$_d" ]] || ! ancestor_symlink_free "$_d/x"; then
      echo "Refusing symlinked install directory: $_d" >&2
      return 1
    fi
  done
  install -d -m 0755 "$PREFIX/bin" "$support_dir" "$support_dir/lib"
  if [[ "$(id -u)" -eq 0 ]]; then
    chown 0:0 "$support_dir" "$support_dir/lib" 2>/dev/null || true
  fi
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
  # Deferred migration keeps the legacy alias (audit14 M-H);
  # finalize_legacy_migration removes it on the healthy path.
  if ! migration_deferred_intent; then
    remove_legacy_manager_alias
  fi
  install_support_file "$staging_dir/install.sh" "$support_dir/install.sh" 0755
  install_support_file "$staging_dir/install-openrc.sh" "$support_dir/install-openrc.sh" 0755
  install_support_file "$staging_dir/upgrade.sh" "$support_dir/upgrade.sh" 0755
  install_support_file "$staging_dir/lib/install-common.sh" "$support_dir/lib/install-common.sh" 0644
  # audit25 M8: support layout must satisfy bundle_layout_ok
  # or manager bind/uninstall bootstraps latest instead of
  # using the installed helper.
  if [[ -f "$staging_dir/config.example.toml" ]]; then
    install_support_file "$staging_dir/config.example.toml" "$support_dir/config.example.toml" 0644
  fi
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
  local support_dir
  for support_dir in "$(support_root_dir)" "$(old_support_root_dir)"; do
    if safe_product_dir "$support_dir"; then
      rm -rf -- "$support_dir"
    else
      echo "Warning: keeping $support_dir; it is not a recognizable RsNode directory." >&2
    fi
  done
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
  # Values are interpolated into a root-executed shell script;
  # refuse anything that could break out of the quoting.
  local value
  for value in "$instance_id" "$config_path" "$service_user" "$service_group" \
      "$SERVICE_NAME" "$LEGACY_SERVICE_NAME" \
      "$STATE_DIR" "$RUN_DIR" "$LOG_DIR" "$pid_path" "$log_path" "$(runtime_binary_path)"; do
    case "$value" in
      *[!A-Za-z0-9_./:@%+=,-]*)
        echo "Refusing to render OpenRC service with unsafe value: $value" >&2
        return 1
        ;;
    esac
  done
  # audit15 L-27: same symlink guard as systemd rendering.
  if [[ -L "$target" || -d "$target" ]]; then
    echo "Refusing to render OpenRC service onto a directory: $target" >&2
    return 1
  fi
  # audit16 L08: render beside + rename (symlink/hardlink
  # swap after the check is replaced, not written through).
  local tmp_target
  tmp_target="$(mktemp "$(dirname -- "$target")/.rsnode-openrc.XXXXXX")" || return 1

  cat > "$tmp_target" <<EOF
#!/sbin/openrc-run

name="${SERVICE_NAME}-${instance_id}"
description="RsNode service for instance ${instance_id}"
command="$(runtime_binary_path)"
command_args="${config_path}"
command_user="${service_user}:${service_group}"
directory="${STATE_DIR}"
export RSNODE_STATE_DIR="${STATE_DIR}"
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
  checkpath --directory --owner "${service_user}:${service_group}" --mode 0700 "${STATE_DIR}" "${RUN_DIR}" "${LOG_DIR}"
  checkpath --file --owner "${service_user}:${service_group}" --mode 0600 "${log_path}"
}
EOF
  chmod 0755 "$tmp_target"
  if [[ -L "$target" || -d "$target" ]]; then
    rm -f "$tmp_target"
    echo "Refusing to render OpenRC service onto a directory: $target" >&2
    return 1
  fi
  mv -f "$tmp_target" "$target"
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
    [[ -f "$config_path" && ! -L "$config_path" ]] || continue
    # audit31 M31-C1: section-aware type read (quoted/dotted/
    # inline forms count, ml-string lookalikes do not).
    if [[ "$(instance_config_field "$config_path" type)" == "pxboard" ]]; then needs_pxboard=1; fi
  done
  if [[ "$needs_pxboard" -eq 1 ]] && ! "$staging_binary" --supported-panels 2>/dev/null | grep -qw pxboard; then
    echo "An existing PxBoard instance is configured, but this RsNode no longer supports PxBoard (rust-xboard only). Uninstall or migrate that instance before upgrading; the installed binary was left untouched." >&2
    exit 1
  fi
}

# instance_config_field <file> <key>: read a simple `key = "value"` /
# `key = 123` line from an instance config. Never used to display the
# machine key; the reuse check below compares it in place only.
instance_config_field() {
  # audit30 M30-4-1/M30-4-4 + audit31 M31-C1/C2: section-,
  # multiline-string- and array-depth-aware reader. health_port
  # is top-level; api/machine_id/node_id/type/key live in
  # [panel]. Section headers with trailing comments or quoted
  # names, quoted dotted keys, inline panel tables and ml
  # values all read as the binary reads them; lines inside a
  # multiline array/inline table are data, never keys.
  local _want_section=""
  case "$2" in
    api|machine_id|node_id|type|key) _want_section="panel" ;;
  esac
  awk -v key="$2" -v want="$_want_section" -v mode="field" '
    function trim(s) { sub(/^[[:space:]]+/, "", s); sub(/[[:space:]]+$/, "", s); return s }
    function ltrim(s) { sub(/^[[:space:]]+/, "", s); return s }
    function utf8(cp) {
      if (cp < 128) return sprintf("%c", cp)
      if (cp < 2048) return sprintf("%c%c", 192 + int(cp / 64), 128 + (cp % 64))
      if (cp < 65536) return sprintf("%c%c%c", 224 + int(cp / 4096), 128 + (int(cp / 64) % 64), 128 + (cp % 64))
      return sprintf("%c%c%c%c", 240 + int(cp / 262144), 128 + (int(cp / 4096) % 64), 128 + (int(cp / 64) % 64), 128 + (cp % 64))
    }
    function hexval(h,   v, i, c) { v = 0; for (i = 1; i <= length(h); i++) { c = tolower(substr(h, i, 1)); v = v * 16 + (index("0123456789abcdef", c) - 1) } return v }
    function decode_basic(s,   out, i, c, n, nd, hex) {
      out = ""; i = 1
      while (i <= length(s)) {
        c = substr(s, i, 1)
        if (c == "\\" && i < length(s)) {
          n = substr(s, i + 1, 1)
          if (n == "n") { out = out "\n"; i += 2 }
          else if (n == "t") { out = out "\t"; i += 2 }
          else if (n == "r") { out = out "\r"; i += 2 }
          else if (n == "b") { out = out sprintf("%c", 8); i += 2 }
          else if (n == "f") { out = out sprintf("%c", 12); i += 2 }
          else if (n == "e") { out = out sprintf("%c", 27); i += 2 }
          else if (n == "\n") { i += 2; while (i <= length(s) && substr(s, i, 1) ~ /[ \t\r\n]/) i++ }
          else if (n == "u" || n == "U") {
            nd = (n == "u") ? 4 : 8; hex = substr(s, i + 2, nd)
            if (length(hex) == nd && hex !~ /[^0-9A-Fa-f]/) { out = out utf8(hexval(hex)); i += 2 + nd }
            else { out = out n; i += 2 }
          } else { out = out n; i += 2 }
        } else { out = out c; i++ }
      }
      return out
    }
    # audit31 M31-C2: one consumption scanner. _skel is the code
    # skeleton (string/ml contents and comments removed, escape
    # parity by consuming the escaped char); _db/_dc are the
    # bracket/brace depth deltas on the skeleton, so a comment
    # bracket (`[ # ]`) or a string bracket never moves depth.
    # Returns 1 when the line started inside a multiline string.
    function scan(line,   i, c, q, bs, j, extra) {
      _ml_started = (ml_type != ""); _skel = ""; i = 1
      while (i <= length(line)) {
        if (ml_type != "") {
          if (substr(line, i, 3) == ml_type) {
            if (ml_type == "\"\"\"") {
              bs = 0; j = i - 1
              while (j >= 1 && substr(line, j, 1) == "\\") { bs++; j-- }
              if (bs % 2 == 1) { i += 3; continue }
            }
            q = substr(ml_type, 1, 1); ml_type = ""; i += 3
            extra = 0
            while (extra < 2 && substr(line, i, 1) == q) { i++; extra++ }
            continue
          }
          i++; continue
        }
        c = substr(line, i, 1)
        if (c == "#") break
        if (c == "\"" || c == "\047") {
          if (substr(line, i, 3) == c c c) { ml_type = c c c; _skel = _skel "\"\""; i += 3; continue }
          q = c; i++
          while (i <= length(line)) {
            if (q == "\"" && substr(line, i, 1) == "\\") { i += 2; continue }
            if (substr(line, i, 1) == q) { i++; break }
            i++
          }
          _skel = _skel "\"\""; continue
        }
        _skel = _skel c; i++
      }
      _db = 0; _dc = 0
      for (i = 1; i <= length(_skel); i++) {
        c = substr(_skel, i, 1)
        if (c == "[") _db++; else if (c == "]") _db--
        else if (c == "{") _dc++; else if (c == "}") _dc--
      }
      return _ml_started
    }
    # audit32 M1: a UTF-8 BOM at file start (binary strips
    # it) must not hide the first section/key. Byte locales
    # see 3 bytes, UTF-8 locales one char; accept both.
    function strip_bom(s) {
      if (substr(s, 1, 3) == "\357\273\277") return substr(s, 4)
      if (substr(s, 1, 1) == sprintf("%c", 65279)) return substr(s, 2)
      return s
    }
    # audit32 M3: ml-aware comment blanking. A # inside a
    # multiline string (panel={api="""a " # b""",...}) is
    # data; the old single-quote toggle truncated the line
    # there and dropped every following inline field.
    # _bc_ml persists across calls so collecting_inline
    # continuation lines stay ml-aware.
    function blank_comment(line,   out, i, c, q, bs, j) {
      out = ""; q = ""
      for (i = 1; i <= length(line); i++) {
        c = substr(line, i, 1)
        if (_bc_ml != "") {
          out = out c
          if (substr(line, i, 3) == _bc_ml) {
            bs = 0; j = i - 1
            while (j >= 1 && substr(line, j, 1) == "\\") { bs++; j-- }
            if (!(_bc_ml == "\"\"\"" && bs % 2 == 1)) {
              out = out substr(line, i + 1, 2); i += 2
              while (substr(line, i + 1, 1) == substr(_bc_ml, 1, 1) && substr(line, i + 1, 3) != _bc_ml) {
                out = out substr(line, i + 1, 1); i++
              }
              _bc_ml = ""
            }
          }
          continue
        }
        if (q == "\"") {
          out = out c
          if (c == "\\") { out = out substr(line, i + 1, 1); i++ }
          else if (c == "\"") q = ""
          continue
        }
        if (q == "\047") { out = out c; if (c == "\047") q = ""; continue }
        if ((c == "\"" || c == "\047") && substr(line, i, 3) == c c c) {
          _bc_ml = c c c; out = out c c c; i += 2; continue
        }
        if (c == "\"" || c == "\047") { q = c; out = out c; continue }
        if (c == "#") { out = out sprintf("%*s", length(line) - i + 1, ""); break }
        out = out c
      }
      return out
    }
    # audit32 M2 + audit33 M2: a header-shaped line whose
    # path does not parse still ends the previous section;
    # following keys are not panel/routing keys just
    # because the header was unrecognised. Callers only
    # reach here at depth 0 outside ml strings after
    # parse_section failed, so any line whose first
    # non-space char is [ is a header attempt -- quoted
    # ] inside the name (["a]b..."]) and trailing junk
    # ([x]junk) end the section too. Array continuations
    # start at depth > 0 and never reach here.
    function header_like(line,   t) {
      t = strip_bom(line)
      sub(/^[ \t]+/, "", t)
      return (substr(t, 1, 1) == "[")
    }
    # Parse a dotted key path starting at pos: bare or quoted
    # segments (`"panel"."api"`, panel.\047machine_id\047). Sets
    # _path (SEP-joined, quotes decoded) and _path_end.
    function parse_path_from(s, pos,   i, c, seg, q, start, nseg) {
      _path = ""; _path_nseg = 0; nseg = 0; i = pos
      if (pos == 1) i = length(s) - length(strip_bom(s)) + 1
      while (i <= length(s) && substr(s, i, 1) ~ /[ \t]/) i++
      while (i <= length(s)) {
        c = substr(s, i, 1); seg = ""
        if (c == "\"" || c == "\047") {
          q = c; i++; start = i
          while (i <= length(s)) {
            if (q == "\"" && substr(s, i, 1) == "\\") { i += 2; continue }
            if (substr(s, i, 1) == q) break
            i++
          }
          if (i > length(s)) return 0
          seg = substr(s, start, i - start)
          if (q == "\"") seg = decode_basic(seg)
          # audit32 M2: a decoded SEP inside one segment
          # ("panel\u001fapi") must not forge a section
          # boundary in the SEP-joined path.
          if (index(seg, SEP)) return 0
          i++
        } else {
          start = i
          while (i <= length(s) && substr(s, i, 1) ~ /[A-Za-z0-9_-]/) i++
          if (i == start) return 0
          seg = substr(s, start, i - start)
        }
        # audit33 M1: join by segment count, not by
        # _path emptiness -- an empty first segment
        # ("".panel.api) used to vanish and forge the
        # panel table the binary does not see.
        _path = (nseg == 0 ? seg : _path SEP seg); nseg++
        while (i <= length(s) && substr(s, i, 1) ~ /[ \t]/) i++
        if (substr(s, i, 1) == ".") {
          i++
          while (i <= length(s) && substr(s, i, 1) ~ /[ \t]/) i++
          continue
        }
        break
      }
      _path_end = i; _path_nseg = nseg
      return (nseg > 0)
    }
    # Section header at depth 0: [panel] # comment, ["panel"],
    # [ panel ], [[routing.x]] all parse; an array element line
    # ([1],) does not (trailing comma is not a comment).
    function parse_section(line,   i) {
      _sec_ok = 0; _sec_aot = 0; _sec_path = ""
      i = length(line) - length(strip_bom(line)) + 1
      while (i <= length(line) && substr(line, i, 1) ~ /[ \t]/) i++
      if (substr(line, i, 1) != "[") return 0
      if (substr(line, i, 2) == "[[") { _sec_aot = 1; i += 2 } else i++
      if (!parse_path_from(line, i)) return 0
      _sec_path = _path; i = _path_end
      # audit33 M1: [""] is its own table, not top level.
      if (_path_nseg == 1 && _sec_path == "") _sec_path = SEP
      while (i <= length(line) && substr(line, i, 1) ~ /[ \t]/) i++
      if (_sec_aot) { if (substr(line, i, 2) != "]]") return 0; i += 2 }
      else { if (substr(line, i, 1) != "]") return 0; i++ }
      while (i <= length(line) && substr(line, i, 1) ~ /[ \t\r]/) i++
      if (i <= length(line) && substr(line, i, 1) != "#") return 0
      _sec_ok = 1; return 1
    }
    function extract_ml(s,   delim, i, run, inner) {
      delim = substr(s, 1, 3); i = 4
      while (i <= length(s)) {
        if (delim == "\"\"\"" && substr(s, i, 1) == "\\") { i += 2; continue }
        if (substr(s, i, 3) == delim) {
          run = 3
          while (run < 5 && substr(s, i + run, 1) == substr(delim, 1, 1)) run++
          inner = substr(s, 4, i - 4)
          if (run > 3) inner = inner substr(delim, 1, run - 3)
          sub(/^\r\n/, "", inner); sub(/^\n/, "", inner)
          gsub(/\r\n/, "\n", inner)
          if (delim == "\"\"\"") return decode_basic(inner)
          return inner
        }
        i++
      }
      return ""
    }
    function normalize_bare(t,   sign, body, v, i, c, base) {
      if (t ~ /^[+-]?[0-9][0-9_]*$/) {
        gsub(/_/, "", t)
        sign = ""
        if (substr(t, 1, 1) == "-") { sign = "-"; t = substr(t, 2) }
        else if (substr(t, 1, 1) == "+") t = substr(t, 2)
        while (length(t) > 1 && substr(t, 1, 1) == "0") t = substr(t, 2)
        if (t == "0") sign = ""
        return sign t
      }
      if (t ~ /^0[xX][0-9A-Fa-f_]+$/ || t ~ /^0[oO][0-7_]+$/ || t ~ /^0[bB][01_]+$/) {
        base = (substr(t, 2, 1) ~ /[xX]/) ? 16 : ((substr(t, 2, 1) ~ /[oO]/) ? 8 : 2)
        body = substr(t, 3); gsub(/_/, "", body); v = 0
        for (i = 1; i <= length(body); i++) {
          c = tolower(substr(body, i, 1))
          v = v * base + (index("0123456789abcdef", c) - 1)
        }
        return sprintf("%d", v)
      }
      return t
    }
    # Decoded scalar value of a value rest (string/ml/bare).
    function value_string(rest,   s, q, i) {
      s = ltrim(rest)
      if (substr(s, 1, 3) == "\"\"\"" || substr(s, 1, 3) == "\047\047\047") return extract_ml(s)
      if (substr(s, 1, 1) == "\"" || substr(s, 1, 1) == "\047") {
        q = substr(s, 1, 1); i = 2
        while (i <= length(s)) {
          if (q == "\"" && substr(s, i, 1) == "\\") { i += 2; continue }
          if (substr(s, i, 1) == q) break
          i++
        }
        if (q == "\"") return decode_basic(substr(s, 2, i - 2))
        return substr(s, 2, i - 2)
      }
      sub(/[ \t\r#].*$/, "", s)
      return normalize_bare(s)
    }
    # Raw first token of a value rest (routing bool reading).
    function value_raw(rest,   s, q, i) {
      s = ltrim(rest)
      if (substr(s, 1, 3) == "\"\"\"" || substr(s, 1, 3) == "\047\047\047") return substr(s, 1, 3)
      if (substr(s, 1, 1) == "\"" || substr(s, 1, 1) == "\047") {
        q = substr(s, 1, 1); i = 2
        while (i <= length(s)) {
          if (q == "\"" && substr(s, i, 1) == "\\") { i += 2; continue }
          if (substr(s, i, 1) == q) { i++; break }
          i++
        }
        return substr(s, 1, i - 1)
      }
      sub(/[ \t\r#].*$/, "", s)
      return s
    }

    # audit32 M3: ml-aware inline scan (a ,/}/# inside a
    # multiline string value is data, not structure) and
    # quoted keys compare after escape decoding
    # (panel={"\\u0061pi"=...} is panel.api).
    function find_inline(line, key,   i, c, q, ml, depth, prev, after, j, d2, br, seg, start, bs, was) {
      _ik_start = 0; _ik_eq = 0; _ik_close = 0; _ik_val_end = 0
      _ik_count = 0; _ik_dotted = 0
      q = ""; ml = ""; depth = 0
      for (i = 1; i <= length(line); i++) {
        c = substr(line, i, 1)
        if (ml != "") {
          if (substr(line, i, 3) == ml) {
            bs = 0; j = i - 1
            while (j >= 1 && substr(line, j, 1) == "\\") { bs++; j-- }
            if (!(ml == "\"\"\"" && bs % 2 == 1)) {
              i += 2
              while (substr(line, i + 1, 1) == substr(ml, 1, 1) && substr(line, i + 1, 3) != ml) i++
              ml = ""
            } else i += 2
          }
          continue
        }
        if (q == "\"") {
          if (c == "\\") i++
          else if (c == "\"") q = ""
          continue
        }
        if (q == "\047") { if (c == "\047") q = ""; continue }
        if ((c == "\"" || c == "\047") && substr(line, i, 3) == c c c) {
          ml = c c c; i += 2; continue
        }
        if (depth == 1) {
          was = _ik_start
          prev = (i > 1) ? substr(line, i - 1, 1) : "{"
          if (prev ~ /[{, \t\r\n]/) {
            if (c == "\"" || c == "\047") {
              start = i + 1; j = start
              while (j <= length(line)) {
                if (c == "\"" && substr(line, j, 1) == "\\") { j += 2; continue }
                if (substr(line, j, 1) == c) break
                j++
              }
              if (j <= length(line)) {
                seg = substr(line, start, j - start)
                if (c == "\"") seg = decode_basic(seg)
                after = substr(line, j + 1)
                # audit33 M3: count every exact target and
                # dotted-prefix target (block_ads.x) at
                # this level; a duplicate or subtable
                # target is invalid TOML, not first-wins.
                if (seg == key && after ~ /^[ \t\r\n]*=/) {
                  _ik_count++
                  if (_ik_start == 0) {
                    _ik_start = i
                    _ik_eq = j + index(after, "=")
                  }
                } else if (seg == key && after ~ /^[ \t\r\n]*\./) {
                  _ik_dotted++
                }
              }
            } else if (substr(line, i, length(key)) == key \
                && substr(line, i + length(key), 1) !~ /[A-Za-z0-9_-]/) {
              after = substr(line, i + length(key))
              if (after ~ /^[ \t\r\n]*=/) {
                _ik_count++
                if (_ik_start == 0) {
                  _ik_start = i
                  _ik_eq = i + length(key) - 1 + index(after, "=")
                }
              } else if (after ~ /^[ \t\r\n]*\./) {
                _ik_dotted++
              }
            }
            if (_ik_start > 0 && was == 0) {
              d2 = 1; br = 0; q = ""; ml = ""
              for (j = _ik_eq + 1; j <= length(line); j++) {
                c = substr(line, j, 1)
                if (ml != "") {
                  if (substr(line, j, 3) == ml) {
                    bs = 0; start = j - 1
                    while (start >= 1 && substr(line, start, 1) == "\\") { bs++; start-- }
                    if (!(ml == "\"\"\"" && bs % 2 == 1)) {
                      j += 2
                      while (substr(line, j + 1, 1) == substr(ml, 1, 1) && substr(line, j + 1, 3) != ml) j++
                      ml = ""
                    } else j += 2
                  }
                  continue
                }
                if (q == "\"") {
                  if (c == "\\") j++
                  else if (c == "\"") q = ""
                  continue
                }
                if (q == "\047") { if (c == "\047") q = ""; continue }
                if ((c == "\"" || c == "\047") && substr(line, j, 3) == c c c) {
                  ml = c c c; j += 2; continue
                }
                if (c == "\"" || c == "\047") { q = c; continue }
                if (c == "{") d2++
                else if (c == "[") br++
                else if (c == "]") br--
                else if (c == "}") {
                  if (d2 == 1 && br == 0) { _ik_val_end = j; break }
                  d2--
                } else if (c == "," && d2 == 1 && br == 0) { _ik_val_end = j; break }
              }
              if (_ik_val_end == 0) _ik_val_end = length(line) + 1
              q = ""; ml = ""
            }
          }
        }
        c = substr(line, i, 1)
        if (q == "" && (c == "\"" || c == "\047")) { q = c; continue }
        if (c == "{") depth++
        else if (c == "}") {
          if (depth == 1) _ik_close = i
          depth--
        }
      }
      return _ik_start
    }

    BEGIN {
      SEP = sprintf("%c", 31); section = ""; depth_b = 0; depth_c = 0
      target = (want == "" ? key : want SEP key)
      want_eff = (want == "" ? key : want)
      found = 0; dup = 0; want_sections = 0; want_inlines = 0; dotted_target = 0
      want_aot = 0; want_dotted = 0; want_subsections = 0; target_sub = 0
    }
    # audit32 L1: the reader scans the whole file instead
    # of exiting at the first match. A duplicated target
    # key, a repeated [want] section, an inline want table
    # beside a [want] section or a dotted target, or an
    # unbalanced tail is invalid TOML the binary rejects;
    # reading the first value reused it as a matching
    # binding. Such configs now read empty (fail-closed).
    collecting_ml {
      line = $0; sub(/\r$/, "", line)
      buf = buf "\n" line; scan($0)
      if (ml_type == "") {
        collecting_ml = 0
        if (found) dup = 1
        found = 1; found_val = value_string(buf)
      }
      next
    }
    collecting_inline {
      buf = buf "\n" blank_comment($0)
      scan($0); depth_b += _db; depth_c += _dc
      if (depth_c <= 0) {
        if (find_inline(buf, key) > 0) {
          if (_ik_count > 1 || _ik_dotted > 0) dup = 1
          v = substr(buf, _ik_eq + 1, _ik_val_end - _ik_eq - 1)
          if (found) dup = 1
          found = 1
          found_val = (mode == "routing" ? value_raw(v) : value_string(v))
        }
        collecting_inline = 0
      }
      next
    }
    {
      dstart_b = depth_b; dstart_c = depth_c
      started = scan($0); depth_b += _db; depth_c += _dc
      if (depth_b < 0) depth_b = 0
      if (depth_c < 0) depth_c = 0
      if (started) next
      if (dstart_b > 0 || dstart_c > 0) next
      if (parse_section($0)) {
        section = _sec_aot ? (SEP "aot" SEP _sec_path) : _sec_path
        # audit33 M3: dotted/AoT先行定义 -- panel.other
        # then [panel], [[panel]] beside [panel]/inline/
        # dotted, inline beside [panel.sub] are all
        # invalid TOML the binary rejects; track every
        # definition shape of want/target, not only the
        # target key itself (END combines them).
        if (want != "" && !_sec_aot && _sec_path == want) want_sections++
        if (_sec_aot && _sec_path == want_eff) want_aot++
        if (substr(_sec_path, 1, length(want_eff SEP)) == want_eff SEP) want_subsections++
        if (_sec_path == target || substr(_sec_path, 1, length(target SEP)) == target SEP) target_sub++
        next
      }
      if (header_like($0)) { section = SEP "other"; next }
      if (!parse_path_from($0, 1)) next
      i = _path_end
      while (i <= length($0) && substr($0, i, 1) ~ /[ \t]/) i++
      if (substr($0, i, 1) != "=") next
      rest = substr($0, i + 1)
      full = (section == "" ? _path : section SEP _path)
      if (section == "" && substr(_path, 1, length(want_eff SEP)) == want_eff SEP) want_dotted++
      if (substr(full, 1, length(target SEP)) == target SEP) target_sub++
      if (full == target) {
        if (section == "" && want != "") dotted_target = 1
        s = ltrim(rest)
        sub(/\r$/, "", s)
        if ((substr(s, 1, 3) == "\"\"\"" || substr(s, 1, 3) == "\047\047\047") && ml_type != "") {
          collecting_ml = 1; buf = s; next
        }
        if (found) dup = 1
        found = 1
        found_val = (mode == "routing" ? value_raw(rest) : value_string(rest))
        next
      }
      if (want != "" && full == want && ltrim(rest) ~ /^\{/) {
        want_inlines++
        if (depth_c > 0) { collecting_inline = 1; buf = blank_comment(ltrim(rest)); next }
        line = blank_comment(ltrim(rest))
        if (find_inline(line, key) > 0) {
          if (_ik_count > 1 || _ik_dotted > 0) dup = 1
          v = substr(line, _ik_eq + 1, _ik_val_end - _ik_eq - 1)
          if (found) dup = 1
          found = 1
          found_val = (mode == "routing" ? value_raw(v) : value_string(v))
        }
      }
    }
    END {
      if (want_sections > 1 || want_inlines > 1) dup = 1
      if (want_inlines > 0 && (want_sections > 0 || want_dotted > 0 || want_aot > 0 || want_subsections > 0)) dup = 1
      if (want_sections > 0 && (want_dotted > 0 || want_aot > 0)) dup = 1
      if (want_aot > 0 && (want_dotted > 0 || found)) dup = 1
      if (target_sub > 0 && found) dup = 1
      if (ml_type != "" || depth_b > 0 || depth_c > 0) dup = 1
      if (found && !dup) print found_val
    }
  ' "$1" 2>/dev/null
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
  [[ -f "$config_path" && ! -L "$config_path" ]] || return 1
  # audit24 L22: compare canonical spellings so a rebind
  # with different case/default-port reuses the config.
  [[ "$(normalized_panel_api "$(instance_config_field "$config_path" api)")" == "$(normalized_panel_api "$panel_api")" ]] || return 1
  if [[ "$mode" == "node" ]]; then
    [[ "$(instance_config_field "$config_path" node_id)" == "$binding_id" ]] || return 1
    [[ -z "$(instance_config_field "$config_path" machine_id)" ]] || return 1
  else
    [[ "$(instance_config_field "$config_path" machine_id)" == "$binding_id" ]] || return 1
    [[ -z "$(instance_config_field "$config_path" node_id)" ]] || return 1
  fi
  local _cfg_type
  _cfg_type="$(instance_config_field "$config_path" type)"
  [[ "${_cfg_type:-xboard}" == "$panel_type" ]] || return 1
  # audit31 M31-C1: key comparison uses the same section-/
  # ml-/depth-aware reader as api/id (in-process, never in
  # argv): key="x" spacing, trailing comments, quoted/dotted/
  # inline forms match, and a fake key line inside a
  # multiline string no longer does.
  [[ "$(instance_config_field "$config_path" key)" == "$panel_key" ]]
}

# Effective health port for a config file: the configured value, or
# the binary default when the field is absent (pre-health installs).
health_port_for_config() {
  local port
  port="$(instance_config_field "$1" health_port)"
  # audit18 L15: digit-count clamp before 10# conversion;
  # an overlong config value overflowed to a wrong port.
  if [[ "$port" =~ ^[0-9]{1,5}$ ]] && [[ "$((10#$port))" -le 65535 ]]; then
    printf '%s\n' "$((10#$port))"
  else
    if [[ -n "$port" ]]; then
      echo "Warning: invalid health_port in config, using 65530: ${port:0:32}" >&2
    fi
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
    elif [[ $((HEALTH_PORT + index)) -gt 65535 ]]; then
      # audit22 L10: fail clearly instead of rendering an
      # out-of-range health_port.
      echo "--health-port $HEALTH_PORT leaves no room for instance index $index (would exceed 65535)." >&2
      exit 1
    else
      printf '%s\n' "$((HEALTH_PORT + index))"
    fi
    return
  fi
  local -a used_ports=()
  local _ng_saved_22; _ng_saved_22="$(shopt -p nullglob || true)"; shopt -s nullglob
  for config_path in "${CONFIG_DIR%/}/machines/"*.toml; do
    [[ "$(basename "$config_path" .toml)" == "$instance_id" ]] && continue
    used_ports+=("$(health_port_for_config "$config_path")")
  done
  eval "$_ng_saved_22"
  candidate=65530
  while [[ "$candidate" -ge 65430 ]]; do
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
    if [[ "$candidate" -lt 65535 ]]; then
      candidate=$((candidate + 1))
    elif [[ "$candidate" -eq 65535 ]]; then
      candidate=65529
    else
      candidate=$((candidate - 1))
    fi
  done
  echo "No free health-check port in 65430-65535; pass --health-port <port> or --health-port 0 to disable." >&2
  exit 1
}

# Set/replace the health_port line of an existing config in place.
set_config_health_port() {
  local config_path port tmp
  config_path="$1"
  [[ -L "$config_path" ]] && { echo "Refusing to edit symlinked config: $config_path" >&2; return 1; }
  ancestor_symlink_free "$config_path" || { echo "Refusing to edit config through symlinked ancestor: $config_path" >&2; return 1; }
  port="$2"
  if [[ ! "$port" =~ ^[0-9]{1,5}$ ]] || (( 10#$port > 65535 )); then
    echo "set_config_health_port: invalid port" >&2; return 1
  fi
  port=$((10#$port))
  tmp="$(mktemp "$(dirname "$config_path")/.health-port.XXXXXX")" || return 1
  chmod 600 "$tmp"
  # audit29 L15: replace only the top-level health_port
  # (section/mlstring lookalikes are data), insert at the
  # top when absent, drop top-level duplicates, and
  # validate before landing.
  if ! awk -v port="$port" '
    function trim(s) { sub(/^[[:space:]]+/, "", s); sub(/[[:space:]]+$/, "", s); return s }
    function ltrim(s) { sub(/^[[:space:]]+/, "", s); return s }
    function utf8(cp) {
      if (cp < 128) return sprintf("%c", cp)
      if (cp < 2048) return sprintf("%c%c", 192 + int(cp / 64), 128 + (cp % 64))
      if (cp < 65536) return sprintf("%c%c%c", 224 + int(cp / 4096), 128 + (int(cp / 64) % 64), 128 + (cp % 64))
      return sprintf("%c%c%c%c", 240 + int(cp / 262144), 128 + (int(cp / 4096) % 64), 128 + (int(cp / 64) % 64), 128 + (cp % 64))
    }
    function hexval(h,   v, i, c) { v = 0; for (i = 1; i <= length(h); i++) { c = tolower(substr(h, i, 1)); v = v * 16 + (index("0123456789abcdef", c) - 1) } return v }
    function decode_basic(s,   out, i, c, n, nd, hex) {
      out = ""; i = 1
      while (i <= length(s)) {
        c = substr(s, i, 1)
        if (c == "\\" && i < length(s)) {
          n = substr(s, i + 1, 1)
          if (n == "n") { out = out "\n"; i += 2 }
          else if (n == "t") { out = out "\t"; i += 2 }
          else if (n == "r") { out = out "\r"; i += 2 }
          else if (n == "b") { out = out sprintf("%c", 8); i += 2 }
          else if (n == "f") { out = out sprintf("%c", 12); i += 2 }
          else if (n == "e") { out = out sprintf("%c", 27); i += 2 }
          else if (n == "\n") { i += 2; while (i <= length(s) && substr(s, i, 1) ~ /[ \t\r\n]/) i++ }
          else if (n == "u" || n == "U") {
            nd = (n == "u") ? 4 : 8; hex = substr(s, i + 2, nd)
            if (length(hex) == nd && hex !~ /[^0-9A-Fa-f]/) { out = out utf8(hexval(hex)); i += 2 + nd }
            else { out = out n; i += 2 }
          } else { out = out n; i += 2 }
        } else { out = out c; i++ }
      }
      return out
    }
    # audit31 M31-C2: one consumption scanner. _skel is the code
    # skeleton (string/ml contents and comments removed, escape
    # parity by consuming the escaped char); _db/_dc are the
    # bracket/brace depth deltas on the skeleton, so a comment
    # bracket (`[ # ]`) or a string bracket never moves depth.
    # Returns 1 when the line started inside a multiline string.
    function scan(line,   i, c, q, bs, j, extra) {
      _ml_started = (ml_type != ""); _skel = ""; i = 1
      while (i <= length(line)) {
        if (ml_type != "") {
          if (substr(line, i, 3) == ml_type) {
            if (ml_type == "\"\"\"") {
              bs = 0; j = i - 1
              while (j >= 1 && substr(line, j, 1) == "\\") { bs++; j-- }
              if (bs % 2 == 1) { i += 3; continue }
            }
            q = substr(ml_type, 1, 1); ml_type = ""; i += 3
            extra = 0
            while (extra < 2 && substr(line, i, 1) == q) { i++; extra++ }
            continue
          }
          i++; continue
        }
        c = substr(line, i, 1)
        if (c == "#") break
        if (c == "\"" || c == "\047") {
          if (substr(line, i, 3) == c c c) { ml_type = c c c; _skel = _skel "\"\""; i += 3; continue }
          q = c; i++
          while (i <= length(line)) {
            if (q == "\"" && substr(line, i, 1) == "\\") { i += 2; continue }
            if (substr(line, i, 1) == q) { i++; break }
            i++
          }
          _skel = _skel "\"\""; continue
        }
        _skel = _skel c; i++
      }
      _db = 0; _dc = 0
      for (i = 1; i <= length(_skel); i++) {
        c = substr(_skel, i, 1)
        if (c == "[") _db++; else if (c == "]") _db--
        else if (c == "{") _dc++; else if (c == "}") _dc--
      }
      return _ml_started
    }
    # audit32 M1: a UTF-8 BOM at file start (binary strips
    # it) must not hide the first section/key. Byte locales
    # see 3 bytes, UTF-8 locales one char; accept both.
    function strip_bom(s) {
      if (substr(s, 1, 3) == "\357\273\277") return substr(s, 4)
      if (substr(s, 1, 1) == sprintf("%c", 65279)) return substr(s, 2)
      return s
    }
    # audit32 M3: ml-aware comment blanking. A # inside a
    # multiline string (panel={api="""a " # b""",...}) is
    # data; the old single-quote toggle truncated the line
    # there and dropped every following inline field.
    # _bc_ml persists across calls so collecting_inline
    # continuation lines stay ml-aware.
    function blank_comment(line,   out, i, c, q, bs, j) {
      out = ""; q = ""
      for (i = 1; i <= length(line); i++) {
        c = substr(line, i, 1)
        if (_bc_ml != "") {
          out = out c
          if (substr(line, i, 3) == _bc_ml) {
            bs = 0; j = i - 1
            while (j >= 1 && substr(line, j, 1) == "\\") { bs++; j-- }
            if (!(_bc_ml == "\"\"\"" && bs % 2 == 1)) {
              out = out substr(line, i + 1, 2); i += 2
              while (substr(line, i + 1, 1) == substr(_bc_ml, 1, 1) && substr(line, i + 1, 3) != _bc_ml) {
                out = out substr(line, i + 1, 1); i++
              }
              _bc_ml = ""
            }
          }
          continue
        }
        if (q == "\"") {
          out = out c
          if (c == "\\") { out = out substr(line, i + 1, 1); i++ }
          else if (c == "\"") q = ""
          continue
        }
        if (q == "\047") { out = out c; if (c == "\047") q = ""; continue }
        if ((c == "\"" || c == "\047") && substr(line, i, 3) == c c c) {
          _bc_ml = c c c; out = out c c c; i += 2; continue
        }
        if (c == "\"" || c == "\047") { q = c; out = out c; continue }
        if (c == "#") { out = out sprintf("%*s", length(line) - i + 1, ""); break }
        out = out c
      }
      return out
    }
    # audit32 M2 + audit33 M2: a header-shaped line whose
    # path does not parse still ends the previous section;
    # following keys are not panel/routing keys just
    # because the header was unrecognised. Callers only
    # reach here at depth 0 outside ml strings after
    # parse_section failed, so any line whose first
    # non-space char is [ is a header attempt -- quoted
    # ] inside the name (["a]b..."]) and trailing junk
    # ([x]junk) end the section too. Array continuations
    # start at depth > 0 and never reach here.
    function header_like(line,   t) {
      t = strip_bom(line)
      sub(/^[ \t]+/, "", t)
      return (substr(t, 1, 1) == "[")
    }
    # Parse a dotted key path starting at pos: bare or quoted
    # segments (`"panel"."api"`, panel.\047machine_id\047). Sets
    # _path (SEP-joined, quotes decoded) and _path_end.
    function parse_path_from(s, pos,   i, c, seg, q, start, nseg) {
      _path = ""; _path_nseg = 0; nseg = 0; i = pos
      if (pos == 1) i = length(s) - length(strip_bom(s)) + 1
      while (i <= length(s) && substr(s, i, 1) ~ /[ \t]/) i++
      while (i <= length(s)) {
        c = substr(s, i, 1); seg = ""
        if (c == "\"" || c == "\047") {
          q = c; i++; start = i
          while (i <= length(s)) {
            if (q == "\"" && substr(s, i, 1) == "\\") { i += 2; continue }
            if (substr(s, i, 1) == q) break
            i++
          }
          if (i > length(s)) return 0
          seg = substr(s, start, i - start)
          if (q == "\"") seg = decode_basic(seg)
          # audit32 M2: a decoded SEP inside one segment
          # ("panel\u001fapi") must not forge a section
          # boundary in the SEP-joined path.
          if (index(seg, SEP)) return 0
          i++
        } else {
          start = i
          while (i <= length(s) && substr(s, i, 1) ~ /[A-Za-z0-9_-]/) i++
          if (i == start) return 0
          seg = substr(s, start, i - start)
        }
        # audit33 M1: join by segment count, not by
        # _path emptiness -- an empty first segment
        # ("".panel.api) used to vanish and forge the
        # panel table the binary does not see.
        _path = (nseg == 0 ? seg : _path SEP seg); nseg++
        while (i <= length(s) && substr(s, i, 1) ~ /[ \t]/) i++
        if (substr(s, i, 1) == ".") {
          i++
          while (i <= length(s) && substr(s, i, 1) ~ /[ \t]/) i++
          continue
        }
        break
      }
      _path_end = i; _path_nseg = nseg
      return (nseg > 0)
    }
    # Section header at depth 0: [panel] # comment, ["panel"],
    # [ panel ], [[routing.x]] all parse; an array element line
    # ([1],) does not (trailing comma is not a comment).
    function parse_section(line,   i) {
      _sec_ok = 0; _sec_aot = 0; _sec_path = ""
      i = length(line) - length(strip_bom(line)) + 1
      while (i <= length(line) && substr(line, i, 1) ~ /[ \t]/) i++
      if (substr(line, i, 1) != "[") return 0
      if (substr(line, i, 2) == "[[") { _sec_aot = 1; i += 2 } else i++
      if (!parse_path_from(line, i)) return 0
      _sec_path = _path; i = _path_end
      # audit33 M1: [""] is its own table, not top level.
      if (_path_nseg == 1 && _sec_path == "") _sec_path = SEP
      while (i <= length(line) && substr(line, i, 1) ~ /[ \t]/) i++
      if (_sec_aot) { if (substr(line, i, 2) != "]]") return 0; i += 2 }
      else { if (substr(line, i, 1) != "]") return 0; i++ }
      while (i <= length(line) && substr(line, i, 1) ~ /[ \t\r]/) i++
      if (i <= length(line) && substr(line, i, 1) != "#") return 0
      _sec_ok = 1; return 1
    }
    function extract_ml(s,   delim, i, run, inner) {
      delim = substr(s, 1, 3); i = 4
      while (i <= length(s)) {
        if (delim == "\"\"\"" && substr(s, i, 1) == "\\") { i += 2; continue }
        if (substr(s, i, 3) == delim) {
          run = 3
          while (run < 5 && substr(s, i + run, 1) == substr(delim, 1, 1)) run++
          inner = substr(s, 4, i - 4)
          if (run > 3) inner = inner substr(delim, 1, run - 3)
          sub(/^\r\n/, "", inner); sub(/^\n/, "", inner)
          gsub(/\r\n/, "\n", inner)
          if (delim == "\"\"\"") return decode_basic(inner)
          return inner
        }
        i++
      }
      return ""
    }
    function normalize_bare(t,   sign, body, v, i, c, base) {
      if (t ~ /^[+-]?[0-9][0-9_]*$/) {
        gsub(/_/, "", t)
        sign = ""
        if (substr(t, 1, 1) == "-") { sign = "-"; t = substr(t, 2) }
        else if (substr(t, 1, 1) == "+") t = substr(t, 2)
        while (length(t) > 1 && substr(t, 1, 1) == "0") t = substr(t, 2)
        if (t == "0") sign = ""
        return sign t
      }
      if (t ~ /^0[xX][0-9A-Fa-f_]+$/ || t ~ /^0[oO][0-7_]+$/ || t ~ /^0[bB][01_]+$/) {
        base = (substr(t, 2, 1) ~ /[xX]/) ? 16 : ((substr(t, 2, 1) ~ /[oO]/) ? 8 : 2)
        body = substr(t, 3); gsub(/_/, "", body); v = 0
        for (i = 1; i <= length(body); i++) {
          c = tolower(substr(body, i, 1))
          v = v * base + (index("0123456789abcdef", c) - 1)
        }
        return sprintf("%d", v)
      }
      return t
    }
    # Decoded scalar value of a value rest (string/ml/bare).
    function value_string(rest,   s, q, i) {
      s = ltrim(rest)
      if (substr(s, 1, 3) == "\"\"\"" || substr(s, 1, 3) == "\047\047\047") return extract_ml(s)
      if (substr(s, 1, 1) == "\"" || substr(s, 1, 1) == "\047") {
        q = substr(s, 1, 1); i = 2
        while (i <= length(s)) {
          if (q == "\"" && substr(s, i, 1) == "\\") { i += 2; continue }
          if (substr(s, i, 1) == q) break
          i++
        }
        if (q == "\"") return decode_basic(substr(s, 2, i - 2))
        return substr(s, 2, i - 2)
      }
      sub(/[ \t\r#].*$/, "", s)
      return normalize_bare(s)
    }
    # Raw first token of a value rest (routing bool reading).
    function value_raw(rest,   s, q, i) {
      s = ltrim(rest)
      if (substr(s, 1, 3) == "\"\"\"" || substr(s, 1, 3) == "\047\047\047") return substr(s, 1, 3)
      if (substr(s, 1, 1) == "\"" || substr(s, 1, 1) == "\047") {
        q = substr(s, 1, 1); i = 2
        while (i <= length(s)) {
          if (q == "\"" && substr(s, i, 1) == "\\") { i += 2; continue }
          if (substr(s, i, 1) == q) { i++; break }
          i++
        }
        return substr(s, 1, i - 1)
      }
      sub(/[ \t\r#].*$/, "", s)
      return s
    }

    BEGIN { SEP = sprintf("%c", 31); section = ""; depth_b = 0; depth_c = 0; done = 0 }
    {
      # audit32 M1: inserting health_port before a BOM
      # first section header would strand the BOM mid-file.
      if (NR == 1) $0 = strip_bom($0)
      dstart_b = depth_b; dstart_c = depth_c
      started = scan($0); depth_b += _db; depth_c += _dc
      if (depth_b < 0 || depth_c < 0) bad = "unbalanced brackets in config"
      if (started || dstart_b > 0 || dstart_c > 0) { print; next }
      if (parse_section($0)) {
        # audit33 M3: [health_port] / [[health_port]] /
        # [health_port.x] beside an inserted scalar is
        # invalid TOML without python3 validation.
        if (_sec_path == "health_port" || substr(_sec_path, 1, length("health_port" SEP)) == "health_port" SEP) {
          bad = "health_port is a table"
        }
        if (!done && section == "") { print "health_port = " port; done = 1 }
        section = _sec_aot ? (SEP "aot" SEP _sec_path) : _sec_path
        print; next
      }
      if (header_like($0)) {
        if (!done && section == "") { print "health_port = " port; done = 1 }
        section = SEP "other"
        print; next
      }
      if (section == "" && parse_path_from($0, 1) && substr(_path, 1, length("health_port" SEP)) == "health_port" SEP) {
        # audit33 M3: health_port.x / health_port."" --
        # inserting a scalar health_port beside it lands
        # invalid TOML without python3 validation.
        i = _path_end
        while (i <= length($0) && substr($0, i, 1) ~ /[ \t]/) i++
        if (substr($0, i, 1) == "=") bad = "health_port is a table"
        print; next
      }
      if (section == "" && parse_path_from($0, 1) && _path == "health_port") {
        i = _path_end
        while (i <= length($0) && substr($0, i, 1) ~ /[ \t]/) i++
        if (substr($0, i, 1) == "=") {
          s = ltrim(substr($0, i + 1))
          # audit31 a4-L1: "" / \047\047 and single-line
          # """1234""" are plain replaceable values, not
          # multiline shapes. Only a value still open at end
          # of line (ml/array/inline) refuses.
          if (ml_type != "" || (s ~ /^[[{]/ && (depth_b > 0 || depth_c > 0))) {
            bad = "health_port value spans multiple lines"
          } else if (s ~ /^[[{]/) {
            bad = "health_port value is an array/table"
          }
          if (!done) { print "health_port = " port; done = 1 }
          next
        }
      }
      print
    }
    END {
      if (bad != "") { print "set_config_health_port: " bad "; refusing" > "/dev/stderr"; exit 1 }
      if (ml_type != "") { print "set_config_health_port: unterminated multiline string in config; refusing" > "/dev/stderr"; exit 1 }
      if (depth_b > 0 || depth_c > 0) { print "set_config_health_port: unterminated array/inline table in config; refusing" > "/dev/stderr"; exit 1 }
      if (!done) print "health_port = " port
    }
  ' "$config_path" > "$tmp"; then
    rm -f "$tmp"
    echo "Refusing to edit config (health_port edit aborted, file unchanged): $config_path" >&2
    return 1
  fi
  chmod 600 "$tmp"
  if ! toml_validate_file "$tmp"; then
    rm -f "$tmp"
    echo "Refusing to write invalid TOML to $config_path (health_port edit aborted, file unchanged)" >&2
    return 1
  fi
  if [[ -d "$config_path" ]]; then
    rm -f "$tmp"
    echo "Refusing to edit config onto a directory: $config_path" >&2
    return 1
  fi
  mv "$tmp" "$config_path"
  chmod 600 "$config_path"
  # Same root-temp replacement as set_routing_value: restore
  # service ownership (this runs after fix_config_ownership in
  # write_xboard_configs, so it would undo it).
  fix_config_ownership "$config_path"
}

# Installer-side copies (manager heredoc has its own; keep in sync).
# audit28 M09: decode \uXXXX/\UXXXXXXXX inside identifier-like
# quoted TOML keys ("rout\u0069ng" == routing) so readers see
# the same key the binary sees. Path/value strings (containing
# /, ., spaces) are left untouched.
toml_decode_key_escapes() {
  awk '
    function hexval(h,   v,i,c) { v=0; for(i=1;i<=length(h);i++){c=tolower(substr(h,i,1)); v=v*16+(index("0123456789abcdef",c)-1)} return v }
    function decode_id(content,   out,i,e,nd,hex,cp) {
      out=""
      for (i=1;i<=length(content);i++) {
        if (substr(content,i,1)=="\\" && (substr(content,i+1,1)=="u" || substr(content,i+1,1)=="U")) {
          nd=(substr(content,i+1,1)=="u")?4:8; hex=substr(content,i+2,nd)
          if (length(hex)!=nd || hex ~ /[^0-9A-Fa-f]/) return content
          cp=hexval(hex)
          # audit30 M30-4-4: a decoded "." (or any non-
          # identifier char) must not turn one quoted key
          # into a dotted path the readers then misread.
          if (!((cp>=48 && cp<=57) || (cp>=65 && cp<=90) || (cp>=97 && cp<=122) || cp==95 || cp==45)) return content
          out=out sprintf("%c",cp); i+=1+nd
        } else out=out substr(content,i,1)
      }
      return out
    }
    {
      line=$0; out=""; i=1
      while (i<=length(line)) {
        c=substr(line,i,1)
        if (c=="\"") {
          j=i+1; content=""
          while (j<=length(line)) {
            d=substr(line,j,1)
            if (d=="\\" && j<length(line)) { content=content d substr(line,j+1,1); j+=2; continue }
            if (d=="\"") break
            content=content d; j++
          }
          if (j<=length(line) && content ~ /^([A-Za-z0-9_-]|\\u[0-9A-Fa-f]{4}|\\U[0-9A-Fa-f]{8})+$/ && content ~ /\\[uU]/) {
            out=out "\"" decode_id(content) "\""
          } else {
            out=out substr(line,i,j-i+1)
          }
          i=j+1; continue
        }
        out=out c; i++
      }
      print out
    }'
}

# audit28: write-then-validate兜底. When python3+tomllib is
# available the edited config must parse as TOML before it
# replaces the original; failure is loud and nothing lands.
toml_validate_file() {
  command -v python3 >/dev/null 2>&1 || return 0
  python3 - "$1" <<'PYEOF' 2>/dev/null
import sys
try:
    import tomllib
except ModuleNotFoundError:
    sys.exit(0)
try:
    with open(sys.argv[1], "rb") as f:
        tomllib.load(f)
except Exception:
    sys.exit(1)
PYEOF
}

# Copy the operator-owned [routing] section from a previous config
# onto a freshly rendered one (key rotation must not silently reset
# block-rule toggles).
preserve_routing_section() {
  local old_config new_config section top_section
  old_config="$1"
  new_config="$2"
  [[ -f "$old_config" && ! -L "$old_config" && ! -L "$new_config" ]] || return 0
  ancestor_symlink_free "$old_config" && ancestor_symlink_free "$new_config" || return 0
  # audit28 M10 + audit31 M31-C3: single-quoted/escaped routing
  # forms match on key-decoded text (raw lines collected);
  # routing tables/subtables/AoT anywhere and complete
  # dotted/inline logical values are preserved in order.
  section="$(awk -v part=sections '
    function trim(s) { sub(/^[[:space:]]+/, "", s); sub(/[[:space:]]+$/, "", s); return s }
    function ltrim(s) { sub(/^[[:space:]]+/, "", s); return s }
    function utf8(cp) {
      if (cp < 128) return sprintf("%c", cp)
      if (cp < 2048) return sprintf("%c%c", 192 + int(cp / 64), 128 + (cp % 64))
      if (cp < 65536) return sprintf("%c%c%c", 224 + int(cp / 4096), 128 + (int(cp / 64) % 64), 128 + (cp % 64))
      return sprintf("%c%c%c%c", 240 + int(cp / 262144), 128 + (int(cp / 4096) % 64), 128 + (int(cp / 64) % 64), 128 + (cp % 64))
    }
    function hexval(h,   v, i, c) { v = 0; for (i = 1; i <= length(h); i++) { c = tolower(substr(h, i, 1)); v = v * 16 + (index("0123456789abcdef", c) - 1) } return v }
    function decode_basic(s,   out, i, c, n, nd, hex) {
      out = ""; i = 1
      while (i <= length(s)) {
        c = substr(s, i, 1)
        if (c == "\\" && i < length(s)) {
          n = substr(s, i + 1, 1)
          if (n == "n") { out = out "\n"; i += 2 }
          else if (n == "t") { out = out "\t"; i += 2 }
          else if (n == "r") { out = out "\r"; i += 2 }
          else if (n == "b") { out = out sprintf("%c", 8); i += 2 }
          else if (n == "f") { out = out sprintf("%c", 12); i += 2 }
          else if (n == "e") { out = out sprintf("%c", 27); i += 2 }
          else if (n == "\n") { i += 2; while (i <= length(s) && substr(s, i, 1) ~ /[ \t\r\n]/) i++ }
          else if (n == "u" || n == "U") {
            nd = (n == "u") ? 4 : 8; hex = substr(s, i + 2, nd)
            if (length(hex) == nd && hex !~ /[^0-9A-Fa-f]/) { out = out utf8(hexval(hex)); i += 2 + nd }
            else { out = out n; i += 2 }
          } else { out = out n; i += 2 }
        } else { out = out c; i++ }
      }
      return out
    }
    # audit31 M31-C2: one consumption scanner. _skel is the code
    # skeleton (string/ml contents and comments removed, escape
    # parity by consuming the escaped char); _db/_dc are the
    # bracket/brace depth deltas on the skeleton, so a comment
    # bracket (`[ # ]`) or a string bracket never moves depth.
    # Returns 1 when the line started inside a multiline string.
    function scan(line,   i, c, q, bs, j, extra) {
      _ml_started = (ml_type != ""); _skel = ""; i = 1
      while (i <= length(line)) {
        if (ml_type != "") {
          if (substr(line, i, 3) == ml_type) {
            if (ml_type == "\"\"\"") {
              bs = 0; j = i - 1
              while (j >= 1 && substr(line, j, 1) == "\\") { bs++; j-- }
              if (bs % 2 == 1) { i += 3; continue }
            }
            q = substr(ml_type, 1, 1); ml_type = ""; i += 3
            extra = 0
            while (extra < 2 && substr(line, i, 1) == q) { i++; extra++ }
            continue
          }
          i++; continue
        }
        c = substr(line, i, 1)
        if (c == "#") break
        if (c == "\"" || c == "\047") {
          if (substr(line, i, 3) == c c c) { ml_type = c c c; _skel = _skel "\"\""; i += 3; continue }
          q = c; i++
          while (i <= length(line)) {
            if (q == "\"" && substr(line, i, 1) == "\\") { i += 2; continue }
            if (substr(line, i, 1) == q) { i++; break }
            i++
          }
          _skel = _skel "\"\""; continue
        }
        _skel = _skel c; i++
      }
      _db = 0; _dc = 0
      for (i = 1; i <= length(_skel); i++) {
        c = substr(_skel, i, 1)
        if (c == "[") _db++; else if (c == "]") _db--
        else if (c == "{") _dc++; else if (c == "}") _dc--
      }
      return _ml_started
    }
    # audit32 M1: a UTF-8 BOM at file start (binary strips
    # it) must not hide the first section/key. Byte locales
    # see 3 bytes, UTF-8 locales one char; accept both.
    function strip_bom(s) {
      if (substr(s, 1, 3) == "\357\273\277") return substr(s, 4)
      if (substr(s, 1, 1) == sprintf("%c", 65279)) return substr(s, 2)
      return s
    }
    # audit32 M3: ml-aware comment blanking. A # inside a
    # multiline string (panel={api="""a " # b""",...}) is
    # data; the old single-quote toggle truncated the line
    # there and dropped every following inline field.
    # _bc_ml persists across calls so collecting_inline
    # continuation lines stay ml-aware.
    function blank_comment(line,   out, i, c, q, bs, j) {
      out = ""; q = ""
      for (i = 1; i <= length(line); i++) {
        c = substr(line, i, 1)
        if (_bc_ml != "") {
          out = out c
          if (substr(line, i, 3) == _bc_ml) {
            bs = 0; j = i - 1
            while (j >= 1 && substr(line, j, 1) == "\\") { bs++; j-- }
            if (!(_bc_ml == "\"\"\"" && bs % 2 == 1)) {
              out = out substr(line, i + 1, 2); i += 2
              while (substr(line, i + 1, 1) == substr(_bc_ml, 1, 1) && substr(line, i + 1, 3) != _bc_ml) {
                out = out substr(line, i + 1, 1); i++
              }
              _bc_ml = ""
            }
          }
          continue
        }
        if (q == "\"") {
          out = out c
          if (c == "\\") { out = out substr(line, i + 1, 1); i++ }
          else if (c == "\"") q = ""
          continue
        }
        if (q == "\047") { out = out c; if (c == "\047") q = ""; continue }
        if ((c == "\"" || c == "\047") && substr(line, i, 3) == c c c) {
          _bc_ml = c c c; out = out c c c; i += 2; continue
        }
        if (c == "\"" || c == "\047") { q = c; out = out c; continue }
        if (c == "#") { out = out sprintf("%*s", length(line) - i + 1, ""); break }
        out = out c
      }
      return out
    }
    # audit32 M2 + audit33 M2: a header-shaped line whose
    # path does not parse still ends the previous section;
    # following keys are not panel/routing keys just
    # because the header was unrecognised. Callers only
    # reach here at depth 0 outside ml strings after
    # parse_section failed, so any line whose first
    # non-space char is [ is a header attempt -- quoted
    # ] inside the name (["a]b..."]) and trailing junk
    # ([x]junk) end the section too. Array continuations
    # start at depth > 0 and never reach here.
    function header_like(line,   t) {
      t = strip_bom(line)
      sub(/^[ \t]+/, "", t)
      return (substr(t, 1, 1) == "[")
    }
    # Parse a dotted key path starting at pos: bare or quoted
    # segments (`"panel"."api"`, panel.\047machine_id\047). Sets
    # _path (SEP-joined, quotes decoded) and _path_end.
    function parse_path_from(s, pos,   i, c, seg, q, start, nseg) {
      _path = ""; _path_nseg = 0; nseg = 0; i = pos
      if (pos == 1) i = length(s) - length(strip_bom(s)) + 1
      while (i <= length(s) && substr(s, i, 1) ~ /[ \t]/) i++
      while (i <= length(s)) {
        c = substr(s, i, 1); seg = ""
        if (c == "\"" || c == "\047") {
          q = c; i++; start = i
          while (i <= length(s)) {
            if (q == "\"" && substr(s, i, 1) == "\\") { i += 2; continue }
            if (substr(s, i, 1) == q) break
            i++
          }
          if (i > length(s)) return 0
          seg = substr(s, start, i - start)
          if (q == "\"") seg = decode_basic(seg)
          # audit32 M2: a decoded SEP inside one segment
          # ("panel\u001fapi") must not forge a section
          # boundary in the SEP-joined path.
          if (index(seg, SEP)) return 0
          i++
        } else {
          start = i
          while (i <= length(s) && substr(s, i, 1) ~ /[A-Za-z0-9_-]/) i++
          if (i == start) return 0
          seg = substr(s, start, i - start)
        }
        # audit33 M1: join by segment count, not by
        # _path emptiness -- an empty first segment
        # ("".panel.api) used to vanish and forge the
        # panel table the binary does not see.
        _path = (nseg == 0 ? seg : _path SEP seg); nseg++
        while (i <= length(s) && substr(s, i, 1) ~ /[ \t]/) i++
        if (substr(s, i, 1) == ".") {
          i++
          while (i <= length(s) && substr(s, i, 1) ~ /[ \t]/) i++
          continue
        }
        break
      }
      _path_end = i; _path_nseg = nseg
      return (nseg > 0)
    }
    # Section header at depth 0: [panel] # comment, ["panel"],
    # [ panel ], [[routing.x]] all parse; an array element line
    # ([1],) does not (trailing comma is not a comment).
    function parse_section(line,   i) {
      _sec_ok = 0; _sec_aot = 0; _sec_path = ""
      i = length(line) - length(strip_bom(line)) + 1
      while (i <= length(line) && substr(line, i, 1) ~ /[ \t]/) i++
      if (substr(line, i, 1) != "[") return 0
      if (substr(line, i, 2) == "[[") { _sec_aot = 1; i += 2 } else i++
      if (!parse_path_from(line, i)) return 0
      _sec_path = _path; i = _path_end
      # audit33 M1: [""] is its own table, not top level.
      if (_path_nseg == 1 && _sec_path == "") _sec_path = SEP
      while (i <= length(line) && substr(line, i, 1) ~ /[ \t]/) i++
      if (_sec_aot) { if (substr(line, i, 2) != "]]") return 0; i += 2 }
      else { if (substr(line, i, 1) != "]") return 0; i++ }
      while (i <= length(line) && substr(line, i, 1) ~ /[ \t\r]/) i++
      if (i <= length(line) && substr(line, i, 1) != "#") return 0
      _sec_ok = 1; return 1
    }
    function extract_ml(s,   delim, i, run, inner) {
      delim = substr(s, 1, 3); i = 4
      while (i <= length(s)) {
        if (delim == "\"\"\"" && substr(s, i, 1) == "\\") { i += 2; continue }
        if (substr(s, i, 3) == delim) {
          run = 3
          while (run < 5 && substr(s, i + run, 1) == substr(delim, 1, 1)) run++
          inner = substr(s, 4, i - 4)
          if (run > 3) inner = inner substr(delim, 1, run - 3)
          sub(/^\r\n/, "", inner); sub(/^\n/, "", inner)
          gsub(/\r\n/, "\n", inner)
          if (delim == "\"\"\"") return decode_basic(inner)
          return inner
        }
        i++
      }
      return ""
    }
    function normalize_bare(t,   sign, body, v, i, c, base) {
      if (t ~ /^[+-]?[0-9][0-9_]*$/) {
        gsub(/_/, "", t)
        sign = ""
        if (substr(t, 1, 1) == "-") { sign = "-"; t = substr(t, 2) }
        else if (substr(t, 1, 1) == "+") t = substr(t, 2)
        while (length(t) > 1 && substr(t, 1, 1) == "0") t = substr(t, 2)
        if (t == "0") sign = ""
        return sign t
      }
      if (t ~ /^0[xX][0-9A-Fa-f_]+$/ || t ~ /^0[oO][0-7_]+$/ || t ~ /^0[bB][01_]+$/) {
        base = (substr(t, 2, 1) ~ /[xX]/) ? 16 : ((substr(t, 2, 1) ~ /[oO]/) ? 8 : 2)
        body = substr(t, 3); gsub(/_/, "", body); v = 0
        for (i = 1; i <= length(body); i++) {
          c = tolower(substr(body, i, 1))
          v = v * base + (index("0123456789abcdef", c) - 1)
        }
        return sprintf("%d", v)
      }
      return t
    }
    # Decoded scalar value of a value rest (string/ml/bare).
    function value_string(rest,   s, q, i) {
      s = ltrim(rest)
      if (substr(s, 1, 3) == "\"\"\"" || substr(s, 1, 3) == "\047\047\047") return extract_ml(s)
      if (substr(s, 1, 1) == "\"" || substr(s, 1, 1) == "\047") {
        q = substr(s, 1, 1); i = 2
        while (i <= length(s)) {
          if (q == "\"" && substr(s, i, 1) == "\\") { i += 2; continue }
          if (substr(s, i, 1) == q) break
          i++
        }
        if (q == "\"") return decode_basic(substr(s, 2, i - 2))
        return substr(s, 2, i - 2)
      }
      sub(/[ \t\r#].*$/, "", s)
      return normalize_bare(s)
    }
    # Raw first token of a value rest (routing bool reading).
    function value_raw(rest,   s, q, i) {
      s = ltrim(rest)
      if (substr(s, 1, 3) == "\"\"\"" || substr(s, 1, 3) == "\047\047\047") return substr(s, 1, 3)
      if (substr(s, 1, 1) == "\"" || substr(s, 1, 1) == "\047") {
        q = substr(s, 1, 1); i = 2
        while (i <= length(s)) {
          if (q == "\"" && substr(s, i, 1) == "\\") { i += 2; continue }
          if (substr(s, i, 1) == q) { i++; break }
          i++
        }
        return substr(s, 1, i - 1)
      }
      sub(/[ \t\r#].*$/, "", s)
      return s
    }

    BEGIN { SEP = sprintf("%c", 31); section = ""; depth_b = 0; depth_c = 0; collecting = 0; logical = 0; routing_def = 0; preserve_bad = 0 }
    NR == FNR { decoded[FNR] = $0; next }
    {
      raw = (FNR == 1 ? strip_bom($0) : $0); norm = decoded[FNR]
      dstart_b = depth_b; dstart_c = depth_c
      started = scan(raw); depth_b += _db; depth_c += _dc
      if (logical) {
        # Continuation of a dotted/inline routing value: keep
        # whole logical value (array/inline/ml) or nothing.
        top_out = top_out (top_out == "" ? "" : "\n") raw
        if (ml_type == "" && depth_b <= 0 && depth_c <= 0) logical = 0
        next
      }
      if (!started && dstart_b <= 0 && dstart_c <= 0 && parse_section(norm)) {
        # audit33 M3: duplicate routing definition shapes
        # preserved verbatim would make the new config
        # invalid TOML (validate only catches it with
        # python3); refuse the preserve instead.
        if (routing_def == 2 && (_sec_path == "routing" || substr(_sec_path, 1, length("routing" SEP)) == "routing" SEP)) preserve_bad = 1
        if (!_sec_aot && _sec_path == "routing") {
          if (routing_def != 0) preserve_bad = 1; else routing_def = 1
        }
        section = _sec_aot ? (SEP "aot" SEP _sec_path) : _sec_path
        # audit31 M31-C3: every routing table anywhere in the
        # file is preserved -- [routing], subtable-only,
        # non-continuous and AoT forms, in original order.
        collecting = (_sec_path == "routing" || substr(_sec_path, 1, length("routing" SEP)) == "routing" SEP)
        if (collecting) sec_out = sec_out (sec_out == "" ? "" : "\n") raw
        next
      }
      if (!started && dstart_b <= 0 && dstart_c <= 0 && header_like(norm)) {
        section = SEP "other"; collecting = 0; next
      }
      if (collecting) { sec_out = sec_out (sec_out == "" ? "" : "\n") raw; next }
      if (section == "" && !started && dstart_b <= 0 && dstart_c <= 0 && parse_path_from(norm, 1)) {
        i = _path_end
        while (i <= length(norm) && substr(norm, i, 1) ~ /[ \t]/) i++
        if (substr(norm, i, 1) == "=" && (_path == "routing" || substr(_path, 1, length("routing" SEP)) == "routing" SEP)) {
          if (_path == "routing") {
            if (routing_def != 0) preserve_bad = 1; else routing_def = 2
          } else if (routing_def == 2) preserve_bad = 1
          else if (routing_def == 0) routing_def = 3
          top_out = top_out (top_out == "" ? "" : "\n") raw
          if (ml_type != "" || depth_b > 0 || depth_c > 0) logical = 1
          next
        }
      }
    }
    END {
      if (ml_type != "" || depth_b > 0 || depth_c > 0 || logical || preserve_bad) exit 3
      if (part == "top") { if (top_out != "") print top_out }
      else if (sec_out != "") print sec_out
    }
  ' <(toml_decode_key_escapes < "$old_config") "$old_config")" || {
    echo "Warning: old config [routing] is not preservable (unterminated value or duplicate definition); not preserving it" >&2
    return 1
  }
  # audit31 M31-C3: dotted/inline routing forms are top-level
  # keys -- appending them after the new config's [panel]
  # would silently move them into panel.routing. They go at
  # the head; table/subtable chunks append at the tail.
  top_section="$(awk -v part=top '

    function trim(s) { sub(/^[[:space:]]+/, "", s); sub(/[[:space:]]+$/, "", s); return s }
    function ltrim(s) { sub(/^[[:space:]]+/, "", s); return s }
    function utf8(cp) {
      if (cp < 128) return sprintf("%c", cp)
      if (cp < 2048) return sprintf("%c%c", 192 + int(cp / 64), 128 + (cp % 64))
      if (cp < 65536) return sprintf("%c%c%c", 224 + int(cp / 4096), 128 + (int(cp / 64) % 64), 128 + (cp % 64))
      return sprintf("%c%c%c%c", 240 + int(cp / 262144), 128 + (int(cp / 4096) % 64), 128 + (int(cp / 64) % 64), 128 + (cp % 64))
    }
    function hexval(h,   v, i, c) { v = 0; for (i = 1; i <= length(h); i++) { c = tolower(substr(h, i, 1)); v = v * 16 + (index("0123456789abcdef", c) - 1) } return v }
    function decode_basic(s,   out, i, c, n, nd, hex) {
      out = ""; i = 1
      while (i <= length(s)) {
        c = substr(s, i, 1)
        if (c == "\\" && i < length(s)) {
          n = substr(s, i + 1, 1)
          if (n == "n") { out = out "\n"; i += 2 }
          else if (n == "t") { out = out "\t"; i += 2 }
          else if (n == "r") { out = out "\r"; i += 2 }
          else if (n == "b") { out = out sprintf("%c", 8); i += 2 }
          else if (n == "f") { out = out sprintf("%c", 12); i += 2 }
          else if (n == "e") { out = out sprintf("%c", 27); i += 2 }
          else if (n == "\n") { i += 2; while (i <= length(s) && substr(s, i, 1) ~ /[ \t\r\n]/) i++ }
          else if (n == "u" || n == "U") {
            nd = (n == "u") ? 4 : 8; hex = substr(s, i + 2, nd)
            if (length(hex) == nd && hex !~ /[^0-9A-Fa-f]/) { out = out utf8(hexval(hex)); i += 2 + nd }
            else { out = out n; i += 2 }
          } else { out = out n; i += 2 }
        } else { out = out c; i++ }
      }
      return out
    }
    # audit31 M31-C2: one consumption scanner. _skel is the code
    # skeleton (string/ml contents and comments removed, escape
    # parity by consuming the escaped char); _db/_dc are the
    # bracket/brace depth deltas on the skeleton, so a comment
    # bracket (`[ # ]`) or a string bracket never moves depth.
    # Returns 1 when the line started inside a multiline string.
    function scan(line,   i, c, q, bs, j, extra) {
      _ml_started = (ml_type != ""); _skel = ""; i = 1
      while (i <= length(line)) {
        if (ml_type != "") {
          if (substr(line, i, 3) == ml_type) {
            if (ml_type == "\"\"\"") {
              bs = 0; j = i - 1
              while (j >= 1 && substr(line, j, 1) == "\\") { bs++; j-- }
              if (bs % 2 == 1) { i += 3; continue }
            }
            q = substr(ml_type, 1, 1); ml_type = ""; i += 3
            extra = 0
            while (extra < 2 && substr(line, i, 1) == q) { i++; extra++ }
            continue
          }
          i++; continue
        }
        c = substr(line, i, 1)
        if (c == "#") break
        if (c == "\"" || c == "\047") {
          if (substr(line, i, 3) == c c c) { ml_type = c c c; _skel = _skel "\"\""; i += 3; continue }
          q = c; i++
          while (i <= length(line)) {
            if (q == "\"" && substr(line, i, 1) == "\\") { i += 2; continue }
            if (substr(line, i, 1) == q) { i++; break }
            i++
          }
          _skel = _skel "\"\""; continue
        }
        _skel = _skel c; i++
      }
      _db = 0; _dc = 0
      for (i = 1; i <= length(_skel); i++) {
        c = substr(_skel, i, 1)
        if (c == "[") _db++; else if (c == "]") _db--
        else if (c == "{") _dc++; else if (c == "}") _dc--
      }
      return _ml_started
    }
    # audit32 M1: a UTF-8 BOM at file start (binary strips
    # it) must not hide the first section/key. Byte locales
    # see 3 bytes, UTF-8 locales one char; accept both.
    function strip_bom(s) {
      if (substr(s, 1, 3) == "\357\273\277") return substr(s, 4)
      if (substr(s, 1, 1) == sprintf("%c", 65279)) return substr(s, 2)
      return s
    }
    # audit32 M3: ml-aware comment blanking. A # inside a
    # multiline string (panel={api="""a " # b""",...}) is
    # data; the old single-quote toggle truncated the line
    # there and dropped every following inline field.
    # _bc_ml persists across calls so collecting_inline
    # continuation lines stay ml-aware.
    function blank_comment(line,   out, i, c, q, bs, j) {
      out = ""; q = ""
      for (i = 1; i <= length(line); i++) {
        c = substr(line, i, 1)
        if (_bc_ml != "") {
          out = out c
          if (substr(line, i, 3) == _bc_ml) {
            bs = 0; j = i - 1
            while (j >= 1 && substr(line, j, 1) == "\\") { bs++; j-- }
            if (!(_bc_ml == "\"\"\"" && bs % 2 == 1)) {
              out = out substr(line, i + 1, 2); i += 2
              while (substr(line, i + 1, 1) == substr(_bc_ml, 1, 1) && substr(line, i + 1, 3) != _bc_ml) {
                out = out substr(line, i + 1, 1); i++
              }
              _bc_ml = ""
            }
          }
          continue
        }
        if (q == "\"") {
          out = out c
          if (c == "\\") { out = out substr(line, i + 1, 1); i++ }
          else if (c == "\"") q = ""
          continue
        }
        if (q == "\047") { out = out c; if (c == "\047") q = ""; continue }
        if ((c == "\"" || c == "\047") && substr(line, i, 3) == c c c) {
          _bc_ml = c c c; out = out c c c; i += 2; continue
        }
        if (c == "\"" || c == "\047") { q = c; out = out c; continue }
        if (c == "#") { out = out sprintf("%*s", length(line) - i + 1, ""); break }
        out = out c
      }
      return out
    }
    # audit32 M2 + audit33 M2: a header-shaped line whose
    # path does not parse still ends the previous section;
    # following keys are not panel/routing keys just
    # because the header was unrecognised. Callers only
    # reach here at depth 0 outside ml strings after
    # parse_section failed, so any line whose first
    # non-space char is [ is a header attempt -- quoted
    # ] inside the name (["a]b..."]) and trailing junk
    # ([x]junk) end the section too. Array continuations
    # start at depth > 0 and never reach here.
    function header_like(line,   t) {
      t = strip_bom(line)
      sub(/^[ \t]+/, "", t)
      return (substr(t, 1, 1) == "[")
    }
    # Parse a dotted key path starting at pos: bare or quoted
    # segments (`"panel"."api"`, panel.\047machine_id\047). Sets
    # _path (SEP-joined, quotes decoded) and _path_end.
    function parse_path_from(s, pos,   i, c, seg, q, start, nseg) {
      _path = ""; _path_nseg = 0; nseg = 0; i = pos
      if (pos == 1) i = length(s) - length(strip_bom(s)) + 1
      while (i <= length(s) && substr(s, i, 1) ~ /[ \t]/) i++
      while (i <= length(s)) {
        c = substr(s, i, 1); seg = ""
        if (c == "\"" || c == "\047") {
          q = c; i++; start = i
          while (i <= length(s)) {
            if (q == "\"" && substr(s, i, 1) == "\\") { i += 2; continue }
            if (substr(s, i, 1) == q) break
            i++
          }
          if (i > length(s)) return 0
          seg = substr(s, start, i - start)
          if (q == "\"") seg = decode_basic(seg)
          # audit32 M2: a decoded SEP inside one segment
          # ("panel\u001fapi") must not forge a section
          # boundary in the SEP-joined path.
          if (index(seg, SEP)) return 0
          i++
        } else {
          start = i
          while (i <= length(s) && substr(s, i, 1) ~ /[A-Za-z0-9_-]/) i++
          if (i == start) return 0
          seg = substr(s, start, i - start)
        }
        # audit33 M1: join by segment count, not by
        # _path emptiness -- an empty first segment
        # ("".panel.api) used to vanish and forge the
        # panel table the binary does not see.
        _path = (nseg == 0 ? seg : _path SEP seg); nseg++
        while (i <= length(s) && substr(s, i, 1) ~ /[ \t]/) i++
        if (substr(s, i, 1) == ".") {
          i++
          while (i <= length(s) && substr(s, i, 1) ~ /[ \t]/) i++
          continue
        }
        break
      }
      _path_end = i; _path_nseg = nseg
      return (nseg > 0)
    }
    # Section header at depth 0: [panel] # comment, ["panel"],
    # [ panel ], [[routing.x]] all parse; an array element line
    # ([1],) does not (trailing comma is not a comment).
    function parse_section(line,   i) {
      _sec_ok = 0; _sec_aot = 0; _sec_path = ""
      i = length(line) - length(strip_bom(line)) + 1
      while (i <= length(line) && substr(line, i, 1) ~ /[ \t]/) i++
      if (substr(line, i, 1) != "[") return 0
      if (substr(line, i, 2) == "[[") { _sec_aot = 1; i += 2 } else i++
      if (!parse_path_from(line, i)) return 0
      _sec_path = _path; i = _path_end
      # audit33 M1: [""] is its own table, not top level.
      if (_path_nseg == 1 && _sec_path == "") _sec_path = SEP
      while (i <= length(line) && substr(line, i, 1) ~ /[ \t]/) i++
      if (_sec_aot) { if (substr(line, i, 2) != "]]") return 0; i += 2 }
      else { if (substr(line, i, 1) != "]") return 0; i++ }
      while (i <= length(line) && substr(line, i, 1) ~ /[ \t\r]/) i++
      if (i <= length(line) && substr(line, i, 1) != "#") return 0
      _sec_ok = 1; return 1
    }
    function extract_ml(s,   delim, i, run, inner) {
      delim = substr(s, 1, 3); i = 4
      while (i <= length(s)) {
        if (delim == "\"\"\"" && substr(s, i, 1) == "\\") { i += 2; continue }
        if (substr(s, i, 3) == delim) {
          run = 3
          while (run < 5 && substr(s, i + run, 1) == substr(delim, 1, 1)) run++
          inner = substr(s, 4, i - 4)
          if (run > 3) inner = inner substr(delim, 1, run - 3)
          sub(/^\r\n/, "", inner); sub(/^\n/, "", inner)
          gsub(/\r\n/, "\n", inner)
          if (delim == "\"\"\"") return decode_basic(inner)
          return inner
        }
        i++
      }
      return ""
    }
    function normalize_bare(t,   sign, body, v, i, c, base) {
      if (t ~ /^[+-]?[0-9][0-9_]*$/) {
        gsub(/_/, "", t)
        sign = ""
        if (substr(t, 1, 1) == "-") { sign = "-"; t = substr(t, 2) }
        else if (substr(t, 1, 1) == "+") t = substr(t, 2)
        while (length(t) > 1 && substr(t, 1, 1) == "0") t = substr(t, 2)
        if (t == "0") sign = ""
        return sign t
      }
      if (t ~ /^0[xX][0-9A-Fa-f_]+$/ || t ~ /^0[oO][0-7_]+$/ || t ~ /^0[bB][01_]+$/) {
        base = (substr(t, 2, 1) ~ /[xX]/) ? 16 : ((substr(t, 2, 1) ~ /[oO]/) ? 8 : 2)
        body = substr(t, 3); gsub(/_/, "", body); v = 0
        for (i = 1; i <= length(body); i++) {
          c = tolower(substr(body, i, 1))
          v = v * base + (index("0123456789abcdef", c) - 1)
        }
        return sprintf("%d", v)
      }
      return t
    }
    # Decoded scalar value of a value rest (string/ml/bare).
    function value_string(rest,   s, q, i) {
      s = ltrim(rest)
      if (substr(s, 1, 3) == "\"\"\"" || substr(s, 1, 3) == "\047\047\047") return extract_ml(s)
      if (substr(s, 1, 1) == "\"" || substr(s, 1, 1) == "\047") {
        q = substr(s, 1, 1); i = 2
        while (i <= length(s)) {
          if (q == "\"" && substr(s, i, 1) == "\\") { i += 2; continue }
          if (substr(s, i, 1) == q) break
          i++
        }
        if (q == "\"") return decode_basic(substr(s, 2, i - 2))
        return substr(s, 2, i - 2)
      }
      sub(/[ \t\r#].*$/, "", s)
      return normalize_bare(s)
    }
    # Raw first token of a value rest (routing bool reading).
    function value_raw(rest,   s, q, i) {
      s = ltrim(rest)
      if (substr(s, 1, 3) == "\"\"\"" || substr(s, 1, 3) == "\047\047\047") return substr(s, 1, 3)
      if (substr(s, 1, 1) == "\"" || substr(s, 1, 1) == "\047") {
        q = substr(s, 1, 1); i = 2
        while (i <= length(s)) {
          if (q == "\"" && substr(s, i, 1) == "\\") { i += 2; continue }
          if (substr(s, i, 1) == q) { i++; break }
          i++
        }
        return substr(s, 1, i - 1)
      }
      sub(/[ \t\r#].*$/, "", s)
      return s
    }

    BEGIN { SEP = sprintf("%c", 31); section = ""; depth_b = 0; depth_c = 0; collecting = 0; logical = 0; routing_def = 0; preserve_bad = 0 }
    NR == FNR { decoded[FNR] = $0; next }
    {
      raw = (FNR == 1 ? strip_bom($0) : $0); norm = decoded[FNR]
      dstart_b = depth_b; dstart_c = depth_c
      started = scan(raw); depth_b += _db; depth_c += _dc
      if (logical) {
        # Continuation of a dotted/inline routing value: keep
        # whole logical value (array/inline/ml) or nothing.
        top_out = top_out (top_out == "" ? "" : "\n") raw
        if (ml_type == "" && depth_b <= 0 && depth_c <= 0) logical = 0
        next
      }
      if (!started && dstart_b <= 0 && dstart_c <= 0 && parse_section(norm)) {
        # audit33 M3: duplicate routing definition shapes
        # preserved verbatim would make the new config
        # invalid TOML (validate only catches it with
        # python3); refuse the preserve instead.
        if (routing_def == 2 && (_sec_path == "routing" || substr(_sec_path, 1, length("routing" SEP)) == "routing" SEP)) preserve_bad = 1
        if (!_sec_aot && _sec_path == "routing") {
          if (routing_def != 0) preserve_bad = 1; else routing_def = 1
        }
        section = _sec_aot ? (SEP "aot" SEP _sec_path) : _sec_path
        # audit31 M31-C3: every routing table anywhere in the
        # file is preserved -- [routing], subtable-only,
        # non-continuous and AoT forms, in original order.
        collecting = (_sec_path == "routing" || substr(_sec_path, 1, length("routing" SEP)) == "routing" SEP)
        if (collecting) sec_out = sec_out (sec_out == "" ? "" : "\n") raw
        next
      }
      if (!started && dstart_b <= 0 && dstart_c <= 0 && header_like(norm)) {
        section = SEP "other"; collecting = 0; next
      }
      if (collecting) { sec_out = sec_out (sec_out == "" ? "" : "\n") raw; next }
      if (section == "" && !started && dstart_b <= 0 && dstart_c <= 0 && parse_path_from(norm, 1)) {
        i = _path_end
        while (i <= length(norm) && substr(norm, i, 1) ~ /[ \t]/) i++
        if (substr(norm, i, 1) == "=" && (_path == "routing" || substr(_path, 1, length("routing" SEP)) == "routing" SEP)) {
          if (_path == "routing") {
            if (routing_def != 0) preserve_bad = 1; else routing_def = 2
          } else if (routing_def == 2) preserve_bad = 1
          else if (routing_def == 0) routing_def = 3
          top_out = top_out (top_out == "" ? "" : "\n") raw
          if (ml_type != "" || depth_b > 0 || depth_c > 0) logical = 1
          next
        }
      }
    }
    END {
      if (ml_type != "" || depth_b > 0 || depth_c > 0 || logical || preserve_bad) exit 3
      if (part == "top") { if (top_out != "") print top_out }
      else if (sec_out != "") print sec_out
    }
  ' <(toml_decode_key_escapes < "$old_config") "$old_config")" || {
    echo "Warning: old config [routing] is not preservable (unterminated value or duplicate definition); not preserving it" >&2
    return 1
  }
  if [[ -n "$section" || -n "$top_section" ]]; then
    local _preserve_tmp
    _preserve_tmp="$(mktemp "$(dirname "$new_config")/.preserve.XXXXXX")" || return 1
    chmod 600 "$_preserve_tmp"
    if [[ -n "$top_section" ]]; then printf '%s\n\n' "$top_section" > "$_preserve_tmp"; fi
    cat "$new_config" >> "$_preserve_tmp"
    if [[ -n "$section" ]]; then printf '\n%s\n' "$section" >> "$_preserve_tmp"; fi
    if ! toml_validate_file "$_preserve_tmp"; then
      rm -f "$_preserve_tmp"
      echo "Warning: preserved [routing] would make $new_config invalid TOML; not preserving it" >&2
      return 1
    fi
    mv "$_preserve_tmp" "$new_config"
    chmod 600 "$new_config"
    fix_config_ownership "$new_config" 2>/dev/null || true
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
  if [[ ! -f "$staging_binary" || ! -x "$staging_binary" || ! -s "$staging_binary" || -L "$staging_binary" ]]; then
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
      local _ng_saved_23; _ng_saved_23="$(shopt -p nullglob || true)"; shopt -s nullglob
      for other_config in "${CONFIG_DIR%/}/machines/"*.toml; do
        other_id="$(basename "$other_config" .toml)"
        [[ "$other_id" == "$instance_id" ]] && continue
        if [[ "$(health_port_for_config "$other_config")" -eq "$wanted_port" ]]; then
          eval "$_ng_saved_23"
          echo "Install aborted: health port $wanted_port is already used by instance $other_id; choose another --health-port (or 0 to disable)." >&2
          exit 1
        fi
      done
      eval "$_ng_saved_23"
      spec_index=$((spec_index + 1))
    done
  fi
  # audit21 L10: TMP_ROOT is reset across bootstrap exec, so
  # fall back to the state dir (not world-visible /tmp) for the
  # key-bearing temp config; EXIT trap still cleans TMP_ROOT
  # when set, and the rm -rf below covers the state-dir path.
  if [[ -n "${TMP_ROOT:-}" ]]; then
    tmp_dir="$(mktemp -d "${TMP_ROOT}/rsnode-validate.XXXXXX")"
  else
    # audit25 M3: ancestor check before root mkdir/mktemp.
    if [[ -L "$STATE_DIR" ]] || ! ancestor_symlink_free "${STATE_DIR%/}/x"; then
      echo "Refusing symlinked state directory: $STATE_DIR" >&2
      return 1
    fi
    mkdir -p "$STATE_DIR"
    tmp_dir="$(mktemp -d "${STATE_DIR%/}/.rsnode-validate.XXXXXX")"
  fi
  chmod 700 "$tmp_dir"
  for spec in "${XBOARD_SPECS[@]:-}"; do
    [[ -n "$spec" ]] || continue
    IFS='|' read -r panel_api panel_key machine_id spec_panel_type spec_mode spec_node_type <<<"$spec"
    spec_panel_type="${spec_panel_type:-xboard}"
    spec_mode="${spec_mode:-machine}"
    instance_id="$(binding_instance_id "$panel_api" "$machine_id" "$spec_panel_type" "$spec_mode")"
    config_path="$(node_config_path "$instance_id")"
    # audit24 M3: refuse before reading/backing up/rendering
    # through a symlinked ancestor (the else branch mktemp/cp
    # ran before any ancestor check).
    if [[ -L "$config_path" ]] || ! ancestor_symlink_free "$config_path"; then
      echo "Refusing config through symlinked path: $config_path" >&2
      return 1
    fi
    if existing_config_matches_binding "$config_path" "$panel_api" "$panel_key" "$machine_id" "$spec_panel_type" "$spec_mode"; then
      tmp_config="$config_path"
    else
      tmp_config="$tmp_dir/${instance_id}.toml"
      # audit22 L10: render failure must not leave the
      # key-bearing temp dir behind (state-dir path has no
      # EXIT trap).
      if ! render_config_file \
        "$staging_dir/config.example.toml" \
        "$tmp_config" \
        "$panel_api" \
        "$panel_key" \
        "$machine_id" \
        "$spec_panel_type" \
        65530 \
        "$(spec_allow_insecure "$panel_api")" \
        "$spec_mode" \
        "${spec_node_type:-}"; then
        rm -rf "$tmp_dir"
        echo "Install aborted: could not render validation config for $panel_api." >&2
        exit 1
      fi
    fi
    # audit22 L10: bound panel-check (network) at 60s.
    local _panel_check=( "$staging_binary" panel-check "$tmp_config" )
    if command -v timeout >/dev/null 2>&1; then
      _panel_check=( timeout -k 5 60 "${_panel_check[@]}" )
    fi
    if ! "${_panel_check[@]}"; then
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
# audit21 L03: run a probe with a hard 3s bound even when the
# timeout(1) command is absent (background + poll + kill).
run_bounded_3() {
  # audit23 L10: total bound is 3s including the TERM grace,
  # and cleanup targets only a process group we created.
  local _pid _waited=0 _own_group=0 _status=0
  if command -v setsid >/dev/null 2>&1; then
    setsid "$@" 9>&- 7>&- &
    _own_group=1
  else
    "$@" 9>&- 7>&- &
  fi
  _pid=$!
  while kill -0 "$_pid" 2>/dev/null; do
    if [[ $_waited -ge 20 ]]; then
      if [[ "$_own_group" -eq 1 ]]; then
        kill -TERM -- "-$_pid" 2>/dev/null || true
      else
        kill -TERM "$_pid" 2>/dev/null || true
      fi
      sleep 0.5
      if [[ "$_own_group" -eq 1 ]]; then
        kill -KILL -- "-$_pid" 2>/dev/null || true
      else
        kill -KILL "$_pid" 2>/dev/null || true
      fi
      # Bounded reap: a D-state process must not hang the
      # caller past the budget (audit25 L06).
      local _reap=0
      while kill -0 "$_pid" 2>/dev/null && [[ $_reap -lt 5 ]]; do
        sleep 0.1; _reap=$((_reap + 1))
      done
      # audit26 L04: still alive after KILL grace (D state):
      # do not wait unbounded; the killed group is reaped by
      # init / the shell job table.
      if ! kill -0 "$_pid" 2>/dev/null; then
        wait "$_pid" 2>/dev/null || true
      fi
      return 124
    fi
    sleep 0.1
    _waited=$((_waited + 1))
  done
  wait "$_pid" || _status=$?
  return "$_status"
}

probe_health_port() {
  local port binary
  port="$1"
  binary="$(installed_runtime_binary_path)"
  if [[ -f "$binary" && -x "$binary" && -s "$binary" && ! -L "$binary" ]]; then
    run_bounded_3 "$binary" health --port "$port" >/dev/null 2>&1
    return
  fi
  local _body=""
  if command -v curl >/dev/null 2>&1; then
    _body="$(run_bounded_3 curl -fsS --max-time 3 "http://127.0.0.1:${port}/healthz" 2>/dev/null | head -c 4096)" || return 1
    [[ "$_body" == *'"status":"ok"'* ]]
    return
  fi
  if command -v wget >/dev/null 2>&1; then
    _body="$(run_bounded_3 wget -q -T 3 -O - "http://127.0.0.1:${port}/healthz" 2>/dev/null | head -c 4096)" || return 1
    [[ "$_body" == *'"status":"ok"'* ]]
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
  # audit18 L15: cap attempts/interval (digit count first,
  # arithmetic on overlong strings overflowed) so a bogus
  # env value cannot hang the install health wait.
  if [[ ! "$attempts" =~ ^[0-9]+$ ]]; then
    attempts=30
  else
    attempts="${attempts#"${attempts%%[!0]*}"}"
    [[ -n "$attempts" ]] || attempts=0
    if [[ "${#attempts}" -gt 4 || "$attempts" -gt 3600 ]]; then
      attempts=3600
    elif [[ "$attempts" -lt 1 ]]; then
      attempts=30
    fi
  fi
  local interval_int=1
  if [[ ! "$interval" =~ ^[0-9]+([.][0-9]+)?$ ]]; then
    interval=1
  else
    # audit20 L11: clamp by VALUE, not string length
    # (0.0000001 and 000000001 are small intervals, not 60s).
    interval_int="${interval%%.*}"
    interval_int="${interval_int#"${interval_int%%[!0]*}"}"
    [[ -n "$interval_int" ]] || interval_int=0
    if [[ "${#interval_int}" -gt 2 || "$interval_int" -gt 60 ]]; then
      interval=60
      interval_int=60
    fi
  fi
  # audit19 L16: cap the total wait, not just each factor
  # (3600 attempts x 60s was ~61 hours).
  # audit21 L03: ceil from the zero-stripped value -- "08" in
  # bash arithmetic is an octal error that aborted install.
  local interval_ceil="${interval_int:-1}"
  [[ "$interval" == *.* && "${interval#*.}" =~ [1-9] ]] && interval_ceil=$((interval_ceil + 1))
  [[ "$interval_ceil" -lt 1 ]] && interval_ceil=1
  # audit20 L11: total cap includes probe time (<=3s each),
  # enforced again by a wall-clock deadline in the loop.
  local per_attempt=$((interval_ceil + 3))
  if [[ $((attempts * per_attempt)) -gt 3600 ]]; then
    attempts=$((3600 / per_attempt))
    [[ "$attempts" -lt 1 ]] && attempts=1
  fi
  local health_deadline=$((SECONDS + 3600))
  # audit21 L03: a caller-wide deadline (multi-instance wait)
  # caps the TOTAL, not 1h per instance.
  # audit22 L10: validate the shared deadline (env garbage
  # must not arithmetic-error or extend the wait).
  if [[ "${HEALTH_WAIT_DEADLINE_OWNED:-0}" == "1" && "${HEALTH_WAIT_DEADLINE:-}" =~ ^[0-9]{1,10}$ && "$HEALTH_WAIT_DEADLINE" -lt "$health_deadline" ]]; then
    health_deadline="$HEALTH_WAIT_DEADLINE"
  fi
  attempt=1
  while [[ "$attempt" -le "$attempts" && "$SECONDS" -le "$health_deadline" ]]; do
    if probe_health_port "$port"; then
      return 0
    fi
    attempt=$((attempt + 1))
    # No trailing sleep after the final attempt / past deadline.
    if [[ "$attempt" -le "$attempts" && "$SECONDS" -lt "$health_deadline" ]]; then
      # audit22 L10: clamp sleep to the remaining budget.
      local _remaining=$((health_deadline - SECONDS))
      if [[ "$interval_ceil" -gt "$_remaining" ]]; then
        sleep "$_remaining"
      else
        sleep "$interval"
      fi
    fi
  done
  echo "Health check failed for $label: http://127.0.0.1:${port}/healthz did not answer ok after $attempts attempts." >&2
  return 1
}

# Wait for every config written by this install to become healthy.
wait_for_generated_health() {
  local config_path instance_id port
  # audit21 L03: one shared 1h budget for all instances.
  # audit22 L10: shell-global (not exported to probes) so the
  # migrated-units check shares this budget.
  # audit24 M7: go through begin (sets OWNED; the bare
  # assignment left OWNED=0 so wait_for_health_port ignored
  # the shared deadline and migrated began a second hour).
  # The caller ends the budget after migrated_units_health_ok.
  health_wait_deadline_begin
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
  local target config_path template shell_path service_user service_group value
  target="$1"
  config_path="$2"
  template="${3:-}"
  service_user="$(mapped_service_account "${SERVICE_USER:-}")"
  service_group="$(mapped_service_account "${SERVICE_GROUP:-$service_user}")"
  shell_path="/usr/sbin/nologin"
  if [[ ! -x "$shell_path" ]]; then
    shell_path="/sbin/nologin"
  fi
  # Interpolated into a unit file: whitespace/control would split
  # ExecStart or inject extra directives.
  for value in "$config_path" "$STATE_DIR" "$CONFIG_DIR" "$service_user" "$service_group" "$(runtime_binary_path)"; do
    if [[ "$value" =~ [[:space:][:cntrl:]%\$\"\'\\\;\#] ]]; then
      echo "Refusing to render systemd unit with unsafe value: $value" >&2
      return 1
    fi
  done
  if [[ -L "$target" || -d "$target" ]]; then
    echo "Refusing to render systemd unit onto a directory: $target" >&2
    return 1
  fi
  # audit17 L21: render beside + rename like OpenRC; direct
  # truncation wrote through hardlinks and left a truncated
  # unit on sed failure.
  local tmp_target
  tmp_target="$(mktemp "$(dirname -- "$target")/.rsnode-unit.XXXXXX")" || return 1
  # audit18 L15: a symlinked template could point at
  # attacker-chosen unit content; bundle extraction already
  # rejects link members, so refuse rather than follow.
  if [[ -n "$template" && -L "$template" ]]; then
    rm -f "$tmp_target"
    echo "Refusing to render systemd unit from symlinked template: $template" >&2
    return 1
  fi
  if [[ -n "$template" && -f "$template" ]]; then
    if ! sed \
      -e "s#^Group=__USER__#Group=$(sed_escape "$service_group")#" \
      -e "s#__BINARY__#$(sed_escape "$(runtime_binary_path)")#g" \
      -e "s#__CONFIG__#$(sed_escape "$config_path")#g" \
      -e "s#__STATE_DIR__#$(sed_escape "$STATE_DIR")#g" \
      -e "s#__CONFIG_DIR__#$(sed_escape "$CONFIG_DIR")#g" \
      -e "s#__GROUP__#$(sed_escape "$service_group")#g" \
      -e "s#__USER__#$(sed_escape "$service_user")#g" \
      -e "s#__SHELL__#$(sed_escape "$shell_path")#g" \
      "$template" > "$tmp_target"; then
      rm -f "$tmp_target"
      return 1
    fi
  else
  cat > "$tmp_target" <<EOF
[Unit]
Description=RsNode service
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${service_user}
Group=${service_group}
WorkingDirectory=${STATE_DIR}
Environment=RSNODE_STATE_DIR=${STATE_DIR}
ExecStart=$(runtime_binary_path) ${config_path}
Restart=on-failure
RestartSec=5
# Graceful shutdown budget is 60s in-process (final traffic
# report included); 300s here is deliberate headroom for a
# slow/blackholed panel so systemd does not SIGKILL mid-flush.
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
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
ProtectClock=true
ProtectHostname=true
LockPersonality=true
RestrictSUIDSGID=true
RestrictRealtime=true
SystemCallArchitectures=native

[Install]
WantedBy=multi-user.target
EOF
  fi
  if grep -Eq '__[A-Z_]+__' "$tmp_target"; then
    rm -f "$tmp_target"
    echo "Refusing to render systemd unit with unsubstituted placeholders: $target" >&2
    return 1
  fi
  chmod 0644 "$tmp_target"
  if [[ -L "$target" || -d "$target" ]]; then
    rm -f "$tmp_target"
    echo "Refusing to render systemd unit onto a directory: $target" >&2
    return 1
  fi
  mv -f "$tmp_target" "$target"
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
    config_path="$(node_config_path "$instance_id")"
    if [[ -L "$config_path" ]] || ! ancestor_symlink_free "$config_path"; then
      echo "Refusing config through symlinked path: $config_path" >&2
      return 1
    fi
    if existing_config_matches_binding "$config_path" "$panel_api" "$panel_key" "$machine_id" "$spec_panel_type" "$spec_mode"; then
      # Reinstall over a preserved config: reuse it byte-for-byte
      # (routing toggles, health port, allow_insecure_panel). Only an
      # explicitly requested health port is applied on top.
      if [[ ! -L "$config_path" ]] && ancestor_symlink_free "$config_path" \
         && [[ "$(stat -c %h "$config_path" 2>/dev/null || printf '1')" -le 1 ]]; then
        chmod 600 "$config_path" # audit22 M1 + audit23 M1
      fi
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
      elif [[ -f "$config_path" && -n "$(instance_config_field "$config_path" health_port)" ]]; then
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
      if ! render_config_file \
        "$template_path" \
        "$config_path" \
        "$panel_api" \
        "$panel_key" \
        "$machine_id" \
        "$spec_panel_type" \
        "$health_port" \
        "$(spec_allow_insecure "$panel_api")" \
        "$spec_mode" \
        "${spec_node_type:-}"; then
        # audit21 L10: failed render keeps old config + no
        # key-bearing backup left behind.
        [[ -n "$old_config_backup" ]] && rm -f "$old_config_backup"
        return 1
      fi
      if [[ -n "$old_config_backup" ]]; then
        # audit22 L10: key-bearing backup removed even when
        # preserve fails.
        if ! preserve_routing_section "$old_config_backup" "$config_path"; then
          rm -f "$old_config_backup"
          return 1
        fi
        rm -f "$old_config_backup"
      fi
    fi
    # Legacy numeric config goes only after the new config is
    # safely in place (audit21 L10).
    if [[ "$spec_panel_type" == "xboard" && "$spec_mode" == "machine" ]]; then rm -f "$(legacy_node_config_path "$machine_id")"; fi
    GENERATED_CONFIGS+=("$config_path")
    index=$((index + 1))
  done
}
