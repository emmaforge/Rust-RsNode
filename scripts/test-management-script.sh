#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
COMMON_LIB_PATH="$ROOT_DIR/scripts/lib/install-common.sh"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "scripts/test-management-script.sh must run as root because it creates temporary service files under /etc/systemd/system and /etc/init.d." >&2
  exit 1
fi

# shellcheck source=/dev/null
source "$COMMON_LIB_PATH"

assert_contains() {
  local needle path message
  needle="$1"
  path="$2"
  message="$3"
  if ! grep -Fq -- "$needle" "$path"; then
    echo "$message" >&2
    cat "$path" >&2
    exit 1
  fi
}

assert_equals() {
  local expected actual message
  expected="$1"
  actual="$2"
  message="$3"
  if [[ "$expected" != "$actual" ]]; then
    echo "$message" >&2
    echo "expected:" >&2
    printf '%s\n' "$expected" >&2
    echo "actual:" >&2
    printf '%s\n' "$actual" >&2
    exit 1
  fi
}

make_fake_command() {
  local path body
  path="$1"
  body="$2"
  printf '%s\n' "$body" > "$path"
  chmod 0755 "$path"
}

make_fake_binary_stub() {
  make_fake_command "$1" '#!/bin/sh
case "$1" in
  --version|-V|version) echo "rsnode 0.1.99" ;;
  --supported-panels) echo "xboard pxboard" ;;
  panel-check)
    if [ "${NODERS_FAKE_PANEL_CHECK:-ok}" = "fail" ]; then
      echo "panel check failed: the panel rejected the machine key or machine id" >&2
      exit 1
    fi
    echo "panel ok" ;;
  config-check)
    if [ "${NODERS_FAKE_CONFIG_CHECK:-ok}" = "fail" ]; then
      echo "config invalid" >&2
      exit 1
    fi
    echo "config ok" ;;
  config)
    case "$2" in
      init)
        echo "config-init $* env-token=${NODERS_INIT_TOKEN:+set}"
        out=""
        prev=""
        for arg in "$@"; do
          if [ "$prev" = "--output" ]; then out="$arg"; fi
          prev="$arg"
        done
        if [ -n "$out" ]; then
          mkdir -p "$(dirname "$out")"
          printf "health_port = 65530\n" > "$out"
          chmod 600 "$out"
        fi
        ;;
      check) echo "config ok" ;;
      health-port) echo "65530" ;;
      *) echo "config stub" ;;
    esac ;;
  health)
    if [ "${NODERS_FAKE_HEALTH:-ok}" = "fail" ]; then
      echo "down"
      exit 1
    fi
    echo "ok" ;;
  *) echo "rsnode 0.1.99" ;;
esac'
}

prepare_fake_release_bundle() {
  local bundle_dir
  bundle_dir="$1"

  install -d "$bundle_dir/lib" "$bundle_dir/packaging/systemd"
  make_fake_binary_stub "$bundle_dir/rsnode"
  make_fake_binary_stub "$bundle_dir/noders"
  cp "$ROOT_DIR/config.example.toml" "$bundle_dir/config.example.toml"
  cp "$ROOT_DIR/scripts/install.sh" "$bundle_dir/install.sh"
  cp "$ROOT_DIR/scripts/install-openrc.sh" "$bundle_dir/install-openrc.sh"
  cp "$ROOT_DIR/scripts/upgrade.sh" "$bundle_dir/upgrade.sh"
  cp "$ROOT_DIR/scripts/lib/install-common.sh" "$bundle_dir/lib/install-common.sh"
  cp "$ROOT_DIR/packaging/systemd/noders.service" "$bundle_dir/packaging/systemd/noders.service"
  chmod 0755 "$bundle_dir/install.sh" "$bundle_dir/install-openrc.sh" "$bundle_dir/upgrade.sh"
}

test_validate_args() {
  (
    PANEL_API=""
    PANEL_KEY=""
    PANEL_MACHINE_ID="3"
    UNINSTALL=1
    REMOVE_ALL=0
    XBOARD_SPECS=()
    TARGET_MACHINE_IDS=("3")
    validate_args
  )

  if (
    PANEL_API=""
    PANEL_KEY=""
    PANEL_MACHINE_ID=$'3\003'
    UNINSTALL=1
    REMOVE_ALL=0
    XBOARD_SPECS=()
    TARGET_MACHINE_IDS=($'3\003')
    validate_args
  ) 2>/dev/null; then
    echo "validate_args accepted an invalid machine_id" >&2
    exit 1
  fi
}

test_install_common_defaults_service_names() (
  local tmp_root script_path stdout_path stderr_path

  tmp_root="$(mktemp -d)"
  cleanup_install_common_defaults_test() {
    rm -rf "$tmp_root"
  }
  trap cleanup_install_common_defaults_test EXIT

  script_path="$tmp_root/check.sh"
  cat > "$script_path" <<EOF
#!/usr/bin/env bash
set -euo pipefail
unset SERVICE_NAME LEGACY_SERVICE_NAME PREFIX CONFIG_DIR STATE_DIR
source "$COMMON_LIB_PATH"
printf '%s\n' "$SERVICE_NAME"
printf '%s\n' "$LEGACY_SERVICE_NAME"
printf '%s\n' "$PREFIX"
printf '%s\n' "$CONFIG_DIR"
printf '%s\n' "$STATE_DIR"
EOF
  chmod 0755 "$script_path"

  stdout_path="$tmp_root/stdout"
  stderr_path="$tmp_root/stderr"
  bash "$script_path" >"$stdout_path" 2>"$stderr_path"

  assert_equals $'noders\nnoders-anytls\n/usr/local\n/etc/noders/anytls\n/var/lib/noders/anytls' "$(<"$stdout_path")" "install-common defaults did not initialize expected values"
  if [[ -s "$stderr_path" ]]; then
    echo "install-common defaults test emitted unexpected stderr" >&2
    cat "$stderr_path" >&2
    exit 1
  fi
)

test_management_script_filters_invalid_units() (
  local tmp_root unit_dir fake_bin systemctl_log stdout_path stderr_path valid_unit invalid_unit expected actual

  tmp_root="$(mktemp -d)"
  unit_dir="/etc/systemd/system"
  SERVICE_NAME="noders-ci-test"
  LEGACY_SERVICE_NAME="noders-anytls-ci-test"
  valid_unit="${LEGACY_SERVICE_NAME}-3-820183675"
  invalid_unit="${LEGACY_SERVICE_NAME}-3"$'\003'"-820183675"

  cleanup_management_test() {
    rm -f \
      "${unit_dir}/${valid_unit}.service" \
      "${unit_dir}/${invalid_unit}.service"
    rm -rf "$tmp_root"
  }

  trap cleanup_management_test EXIT

  PREFIX="$tmp_root/prefix"
  CONFIG_DIR="$tmp_root/config"
  STATE_DIR="$tmp_root/state"
  LOG_DIR="$tmp_root/log"
  RUN_DIR="$tmp_root/run"

  install_management_support "$ROOT_DIR/scripts"
  install -d "$unit_dir"

  fake_bin="$tmp_root/fake-bin"
  systemctl_log="$tmp_root/systemctl.log"
  mkdir -p "$fake_bin"
  : > "$systemctl_log"
  make_fake_command "$fake_bin/systemctl" '#!/usr/bin/env bash
{
  for arg in "$@"; do
    printf "[%s]\n" "$arg"
  done
} >> "$NODERS_FAKE_SYSTEMCTL_LOG"'

  : > "${unit_dir}/${valid_unit}.service"
  : > "${unit_dir}/${invalid_unit}.service"

  stdout_path="$tmp_root/stdout"
  stderr_path="$tmp_root/stderr"
  PATH="$fake_bin:$PATH" \
    NODERS_FAKE_SYSTEMCTL_LOG="$systemctl_log" \
    "$PREFIX/bin/noders" restart >"$stdout_path" 2>"$stderr_path"

  assert_contains "Skipping invalid RsNode service unit name" "$stderr_path" "management script did not report the invalid systemd unit name"

  expected="$(printf '[restart]\n[%s]' "$valid_unit")"
  actual="$(<"$systemctl_log")"
  assert_equals "$expected" "$actual" "management script passed unexpected unit arguments to systemctl"
)

test_upgrade_migrates_legacy_layout() (
  local tmp_root bundle_root stderr_path stdout_path upgrade_path expected_instance

  tmp_root="$(mktemp -d)"
  cleanup_upgrade_test() {
    rm -rf "$tmp_root"
  }
  trap cleanup_upgrade_test EXIT

  PREFIX="$tmp_root/prefix"
  CONFIG_DIR="$tmp_root/config"
  STATE_DIR="$tmp_root/state"
  OPENRC_DIR="$tmp_root/openrc"
  install -d "$PREFIX/bin" "$CONFIG_DIR/machines" "$STATE_DIR" "$OPENRC_DIR"
  : > "$PREFIX/bin/noders-anytls"
  chmod 0755 "$PREFIX/bin/noders-anytls"
  cat > "$CONFIG_DIR/machines/3.toml" <<'EOF'
[panel]
api = "https://panel.example.com/"
key = "machine-key"
machine_id = 3
EOF
  expected_instance="$(machine_instance_id "https://panel.example.com/" 3)"

  bundle_root="$tmp_root/bundle"
  prepare_fake_release_bundle "$bundle_root"

  stdout_path="$tmp_root/stdout"
  stderr_path="$tmp_root/stderr"
  upgrade_path="$bundle_root/upgrade.sh"
  if ! bash "$upgrade_path" --prefix "$PREFIX" --config-dir "$CONFIG_DIR" --no-restart >"$stdout_path" 2>"$stderr_path"; then
    echo "upgrade.sh failed to migrate a legacy noders-anytls layout" >&2
    cat "$stderr_path" >&2
    exit 1
  fi

  [[ -x "$PREFIX/lib/noders/rsnode" ]] || {
    echo "upgrade.sh did not install the current rsnode binary" >&2
    exit 1
  }
  [[ ! -e "$PREFIX/lib/noders/noders" ]] || {
    echo "upgrade.sh left the legacy noders binary behind" >&2
    exit 1
  }
  [[ ! -e "$PREFIX/bin/noders-anytls" ]] || {
    echo "upgrade.sh did not remove the legacy noders-anytls binary" >&2
    exit 1
  }
  [[ -f "$CONFIG_DIR/machines/${expected_instance}.toml" ]] || {
    echo "upgrade.sh did not migrate the legacy numeric config name" >&2
    exit 1
  }
  [[ ! -e "$CONFIG_DIR/machines/3.toml" ]] || {
    echo "upgrade.sh left the legacy numeric config name behind" >&2
    exit 1
  }
  assert_contains "Migrating legacy noders-anytls layout to current RsNode runtime layout" "$stdout_path" "upgrade.sh did not report migration"
  [[ -f "$PREFIX/bin/rsnode" && ! -L "$PREFIX/bin/rsnode" ]] || {
    echo "upgrade.sh did not install the real rsnode manager script" >&2
    exit 1
  }
  [[ -L "$PREFIX/bin/noders" && "$(readlink "$PREFIX/bin/noders")" == "rsnode" ]] || {
    echo "upgrade.sh did not create the legacy noders alias symlink" >&2
    exit 1
  }
  assert_contains "Upgraded RsNode" "$stdout_path" "upgrade.sh summary did not use the RsNode display name"
  assert_contains "Manager: $PREFIX/bin/rsnode" "$stdout_path" "upgrade.sh summary did not mention the rsnode manager"
  assert_contains "Legacy alias: $PREFIX/bin/noders" "$stdout_path" "upgrade.sh summary did not mention the legacy alias"
)

test_upgrade_removes_stale_numeric_systemd_unit() (
  local tmp_root bundle_root fake_bin systemctl_log unit_path stderr_path stdout_path upgrade_path

  tmp_root="$(mktemp -d)"
  unit_path="/etc/systemd/system/noders-998877665.service"
  cleanup_upgrade_stale_unit_test() {
    rm -f "$unit_path"
    rm -rf "$tmp_root"
  }
  trap cleanup_upgrade_stale_unit_test EXIT

  PREFIX="$tmp_root/prefix"
  CONFIG_DIR="$tmp_root/config"
  STATE_DIR="$tmp_root/state"
  OPENRC_DIR="$tmp_root/openrc"
  install -d "$PREFIX/bin" "$CONFIG_DIR/machines" "$STATE_DIR" "$OPENRC_DIR" /etc/systemd/system
  printf '#!/usr/bin/env bash\nPROG_NAME="rsnode"\n' > "$PREFIX/bin/noders"
  chmod 0755 "$PREFIX/bin/noders"
  ln -s noders "$PREFIX/bin/rsnode"
  cat > "$unit_path" <<'EOF'
[Unit]
Description=stale numeric NodeRS service
EOF

  fake_bin="$tmp_root/fake-bin"
  systemctl_log="$tmp_root/systemctl.log"
  mkdir -p "$fake_bin"
  : > "$systemctl_log"
  make_fake_command "$fake_bin/systemctl" '#!/usr/bin/env bash
{
  for arg in "$@"; do
    printf "[%s]\n" "$arg"
  done
} >> "$NODERS_FAKE_SYSTEMCTL_LOG"'

  bundle_root="$tmp_root/bundle"
  prepare_fake_release_bundle "$bundle_root"

  stdout_path="$tmp_root/stdout"
  stderr_path="$tmp_root/stderr"
  upgrade_path="$bundle_root/upgrade.sh"
  if ! PATH="$fake_bin:$PATH" \
    NODERS_FAKE_SYSTEMCTL_LOG="$systemctl_log" \
    bash "$upgrade_path" --prefix "$PREFIX" --config-dir "$CONFIG_DIR" --no-restart >"$stdout_path" 2>"$stderr_path"; then
    echo "upgrade.sh failed to remove stale numeric systemd unit" >&2
    cat "$stderr_path" >&2
    exit 1
  fi

  [[ ! -e "$unit_path" ]] || {
    echo "upgrade.sh left the stale numeric systemd unit behind" >&2
    exit 1
  }
  assert_contains "[noders-998877665]" "$systemctl_log" "upgrade.sh did not stop the stale numeric systemd unit"
  [[ -f "$PREFIX/bin/rsnode" && ! -L "$PREFIX/bin/rsnode" && -L "$PREFIX/bin/noders" && "$(readlink "$PREFIX/bin/noders")" == "rsnode" ]] || {
    echo "upgrade.sh did not flip the manager layout to rsnode + legacy noders symlink" >&2
    exit 1
  }
  assert_contains "Migrating legacy noders-anytls layout" "$stdout_path" "upgrade.sh did not report stale unit migration"
)

test_install_management_support_skips_self_copy() (
  local tmp_root stdout_path stderr_path support_dir

  tmp_root="$(mktemp -d)"
  cleanup_self_copy_test() {
    rm -rf "$tmp_root"
  }
  trap cleanup_self_copy_test EXIT

  PREFIX="$tmp_root/prefix"
  CONFIG_DIR="$tmp_root/config"
  STATE_DIR="$tmp_root/state"
  LOG_DIR="$tmp_root/log"
  RUN_DIR="$tmp_root/run"

  install_management_support "$ROOT_DIR/scripts"
  support_dir="$PREFIX/lib/noders"

  stdout_path="$tmp_root/stdout"
  stderr_path="$tmp_root/stderr"
  if ! install_management_support "$support_dir" >"$stdout_path" 2>"$stderr_path"; then
    echo "install_management_support failed when source and destination support directories matched" >&2
    cat "$stderr_path" >&2
    exit 1
  fi

  if [[ -s "$stderr_path" ]]; then
    echo "install_management_support emitted unexpected stderr when source and destination matched" >&2
    cat "$stderr_path" >&2
    exit 1
  fi
)

test_upgrade_skips_binary_self_copy() (
  local tmp_root prefix_dir support_dir config_dir stdout_path stderr_path

  tmp_root="$(mktemp -d)"
  cleanup_upgrade_self_copy_test() {
    rm -rf "$tmp_root"
  }
  trap cleanup_upgrade_self_copy_test EXIT

  prefix_dir="$tmp_root/prefix"
  support_dir="$prefix_dir/lib/noders"
  config_dir="$tmp_root/config"
  install -d "$support_dir/lib" "$support_dir/packaging/systemd" "$prefix_dir/bin" "$config_dir"

  cp "$ROOT_DIR/config.example.toml" "$support_dir/config.example.toml"
  cp "$ROOT_DIR/scripts/install.sh" "$support_dir/install.sh"
  cp "$ROOT_DIR/scripts/install-openrc.sh" "$support_dir/install-openrc.sh"
  cp "$ROOT_DIR/scripts/upgrade.sh" "$support_dir/upgrade.sh"
  cp "$ROOT_DIR/scripts/lib/install-common.sh" "$support_dir/lib/install-common.sh"
  cp "$ROOT_DIR/packaging/systemd/noders.service" "$support_dir/packaging/systemd/noders.service"
  make_fake_binary_stub "$support_dir/noders"

  stdout_path="$tmp_root/stdout"
  stderr_path="$tmp_root/stderr"
  if ! bash "$support_dir/upgrade.sh" --prefix "$prefix_dir" --config-dir "$config_dir" --no-restart >"$stdout_path" 2>"$stderr_path"; then
    echo "upgrade.sh failed when running from installed support directory" >&2
    cat "$stderr_path" >&2
    exit 1
  fi

  if grep -Fq "are the same file" "$stderr_path"; then
    echo "upgrade.sh still hit same-file install error for binary self-copy" >&2
    cat "$stderr_path" >&2
    exit 1
  fi

  assert_contains "Upgraded RsNode" "$stdout_path" "upgrade.sh did not finish successfully in binary self-copy scenario"
  [[ -x "$support_dir/rsnode" ]] || {
    echo "upgrade.sh did not migrate a noders-only bundle to the rsnode binary path" >&2
    exit 1
  }
  [[ ! -e "$support_dir/noders" ]] || {
    echo "upgrade.sh left the legacy noders binary behind in self-copy scenario" >&2
    exit 1
  }
)

test_rsnode_update_bootstraps_from_installed_support_dir() (
  local tmp_root fake_bin release_src asset_suffix pkg_name tarball_path stdout_path stderr_path

  tmp_root="$(mktemp -d)"
  cleanup_update_bootstrap_test() {
    rm -rf "$tmp_root"
  }
  trap cleanup_update_bootstrap_test EXIT

  PREFIX="$tmp_root/prefix"
  CONFIG_DIR="$tmp_root/config"
  STATE_DIR="$tmp_root/state"
  LOG_DIR="$tmp_root/log"
  RUN_DIR="$tmp_root/run"
  install -d "$CONFIG_DIR/machines" "$STATE_DIR" "$LOG_DIR" "$RUN_DIR"

  install_management_support "$ROOT_DIR/scripts"
  make_fake_command "$PREFIX/lib/noders/noders" '#!/bin/sh
printf "old-binary\n"'

  asset_suffix="$(detect_release_asset_suffix)"
  pkg_name="rsnode-v0.1.99-${asset_suffix}"
  release_src="$tmp_root/release-src"
  prepare_fake_release_bundle "$release_src/$pkg_name"
  make_fake_command "$release_src/$pkg_name/rsnode" '#!/bin/sh
printf "v0.1.99\n"'
  tarball_path="$tmp_root/${pkg_name}.tar.gz"
  tar -C "$release_src" -czf "$tarball_path" "$pkg_name"

  fake_bin="$tmp_root/fake-bin"
  mkdir -p "$fake_bin"
  make_fake_command "$fake_bin/curl" '#!/usr/bin/env bash
set -euo pipefail
out=""
url=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    http*) url="$1"; shift ;;
    *) shift ;;
  esac
done
if [[ "$url" == *rsnode-v0.1.98* ]]; then
  exit 22
elif [[ "$url" == *.sha256 ]]; then
  (cd "$(dirname "$NODERS_FAKE_RELEASE_TARBALL")" && sha256sum "$(basename "$NODERS_FAKE_RELEASE_TARBALL")") > "$out"
else
  cp "$NODERS_FAKE_RELEASE_TARBALL" "$out"
fi'

  stdout_path="$tmp_root/stdout"
  stderr_path="$tmp_root/stderr"
  if ! PATH="$fake_bin:$PATH" \
    NODERS_FAKE_RELEASE_TARBALL="$tarball_path" \
    "$PREFIX/bin/rsnode" update --version v0.1.99 --no-restart >"$stdout_path" 2>"$stderr_path"; then
    echo "rsnode update failed to bootstrap release from installed support dir" >&2
    cat "$stderr_path" >&2
    exit 1
  fi

  assert_equals "v0.1.99" "$("$PREFIX/lib/noders/rsnode")" "rsnode update did not replace installed binary from release bundle"
  [[ ! -e "$PREFIX/lib/noders/noders" ]] || {
    echo "rsnode update left the legacy noders binary behind" >&2
    exit 1
  }
  assert_contains "Downloading ${pkg_name}.tar.gz" "$stdout_path" "rsnode update did not download release bundle"

  # Pre-rename release: only the noders-<tag>-<suffix> asset exists;
  # the bootstrapper must fall back to the legacy asset name.
  local legacy_pkg_name legacy_tarball_path
  legacy_pkg_name="noders-v0.1.98-${asset_suffix}"
  prepare_fake_release_bundle "$release_src/$legacy_pkg_name"
  make_fake_command "$release_src/$legacy_pkg_name/rsnode" '#!/bin/sh
printf "v0.1.98\n"'
  legacy_tarball_path="$tmp_root/${legacy_pkg_name}.tar.gz"
  tar -C "$release_src" -czf "$legacy_tarball_path" "$legacy_pkg_name"
  if ! PATH="$fake_bin:$PATH" \
    NODERS_FAKE_RELEASE_TARBALL="$legacy_tarball_path" \
    "$PREFIX/bin/rsnode" update --version v0.1.98 --no-restart >"$stdout_path" 2>"$stderr_path"; then
    echo "rsnode update failed to fall back to the legacy release asset" >&2
    cat "$stderr_path" >&2
    exit 1
  fi
  assert_equals "v0.1.98" "$("$PREFIX/lib/noders/rsnode")" "legacy-asset update did not replace installed binary"
  assert_contains "Downloading ${legacy_pkg_name}.tar.gz" "$stdout_path" "rsnode update did not download the legacy asset"
)

test_menu_smoke() (
  local tmp_root fake_bin unit_path stdout_path stderr_path
  tmp_root="$(mktemp -d)"
  SERVICE_NAME="noders-ci-menu"
  LEGACY_SERVICE_NAME="noders-anytls-ci-menu"
  unit_path="/etc/systemd/system/${SERVICE_NAME}-1-123456789.service"
  cleanup_menu_test() {
    rm -f "$unit_path"
    rm -rf "$tmp_root"
  }
  trap cleanup_menu_test EXIT

  PREFIX="$tmp_root/prefix"
  CONFIG_DIR="$tmp_root/config"
  STATE_DIR="$tmp_root/state"
  LOG_DIR="$tmp_root/log"
  RUN_DIR="$tmp_root/run"
  install -d "$CONFIG_DIR/machines" "$STATE_DIR" "$LOG_DIR" "$RUN_DIR" /etc/systemd/system
  cat > "$CONFIG_DIR/machines/1-123456789.toml" <<'EOF'
[panel]
type = "xboard"
api = "https://panel.example.com"
key = "super-secret-machine-key"
machine_id = 1
EOF
  : > "$unit_path"

  install_management_support "$ROOT_DIR/scripts"
  # Pre-rename binary: old path and old "noders <ver>" version line.
  # The manager must still find it and parse its version.
  make_fake_command "$PREFIX/lib/noders/noders" '#!/bin/sh
printf "noders 0.1.56\naerion 0.1.0\n"'

  fake_bin="$tmp_root/fake-bin"
  mkdir -p "$fake_bin"
  make_fake_command "$fake_bin/systemctl" '#!/usr/bin/env bash
case "$1" in
  is-active) echo active ;;
  is-enabled) echo enabled ;;
  *) echo "systemctl $*" >> "$NODERS_FAKE_SYSTEMCTL_LOG" ;;
esac'
  : > "$tmp_root/systemctl.log"

  stdout_path="$tmp_root/stdout"
  stderr_path="$tmp_root/stderr"

  # Non-interactive without the test override: xbnode-style hint, exit 0.
  printf '' | "$PREFIX/bin/noders" >"$stdout_path" 2>"$stderr_path"
  assert_contains "rsnode 交互菜单需要终端" "$stdout_path" "menu did not print non-interactive hint"

  # Piped menu walk: status, list, version, block-ads, block-rules
  # submenu, node-bind (plaintext refusal), kernel version, invalid, exit.
  # Each action is followed by the pause prompt (empty line = back).
  printf '6\n\n7\n\n9\n\n15\n\n\n17\n\n0\n\n1\nhttp://panel.example.com\n\n9\n\n99\n\n0\n' \
    | PATH="$fake_bin:$PATH" NODERS_MENU_FORCE=1 \
      NODERS_FAKE_SYSTEMCTL_LOG="$tmp_root/systemctl.log" \
      "$PREFIX/bin/noders" >"$stdout_path" 2>"$stderr_path"
  local title
  for title in 安装/绑定节点 绑定机器 启动服务 停止服务 重启服务 查看服务状态 \
      查看实例列表 查看实时日志 查看内核版本 更新到最新版 卸载 \
      开启开机自启 关闭开机自启 删除实例 去广告开关 更新广告规则 \
      路由禁止规则 退出菜单; do
    assert_contains "$title" "$stdout_path" "menu missing item: $title"
  done
  assert_contains "RsNode 状态：运行中" "$stdout_path" "menu status line wrong"
  assert_contains "是否开机自启：是" "$stdout_path" "menu autostart line wrong"
  assert_contains "https://panel.example.com" "$stdout_path" "list did not show panel api"
  assert_contains "Aerion 内核版本：0.1.0" "$stdout_path" "menu 9 did not show kernel version"
  assert_contains "RsNode 版本：0.1.56" "$stdout_path" "menu 9 did not show backend version"
  assert_contains "1. 1-123456789（机器，面板 https://panel.example.com，machine_id 1）" "$stdout_path" "instance picker not numbered"
  assert_contains "0. 全部实例" "$stdout_path" "instance picker missing all option"
  assert_contains "去广告：开启" "$stdout_path" "menu 15 did not toggle ads on"
  assert_contains "block_ads = true" "$CONFIG_DIR/machines/1-123456789.toml" "ads toggle not persisted"
  assert_contains "systemctl restart" "$tmp_root/systemctl.log" "ads toggle did not restart service"
  assert_contains "无效的选择，请输入 0-17 的编号" "$stdout_path" "invalid choice not reported"
  assert_contains "已退出菜单" "$stdout_path" "menu did not exit cleanly"
  if grep -Fq "super-secret-machine-key" "$stdout_path" "$stderr_path"; then
    echo "menu output leaked the machine key" >&2
    exit 1
  fi

  # Multi-panel: numbered picker selects one instance only; typed
  # instance id also accepted. Second instance starts with ads off.
  cat > "$CONFIG_DIR/machines/2-987654321.toml" <<'EOF2'
[panel]
type = "xboard"
api = "https://panel2.example.com"
key = "second-secret-machine-key"
machine_id = 2
EOF2
  printf '15\n2\n\n17\n2-987654321\n3\n\n0\n' \
    | PATH="$fake_bin:$PATH" NODERS_MENU_FORCE=1 \
      NODERS_FAKE_SYSTEMCTL_LOG="$tmp_root/systemctl.log" \
      "$PREFIX/bin/noders" >"$stdout_path" 2>"$stderr_path"
  assert_contains "2. 2-987654321（机器，面板 https://panel2.example.com，machine_id 2）" "$stdout_path" "second instance not numbered"
  assert_contains "block_ads = true" "$CONFIG_DIR/machines/2-987654321.toml" "numbered pick did not toggle second instance ads"
  assert_contains "block_smtp = true" "$CONFIG_DIR/machines/2-987654321.toml" "typed id pick did not toggle second instance smtp"
  if grep -Fq "block_smtp" "$CONFIG_DIR/machines/1-123456789.toml"; then
    echo "instance pick leaked toggle to first instance" >&2
    exit 1
  fi
  if grep -Fq "second-secret-machine-key" "$stdout_path" "$stderr_path"; then
    echo "menu output leaked the second machine key" >&2
    exit 1
  fi

  # Bind flow must refuse a plaintext panel address before asking for
  # the key, and must not echo a key it was given.
  printf '2\nhttp://panel.example.com\n\n0\n' \
    | PATH="$fake_bin:$PATH" NODERS_MENU_FORCE=1 \
      NODERS_FAKE_SYSTEMCTL_LOG="$tmp_root/systemctl.log" \
      "$PREFIX/bin/noders" >"$stdout_path" 2>"$stderr_path"
  assert_contains "面板地址必须以 https:// 开头" "$stderr_path" "bind accepted plaintext panel api"

  # Real terminal (pty): status values must carry ANSI colors. The
  # colorize helper runs inside $(...), so this guards against
  # deciding tty-ness on the substituted pipe instead of real stdout.
  if command -v script >/dev/null 2>&1; then
    printf '0\n' | PATH="$fake_bin:$PATH" \
      NODERS_FAKE_SYSTEMCTL_LOG="$tmp_root/systemctl.log" \
      script -qec "$PREFIX/bin/noders" /dev/null >"$stdout_path" 2>"$stderr_path"
    if ! grep -q $'\033\\[32m' "$stdout_path"; then
      echo "menu status not green on a real terminal" >&2
      exit 1
    fi
    if ! grep -q $'\033\\[31m' "$stdout_path"; then
      echo "menu status not red on a real terminal" >&2
      exit 1
    fi
  fi

  # EOF at the menu prompt exits cleanly instead of looping.
  printf '' | PATH="$fake_bin:$PATH" NODERS_MENU_FORCE=1 \
    NODERS_FAKE_SYSTEMCTL_LOG="$tmp_root/systemctl.log" \
    "$PREFIX/bin/noders" >"$stdout_path" 2>"$stderr_path"
  assert_contains "已退出菜单" "$stdout_path" "menu did not exit on EOF"
)

test_rsnode_manager_and_legacy_link() (
  local tmp_root fake_bin unit_path stdout_path stderr_path
  tmp_root="$(mktemp -d)"
  SERVICE_NAME="noders-ci-rsnode"
  LEGACY_SERVICE_NAME="noders-anytls-ci-rsnode"
  unit_path="/etc/systemd/system/${SERVICE_NAME}-1-123456789.service"
  cleanup_rsnode_test() {
    rm -f "$unit_path"
    rm -rf "$tmp_root"
  }
  trap cleanup_rsnode_test EXIT

  PREFIX="$tmp_root/prefix"
  CONFIG_DIR="$tmp_root/config"
  STATE_DIR="$tmp_root/state"
  LOG_DIR="$tmp_root/log"
  RUN_DIR="$tmp_root/run"
  install -d "$CONFIG_DIR/machines" "$STATE_DIR" "$LOG_DIR" "$RUN_DIR" /etc/systemd/system
  cat > "$CONFIG_DIR/machines/1-123456789.toml" <<'EOF'
[panel]
type = "xboard"
api = "https://panel.example.com"
key = "super-secret-machine-key"
machine_id = 1
EOF
  : > "$unit_path"

  fake_bin="$tmp_root/fake-bin"
  mkdir -p "$fake_bin"
  make_fake_command "$fake_bin/systemctl" '#!/usr/bin/env bash
case "$1" in
  is-active) echo active ;;
  is-enabled) echo enabled ;;
  *) echo "systemctl $*" >> "$NODERS_FAKE_SYSTEMCTL_LOG" ;;
esac'
  : > "$tmp_root/systemctl.log"
  stdout_path="$tmp_root/stdout"
  stderr_path="$tmp_root/stderr"

  # Install creates the real manager script at bin/rsnode and a
  # relative legacy symlink bin/noders -> rsnode next to it; both
  # names keep working.
  install_management_support "$ROOT_DIR/scripts"
  [[ -f "$PREFIX/bin/rsnode" && ! -L "$PREFIX/bin/rsnode" ]] || {
    echo "install did not create the real rsnode manager script" >&2
    exit 1
  }
  [[ -L "$PREFIX/bin/noders" ]] || {
    echo "install did not create the legacy noders symlink" >&2
    exit 1
  }
  assert_equals "rsnode" "$(readlink "$PREFIX/bin/noders")" "noders symlink target is not the relative manager name"
  [[ -x "$PREFIX/bin/rsnode" && -x "$PREFIX/bin/noders" ]] || {
    echo "rsnode/noders manager is not executable" >&2
    exit 1
  }
  make_fake_command "$PREFIX/lib/noders/rsnode" '#!/bin/sh
printf "rsnode 0.1.56\naerion 0.1.0\n"'
  "$PREFIX/bin/noders" help >"$stdout_path" 2>"$stderr_path"
  assert_contains "noders is a legacy alias for rsnode" "$stdout_path" "noders help does not document the rsnode alias"

  # No-arg rsnode opens the menu; non-terminal gets the rsnode hint.
  printf '' | "$PREFIX/bin/rsnode" >"$stdout_path" 2>"$stderr_path"
  assert_contains "rsnode 交互菜单需要终端" "$stdout_path" "rsnode non-interactive hint wrong"
  printf '0\n' | PATH="$fake_bin:$PATH" NODERS_MENU_FORCE=1 \
    NODERS_FAKE_SYSTEMCTL_LOG="$tmp_root/systemctl.log" \
    "$PREFIX/bin/rsnode" >"$stdout_path" 2>"$stderr_path"
  assert_contains "RsNode 管理菜单" "$stdout_path" "rsnode did not open the menu"
  assert_contains "已退出菜单" "$stdout_path" "rsnode menu did not exit cleanly"
  # Menu subcommand and PATH invocation resolve the same manager.
  printf '0\n' | PATH="$PREFIX/bin:$fake_bin:$PATH" NODERS_MENU_FORCE=1 \
    NODERS_FAKE_SYSTEMCTL_LOG="$tmp_root/systemctl.log" \
    rsnode menu >"$stdout_path" 2>"$stderr_path"
  assert_contains "RsNode 管理菜单" "$stdout_path" "rsnode menu via PATH did not open the menu"

  # Subcommands dispatch through rsnode exactly as through noders.
  PATH="$fake_bin:$PATH" NODERS_FAKE_SYSTEMCTL_LOG="$tmp_root/systemctl.log" \
    "$PREFIX/bin/rsnode" status >"$stdout_path" 2>"$stderr_path"
  assert_contains "状态：已运行" "$stdout_path" "rsnode status wrong"
  "$PREFIX/bin/rsnode" list >"$stdout_path" 2>"$stderr_path"
  assert_contains "https://panel.example.com" "$stdout_path" "rsnode list did not show panel api"
  if grep -Fq "super-secret-machine-key" "$stdout_path" "$stderr_path"; then
    echo "rsnode list leaked the machine key" >&2
    exit 1
  fi
  "$PREFIX/bin/rsnode" version >"$stdout_path" 2>"$stderr_path"
  assert_contains "rsnode 0.1.56" "$stdout_path" "rsnode version wrong"
  assert_contains "aerion 0.1.0" "$stdout_path" "rsnode version missing kernel version"
  "$PREFIX/bin/rsnode" kernel >"$stdout_path" 2>"$stderr_path"
  assert_contains "Aerion 内核版本：0.1.0" "$stdout_path" "rsnode kernel wrong"
  "$PREFIX/bin/rsnode" block-ads >"$stdout_path" 2>"$stderr_path"
  assert_contains "去广告（ads）：已关闭" "$stdout_path" "rsnode block-ads status wrong"
  "$PREFIX/bin/rsnode" block-rules >"$stdout_path" 2>"$stderr_path"
  assert_contains "SMTP 25端口（smtp）：已关闭" "$stdout_path" "rsnode block-rules list wrong"
  PATH="$fake_bin:$PATH" NODERS_FAKE_SYSTEMCTL_LOG="$tmp_root/systemctl.log" \
    "$PREFIX/bin/rsnode" block-rules smtp on >"$stdout_path" 2>"$stderr_path"
  assert_contains "block_smtp = true" "$CONFIG_DIR/machines/1-123456789.toml" "smtp toggle not persisted"
  assert_contains "systemctl restart" "$tmp_root/systemctl.log" "smtp toggle did not restart service"
  if grep -Fq "super-secret-machine-key" "$stdout_path" "$stderr_path"; then
    echo "block-rules output leaked the machine key" >&2
    exit 1
  fi
  if "$PREFIX/bin/rsnode" block-rules no-such-rule on >"$stdout_path" 2>"$stderr_path"; then
    echo "rsnode block-rules accepted an unknown rule" >&2
    exit 1
  fi
  "$PREFIX/bin/rsnode" update-ads >"$stdout_path" 2>"$stderr_path"
  assert_contains "没有已开启去广告的实例" "$stdout_path" "update-ads did not skip disabled instances"
  PATH="$fake_bin:$PATH" NODERS_FAKE_SYSTEMCTL_LOG="$tmp_root/systemctl.log" \
    "$PREFIX/bin/rsnode" enable >"$stdout_path" 2>"$stderr_path"
  PATH="$fake_bin:$PATH" NODERS_FAKE_SYSTEMCTL_LOG="$tmp_root/systemctl.log" \
    "$PREFIX/bin/rsnode" disable >"$stdout_path" 2>"$stderr_path"
  assert_contains "systemctl enable ${SERVICE_NAME}-1-123456789" "$tmp_root/systemctl.log" "rsnode enable did not dispatch"
  assert_contains "systemctl disable ${SERVICE_NAME}-1-123456789" "$tmp_root/systemctl.log" "rsnode disable did not dispatch"
  if "$PREFIX/bin/rsnode" no-such-command >"$stdout_path" 2>"$stderr_path"; then
    echo "rsnode accepted an unknown command" >&2
    exit 1
  fi
  assert_contains "Unknown rsnode command: no-such-command" "$stderr_path" "rsnode unknown-command message wrong"

  # Re-running install/upgrade keeps the layout and recreates either
  # name if it was deleted.
  install_management_support "$ROOT_DIR/scripts"
  assert_equals "rsnode" "$(readlink "$PREFIX/bin/noders")" "re-install changed the legacy noders link"
  rm -f "$PREFIX/bin/noders"
  install_management_support "$ROOT_DIR/scripts"
  [[ -L "$PREFIX/bin/noders" ]] || {
    echo "re-install did not recreate a deleted noders link" >&2
    exit 1
  }
  rm -f "$PREFIX/bin/rsnode"
  install_management_support "$ROOT_DIR/scripts"
  [[ -f "$PREFIX/bin/rsnode" && ! -L "$PREFIX/bin/rsnode" ]] || {
    echo "re-install did not recreate a deleted rsnode manager" >&2
    exit 1
  }

  # Uninstall removes the manager, the legacy link and support files.
  remove_management_support
  [[ ! -e "$PREFIX/bin/rsnode" && ! -L "$PREFIX/bin/rsnode" ]] || {
    echo "uninstall left the rsnode manager behind" >&2
    exit 1
  }
  [[ ! -e "$PREFIX/bin/noders" && ! -e "$PREFIX/lib/noders" ]] || {
    echo "uninstall left manager/support files behind" >&2
    exit 1
  }

  # A foreign rsnode (regular file, foreign symlink, directory) is
  # never clobbered by install nor deleted by uninstall.
  install -d "$PREFIX/bin"
  printf 'user-owned\n' > "$PREFIX/bin/rsnode"
  install_management_support "$ROOT_DIR/scripts" >"$stdout_path" 2>"$stderr_path"
  assert_contains "not managed by RsNode" "$stderr_path" "install did not warn about foreign rsnode file"
  assert_equals "user-owned" "$(<"$PREFIX/bin/rsnode")" "install clobbered a foreign rsnode file"
  [[ -f "$PREFIX/bin/noders" && ! -L "$PREFIX/bin/noders" ]] || {
    echo "install did not degrade to a noders manager next to a foreign rsnode" >&2
    exit 1
  }
  remove_management_support >"$stdout_path" 2>"$stderr_path"
  assert_equals "user-owned" "$(<"$PREFIX/bin/rsnode")" "uninstall deleted a foreign rsnode file"
  [[ ! -e "$PREFIX/bin/noders" ]] || {
    echo "uninstall left the degraded noders manager behind" >&2
    exit 1
  }

  rm -f "$PREFIX/bin/rsnode"
  ln -s /bin/true "$PREFIX/bin/rsnode"
  install_management_support "$ROOT_DIR/scripts" >"$stdout_path" 2>"$stderr_path"
  assert_contains "not managed by RsNode" "$stderr_path" "install did not warn about foreign rsnode symlink"
  assert_equals "/bin/true" "$(readlink "$PREFIX/bin/rsnode")" "install replaced a foreign rsnode symlink"
  remove_management_support >"$stdout_path" 2>"$stderr_path"
  assert_equals "/bin/true" "$(readlink "$PREFIX/bin/rsnode")" "uninstall deleted a foreign rsnode symlink"

  rm -f "$PREFIX/bin/rsnode"
  install -d "$PREFIX/bin/rsnode"
  install_management_support "$ROOT_DIR/scripts" >"$stdout_path" 2>"$stderr_path"
  assert_contains "not managed by RsNode" "$stderr_path" "install did not warn about rsnode directory"
  [[ -d "$PREFIX/bin/rsnode" && ! -e "$PREFIX/bin/rsnode/rsnode" ]] || {
    echo "install wrote into a foreign rsnode directory" >&2
    exit 1
  }
  remove_management_support >"$stdout_path" 2>"$stderr_path"
  [[ -d "$PREFIX/bin/rsnode" ]] || {
    echo "uninstall deleted a foreign rsnode directory" >&2
    exit 1
  }
  rm -rf "$PREFIX/bin/rsnode" "$PREFIX/bin/noders"

  # A foreign noders file is likewise never clobbered or deleted;
  # the rsnode manager still installs and works.
  printf 'user-owned-noders\n' > "$PREFIX/bin/noders"
  install_management_support "$ROOT_DIR/scripts" >"$stdout_path" 2>"$stderr_path"
  assert_contains "not managed by RsNode" "$stderr_path" "install did not warn about foreign noders file"
  assert_equals "user-owned-noders" "$(<"$PREFIX/bin/noders")" "install clobbered a foreign noders file"
  [[ -f "$PREFIX/bin/rsnode" && ! -L "$PREFIX/bin/rsnode" ]] || {
    echo "install did not create the rsnode manager next to a foreign noders" >&2
    exit 1
  }
  remove_management_support >"$stdout_path" 2>"$stderr_path"
  assert_equals "user-owned-noders" "$(<"$PREFIX/bin/noders")" "uninstall deleted a foreign noders file"
  [[ ! -e "$PREFIX/bin/rsnode" ]] || {
    echo "uninstall left the rsnode manager behind next to a foreign noders" >&2
    exit 1
  }
)

test_validate_args_injection() (
  local stderr_path
  stderr_path="$(mktemp)"
  trap 'rm -f "$stderr_path"' EXIT

  # Valid binding passes, including health-port 0 (disabled).
  (
    PANEL_API="https://panel.example.com"
    PANEL_KEY="abc-123_.XYZ"
    PANEL_MACHINE_ID="1"
    UNINSTALL=0
    REMOVE_ALL=0
    XBOARD_SPECS=()
    TARGET_MACHINE_IDS=("1")
    HEALTH_PORT="0"
    HEALTH_PORT_SET=1
    ALLOW_INSECURE_PANEL=0
    PURGE=0
    validate_args
  )

  local bad_key
  for bad_key in 'a"b' 'a|b' 'a b' 'a\b' "a'b\"c"; do
    if (
      PANEL_API="https://panel.example.com"
      PANEL_KEY="$bad_key"
      PANEL_MACHINE_ID="1"
      UNINSTALL=0
      REMOVE_ALL=0
      XBOARD_SPECS=()
      TARGET_MACHINE_IDS=("1")
      HEALTH_PORT_SET=0
      ALLOW_INSECURE_PANEL=0
      PURGE=0
      validate_args
    ) 2>"$stderr_path"; then
      echo "validate_args accepted an injectable machine key" >&2
      exit 1
    fi
    if grep -Fq "$bad_key" "$stderr_path"; then
      echo "validate_args echoed the rejected machine key" >&2
      exit 1
    fi
  done

  # Plaintext panel, embedded query, machine_id 0, bad health port,
  # duplicate instance, and purge misuse are all rejected.
  local case_name
  for case_name in http query zero_id bad_health duplicate purge_no_uninstall purge_with_selector; do
    if (
      PANEL_API="https://panel.example.com"
      PANEL_KEY="good-key"
      PANEL_MACHINE_ID="1"
      UNINSTALL=0
      REMOVE_ALL=0
      XBOARD_SPECS=()
      TARGET_MACHINE_IDS=("1")
      HEALTH_PORT_SET=0
      HEALTH_PORT=""
      ALLOW_INSECURE_PANEL=0
      PURGE=0
      case "$case_name" in
        http) PANEL_API="http://panel.example.com" ;;
        query) PANEL_API="https://panel.example.com/?token=x" ;;
        zero_id) PANEL_MACHINE_ID="0"; TARGET_MACHINE_IDS=("0") ;;
        bad_health) HEALTH_PORT="65536"; HEALTH_PORT_SET=1 ;;
        duplicate)
          PANEL_API=""; PANEL_KEY=""; PANEL_MACHINE_ID=""
          TARGET_MACHINE_IDS=()
          XBOARD_SPECS=("https://panel.example.com|good-key|1" "https://panel.example.com|other-key|1")
          ;;
        purge_no_uninstall) PURGE=1 ;;
        purge_with_selector)
          PANEL_API=""; PANEL_KEY=""; PANEL_MACHINE_ID="1"
          UNINSTALL=1; PURGE=1
          ;;
      esac
      validate_args
    ) 2>/dev/null; then
      echo "validate_args accepted invalid case: $case_name" >&2
      exit 1
    fi
  done

  # http is allowed only with the explicit insecure opt-in.
  (
    PANEL_API="http://127.0.0.1:8080"
    PANEL_KEY="good-key"
    PANEL_MACHINE_ID="1"
    UNINSTALL=0
    REMOVE_ALL=0
    XBOARD_SPECS=()
    TARGET_MACHINE_IDS=("1")
    HEALTH_PORT_SET=0
    ALLOW_INSECURE_PANEL=1
    PURGE=0
    validate_args
  )
)

test_cli_forms() (
  local tmp_root fake_bin unit_path stdout_path stderr_path
  tmp_root="$(mktemp -d)"
  SERVICE_NAME="noders-ci-cli"
  LEGACY_SERVICE_NAME="noders-anytls-ci-cli"
  unit_path="/etc/systemd/system/${SERVICE_NAME}-1-123456789.service"
  cleanup_cli_test() {
    rm -f "$unit_path"
    rm -rf "$tmp_root"
  }
  trap cleanup_cli_test EXIT

  PREFIX="$tmp_root/prefix"
  CONFIG_DIR="$tmp_root/config"
  STATE_DIR="$tmp_root/state"
  LOG_DIR="$tmp_root/log"
  RUN_DIR="$tmp_root/run"
  install -d "$CONFIG_DIR/machines" "$STATE_DIR" "$LOG_DIR" "$RUN_DIR" /etc/systemd/system
  cat > "$CONFIG_DIR/machines/1-123456789.toml" <<'EOF'
health_port = 65531

[panel]
type = "xboard"
api = "https://panel.example.com"
key = "super-secret-machine-key"
machine_id = 1
EOF
  : > "$unit_path"
  install_management_support "$ROOT_DIR/scripts"
  make_fake_binary_stub "$PREFIX/lib/noders/rsnode"
  # Stub the upgrade helper to observe alias dispatch without network.
  make_fake_command "$PREFIX/lib/noders/upgrade.sh" '#!/usr/bin/env bash
echo "upgrade-stub $*"'

  fake_bin="$tmp_root/fake-bin"
  mkdir -p "$fake_bin"
  make_fake_command "$fake_bin/systemctl" '#!/usr/bin/env bash
case "$1" in
  is-active) echo active ;;
  is-enabled) echo enabled ;;
  *) echo "systemctl $*" >> "$NODERS_FAKE_SYSTEMCTL_LOG" ;;
esac'
  make_fake_command "$fake_bin/journalctl" '#!/usr/bin/env bash
echo "journalctl $*"'
  : > "$tmp_root/systemctl.log"
  stdout_path="$tmp_root/stdout"
  stderr_path="$tmp_root/stderr"
  run_cli() {
    PATH="$fake_bin:$PATH" NODERS_FAKE_SYSTEMCTL_LOG="$tmp_root/systemctl.log" \
      "$PREFIX/bin/rsnode" "$@"
  }

  run_cli help >"$stdout_path" 2>"$stderr_path"
  assert_contains "upgrade [--version" "$stdout_path" "help missing upgrade alias"
  assert_contains "service status|start|stop|restart|enable|disable|logs" "$stdout_path" "help missing service form"
  assert_contains "instance get <id>" "$stdout_path" "help missing instance get"
  assert_contains "uninstall [--purge] [--yes]" "$stdout_path" "help missing purge uninstall"

  run_cli list --output json >"$stdout_path" 2>"$stderr_path"
  python3 -m json.tool "$stdout_path" >/dev/null
  assert_contains '"id": "1-123456789"' "$stdout_path" "list json missing id"
  assert_contains '"mode": "machine"' "$stdout_path" "list json missing mode"
  assert_contains '"panel": "https://panel.example.com"' "$stdout_path" "list json missing panel"
  assert_contains '"target": "machine_id=1"' "$stdout_path" "list json missing target"
  assert_contains '"service": "active"' "$stdout_path" "list json missing service state"
  assert_contains '"health": "ok"' "$stdout_path" "list json missing health state"
  if grep -Fq "super-secret-machine-key" "$stdout_path" "$stderr_path"; then
    echo "list json leaked the machine key" >&2
    exit 1
  fi
  run_cli instance list --output=json >"$stdout_path" 2>"$stderr_path"
  assert_contains '"id": "1-123456789"' "$stdout_path" "instance list json wrong"
  run_cli instance get 1-123456789 --output json >"$stdout_path" 2>"$stderr_path"
  assert_contains '"target": "machine_id=1"' "$stdout_path" "instance get by id wrong"
  run_cli instance get 1 >"$stdout_path" 2>"$stderr_path"
  assert_contains "1-123456789" "$stdout_path" "instance get by machine id wrong"
  if run_cli instance get no-such-id >"$stdout_path" 2>"$stderr_path"; then
    echo "instance get accepted a missing id" >&2
    exit 1
  fi
  if run_cli list --output yaml >"$stdout_path" 2>"$stderr_path"; then
    echo "list accepted an unknown output format" >&2
    exit 1
  fi
  # Ambiguous machine id must error instead of guessing.
  cp "$CONFIG_DIR/machines/1-123456789.toml" "$CONFIG_DIR/machines/1-987654321.toml"
  if run_cli instance get 1 >"$stdout_path" 2>"$stderr_path"; then
    echo "instance get accepted an ambiguous machine id" >&2
    exit 1
  fi
  assert_contains "matches multiple instances" "$stderr_path" "ambiguous get message wrong"
  rm -f "$CONFIG_DIR/machines/1-987654321.toml"

  run_cli service status >"$stdout_path" 2>"$stderr_path"
  run_cli service start >"$stdout_path" 2>"$stderr_path"
  run_cli service stop >"$stdout_path" 2>"$stderr_path"
  run_cli service restart >"$stdout_path" 2>"$stderr_path"
  run_cli service enable >"$stdout_path" 2>"$stderr_path"
  run_cli service disable >"$stdout_path" 2>"$stderr_path"
  local action
  for action in status start stop restart enable disable; do
    assert_contains "systemctl $action" "$tmp_root/systemctl.log" "service $action did not dispatch"
  done
  run_cli service logs -n 5 >"$stdout_path" 2>"$stderr_path"
  assert_contains "journalctl --no-pager -n 5" "$stdout_path" "service logs did not dispatch"
  run_cli service logs >"$stdout_path" 2>"$stderr_path"
  assert_contains "journalctl --no-pager -n 100 -f" "$stdout_path" "service logs does not follow by default"
  if run_cli service bogus >"$stdout_path" 2>"$stderr_path"; then
    echo "service accepted an unknown subcommand" >&2
    exit 1
  fi

  run_cli upgrade --version v9.9.9 --no-restart >"$stdout_path" 2>"$stderr_path"
  assert_contains "upgrade-stub --prefix $PREFIX --config-dir $CONFIG_DIR --state-dir $STATE_DIR --log-dir $LOG_DIR --run-dir $RUN_DIR --openrc-dir /etc/init.d --version v9.9.9 --no-restart" \
    "$stdout_path" "upgrade alias did not dispatch to upgrade helper"

  run_cli health >"$stdout_path" 2>"$stderr_path"
  assert_contains "1-123456789	ok	port 65531" "$stdout_path" "health output wrong"
  if NODERS_FAKE_HEALTH=fail run_cli health >"$stdout_path" 2>"$stderr_path"; then
    echo "health command succeeded while endpoint was down" >&2
    exit 1
  fi
  assert_contains "down" "$stdout_path" "health down output wrong"
  sed -i 's/health_port = 65531/health_port = 0/' "$CONFIG_DIR/machines/1-123456789.toml"
  run_cli health >"$stdout_path" 2>"$stderr_path"
  assert_contains "disabled" "$stdout_path" "health disabled output wrong"
)

test_install_panel_validation_and_health_port() (
  local tmp_root bundle_root stdout_path stderr_path config_path
  tmp_root="$(mktemp -d)"
  trap 'rm -rf "$tmp_root"' EXIT
  bundle_root="$tmp_root/bundle"
  prepare_fake_release_bundle "$bundle_root"
  stdout_path="$tmp_root/stdout"
  stderr_path="$tmp_root/stderr"

  # Panel validation failure aborts before anything is installed.
  if NODERS_FAKE_PANEL_CHECK=fail bash "$bundle_root/install.sh" \
      --prefix "$tmp_root/prefix" --config-dir "$tmp_root/config" --state-dir "$tmp_root/state" \
      --api https://panel.example.com --key super-secret-machine-key --machine-id 1 \
      --no-service >"$stdout_path" 2>"$stderr_path"; then
    echo "install succeeded despite panel validation failure" >&2
    exit 1
  fi
  assert_contains "Install aborted before changing anything" "$stderr_path" "panel validation abort message wrong"
  [[ ! -e "$tmp_root/prefix/bin/rsnode" ]] || {
    echo "install wrote the manager despite panel validation failure" >&2
    exit 1
  }
  if grep -Fq "super-secret-machine-key" "$stdout_path" "$stderr_path"; then
    echo "install output leaked the machine key" >&2
    exit 1
  fi

  # Injectable key is rejected before panel validation, never echoed.
  if bash "$bundle_root/install.sh" \
      --prefix "$tmp_root/prefix" --config-dir "$tmp_root/config" --state-dir "$tmp_root/state" \
      --api https://panel.example.com --key 'bad"key' --machine-id 1 \
      --no-service >"$stdout_path" 2>"$stderr_path"; then
    echo "install accepted an injectable machine key" >&2
    exit 1
  fi
  if grep -Fq 'bad"key' "$stdout_path" "$stderr_path"; then
    echo "install echoed the rejected machine key" >&2
    exit 1
  fi

  # Explicit health port is written; config stays 0600.
  bash "$bundle_root/install.sh" \
    --prefix "$tmp_root/prefix" --config-dir "$tmp_root/config" --state-dir "$tmp_root/state" \
    --api https://panel.example.com --key super-secret-machine-key --machine-id 1 \
    --health-port 65440 --no-service >"$stdout_path" 2>"$stderr_path"
  config_path="$tmp_root/config/machines/$(machine_instance_id https://panel.example.com 1).toml"
  assert_contains "health_port = 65440" "$config_path" "explicit health port not written"
  assert_equals "600" "$(stat -c %a "$config_path")" "config mode is not 600"
  if grep -Fq "super-secret-machine-key" "$stdout_path" "$stderr_path"; then
    echo "install summary leaked the machine key" >&2
    exit 1
  fi

  # A second instance without an explicit port gets a distinct one.
  bash "$bundle_root/install.sh" \
    --prefix "$tmp_root/prefix" --config-dir "$tmp_root/config" --state-dir "$tmp_root/state" \
    --api https://panel.example.com --key second-secret-key --machine-id 2 \
    --no-service >"$stdout_path" 2>"$stderr_path"
  local second_config
  second_config="$tmp_root/config/machines/$(machine_instance_id https://panel.example.com 2).toml"
  assert_contains "health_port = 65530" "$second_config" "second instance health port not allocated distinctly"

  # An explicit health port already used by another instance is
  # rejected instead of masking that instance's health.
  if bash "$bundle_root/install.sh" \
      --prefix "$tmp_root/prefix" --config-dir "$tmp_root/config" --state-dir "$tmp_root/state" \
      --api https://panel.example.com --key fourth-secret-key --machine-id 4 \
      --health-port 65440 --no-service >"$stdout_path" 2>"$stderr_path"; then
    echo "install accepted a colliding explicit health port" >&2
    exit 1
  fi
  assert_contains "already used by instance" "$stderr_path" "health port collision message wrong"

  # --health-port 0 disables; --skip-panel-check allows offline install.
  NODERS_FAKE_PANEL_CHECK=fail bash "$bundle_root/install.sh" \
    --prefix "$tmp_root/prefix" --config-dir "$tmp_root/config" --state-dir "$tmp_root/state" \
    --api https://panel.example.com --key third-secret-key --machine-id 3 \
    --health-port 0 --skip-panel-check --no-service >"$stdout_path" 2>"$stderr_path"
  assert_contains "health_port = 0" \
    "$tmp_root/config/machines/$(machine_instance_id https://panel.example.com 3).toml" \
    "health port 0 not written"
  assert_contains "panel binding check skipped" "$stderr_path" "skip-panel-check warning missing"
)

test_menu_uninstall_preserve_purge_reinstall() (
  local tmp_root bundle_root fake_bin unit_path stdout_path stderr_path instance_id config_path
  tmp_root="$(mktemp -d)"
  SERVICE_NAME="noders-ci-uninst"
  LEGACY_SERVICE_NAME="noders-anytls-ci-uninst"
  instance_id="$(machine_instance_id https://panel.example.com 1)"
  unit_path="/etc/systemd/system/${SERVICE_NAME}-${instance_id}.service"
  cleanup_uninstall_test() {
    rm -f "$unit_path"
    rm -rf "$tmp_root"
  }
  trap cleanup_uninstall_test EXIT

  PREFIX="$tmp_root/prefix"
  CONFIG_DIR="$tmp_root/config"
  STATE_DIR="$tmp_root/state"
  LOG_DIR="$tmp_root/log"
  RUN_DIR="$tmp_root/run"
  install -d "$CONFIG_DIR/machines" "$STATE_DIR" "$LOG_DIR" "$RUN_DIR" /etc/systemd/system
  config_path="$CONFIG_DIR/machines/${instance_id}.toml"
  cat > "$config_path" <<'EOF'
health_port = 65533

[panel]
type = "xboard"
api = "https://panel.example.com"
key = "super-secret-machine-key"
machine_id = 1

[routing]
block_ads = true
EOF
  chmod 600 "$config_path"
  echo "state-data" > "$STATE_DIR/state.txt"
  : > "$unit_path"
  install_management_support "$ROOT_DIR/scripts"
  make_fake_binary_stub "$PREFIX/lib/noders/rsnode"
  cp "$config_path" "$tmp_root/config.before"

  fake_bin="$tmp_root/fake-bin"
  mkdir -p "$fake_bin"
  make_fake_command "$fake_bin/systemctl" '#!/usr/bin/env bash
case "$1" in
  is-active) echo active ;;
  is-enabled) echo enabled ;;
  *) echo "systemctl $*" >> "$NODERS_FAKE_SYSTEMCTL_LOG" ;;
esac'
  : > "$tmp_root/systemctl.log"
  stdout_path="$tmp_root/stdout"
  stderr_path="$tmp_root/stderr"
  run_menu() {
    PATH="$fake_bin:$PATH" NODERS_MENU_FORCE=1 \
      NODERS_FAKE_SYSTEMCTL_LOG="$tmp_root/systemctl.log" \
      "$PREFIX/bin/rsnode"
  }

  # Menu 12: choose purge, then cancel at the final confirmation.
  printf '11\ny\nn\n\n0\n' | run_menu >"$stdout_path" 2>"$stderr_path"
  assert_contains "清除后所有绑定配置和密钥都将丢失" "$stdout_path" "menu 11 did not ask purge vs preserve"
  assert_contains "已取消" "$stdout_path" "menu 11 cancel not reported"
  [[ -f "$config_path" && -f "$unit_path" ]] || {
    echo "cancelled menu uninstall removed files" >&2
    exit 1
  }

  # Menu 12: preserve config (default No), confirm uninstall.
  printf '11\n\ny\n' | run_menu >"$stdout_path" 2>"$stderr_path"
  assert_contains "配置将保留" "$stdout_path" "menu 11 preserve message missing"
  assert_contains "Config preserved" "$stdout_path" "preserve uninstall summary missing"
  [[ -f "$config_path" && -f "$STATE_DIR/state.txt" ]] || {
    echo "preserve uninstall deleted config or state" >&2
    exit 1
  }
  [[ ! -e "$unit_path" && ! -e "$PREFIX/bin/noders" && ! -e "$PREFIX/bin/rsnode" && ! -e "$PREFIX/lib/noders" ]] || {
    echo "preserve uninstall left unit/manager/link/binary behind" >&2
    exit 1
  }
  if grep -Fq "super-secret-machine-key" "$stdout_path" "$stderr_path"; then
    echo "uninstall output leaked the machine key" >&2
    exit 1
  fi

  # Reinstall with the same binding reuses the preserved config
  # byte-for-byte (routing toggle and health port survive).
  bundle_root="$tmp_root/bundle"
  prepare_fake_release_bundle "$bundle_root"
  PATH="$fake_bin:$PATH" NODERS_FAKE_SYSTEMCTL_LOG="$tmp_root/systemctl.log" \
    bash "$bundle_root/install.sh" \
      --prefix "$PREFIX" --config-dir "$CONFIG_DIR" --state-dir "$STATE_DIR" \
      --api https://panel.example.com --key super-secret-machine-key --machine-id 1 \
      --no-service >"$stdout_path" 2>"$stderr_path"
  assert_contains "Reusing existing config" "$stdout_path" "reinstall did not reuse preserved config"
  cmp "$tmp_root/config.before" "$config_path"

  # Bare CLI uninstall asks and can be cancelled.
  printf 'n\n' | PATH="$fake_bin:$PATH" NODERS_FAKE_SYSTEMCTL_LOG="$tmp_root/systemctl.log" \
    "$PREFIX/bin/rsnode" uninstall >"$stdout_path" 2>"$stderr_path"
  assert_contains "Uninstall cancelled" "$stdout_path" "bare uninstall cancel not reported"
  [[ -f "$config_path" ]] || {
    echo "cancelled bare uninstall deleted config" >&2
    exit 1
  }

  # --purge --yes deletes config and state too.
  PATH="$fake_bin:$PATH" NODERS_FAKE_SYSTEMCTL_LOG="$tmp_root/systemctl.log" \
    "$PREFIX/bin/rsnode" uninstall --purge --yes >"$stdout_path" 2>"$stderr_path"
  [[ ! -e "$CONFIG_DIR" && ! -e "$STATE_DIR" && ! -e "$PREFIX/bin/noders" ]] || {
    echo "purge uninstall left config/state/manager behind" >&2
    exit 1
  }
)

test_install_health_rollback() (
  local tmp_root bundle_root fake_bin unit_path stdout_path stderr_path instance_id
  tmp_root="$(mktemp -d)"
  instance_id="$(machine_instance_id https://panel.example.com 1)"
  unit_path="/etc/systemd/system/noders-${instance_id}.service"
  cleanup_install_health_test() {
    rm -f "$unit_path"
    rm -rf "$tmp_root"
  }
  trap cleanup_install_health_test EXIT

  bundle_root="$tmp_root/bundle"
  prepare_fake_release_bundle "$bundle_root"
  fake_bin="$tmp_root/fake-bin"
  mkdir -p "$fake_bin"
  make_fake_command "$fake_bin/systemctl" '#!/usr/bin/env bash
echo "systemctl $*" >> "$NODERS_FAKE_SYSTEMCTL_LOG"'
  make_fake_command "$fake_bin/id" '#!/usr/bin/env bash
if [ "$1" = "-u" ]; then echo 0; else exit 0; fi'
  make_fake_command "$fake_bin/chown" '#!/usr/bin/env bash
exit 0'
  : > "$tmp_root/systemctl.log"
  stdout_path="$tmp_root/stdout"
  stderr_path="$tmp_root/stderr"

  # Unhealthy after start: install fails, units rolled back, config kept.
  if PATH="$fake_bin:$PATH" NODERS_FAKE_SYSTEMCTL_LOG="$tmp_root/systemctl.log" \
      NODERS_FAKE_HEALTH=fail NODERS_HEALTH_ATTEMPTS=2 NODERS_HEALTH_INTERVAL=0 \
      bash "$bundle_root/install.sh" \
        --prefix "$tmp_root/prefix" --config-dir "$tmp_root/config" --state-dir "$tmp_root/state" \
        --api https://panel.example.com --key super-secret-machine-key --machine-id 1 \
        >"$stdout_path" 2>"$stderr_path"; then
    echo "install succeeded despite failing health check" >&2
    exit 1
  fi
  assert_contains "Health check failed" "$stderr_path" "install health failure not reported"
  assert_contains "Rolled back" "$stderr_path" "install health rollback not reported"
  [[ ! -e "$unit_path" ]] || {
    echo "health rollback left the unit file behind" >&2
    exit 1
  }
  [[ -f "$tmp_root/config/machines/${instance_id}.toml" ]] || {
    echo "health rollback deleted the config" >&2
    exit 1
  }
  if grep -Fq "super-secret-machine-key" "$stdout_path" "$stderr_path"; then
    echo "install health output leaked the machine key" >&2
    exit 1
  fi

  # Healthy install keeps a fully hardened unit.
  PATH="$fake_bin:$PATH" NODERS_FAKE_SYSTEMCTL_LOG="$tmp_root/systemctl.log" \
    NODERS_HEALTH_ATTEMPTS=2 NODERS_HEALTH_INTERVAL=0 \
    bash "$bundle_root/install.sh" \
      --prefix "$tmp_root/prefix" --config-dir "$tmp_root/config" --state-dir "$tmp_root/state" \
      --api https://panel.example.com --key super-secret-machine-key --machine-id 1 \
      >"$stdout_path" 2>"$stderr_path"
  assert_contains "Health check ok" "$stdout_path" "install health ok not reported"
  local directive
  for directive in "UMask=0077" "PrivateTmp=true" "ProtectSystem=strict" "ProtectHome=true" \
      "NoNewPrivileges=true" "TimeoutStopSec=300" "ReadWritePaths=$tmp_root/state $tmp_root/config"; do
    assert_contains "$directive" "$unit_path" "installed unit missing hardening: $directive"
  done
)

test_upgrade_health_rollback_and_hardening() (
  local tmp_root bundle_root fake_bin unit_path stdout_path stderr_path instance_id
  tmp_root="$(mktemp -d)"
  instance_id="1-123456789"
  unit_path="/etc/systemd/system/noders-${instance_id}.service"
  cleanup_upgrade_health_test() {
    rm -f "$unit_path"
    rm -rf "$tmp_root"
  }
  trap cleanup_upgrade_health_test EXIT

  PREFIX="$tmp_root/prefix"
  CONFIG_DIR="$tmp_root/config"
  STATE_DIR="$tmp_root/state"
  install -d "$PREFIX/lib/noders" "$CONFIG_DIR/machines" "$STATE_DIR" /etc/systemd/system
  cat > "$CONFIG_DIR/machines/${instance_id}.toml" <<'EOF'
health_port = 65442

[panel]
type = "xboard"
api = "https://panel.example.com"
key = "super-secret-machine-key"
machine_id = 1
EOF
  chmod 600 "$CONFIG_DIR/machines/${instance_id}.toml"
  cat > "$unit_path" <<EOF
[Unit]
Description=NodeRS service

[Service]
Type=simple
User=customuser
Group=customuser
ExecStart=$PREFIX/lib/noders/noders $CONFIG_DIR/machines/${instance_id}.toml
EOF
  make_fake_binary_stub "$PREFIX/lib/noders/noders"
  echo "# old-binary" >> "$PREFIX/lib/noders/noders"

  bundle_root="$tmp_root/bundle"
  prepare_fake_release_bundle "$bundle_root"
  echo "# new-binary" >> "$bundle_root/rsnode"

  fake_bin="$tmp_root/fake-bin"
  mkdir -p "$fake_bin"
  make_fake_command "$fake_bin/systemctl" '#!/usr/bin/env bash
case "$1" in
  show) echo active ;;
  is-active) echo active ;;
  *) echo "systemctl $*" >> "$NODERS_FAKE_SYSTEMCTL_LOG" ;;
esac'
  : > "$tmp_root/systemctl.log"
  stdout_path="$tmp_root/stdout"
  stderr_path="$tmp_root/stderr"

  # Unhealthy upgrade rolls the binary back and keeps hardening.
  if PATH="$fake_bin:$PATH" NODERS_FAKE_SYSTEMCTL_LOG="$tmp_root/systemctl.log" \
      NODERS_FAKE_HEALTH=fail NODERS_HEALTH_ATTEMPTS=2 NODERS_HEALTH_INTERVAL=0 \
      bash "$bundle_root/upgrade.sh" \
        --prefix "$PREFIX" --config-dir "$CONFIG_DIR" --state-dir "$STATE_DIR" \
        >"$stdout_path" 2>"$stderr_path"; then
    echo "upgrade succeeded despite failing health check" >&2
    exit 1
  fi
  assert_contains "rolled back" "$stderr_path" "upgrade health rollback not reported"
  # Rollback across the rename: the old binary content is restored at
  # the new rsnode path and the unit already points there; the legacy
  # noders binary is kept until an upgrade succeeds.
  assert_contains "# old-binary" "$PREFIX/lib/noders/rsnode" "upgrade did not restore previous binary at the rsnode path"
  assert_contains "ExecStart=$PREFIX/lib/noders/rsnode" "$unit_path" "refreshed unit does not ExecStart the rsnode binary"
  [[ -e "$PREFIX/lib/noders/noders" ]] || {
    echo "rolled-back upgrade removed the legacy noders binary" >&2
    exit 1
  }
  local directive
  for directive in "UMask=0077" "PrivateTmp=true" "ProtectSystem=strict" "ProtectHome=true" \
      "User=customuser" "WorkingDirectory=$STATE_DIR"; do
    assert_contains "$directive" "$unit_path" "refreshed unit missing: $directive"
  done

  # Healthy upgrade installs the new binary.
  PATH="$fake_bin:$PATH" NODERS_FAKE_SYSTEMCTL_LOG="$tmp_root/systemctl.log" \
    NODERS_HEALTH_ATTEMPTS=2 NODERS_HEALTH_INTERVAL=0 \
    bash "$bundle_root/upgrade.sh" \
      --prefix "$PREFIX" --config-dir "$CONFIG_DIR" --state-dir "$STATE_DIR" \
      >"$stdout_path" 2>"$stderr_path"
  assert_contains "Health check ok" "$stdout_path" "upgrade health ok not reported"
  assert_contains "# new-binary" "$PREFIX/lib/noders/rsnode" "upgrade did not install new binary"
  [[ ! -e "$PREFIX/lib/noders/noders" ]] || {
    echo "healthy upgrade left the legacy noders binary behind" >&2
    exit 1
  }
  if grep -Fq "super-secret-machine-key" "$stdout_path" "$stderr_path"; then
    echo "upgrade output leaked the machine key" >&2
    exit 1
  fi
)

test_openrc_permissions() (
  local tmp_root bundle_root stdout_path stderr_path service_path
  tmp_root="$(mktemp -d)"
  trap 'rm -rf "$tmp_root"' EXIT

  PREFIX="$tmp_root/prefix"
  CONFIG_DIR="$tmp_root/config"
  STATE_DIR="$tmp_root/state"
  LOG_DIR="$tmp_root/log"
  RUN_DIR="$tmp_root/run"
  SERVICE_NAME="noders"
  service_path="$tmp_root/noders-1-123456789"
  render_openrc_service_file "$service_path" "1-123456789" "$CONFIG_DIR/machines/1-123456789.toml" noders noders
  assert_contains "checkpath --directory --owner noders:noders --mode 0700" "$service_path" \
    "openrc start_pre does not enforce 0700 directories"
  assert_contains "checkpath --file --owner noders:noders --mode 0600" "$service_path" \
    "openrc start_pre does not enforce 0600 log file"
  assert_contains "command=\"$PREFIX/lib/noders/rsnode\"" "$service_path" \
    "openrc service does not run the rsnode binary"

  bundle_root="$tmp_root/bundle"
  prepare_fake_release_bundle "$bundle_root"
  stdout_path="$tmp_root/stdout"
  stderr_path="$tmp_root/stderr"
  bash "$bundle_root/install-openrc.sh" \
    --prefix "$PREFIX" --config-dir "$CONFIG_DIR" --state-dir "$STATE_DIR" \
    --log-dir "$LOG_DIR" --run-dir "$RUN_DIR" --openrc-dir "$tmp_root/init.d" \
    --api https://panel.example.com --key super-secret-machine-key --machine-id 1 \
    --no-service >"$stdout_path" 2>"$stderr_path"
  local dir
  for dir in "$CONFIG_DIR" "$STATE_DIR" "$CONFIG_DIR/machines" "$LOG_DIR" "$RUN_DIR"; do
    assert_equals "700" "$(stat -c %a "$dir")" "openrc directory is not 0700: $dir"
  done
  # Upgrade-side repair keeps the same modes (regression guard).
  assert_contains "chmod 700" "$ROOT_DIR/scripts/upgrade.sh" "upgrade openrc repair missing 0700"
  assert_contains "chmod 600" "$ROOT_DIR/scripts/upgrade.sh" "upgrade openrc repair missing 0600 log"
)

test_node_mode_bind_and_config_cli() (
  local tmp_root bundle_root stdout_path stderr_path node_config machine_config
  tmp_root="$(mktemp -d)"
  trap 'rm -rf "$tmp_root"' EXIT
  bundle_root="$tmp_root/bundle"
  prepare_fake_release_bundle "$bundle_root"
  stdout_path="$tmp_root/stdout"
  stderr_path="$tmp_root/stderr"

  # Node-mode install: node_id written, no machine_id, 0600, no leak.
  bash "$bundle_root/install.sh" \
    --prefix "$tmp_root/prefix" --config-dir "$tmp_root/config" --state-dir "$tmp_root/state" \
    --api https://panel.example.com --key super-secret-server-token --node-id 7 --node-type vless \
    --no-service >"$stdout_path" 2>"$stderr_path"
  node_config="$tmp_root/config/machines/$(binding_instance_id https://panel.example.com 7 xboard node).toml"
  [[ -f "$node_config" ]] || { echo "node-mode config not written: $node_config" >&2; exit 1; }
  assert_contains "node_id = 7" "$node_config" "node_id not written"
  assert_contains 'node_type = "vless"' "$node_config" "node_type not written"
  if grep -Eq '^machine_id = ' "$node_config"; then
    echo "node-mode config still carries machine_id" >&2
    exit 1
  fi
  assert_equals "600" "$(stat -c %a "$node_config")" "node config mode is not 600"
  if grep -Fq "super-secret-server-token" "$stdout_path" "$stderr_path"; then
    echo "node install leaked the server token" >&2
    exit 1
  fi

  # A machine with the same numeric id coexists (distinct instance).
  bash "$bundle_root/install.sh" \
    --prefix "$tmp_root/prefix" --config-dir "$tmp_root/config" --state-dir "$tmp_root/state" \
    --api https://panel.example.com --key super-secret-machine-key --machine-id 7 \
    --no-service >"$stdout_path" 2>"$stderr_path"
  machine_config="$tmp_root/config/machines/$(machine_instance_id https://panel.example.com 7).toml"
  [[ -f "$machine_config" && -f "$node_config" ]] || {
    echo "machine/node same-id instances collided" >&2
    exit 1
  }

  # Mixed --machine/--node triplets in one install.
  bash "$bundle_root/install.sh" \
    --prefix "$tmp_root/prefix" --config-dir "$tmp_root/config" --state-dir "$tmp_root/state" \
    --machine https://panel.example.com machine-key-8 8 \
    --node https://panel.example.com server-token-9 9 \
    --no-service >"$stdout_path" 2>"$stderr_path"
  [[ -f "$tmp_root/config/machines/$(binding_instance_id https://panel.example.com 9 xboard node).toml" ]] || {
    echo "--node triplet did not install" >&2
    exit 1
  }

  # Node mode rejects pxboard and machine+node together.
  if bash "$bundle_root/install.sh" \
      --prefix "$tmp_root/prefix" --config-dir "$tmp_root/config" --state-dir "$tmp_root/state" \
      --panel-type pxboard --api https://panel.example.com --key tok --node-id 3 \
      --no-service >"$stdout_path" 2>"$stderr_path"; then
    echo "install accepted pxboard node mode" >&2
    exit 1
  fi
  if bash "$bundle_root/install.sh" \
      --prefix "$tmp_root/prefix" --config-dir "$tmp_root/config" --state-dir "$tmp_root/state" \
      --api https://panel.example.com --key tok --machine-id 3 --node-id 3 \
      --no-service >"$stdout_path" 2>"$stderr_path"; then
    echo "install accepted machine-id and node-id together" >&2
    exit 1
  fi

  # Manager views: list json mode/target, instance get, health.
  PREFIX="$tmp_root/prefix"
  CONFIG_DIR="$tmp_root/config"
  STATE_DIR="$tmp_root/state"
  LOG_DIR="$tmp_root/log"
  RUN_DIR="$tmp_root/run"
  SERVICE_NAME="noders-ci-node"
  LEGACY_SERVICE_NAME="noders-anytls-ci-node"
  install_management_support "$ROOT_DIR/scripts"
  make_fake_binary_stub "$PREFIX/lib/noders/rsnode"
  "$PREFIX/bin/rsnode" list --output json >"$stdout_path" 2>"$stderr_path"
  python3 -m json.tool "$stdout_path" >/dev/null
  assert_contains '"mode": "node"' "$stdout_path" "list json missing node mode"
  assert_contains '"target": "node_id=7"' "$stdout_path" "list json missing node target"
  if grep -Fq "super-secret-server-token" "$stdout_path" "$stderr_path"; then
    echo "list json leaked the server token" >&2
    exit 1
  fi
  "$PREFIX/bin/rsnode" instance get node-7 >"$stdout_path" 2>"$stderr_path"
  assert_contains "node_id 7" "$stdout_path" "instance get node-7 wrong"
  "$PREFIX/bin/rsnode" health node-7 >"$stdout_path" 2>"$stderr_path"
  assert_contains "ok" "$stdout_path" "health node-7 wrong"

  # bind add-node/add-machine dispatch to the helper with the token
  # in the environment only.
  make_fake_command "$PREFIX/lib/noders/install.sh" '#!/usr/bin/env bash
echo "helper $* env-key=${NODERS_PANEL_KEY:+set}"'
  make_fake_command "$PREFIX/lib/noders/install-openrc.sh" '#!/usr/bin/env bash
echo "helper-openrc $* env-key=${NODERS_PANEL_KEY:+set}"'
  "$PREFIX/bin/rsnode" bind add-node --panel-url https://panel.example.com \
    --token bind-secret-token --node-id 11 --node-type vless \
    >"$stdout_path" 2>"$stderr_path"
  assert_contains "--node-id 11" "$stdout_path" "bind add-node did not dispatch node id"
  assert_contains "env-key=set" "$stdout_path" "bind add-node token not in env"
  if grep -Fq "bind-secret-token" "$stdout_path" "$stderr_path"; then
    echo "bind add-node leaked the token" >&2
    exit 1
  fi
  BIND_TOKEN="bind-secret-token-2" "$PREFIX/bin/rsnode" bind-node \
    --panel-url https://panel.example.com --token-env BIND_TOKEN --node-id 12 \
    >"$stdout_path" 2>"$stderr_path"
  assert_contains "--node-id 12" "$stdout_path" "bind-node alias did not dispatch"
  "$PREFIX/bin/rsnode" bind add-machine --panel-url https://panel.example.com \
    --token bind-secret-token --machine-id 13 >"$stdout_path" 2>"$stderr_path"
  assert_contains "--machine-id 13" "$stdout_path" "bind add-machine did not dispatch"
  if "$PREFIX/bin/rsnode" bind add-node --panel-url https://panel.example.com \
      --token bind-secret-token >"$stdout_path" 2>"$stderr_path"; then
    echo "bind add-node accepted a missing node id" >&2
    exit 1
  fi
  if "$PREFIX/bin/rsnode" bind bogus >"$stdout_path" 2>"$stderr_path"; then
    echo "bind accepted an unknown subcommand" >&2
    exit 1
  fi

  # bind remove / remove-node / remove-machine resolve exact
  # instances; unknown bindings fail loud.
  "$PREFIX/bin/rsnode" bind remove-node --panel https://panel.example.com --node-id 7 \
    >"$stdout_path" 2>"$stderr_path"
  assert_contains "--uninstall --instance-id $(binding_instance_id https://panel.example.com 7 xboard node)" \
    "$stdout_path" "bind remove-node did not resolve the node instance"
  "$PREFIX/bin/rsnode" bind remove-machine --panel https://panel.example.com --machine-id 7 \
    >"$stdout_path" 2>"$stderr_path"
  assert_contains "--uninstall --instance-id $(machine_instance_id https://panel.example.com 7)" \
    "$stdout_path" "bind remove-machine did not resolve the machine instance"
  if "$PREFIX/bin/rsnode" bind remove no-such-instance >"$stdout_path" 2>"$stderr_path"; then
    echo "bind remove accepted a missing instance" >&2
    exit 1
  fi
  assert_contains "binding not found" "$stderr_path" "bind remove missing message wrong"
  if "$PREFIX/bin/rsnode" bind remove '../etc/passwd' >"$stdout_path" 2>"$stderr_path"; then
    echo "bind remove accepted a path-traversal instance id" >&2
    exit 1
  fi

  # config init/check/health-port dispatch; token via env only.
  "$PREFIX/bin/rsnode" config init --mode node --panel-url https://panel.example.com \
    --token init-secret-token --node-id 21 >"$stdout_path" 2>"$stderr_path"
  assert_contains "INSTANCE_ID=$(binding_instance_id https://panel.example.com 21 xboard node)" \
    "$stdout_path" "config init did not print the node instance id"
  assert_contains "env-token=set" "$stdout_path" "config init token not in env"
  if grep -Fq "init-secret-token" "$stdout_path" "$stderr_path"; then
    echo "config init leaked the token" >&2
    exit 1
  fi
  "$PREFIX/bin/rsnode" config health-port --config "$node_config" \
    >"$stdout_path" 2>"$stderr_path"
  assert_contains "65530" "$stdout_path" "config health-port wrong"
  "$PREFIX/bin/rsnode" config check "$node_config" >"$stdout_path" 2>"$stderr_path"
  assert_contains "config ok" "$stdout_path" "config check wrong"

  # Uninstall by node id removes only node instances with that id.
  bash "$bundle_root/install.sh" \
    --prefix "$tmp_root/prefix" --config-dir "$tmp_root/config" --state-dir "$tmp_root/state" \
    --uninstall --node-id 9 --yes >"$stdout_path" 2>"$stderr_path"
  [[ ! -f "$tmp_root/config/machines/$(binding_instance_id https://panel.example.com 9 xboard node).toml" ]] || {
    echo "uninstall --node-id kept the node config" >&2
    exit 1
  }
  [[ -f "$machine_config" ]] || {
    echo "uninstall --node-id removed a machine instance" >&2
    exit 1
  }
)


test_install_only_no_binding() (
  local tmp_root bundle_root stdout_path stderr_path
  tmp_root="$(mktemp -d)"
  trap 'rm -rf "$tmp_root"' EXIT
  bundle_root="$tmp_root/bundle"
  prepare_fake_release_bundle "$bundle_root"
  stdout_path="$tmp_root/stdout"
  stderr_path="$tmp_root/stderr"

  # xbnode pattern: no binding arguments installs binary + manager
  # only, prompts for nothing (stdin closed), writes no instance
  # config, and tells the user to bind from the rsnode menu.
  bash "$bundle_root/install.sh" \
    --prefix "$tmp_root/prefix" --config-dir "$tmp_root/config" --state-dir "$tmp_root/state" \
    --no-service </dev/null >"$stdout_path" 2>"$stderr_path"
  assert_contains "仅安装二进制，未绑定面板" "$stdout_path" "install-only summary missing"
  assert_contains "选 1 绑定节点" "$stdout_path" "install-only node bind hint missing"
  assert_contains "选 2 绑定机器" "$stdout_path" "install-only machine bind hint missing"
  [[ -x "$tmp_root/prefix/lib/noders/rsnode" ]] || {
    echo "install-only did not install the binary" >&2
    exit 1
  }
  [[ ! -e "$tmp_root/prefix/lib/noders/noders" ]] || {
    echo "install-only left a legacy noders binary behind" >&2
    exit 1
  }
  [[ -x "$tmp_root/prefix/bin/rsnode" && -x "$tmp_root/prefix/bin/noders" ]] || {
    echo "install-only did not install the rsnode manager" >&2
    exit 1
  }
  if compgen -G "$tmp_root/config/machines/*.toml" >/dev/null; then
    echo "install-only wrote an instance config without a binding" >&2
    exit 1
  fi

  # Unbound menu footer mirrors xbnode: 未启动 / 否 / 关闭, never 未知.
  printf '0\n' | NODERS_MENU_FORCE=1 "$tmp_root/prefix/bin/rsnode" \
    >"$stdout_path" 2>"$stderr_path"
  assert_contains "RsNode 状态：未启动" "$stdout_path" "unbound footer status wrong"
  assert_contains "是否开机自启：否" "$stdout_path" "unbound footer autostart wrong"
  assert_contains "去广告：关闭" "$stdout_path" "unbound footer ads toggle wrong"
  assert_contains "BT协议：关闭" "$stdout_path" "unbound footer bt toggle wrong"
  if grep -Fq "未知" "$stdout_path"; then
    echo "unbound menu footer still shows 未知" >&2
    exit 1
  fi

  # Re-running install-only preserves an existing instance config.
  install -d "$tmp_root/config/machines"
  printf '[panel]\ntype = "xboard"\n' > "$tmp_root/config/machines/keep.toml"
  bash "$bundle_root/install.sh" \
    --prefix "$tmp_root/prefix" --config-dir "$tmp_root/config" --state-dir "$tmp_root/state" \
    --no-service </dev/null >"$stdout_path" 2>"$stderr_path"
  assert_contains "已有实例配置已保留" "$stdout_path" "install-only preserved-config note missing"
  [[ -f "$tmp_root/config/machines/keep.toml" ]] || {
    echo "install-only removed an existing instance config" >&2
    exit 1
  }

  # Partial binding info is still refused, not treated as install-only.
  if bash "$bundle_root/install.sh" \
      --prefix "$tmp_root/prefix" --config-dir "$tmp_root/config" --state-dir "$tmp_root/state" \
      --api https://panel.example.com --no-service </dev/null >"$stdout_path" 2>"$stderr_path"; then
    echo "install accepted a partial binding (api without key/id)" >&2
    exit 1
  fi
  if bash "$bundle_root/install.sh" \
      --prefix "$tmp_root/prefix" --config-dir "$tmp_root/config" --state-dir "$tmp_root/state" \
      --node-type vless --no-service </dev/null >"$stdout_path" 2>"$stderr_path"; then
    echo "install accepted --node-type without a node binding" >&2
    exit 1
  fi
)

# Rename migration: an install made before the noders -> rsnode
# rename (support/noders binary, unit ExecStart on the old path,
# real manager at bin/noders with bin/rsnode symlinking to it) must
# migrate cleanly via upgrade, via install-only, and via a binding
# install (the menu bind path), ending with the rsnode binary, the
# old binary removed, units ExecStart-ing the new path, and the
# manager layout flipped.
test_rename_migration_from_old_layout() (
  local tmp_root bundle_root fake_bin stdout_path stderr_path
  local unit1 unit2 prefix2 config2 state2 prefix3 config3 state3
  tmp_root="$(mktemp -d)"
  unit1="/etc/systemd/system/noders-1-123456789.service"
  unit2="/etc/systemd/system/noders-2-987654321.service"
  cleanup_migration_test() {
    rm -f "$unit1" "$unit2"
    rm -rf "$tmp_root"
  }
  trap cleanup_migration_test EXIT

  bundle_root="$tmp_root/bundle"
  prepare_fake_release_bundle "$bundle_root"
  echo "# new-binary" >> "$bundle_root/rsnode"
  fake_bin="$tmp_root/fake-bin"
  mkdir -p "$fake_bin"
  make_fake_command "$fake_bin/systemctl" '#!/usr/bin/env bash
case "$1" in
  show) echo active ;;
  is-active) echo active ;;
  is-enabled) echo enabled ;;
  *) echo "systemctl $*" >> "$NODERS_FAKE_SYSTEMCTL_LOG" ;;
esac'
  make_fake_command "$fake_bin/id" '#!/usr/bin/env bash
if [ "$1" = "-u" ]; then echo 0; else exit 0; fi'
  make_fake_command "$fake_bin/chown" '#!/usr/bin/env bash
exit 0'
  : > "$tmp_root/systemctl.log"
  stdout_path="$tmp_root/stdout"
  stderr_path="$tmp_root/stderr"

  make_old_layout() {
    # $1 = prefix, $2 = config dir, $3 = instance id, $4 = unit path
    install -d "$1/bin" "$1/lib/noders" "$2/machines" /etc/systemd/system
    make_fake_binary_stub "$1/lib/noders/noders"
    echo "# old-binary" >> "$1/lib/noders/noders"
    printf '#!/usr/bin/env bash\nPROG_NAME="rsnode"\n' > "$1/bin/noders"
    chmod 0755 "$1/bin/noders"
    ln -sf noders "$1/bin/rsnode"
    cat > "$2/machines/$3.toml" <<EOF
health_port = 0

[panel]
type = "xboard"
api = "https://panel.example.com"
key = "bind-key"
machine_id = ${3%%-*}
EOF
    chmod 600 "$2/machines/$3.toml"
    cat > "$4" <<EOF
[Unit]
Description=NodeRS service

[Service]
Type=simple
User=customuser
Group=customuser
ExecStart=$1/lib/noders/noders $2/machines/$3.toml
EOF
  }

  assert_migrated() {
    # $1 = prefix, $2 = unit path
    assert_contains "# new-binary" "$1/lib/noders/rsnode" "migration did not install the new rsnode binary"
    [[ ! -e "$1/lib/noders/noders" ]] || {
      echo "migration left the legacy noders binary behind" >&2
      exit 1
    }
    assert_contains "ExecStart=$1/lib/noders/rsnode" "$2" "migration did not rewrite unit ExecStart to the rsnode binary"
    [[ -f "$1/bin/rsnode" && ! -L "$1/bin/rsnode" ]] || {
      echo "migration did not flip bin/rsnode to the real manager script" >&2
      exit 1
    }
    assert_contains "RsNode manager script" "$1/bin/rsnode" "migrated manager script missing its marker"
    [[ -L "$1/bin/noders" && "$(readlink "$1/bin/noders")" == "rsnode" ]] || {
      echo "migration did not flip bin/noders to the legacy symlink" >&2
      exit 1
    }
  }

  # Phase A: upgrade an old-layout install.
  PREFIX="$tmp_root/prefix"
  CONFIG_DIR="$tmp_root/config"
  STATE_DIR="$tmp_root/state"
  install -d "$STATE_DIR"
  make_old_layout "$PREFIX" "$CONFIG_DIR" "1-123456789" "$unit1"
  PATH="$fake_bin:$PATH" NODERS_FAKE_SYSTEMCTL_LOG="$tmp_root/systemctl.log" \
    bash "$bundle_root/upgrade.sh" \
      --prefix "$PREFIX" --config-dir "$CONFIG_DIR" --state-dir "$STATE_DIR" \
      >"$stdout_path" 2>"$stderr_path"
  assert_migrated "$PREFIX" "$unit1"
  assert_contains "User=customuser" "$unit1" "upgrade migration dropped the customized service user"
  assert_contains "Upgraded RsNode" "$stdout_path" "upgrade summary missing RsNode display name"
  assert_contains "systemctl restart noders-1-123456789" "$tmp_root/systemctl.log" "upgrade did not restart the migrated unit"

  # Phase B: install-only (no binding) over an old-layout install.
  prefix2="$tmp_root/prefix2"
  config2="$tmp_root/config2"
  state2="$tmp_root/state2"
  install -d "$state2"
  make_old_layout "$prefix2" "$config2" "2-987654321" "$unit2"
  PATH="$fake_bin:$PATH" NODERS_FAKE_SYSTEMCTL_LOG="$tmp_root/systemctl.log" \
    bash "$bundle_root/install.sh" \
      --prefix "$prefix2" --config-dir "$config2" --state-dir "$state2" \
      --no-service </dev/null >"$stdout_path" 2>"$stderr_path"
  assert_migrated "$prefix2" "$unit2"
  assert_contains "Installed RsNode" "$stdout_path" "install-only summary missing RsNode display name"
  assert_contains "已有实例配置已保留" "$stdout_path" "install-only did not preserve the existing config"

  # Phase C: binding install (menu bind path) with a second existing
  # instance whose unit must also migrate.
  prefix3="$tmp_root/prefix3"
  config3="$tmp_root/config3"
  state3="$tmp_root/state3"
  install -d "$state3"
  make_old_layout "$prefix3" "$config3" "1-123456789" "$unit1"
  make_old_layout "$prefix3" "$config3" "2-987654321" "$unit2"
  PATH="$fake_bin:$PATH" NODERS_FAKE_SYSTEMCTL_LOG="$tmp_root/systemctl.log" \
    bash "$bundle_root/install.sh" \
      --prefix "$prefix3" --config-dir "$config3" --state-dir "$state3" \
      --api https://panel.example.com --key bind-key --machine-id 1 \
      >"$stdout_path" 2>"$stderr_path"
  assert_migrated "$prefix3" "$unit1"
  assert_contains "ExecStart=$prefix3/lib/noders/rsnode" "$unit2" "bind install did not migrate the other instance unit"
  assert_contains "Installed RsNode" "$stdout_path" "bind install summary missing RsNode display name"
)


main() {
  test_validate_args
  test_install_only_no_binding
  test_rename_migration_from_old_layout
  test_install_common_defaults_service_names
  test_management_script_filters_invalid_units
  test_upgrade_migrates_legacy_layout
  test_upgrade_removes_stale_numeric_systemd_unit
  test_install_management_support_skips_self_copy
  test_upgrade_skips_binary_self_copy
  test_rsnode_update_bootstraps_from_installed_support_dir
  test_menu_smoke
  test_rsnode_manager_and_legacy_link
  test_validate_args_injection
  test_cli_forms
  test_install_panel_validation_and_health_port
  test_menu_uninstall_preserve_purge_reinstall
  test_install_health_rollback
  test_upgrade_health_rollback_and_hardening
  test_openrc_permissions
  test_node_mode_bind_and_config_cli
}

main "$@"
