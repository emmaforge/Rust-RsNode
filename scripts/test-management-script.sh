#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(CDPATH='' cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
COMMON_LIB_PATH="$ROOT_DIR/scripts/lib/install-common.sh"

# This test writes real unit files under /etc/systemd/system and
# /etc/init.d. Require an explicit opt-in and refuse to run on a
# host that already has RsNode units, so it can never clobber a
# production install by accident.
if [[ "${RSNODE_TEST_MANAGEMENT:-0}" != "1" ]]; then
  echo "Refusing to run: set RSNODE_TEST_MANAGEMENT=1 on a disposable test host." >&2
  exit 1
fi
shopt -s nullglob
# audit18 L14: pre-rename noders units count too.
# audit19 L16: also scan custom unit dirs when the test is
# pointed at them.
existing_units=(/etc/systemd/system/rsnode*.service /etc/systemd/system/noders*.service /etc/init.d/rsnode* /etc/init.d/noders*)
if [[ -n "${OPENRC_DIR:-}" && "${OPENRC_DIR}" != "/etc/init.d" ]]; then
  existing_units+=("${OPENRC_DIR}"/rsnode* "${OPENRC_DIR}"/noders*)
fi
if [[ -n "${RSNODE_TEST_SYSTEMD_DIR:-}" ]]; then
  existing_units+=("${RSNODE_TEST_SYSTEMD_DIR}"/rsnode*.service "${RSNODE_TEST_SYSTEMD_DIR}"/noders*.service)
fi
shopt -u nullglob
if [[ ${#existing_units[@]} -gt 0 ]]; then
  # FORCE only overrides when every existing unit carries this
  # test's marker (leftover from an interrupted test run); a
  # real install's units are never clobbered, force or not.
  unmarked=0
  for unit in "${existing_units[@]}"; do
    if [[ -L "$unit" ]]; then unmarked=1; continue; fi
    grep -Fq 'rsnode-management-test' "$unit" 2>/dev/null || unmarked=1
  done
  if [[ "$unmarked" -eq 1 || "${RSNODE_TEST_MANAGEMENT_FORCE:-0}" != "1" ]]; then
    echo "Refusing to run: existing RsNode units found (${existing_units[*]}); this looks like a real install." >&2
    exit 1
  fi
fi

if [[ "$(id -u)" -ne 0 ]]; then
  echo "scripts/test-management-script.sh must run as root because it creates temporary service files under /etc/systemd/system and /etc/init.d." >&2
  exit 1
fi

# shellcheck source=/dev/null
source "$COMMON_LIB_PATH"

# audit21 M1 static regression: targeted removal in
# install-openrc.sh must scope every systemd glob by
# machine_id (an unscoped glob deleted other machines' units).
# audit22 L11: both installers, comments stripped (a comment
# mentioning machine_id must not scope a glob), line
# continuations joined, variableized systemd dir counted.
# audit23 L11: structural check in Python -- comments and
# quoted strings are stripped quote-aware (a '#' inside quotes
# is not a comment, a comment mentioning machine_id does not
# scope a glob), continuations joined, and BOTH systemd and
# OpenRC globs in targeted removal must be machine-scoped.
python3 - "$ROOT_DIR" <<'PYEOF'
import pathlib, re, sys
root = pathlib.Path(sys.argv[1])
def strip_comments(text):
    # Strip comments AND quoted-string contents (audit25
    # L21: 'machine_id' inside a quoted glob must not scope it).
    out = []
    for line in text.splitlines():
        quote, chars = None, []
        i = 0
        while i < len(line):
            ch = line[i]
            if quote:
                if ch == '\\' and quote == '"':
                    chars.append('  '); i += 2; continue
                if ch == quote:
                    quote = None
                    chars.append(ch)
                else:
                    chars.append(' ')
            elif ch in "'\"":
                quote = ch
                chars.append(ch)
            elif ch == '#' and (i == 0 or line[i-1] in ' \t'):
                break
            else:
                chars.append(ch)
            i += 1
        out.append(''.join(chars))
    return "\n".join(out)
for name in ('install.sh', 'install-openrc.sh'):
    text = (root / 'scripts' / name).read_text()
    m = re.search(r'^remove_machine_instances\(\) \{.*?^\}', text, re.M | re.S)
    if not m:
        sys.exit(f'{name}: remove_machine_instances not found')
    body = strip_comments(m.group(0)).replace('\\\n', ' ')
    for line in body.splitlines():
        if '*' not in line:
            continue
        if ('systemd/system' in line or 'SYSTEMD_DIR' in line
                or 'OPENRC_DIR' in line or '/etc/init.d' in line):
            if 'machine_id' not in line:
                sys.exit(f'{name} remove_machine_instances has an unscoped unit glob: {line.strip()}')
# audit22/23 L01/L11: PIPESTATUS capture must be real code
# (not a comment) adjacent to the wget sidecar pipeline.
common = strip_comments((root / 'scripts/lib/install-common.sh').read_text())
# audit34: strip_comments blanks quoted contents, so the
# capture reads sidecar_pipe=("   ") in stripped text;
# searching for the literal ${PIPESTATUS[@]} never matched.
_m = re.search(r'sidecar_pipe=\("\s+"\)', common)
idx = _m.start() if _m else -1
_window = common[max(0, idx-600):idx] if idx >= 0 else ''
if idx < 0 or '_wget_side' not in _window:
    sys.exit('geo wget sidecar PIPESTATUS guard missing or not by the wget pipeline')
print('M1 glob scoping + PIPESTATUS structural checks OK')
PYEOF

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
  --supported-panels) echo "xboard" ;;
  panel-check)
    if [ "${RSNODE_FAKE_PANEL_CHECK:-ok}" = "fail" ]; then
      echo "panel check failed: the panel rejected the machine key or machine id" >&2
      exit 1
    fi
    echo "panel ok" ;;
  config-check)
    if [ "${RSNODE_FAKE_CONFIG_CHECK:-ok}" = "fail" ]; then
      echo "config invalid" >&2
      exit 1
    fi
    echo "config ok" ;;
  config)
    case "$2" in
      init)
        echo "config-init $* env-token=${RSNODE_INIT_TOKEN:+set}"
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
    if [ "${RSNODE_FAKE_HEALTH:-ok}" = "fail" ]; then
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
  cp "$ROOT_DIR/config.example.toml" "$bundle_dir/config.example.toml"
  cp "$ROOT_DIR/scripts/install.sh" "$bundle_dir/install.sh"
  cp "$ROOT_DIR/scripts/install-openrc.sh" "$bundle_dir/install-openrc.sh"
  cp "$ROOT_DIR/scripts/upgrade.sh" "$bundle_dir/upgrade.sh"
  cp "$ROOT_DIR/scripts/lib/install-common.sh" "$bundle_dir/lib/install-common.sh"
  cp "$ROOT_DIR/packaging/systemd/rsnode.service" "$bundle_dir/packaging/systemd/rsnode.service"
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

  assert_equals $'rsnode\nrsnode-anytls\n/usr/local\n/etc/rsnode/anytls\n/var/lib/rsnode/anytls' "$(<"$stdout_path")" "install-common defaults did not initialize expected values"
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
  SERVICE_NAME="rsnode-ci-test"
  LEGACY_SERVICE_NAME="rsnode-anytls-ci-test"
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
} >> "$RSNODE_FAKE_SYSTEMCTL_LOG"'

  : > "${unit_dir}/${valid_unit}.service"
  : > "${unit_dir}/${invalid_unit}.service"

  stdout_path="$tmp_root/stdout"
  stderr_path="$tmp_root/stderr"
  PATH="$fake_bin:$PATH" \
    RSNODE_FAKE_SYSTEMCTL_LOG="$systemctl_log" \
    "$PREFIX/bin/rsnode" restart >"$stdout_path" 2>"$stderr_path"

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
  : > "$PREFIX/bin/${OLD_NAME}-anytls"
  chmod 0755 "$PREFIX/bin/${OLD_NAME}-anytls"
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
  if ! bash "$upgrade_path" --prefix "$PREFIX" --config-dir "$CONFIG_DIR" --state-dir "$STATE_DIR" --no-restart >"$stdout_path" 2>"$stderr_path"; then
    echo "upgrade.sh failed to migrate a legacy anytls layout" >&2
    cat "$stderr_path" >&2
    exit 1
  fi

  [[ -x "$PREFIX/lib/rsnode/rsnode" ]] || {
    echo "upgrade.sh did not install the current rsnode binary" >&2
    exit 1
  }
  [[ ! -e "$PREFIX/lib/rsnode/${OLD_NAME}" && ! -e "$PREFIX/lib/${OLD_NAME}" ]] || {
    echo "upgrade.sh left the pre-rename binary/support behind" >&2
    exit 1
  }
  # audit25 L20: --no-restart defers legacy-binary removal
  # (still-running processes keep their binary); finalize
  # on the next service-restarting run removes it.
  [[ -e "$PREFIX/bin/${OLD_NAME}-anytls" ]] || {
    echo "upgrade.sh removed the legacy anytls binary despite --no-restart" >&2
    exit 1
  }
  assert_contains "pre-rename units and directories were kept" "$stderr_path" "upgrade.sh did not report deferred migration cleanup"
  [[ -f "$CONFIG_DIR/machines/${expected_instance}.toml" ]] || {
    echo "upgrade.sh did not migrate the legacy numeric config name" >&2
    exit 1
  }
  [[ ! -e "$CONFIG_DIR/machines/3.toml" ]] || {
    echo "upgrade.sh left the legacy numeric config name behind" >&2
    exit 1
  }
  assert_contains "Migrating pre-rename layout to rsnode" "$stdout_path" "upgrade.sh did not report migration"
  [[ -f "$PREFIX/bin/rsnode" && ! -L "$PREFIX/bin/rsnode" ]] || {
    echo "upgrade.sh did not install the real rsnode manager script" >&2
    exit 1
  }
  [[ ! -e "$PREFIX/bin/${OLD_NAME}" && ! -L "$PREFIX/bin/${OLD_NAME}" ]] || {
    echo "upgrade.sh left a pre-rename manager alias behind" >&2
    exit 1
  }
  assert_contains "Upgraded RsNode" "$stdout_path" "upgrade.sh summary did not use the RsNode display name"
  assert_contains "Manager: $PREFIX/bin/rsnode" "$stdout_path" "upgrade.sh summary did not mention the rsnode manager"
)

test_upgrade_removes_stale_numeric_systemd_unit() (
  local tmp_root bundle_root fake_bin systemctl_log unit_path stderr_path stdout_path upgrade_path

  tmp_root="$(mktemp -d)"
  unit_path="/etc/systemd/system/${OLD_NAME}-998877665.service"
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
  printf '#!/usr/bin/env bash\nPROG_NAME="rsnode"\nacquire_install_lock() { :; }\n' > "$PREFIX/bin/${OLD_NAME}"
  chmod 0755 "$PREFIX/bin/${OLD_NAME}"
  ln -s "$OLD_NAME" "$PREFIX/bin/rsnode"
  cat > "$unit_path" <<'EOF'
[Unit]
Description=RsNode service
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
} >> "$RSNODE_FAKE_SYSTEMCTL_LOG"'

  bundle_root="$tmp_root/bundle"
  prepare_fake_release_bundle "$bundle_root"

  stdout_path="$tmp_root/stdout"
  stderr_path="$tmp_root/stderr"
  upgrade_path="$bundle_root/upgrade.sh"
  if ! PATH="$fake_bin:$PATH" \
    RSNODE_FAKE_SYSTEMCTL_LOG="$systemctl_log" \
    bash "$upgrade_path" --prefix "$PREFIX" --config-dir "$CONFIG_DIR" --state-dir "$STATE_DIR" --no-restart >"$stdout_path" 2>"$stderr_path"; then
    echo "upgrade.sh failed to remove stale numeric systemd unit" >&2
    cat "$stderr_path" >&2
    exit 1
  fi

  # audit13 M-J: --no-restart must not stop/remove a stale
  # unit (it may still be running); cleanup defers to the
  # next non-deferred run and the warning says so.
  [[ -e "$unit_path" ]] || {
    echo "upgrade.sh removed the stale numeric systemd unit despite --no-restart" >&2
    exit 1
  }
  # is-active/is-enabled probes are fine; stop/disable are not.
  # The fake systemctl logs one argument per line, so match
  # the verb line followed by the unit line (audit14 L-19:
  # the old same-line grep could never fire).
  local stop_context
  stop_context="$(grep -A1 -xE '\[(stop|disable)\]' "$systemctl_log" || true)"
  if grep -qxF "[${OLD_NAME}-998877665]" <<<"$stop_context"; then
    echo "upgrade.sh stopped/disabled the stale numeric systemd unit despite --no-restart" >&2
    exit 1
  fi
  assert_contains "kept stale unit: ${OLD_NAME}-998877665" "$stderr_path" "upgrade.sh did not report the kept stale unit"
  assert_contains "Migrating pre-rename layout to rsnode" "$stdout_path" "upgrade.sh did not report stale unit migration"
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
  support_dir="$PREFIX/lib/rsnode"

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
  support_dir="$prefix_dir/lib/rsnode"
  config_dir="$tmp_root/config"
  install -d "$support_dir/lib" "$support_dir/packaging/systemd" "$prefix_dir/bin" "$config_dir"

  cp "$ROOT_DIR/config.example.toml" "$support_dir/config.example.toml"
  cp "$ROOT_DIR/scripts/install.sh" "$support_dir/install.sh"
  cp "$ROOT_DIR/scripts/install-openrc.sh" "$support_dir/install-openrc.sh"
  cp "$ROOT_DIR/scripts/upgrade.sh" "$support_dir/upgrade.sh"
  cp "$ROOT_DIR/scripts/lib/install-common.sh" "$support_dir/lib/install-common.sh"
  cp "$ROOT_DIR/packaging/systemd/rsnode.service" "$support_dir/packaging/systemd/rsnode.service"
  make_fake_binary_stub "$support_dir/rsnode"

  stdout_path="$tmp_root/stdout"
  stderr_path="$tmp_root/stderr"
  if ! bash "$support_dir/upgrade.sh" --prefix "$prefix_dir" --config-dir "$config_dir" --state-dir "$tmp_root/state" --no-restart >"$stdout_path" 2>"$stderr_path"; then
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
    echo "upgrade.sh did not keep the rsnode binary in self-copy scenario" >&2
    exit 1
  }
  [[ ! -e "$support_dir/${OLD_NAME}" ]] || {
    echo "upgrade.sh left a pre-rename binary behind in self-copy scenario" >&2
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
  install -d "$PREFIX/lib/${OLD_NAME}"
  make_fake_command "$PREFIX/lib/${OLD_NAME}/${OLD_NAME}" '#!/bin/sh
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
  cat > "$fake_bin/curl" <<'FAKE_CURL_EOF'
#!/usr/bin/env bash
set -euo pipefail
out=""
url=""
wfmt=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    -o) out="$2"; shift 2 ;;
    -w) wfmt="$2"; shift 2 ;;
    http*) url="$1"; shift ;;
    *) shift ;;
  esac
done
if [[ "$url" == *rsnode-v0.1.98* ]]; then
  # Definitive 404 (audit24 L20): report the code like
  # real curl -w, so the legacy-name fallback triggers.
  [[ -n "$wfmt" ]] && printf "404"
  exit 22
elif [[ "$url" == *.sig ]]; then
  # Unsigned fake release: definitive 404 exercises the
  # https+sha256 compatibility fallback.
  : > "$out"
  printf "404"
elif [[ "$url" == *.sha256 ]]; then
  if [[ -n "${RSNODE_FAKE_SHA_NAME:-}" ]]; then
    # Signed-checksum replay shape: correct hash, wrong name.
    printf '%s  %s\n' "$(sha256sum "$RSNODE_FAKE_RELEASE_TARBALL" | awk '{print $1}')" "$RSNODE_FAKE_SHA_NAME" > "$out"
  else
    (cd "$(dirname "$RSNODE_FAKE_RELEASE_TARBALL")" && sha256sum "$(basename "$RSNODE_FAKE_RELEASE_TARBALL")") > "$out"
  fi
  # audit34: bootstrap reads %{http_code} via -w; the
  # fake must report it like real curl.
  [[ -n "$wfmt" ]] && printf "200"
else
  cp "$RSNODE_FAKE_RELEASE_TARBALL" "$out"
  [[ -n "$wfmt" ]] && printf "200"
fi
exit 0
FAKE_CURL_EOF
  chmod 0755 "$fake_bin/curl"

  stdout_path="$tmp_root/stdout"
  stderr_path="$tmp_root/stderr"
  if ! PATH="$fake_bin:$PATH" \
    RSNODE_FAKE_RELEASE_TARBALL="$tarball_path" \
    "$PREFIX/bin/rsnode" update --version v0.1.99 --no-restart >"$stdout_path" 2>"$stderr_path"; then
    echo "rsnode update failed to bootstrap release from installed support dir" >&2
    cat "$stderr_path" >&2
    exit 1
  fi

  assert_equals "v0.1.99" "$("$PREFIX/lib/rsnode/rsnode")" "rsnode update did not replace installed binary from release bundle"
  # --no-restart defers cleanup of the pre-rename support tree
  # (running processes may still use it) and says so.
  [[ -d "$PREFIX/lib/${OLD_NAME}" ]] || {
    echo "rsnode update --no-restart deleted the pre-rename support tree early" >&2
    exit 1
  }
  assert_contains "kept for the running processes" "$stderr_path" "deferred cleanup not reported"
  assert_contains "Downloading ${pkg_name}.tar.gz" "$stdout_path" "rsnode update did not download release bundle"

  # Pre-rename release: only the legacy-named asset exists;
  # the bootstrapper must fall back to the legacy asset name.
  local legacy_pkg_name legacy_tarball_path
  legacy_pkg_name="${OLD_NAME}-v0.1.98-${asset_suffix}"
  prepare_fake_release_bundle "$release_src/$legacy_pkg_name"
  make_fake_command "$release_src/$legacy_pkg_name/rsnode" '#!/bin/sh
printf "v0.1.98\n"'
  legacy_tarball_path="$tmp_root/${legacy_pkg_name}.tar.gz"
  tar -C "$release_src" -czf "$legacy_tarball_path" "$legacy_pkg_name"
  if ! PATH="$fake_bin:$PATH" \
    RSNODE_FAKE_RELEASE_TARBALL="$legacy_tarball_path" \
    "$PREFIX/bin/rsnode" update --version v0.1.98 --no-restart >"$stdout_path" 2>"$stderr_path"; then
    echo "rsnode update failed to fall back to the legacy release asset" >&2
    cat "$stderr_path" >&2
    exit 1
  fi
  assert_equals "v0.1.98" "$("$PREFIX/lib/rsnode/rsnode")" "legacy-asset update did not replace installed binary"
  assert_contains "Downloading ${legacy_pkg_name}.tar.gz" "$stdout_path" "rsnode update did not download the legacy asset"

  # Checksum-name binding: a .sha256 whose recorded name is a
  # different bundle (old version replayed under this asset
  # name) must be refused even though the hash matches.
  if PATH="$fake_bin:$PATH" \
    RSNODE_FAKE_RELEASE_TARBALL="$tarball_path" \
    RSNODE_FAKE_SHA_NAME="rsnode-v0.1.1-${asset_suffix}.tar.gz" \
    "$PREFIX/bin/rsnode" update --version v0.1.99 --no-restart >"$stdout_path" 2>"$stderr_path"; then
    echo "rsnode update accepted a checksum file naming a different bundle" >&2
    exit 1
  fi
  assert_contains "refusing to install" "$stderr_path" "checksum name mismatch not reported"
  assert_equals "v0.1.98" "$("$PREFIX/lib/rsnode/rsnode")" "checksum name mismatch still replaced the binary"
)

test_upgrade_respects_install_lock() (
  local tmp_root bundle_dir stdout_path stderr_path
  tmp_root="$(mktemp -d)"
  cleanup_lock_test() {
    rm -rf "$tmp_root"
  }
  trap cleanup_lock_test EXIT

  bundle_dir="$tmp_root/bundle"
  prepare_fake_release_bundle "$bundle_dir"
  stdout_path="$tmp_root/stdout"
  stderr_path="$tmp_root/stderr"

  # Hold the install lock in this shell; a concurrent upgrade
  # must wait, give up, and refuse instead of interleaving
  # binary replacement with the lock holder.
  exec 8>"$tmp_root/install.lock"
  # Lock hardening refuses group/other-readable lock files;
  # the fixture lock must be tight like a real one.
  chmod 600 "$tmp_root/install.lock"
  flock -x 8
  if RSNODE_LOCK_FILE="$tmp_root/install.lock" RSNODE_LOCK_WAIT=1 \
      bash "$bundle_dir/upgrade.sh" --prefix "$tmp_root/prefix" \
        --config-dir "$tmp_root/config" --state-dir "$tmp_root/state" \
        --no-restart >"$stdout_path" 2>"$stderr_path"; then
    echo "upgrade.sh ran while the install lock was held" >&2
    exit 1
  fi
  flock -u 8
  exec 8>&-
  assert_contains "Another RsNode install/update is running" "$stderr_path" \
    "upgrade.sh did not report the held install lock"

  # A stray RSNODE_INSTALL_LOCK_HELD=1 without the inherited
  # lock fd must not disable locking: the upgrade still has to
  # contend for the real lock and refuse while it is held.
  exec 8>"$tmp_root/install.lock"
  flock -x 8
  if RSNODE_INSTALL_LOCK_HELD=1 RSNODE_LOCK_FILE="$tmp_root/install.lock" \
      RSNODE_LOCK_WAIT=1 \
      bash "$bundle_dir/upgrade.sh" --prefix "$tmp_root/prefix" \
        --config-dir "$tmp_root/config" --state-dir "$tmp_root/state" \
        --no-restart >"$stdout_path" 2>"$stderr_path"; then
    echo "upgrade.sh trusted RSNODE_INSTALL_LOCK_HELD without a lock fd" >&2
    exit 1
  fi
  flock -u 8
  exec 8>&-
  assert_contains "fd 9 is not the install lock" "$stderr_path" \
    "upgrade.sh did not warn about the stray HELD marker"
)

test_menu_smoke() (
  local tmp_root fake_bin unit_path stdout_path stderr_path
  tmp_root="$(mktemp -d)"
  SERVICE_NAME="rsnode-ci-menu"
  LEGACY_SERVICE_NAME="rsnode-anytls-ci-menu"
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
  # Pre-rename binary: old path and old version line.
  # The manager must still find it and parse its version.
  install -d "$PREFIX/lib/${OLD_NAME}"
  make_fake_command "$PREFIX/lib/${OLD_NAME}/${OLD_NAME}" "#!/bin/sh
printf \"${OLD_NAME} 0.1.56\\naerion 0.1.0\\n\""

  fake_bin="$tmp_root/fake-bin"
  mkdir -p "$fake_bin"
  make_fake_command "$fake_bin/systemctl" '#!/usr/bin/env bash
case "$1" in
  is-active) echo active ;;
  is-enabled) echo enabled ;;
  *) echo "systemctl $*" >> "$RSNODE_FAKE_SYSTEMCTL_LOG" ;;
esac'
  : > "$tmp_root/systemctl.log"

  stdout_path="$tmp_root/stdout"
  stderr_path="$tmp_root/stderr"

  # Non-interactive without the test override: xbnode-style hint, exit 0.
  printf '' | "$PREFIX/bin/rsnode" >"$stdout_path" 2>"$stderr_path"
  assert_contains "rsnode 交互菜单需要终端" "$stdout_path" "menu did not print non-interactive hint"

  # Piped menu walk: status, list, version, block-ads, block-rules
  # submenu, node-bind (plaintext refusal), kernel version, invalid, exit.
  # Each action is followed by the pause prompt (empty line = back).
  printf '6\n\n7\n\n9\n\n16\n\n7\n\n\n16\n\n0\n\n1\nhttp://panel.example.com\n\n9\n\n99\n\n0\n' \
    | PATH="$fake_bin:$PATH" RSNODE_MENU_FORCE=1 \
      RSNODE_FAKE_SYSTEMCTL_LOG="$tmp_root/systemctl.log" \
      "$PREFIX/bin/rsnode" >"$stdout_path" 2>"$stderr_path"
  local title
  for title in 安装/绑定节点 绑定机器 启动服务 停止服务 重启服务 查看服务状态 \
      查看实例列表 查看实时日志 查看内核版本 更新到最新版 卸载 \
      开启开机自启 关闭开机自启 删除实例 更新广告规则 \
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
  assert_contains "去广告：开启" "$stdout_path" "menu 16 did not toggle ads on"
  assert_contains "block_ads = true" "$CONFIG_DIR/machines/1-123456789.toml" "ads toggle not persisted"
  assert_contains "systemctl restart" "$tmp_root/systemctl.log" "ads toggle did not restart service"
  assert_contains "无效的选择，请输入 0-16 的编号" "$stdout_path" "invalid choice not reported"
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
  printf '16\n2\n7\n\n\n16\n2-987654321\n3\n\n0\n' \
    | PATH="$fake_bin:$PATH" RSNODE_MENU_FORCE=1 \
      RSNODE_FAKE_SYSTEMCTL_LOG="$tmp_root/systemctl.log" \
      "$PREFIX/bin/rsnode" >"$stdout_path" 2>"$stderr_path"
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

  # Block-rule multi-select: several numbers at once, all on, one
  # restart for the whole batch (not one per rule).
  local restarts_before restarts_after
  restarts_before="$(grep -c 'systemctl restart' "$tmp_root/systemctl.log")"
  printf '16\n0\n1 3,5 on\n\n0\n' \
    | PATH="$fake_bin:$PATH" RSNODE_MENU_FORCE=1 \
      RSNODE_FAKE_SYSTEMCTL_LOG="$tmp_root/systemctl.log" \
      "$PREFIX/bin/rsnode" >"$stdout_path" 2>"$stderr_path"
  assert_contains "已选 3 条" "$stdout_path" "multi-select did not report 3 rules"
  for cfg in "$CONFIG_DIR/machines/1-123456789.toml" "$CONFIG_DIR/machines/2-987654321.toml"; do
    assert_contains "block_bt_proto = true" "$cfg" "multi-select on missed bt-proto in $cfg"
    assert_contains "block_smtp = true" "$cfg" "multi-select on missed smtp in $cfg"
    assert_contains "block_competitor = true" "$cfg" "multi-select on missed competitor in $cfg"
  done
  restarts_after="$(grep -c 'systemctl restart' "$tmp_root/systemctl.log")"
  if [[ "$restarts_after" -ne $((restarts_before + 1)) ]]; then
    echo "multi-select restarted $((restarts_after - restarts_before)) times, want exactly 1" >&2
    exit 1
  fi
  # Range selection + action prompt "2" = all off for the range only.
  printf '16\n0\n2-4\n2\n\n0\n' \
    | PATH="$fake_bin:$PATH" RSNODE_MENU_FORCE=1 \
      RSNODE_FAKE_SYSTEMCTL_LOG="$tmp_root/systemctl.log" \
      "$PREFIX/bin/rsnode" >"$stdout_path" 2>"$stderr_path"
  assert_contains "block_smtp = false" "$CONFIG_DIR/machines/1-123456789.toml" "range all-off missed smtp"
  assert_contains "block_bt_proto = true" "$CONFIG_DIR/machines/1-123456789.toml" "range all-off touched bt-proto"
  assert_contains "block_competitor = true" "$CONFIG_DIR/machines/1-123456789.toml" "range all-off touched competitor"
  # Invalid selection re-prompts instead of applying anything; 0 backs out.
  printf '16\n0\n99\n0\n\n0\n' \
    | PATH="$fake_bin:$PATH" RSNODE_MENU_FORCE=1 \
      RSNODE_FAKE_SYSTEMCTL_LOG="$tmp_root/systemctl.log" \
      "$PREFIX/bin/rsnode" >"$stdout_path" 2>"$stderr_path"
  assert_contains "输入无效" "$stdout_path" "invalid multi-select not reported"
  assert_contains "block_bt_proto = true" "$CONFIG_DIR/machines/1-123456789.toml" "invalid multi-select changed config"
  # all off clears every routing toggle including ads.
  printf '16\n0\nall off\n\n0\n' \
    | PATH="$fake_bin:$PATH" RSNODE_MENU_FORCE=1 \
      RSNODE_FAKE_SYSTEMCTL_LOG="$tmp_root/systemctl.log" \
      "$PREFIX/bin/rsnode" >"$stdout_path" 2>"$stderr_path"
  assert_contains "已选 7 条" "$stdout_path" "all did not select 7 rules"
  assert_contains "block_bt_proto = false" "$CONFIG_DIR/machines/1-123456789.toml" "all off missed bt-proto"
  assert_contains "block_ads = false" "$CONFIG_DIR/machines/1-123456789.toml" "all off missed ads"

  # Bind flow must refuse a plaintext panel address before asking for
  # the key, and must not echo a key it was given.
  printf '2\nhttp://panel.example.com\n\n0\n' \
    | PATH="$fake_bin:$PATH" RSNODE_MENU_FORCE=1 \
      RSNODE_FAKE_SYSTEMCTL_LOG="$tmp_root/systemctl.log" \
      "$PREFIX/bin/rsnode" >"$stdout_path" 2>"$stderr_path"
  assert_contains "面板地址必须以 https:// 开头" "$stderr_path" "bind accepted plaintext panel api"

  # Real terminal (pty): status values must carry ANSI colors. The
  # colorize helper runs inside $(...), so this guards against
  # deciding tty-ness on the substituted pipe instead of real stdout.
  if command -v script >/dev/null 2>&1; then
    printf '0\n' | PATH="$fake_bin:$PATH" \
      RSNODE_FAKE_SYSTEMCTL_LOG="$tmp_root/systemctl.log" \
      script -qec "$PREFIX/bin/rsnode" /dev/null >"$stdout_path" 2>"$stderr_path"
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
  printf '' | PATH="$fake_bin:$PATH" RSNODE_MENU_FORCE=1 \
    RSNODE_FAKE_SYSTEMCTL_LOG="$tmp_root/systemctl.log" \
    "$PREFIX/bin/rsnode" >"$stdout_path" 2>"$stderr_path"
  assert_contains "已退出菜单" "$stdout_path" "menu did not exit on EOF"
)

test_rsnode_manager_and_legacy_link() (
  local tmp_root fake_bin unit_path stdout_path stderr_path
  tmp_root="$(mktemp -d)"
  SERVICE_NAME="rsnode-ci-rsnode"
  LEGACY_SERVICE_NAME="rsnode-anytls-ci-rsnode"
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
  *) echo "systemctl $*" >> "$RSNODE_FAKE_SYSTEMCTL_LOG" ;;
esac'
  : > "$tmp_root/systemctl.log"
  stdout_path="$tmp_root/stdout"
  stderr_path="$tmp_root/stderr"

  # Install creates the real manager script at bin/rsnode only;
  # there is no pre-rename alias.
  install_management_support "$ROOT_DIR/scripts"
  [[ -f "$PREFIX/bin/rsnode" && ! -L "$PREFIX/bin/rsnode" && -x "$PREFIX/bin/rsnode" ]] || {
    echo "install did not create the real rsnode manager script" >&2
    exit 1
  }
  [[ ! -e "$PREFIX/bin/${OLD_NAME}" && ! -L "$PREFIX/bin/${OLD_NAME}" ]] || {
    echo "install created a pre-rename manager alias" >&2
    exit 1
  }
  make_fake_command "$PREFIX/lib/rsnode/rsnode" '#!/bin/sh
printf "rsnode 0.1.56\naerion 0.1.0\n"'
  "$PREFIX/bin/rsnode" help >"$stdout_path" 2>"$stderr_path"
  assert_contains "Usage: rsnode" "$stdout_path" "rsnode help missing usage"

  # No-arg rsnode opens the menu; non-terminal gets the rsnode hint.
  printf '' | "$PREFIX/bin/rsnode" >"$stdout_path" 2>"$stderr_path"
  assert_contains "rsnode 交互菜单需要终端" "$stdout_path" "rsnode non-interactive hint wrong"
  printf '0\n' | PATH="$fake_bin:$PATH" RSNODE_MENU_FORCE=1 \
    RSNODE_FAKE_SYSTEMCTL_LOG="$tmp_root/systemctl.log" \
    "$PREFIX/bin/rsnode" >"$stdout_path" 2>"$stderr_path"
  assert_contains "RsNode 管理菜单" "$stdout_path" "rsnode did not open the menu"
  assert_contains "已退出菜单" "$stdout_path" "rsnode menu did not exit cleanly"
  # Menu subcommand and PATH invocation resolve the same manager.
  printf '0\n' | PATH="$PREFIX/bin:$fake_bin:$PATH" RSNODE_MENU_FORCE=1 \
    RSNODE_FAKE_SYSTEMCTL_LOG="$tmp_root/systemctl.log" \
    rsnode menu >"$stdout_path" 2>"$stderr_path"
  assert_contains "RsNode 管理菜单" "$stdout_path" "rsnode menu via PATH did not open the menu"

  # Subcommands dispatch through rsnode.
  PATH="$fake_bin:$PATH" RSNODE_FAKE_SYSTEMCTL_LOG="$tmp_root/systemctl.log" \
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
  PATH="$fake_bin:$PATH" RSNODE_FAKE_SYSTEMCTL_LOG="$tmp_root/systemctl.log" \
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
  PATH="$fake_bin:$PATH" RSNODE_FAKE_SYSTEMCTL_LOG="$tmp_root/systemctl.log" \
    "$PREFIX/bin/rsnode" enable >"$stdout_path" 2>"$stderr_path"
  PATH="$fake_bin:$PATH" RSNODE_FAKE_SYSTEMCTL_LOG="$tmp_root/systemctl.log" \
    "$PREFIX/bin/rsnode" disable >"$stdout_path" 2>"$stderr_path"
  assert_contains "systemctl enable ${SERVICE_NAME}-1-123456789" "$tmp_root/systemctl.log" "rsnode enable did not dispatch"
  assert_contains "systemctl disable ${SERVICE_NAME}-1-123456789" "$tmp_root/systemctl.log" "rsnode disable did not dispatch"
  if "$PREFIX/bin/rsnode" no-such-command >"$stdout_path" 2>"$stderr_path"; then
    echo "rsnode accepted an unknown command" >&2
    exit 1
  fi
  assert_contains "Unknown rsnode command: no-such-command" "$stderr_path" "rsnode unknown-command message wrong"

  # Re-running install/upgrade keeps the layout, removes a
  # managed pre-rename alias, and recreates the manager if deleted.
  ln -s rsnode "$PREFIX/bin/${OLD_NAME}"
  install_management_support "$ROOT_DIR/scripts"
  [[ ! -e "$PREFIX/bin/${OLD_NAME}" && ! -L "$PREFIX/bin/${OLD_NAME}" ]] || {
    echo "re-install left a managed pre-rename alias behind" >&2
    exit 1
  }
  rm -f "$PREFIX/bin/rsnode"
  install_management_support "$ROOT_DIR/scripts"
  [[ -f "$PREFIX/bin/rsnode" && ! -L "$PREFIX/bin/rsnode" ]] || {
    echo "re-install did not recreate a deleted rsnode manager" >&2
    exit 1
  }

  # Uninstall removes the manager and support files.
  remove_management_support
  [[ ! -e "$PREFIX/bin/rsnode" && ! -L "$PREFIX/bin/rsnode" && ! -e "$PREFIX/lib/rsnode" ]] || {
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
  [[ -f "$PREFIX/lib/rsnode/manager" ]] || {
    echo "install did not degrade to a support-dir manager next to a foreign rsnode" >&2
    exit 1
  }
  remove_management_support >"$stdout_path" 2>"$stderr_path"
  assert_equals "user-owned" "$(<"$PREFIX/bin/rsnode")" "uninstall deleted a foreign rsnode file"
  [[ ! -e "$PREFIX/lib/rsnode" ]] || {
    echo "uninstall left the degraded manager behind" >&2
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
  rm -rf "$PREFIX/bin/rsnode"

  # A foreign file at the pre-rename alias path is likewise
  # never clobbered or deleted; the rsnode manager still works.
  printf 'user-owned-old\n' > "$PREFIX/bin/${OLD_NAME}"
  install_management_support "$ROOT_DIR/scripts" >"$stdout_path" 2>"$stderr_path"
  assert_contains "not managed by RsNode" "$stderr_path" "install did not warn about foreign pre-rename file"
  assert_equals "user-owned-old" "$(<"$PREFIX/bin/${OLD_NAME}")" "install clobbered a foreign pre-rename file"
  [[ -f "$PREFIX/bin/rsnode" && ! -L "$PREFIX/bin/rsnode" ]] || {
    echo "install did not create the rsnode manager next to a foreign pre-rename file" >&2
    exit 1
  }
  remove_management_support >"$stdout_path" 2>"$stderr_path"
  assert_equals "user-owned-old" "$(<"$PREFIX/bin/${OLD_NAME}")" "uninstall deleted a foreign pre-rename file"
  [[ ! -e "$PREFIX/bin/rsnode" ]] || {
    echo "uninstall left the rsnode manager behind next to a foreign pre-rename file" >&2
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
      # shellcheck disable=SC2034 # globals consumed by install-common.sh functions under test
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
    # shellcheck disable=SC2034 # global consumed by install-common.sh functions under test
    PANEL_API="http://127.0.0.1:8080"
    # shellcheck disable=SC2034 # global consumed by install-common.sh functions under test
    PANEL_KEY="good-key"
    # shellcheck disable=SC2034 # global consumed by install-common.sh functions under test
    PANEL_MACHINE_ID="1"
    # shellcheck disable=SC2034 # global consumed by install-common.sh functions under test
    UNINSTALL=0
    # shellcheck disable=SC2034 # global consumed by install-common.sh functions under test
    REMOVE_ALL=0
    # shellcheck disable=SC2034 # global consumed by install-common.sh functions under test
    XBOARD_SPECS=()
    # shellcheck disable=SC2034 # global consumed by install-common.sh functions under test
    TARGET_MACHINE_IDS=("1")
    # shellcheck disable=SC2034 # global consumed by install-common.sh functions under test
    HEALTH_PORT_SET=0
    # shellcheck disable=SC2034 # global consumed by install-common.sh functions under test
    ALLOW_INSECURE_PANEL=1
    # shellcheck disable=SC2034 # global consumed by install-common.sh functions under test
    PURGE=0
    validate_args
  )
)

test_cli_forms() (
  local tmp_root fake_bin unit_path stdout_path stderr_path
  tmp_root="$(mktemp -d)"
  SERVICE_NAME="rsnode-ci-cli"
  LEGACY_SERVICE_NAME="rsnode-anytls-ci-cli"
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
  make_fake_binary_stub "$PREFIX/lib/rsnode/rsnode"
  # Stub the upgrade helper to observe alias dispatch without network.
  make_fake_command "$PREFIX/lib/rsnode/upgrade.sh" '#!/usr/bin/env bash
echo "upgrade-stub $*"'

  fake_bin="$tmp_root/fake-bin"
  mkdir -p "$fake_bin"
  make_fake_command "$fake_bin/systemctl" '#!/usr/bin/env bash
case "$1" in
  is-active) echo active ;;
  is-enabled) echo enabled ;;
  *) echo "systemctl $*" >> "$RSNODE_FAKE_SYSTEMCTL_LOG" ;;
esac'
  make_fake_command "$fake_bin/journalctl" '#!/usr/bin/env bash
echo "journalctl $*"'
  : > "$tmp_root/systemctl.log"
  stdout_path="$tmp_root/stdout"
  stderr_path="$tmp_root/stderr"
  run_cli() {
    PATH="$fake_bin:$PATH" RSNODE_FAKE_SYSTEMCTL_LOG="$tmp_root/systemctl.log" \
      "$PREFIX/bin/rsnode" "$@"
  }

  run_cli help >"$stdout_path" 2>"$stderr_path"
  assert_contains "upgrade [--version" "$stdout_path" "help missing upgrade alias"
  assert_contains "service status|start|stop|restart|enable|disable|logs" "$stdout_path" "help missing service form"
  assert_contains "instance get <id>" "$stdout_path" "help missing instance get"
  assert_contains "uninstall [--all] [--purge] [--yes]" "$stdout_path" "help missing purge uninstall"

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
  if RSNODE_FAKE_HEALTH=fail run_cli health >"$stdout_path" 2>"$stderr_path"; then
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
  if RSNODE_FAKE_PANEL_CHECK=fail bash "$bundle_root/install.sh" \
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
  RSNODE_FAKE_PANEL_CHECK=fail bash "$bundle_root/install.sh" \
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
  SERVICE_NAME="rsnode-ci-uninst"
  LEGACY_SERVICE_NAME="rsnode-anytls-ci-uninst"
  instance_id="$(machine_instance_id https://panel.example.com 1)"
  unit_path="/etc/systemd/system/${SERVICE_NAME}-${instance_id}.service"
  cleanup_uninstall_test() {
    rm -f "$unit_path"
    rm -rf "$tmp_root"
  }
  trap cleanup_uninstall_test EXIT

  PREFIX="$tmp_root/prefix"
  # Purge only removes recognizable RsNode directories
  # (safe_product_dir); mirror the default layout shape.
  CONFIG_DIR="$tmp_root/etc/rsnode"
  STATE_DIR="$tmp_root/var/lib/rsnode/anytls"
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
  make_fake_binary_stub "$PREFIX/lib/rsnode/rsnode"
  cp "$config_path" "$tmp_root/config.before"

  fake_bin="$tmp_root/fake-bin"
  mkdir -p "$fake_bin"
  make_fake_command "$fake_bin/systemctl" '#!/usr/bin/env bash
case "$1" in
  is-active) echo active ;;
  is-enabled) echo enabled ;;
  *) echo "systemctl $*" >> "$RSNODE_FAKE_SYSTEMCTL_LOG" ;;
esac'
  : > "$tmp_root/systemctl.log"
  stdout_path="$tmp_root/stdout"
  stderr_path="$tmp_root/stderr"
  run_menu() {
    PATH="$fake_bin:$PATH" RSNODE_MENU_FORCE=1 \
      RSNODE_FAKE_SYSTEMCTL_LOG="$tmp_root/systemctl.log" \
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
  [[ ! -e "$unit_path" && ! -e "$PREFIX/bin/rsnode" && ! -e "$PREFIX/bin/rsnode" && ! -e "$PREFIX/lib/rsnode" ]] || {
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
  PATH="$fake_bin:$PATH" RSNODE_FAKE_SYSTEMCTL_LOG="$tmp_root/systemctl.log" \
    bash "$bundle_root/install.sh" \
      --prefix "$PREFIX" --config-dir "$CONFIG_DIR" --state-dir "$STATE_DIR" \
      --api https://panel.example.com --key super-secret-machine-key --machine-id 1 \
      --no-service >"$stdout_path" 2>"$stderr_path"
  assert_contains "Reusing existing config" "$stdout_path" "reinstall did not reuse preserved config"
  cmp "$tmp_root/config.before" "$config_path"

  # Bare CLI uninstall asks and can be cancelled.
  printf 'n\n' | PATH="$fake_bin:$PATH" RSNODE_FAKE_SYSTEMCTL_LOG="$tmp_root/systemctl.log" \
    "$PREFIX/bin/rsnode" uninstall >"$stdout_path" 2>"$stderr_path"
  assert_contains "Uninstall cancelled" "$stdout_path" "bare uninstall cancel not reported"
  [[ -f "$config_path" ]] || {
    echo "cancelled bare uninstall deleted config" >&2
    exit 1
  }

  # --purge --yes deletes config and state too.
  PATH="$fake_bin:$PATH" RSNODE_FAKE_SYSTEMCTL_LOG="$tmp_root/systemctl.log" \
    "$PREFIX/bin/rsnode" uninstall --purge --yes >"$stdout_path" 2>"$stderr_path"
  [[ ! -e "$CONFIG_DIR" && ! -e "$STATE_DIR" && ! -e "$PREFIX/bin/rsnode" ]] || {
    echo "purge uninstall left config/state/manager behind" >&2
    exit 1
  }
)

test_install_health_rollback() (
  local tmp_root bundle_root fake_bin unit_path stdout_path stderr_path instance_id
  tmp_root="$(mktemp -d)"
  instance_id="$(machine_instance_id https://panel.example.com 1)"
  unit_path="/etc/systemd/system/rsnode-${instance_id}.service"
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
echo "systemctl $*" >> "$RSNODE_FAKE_SYSTEMCTL_LOG"'
  make_fake_command "$fake_bin/id" '#!/usr/bin/env bash
if [ "$1" = "-u" ]; then echo 0; else exit 0; fi'
  make_fake_command "$fake_bin/chown" '#!/usr/bin/env bash
exit 0'
  : > "$tmp_root/systemctl.log"
  stdout_path="$tmp_root/stdout"
  stderr_path="$tmp_root/stderr"

  # Unhealthy after start: install fails, units rolled back, config kept.
  if PATH="$fake_bin:$PATH" RSNODE_FAKE_SYSTEMCTL_LOG="$tmp_root/systemctl.log" \
      RSNODE_FAKE_HEALTH=fail RSNODE_HEALTH_ATTEMPTS=2 RSNODE_HEALTH_INTERVAL=0 \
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
  PATH="$fake_bin:$PATH" RSNODE_FAKE_SYSTEMCTL_LOG="$tmp_root/systemctl.log" \
    RSNODE_HEALTH_ATTEMPTS=2 RSNODE_HEALTH_INTERVAL=0 \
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
  local tmp_root bundle_root fake_bin unit_path new_unit_path stdout_path stderr_path instance_id
  tmp_root="$(mktemp -d)"
  instance_id="1-123456789"
  unit_path="/etc/systemd/system/${OLD_NAME}-${instance_id}.service"
  new_unit_path="/etc/systemd/system/rsnode-${instance_id}.service"
  cleanup_upgrade_health_test() {
    rm -f "$unit_path" "$new_unit_path"
    rm -rf "$tmp_root"
  }
  trap cleanup_upgrade_health_test EXIT

  PREFIX="$tmp_root/prefix"
  CONFIG_DIR="$tmp_root/config"
  STATE_DIR="$tmp_root/state"
  install -d "$PREFIX/lib/${OLD_NAME}" "$CONFIG_DIR/machines" "$STATE_DIR" /etc/systemd/system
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
Description=RsNode service

[Service]
Type=simple
User=customuser
Group=customuser
ExecStart=$PREFIX/lib/${OLD_NAME}/${OLD_NAME} $CONFIG_DIR/machines/${instance_id}.toml
EOF
  make_fake_binary_stub "$PREFIX/lib/${OLD_NAME}/${OLD_NAME}"
  echo "# old-binary" >> "$PREFIX/lib/${OLD_NAME}/${OLD_NAME}"

  bundle_root="$tmp_root/bundle"
  prepare_fake_release_bundle "$bundle_root"
  echo "# new-binary" >> "$bundle_root/rsnode"

  fake_bin="$tmp_root/fake-bin"
  mkdir -p "$fake_bin"
  make_fake_command "$fake_bin/systemctl" '#!/usr/bin/env bash
case "$1" in
  show) echo active ;;
  is-active) echo active ;;
  *) echo "systemctl $*" >> "$RSNODE_FAKE_SYSTEMCTL_LOG" ;;
esac'
  : > "$tmp_root/systemctl.log"
  stdout_path="$tmp_root/stdout"
  stderr_path="$tmp_root/stderr"

  # Unhealthy upgrade rolls the binary back and keeps hardening.
  if PATH="$fake_bin:$PATH" RSNODE_FAKE_SYSTEMCTL_LOG="$tmp_root/systemctl.log" \
      RSNODE_FAKE_HEALTH=fail RSNODE_HEALTH_ATTEMPTS=2 RSNODE_HEALTH_INTERVAL=0 \
      bash "$bundle_root/upgrade.sh" \
        --prefix "$PREFIX" --config-dir "$CONFIG_DIR" --state-dir "$STATE_DIR" \
        >"$stdout_path" 2>"$stderr_path"; then
    echo "upgrade succeeded despite failing health check" >&2
    exit 1
  fi
  assert_contains "rolled back" "$stderr_path" "upgrade health rollback not reported"
  # Rollback across the rename: the pre-rename unit and binary
  # are restored untouched, the rsnode unit is removed, and the
  # previous binary content is back at the canonical path.
  assert_contains "# old-binary" "$PREFIX/lib/rsnode/rsnode" "upgrade did not restore previous binary at the rsnode path"
  [[ -f "$unit_path" && ! -e "$new_unit_path" ]] || {
    echo "rolled-back upgrade did not restore the pre-rename unit" >&2
    exit 1
  }
  [[ -e "$PREFIX/lib/${OLD_NAME}/${OLD_NAME}" ]] || {
    echo "rolled-back upgrade removed the pre-rename binary" >&2
    exit 1
  }

  # Healthy upgrade installs the new binary.
  PATH="$fake_bin:$PATH" RSNODE_FAKE_SYSTEMCTL_LOG="$tmp_root/systemctl.log" \
    RSNODE_HEALTH_ATTEMPTS=2 RSNODE_HEALTH_INTERVAL=0 \
    bash "$bundle_root/upgrade.sh" \
      --prefix "$PREFIX" --config-dir "$CONFIG_DIR" --state-dir "$STATE_DIR" \
      >"$stdout_path" 2>"$stderr_path"
  assert_contains "Health check ok" "$stdout_path" "upgrade health ok not reported"
  assert_contains "# new-binary" "$PREFIX/lib/rsnode/rsnode" "upgrade did not install new binary"
  [[ ! -e "$unit_path" && -f "$new_unit_path" && ! -e "$PREFIX/lib/${OLD_NAME}" ]] || {
    echo "healthy upgrade left the pre-rename unit/support behind" >&2
    exit 1
  }
  local directive
  for directive in "UMask=0077" "PrivateTmp=true" "ProtectSystem=strict" "ProtectHome=true" \
      "User=customuser" "WorkingDirectory=$STATE_DIR" \
      "Environment=RSNODE_STATE_DIR=$STATE_DIR" \
      "ExecStart=$PREFIX/lib/rsnode/rsnode"; do
    assert_contains "$directive" "$new_unit_path" "migrated unit missing: $directive"
  done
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
  SERVICE_NAME="rsnode"
  service_path="$tmp_root/rsnode-1-123456789"
  render_openrc_service_file "$service_path" "1-123456789" "$CONFIG_DIR/machines/1-123456789.toml" rsnode rsnode
  assert_contains "checkpath --directory --owner \"rsnode:rsnode\" --mode 0700" "$service_path" \
    "openrc start_pre does not enforce 0700 directories"
  assert_contains "checkpath --file --owner \"rsnode:rsnode\" --mode 0600" "$service_path" \
    "openrc start_pre does not enforce 0600 log file"
  assert_contains "export RSNODE_STATE_DIR=\"$STATE_DIR\"" "$service_path" \
    "openrc service does not wire RSNODE_STATE_DIR"
  assert_contains "command=\"$PREFIX/lib/rsnode/rsnode\"" "$service_path" \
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

  # PxBoard binding is removed in every mode; machine+node
  # together is also rejected.
  if bash "$bundle_root/install.sh" \
      --prefix "$tmp_root/prefix" --config-dir "$tmp_root/config" --state-dir "$tmp_root/state" \
      --panel-type pxboard --api https://panel.example.com --key tok --node-id 3 \
      --no-service >"$stdout_path" 2>"$stderr_path"; then
    echo "install accepted pxboard node mode" >&2
    exit 1
  fi
  if bash "$bundle_root/install.sh" \
      --prefix "$tmp_root/prefix" --config-dir "$tmp_root/config" --state-dir "$tmp_root/state" \
      --panel-type pxboard --api https://panel.example.com --key tok --machine-id 3 \
      --no-service >"$stdout_path" 2>"$stderr_path"; then
    echo "install accepted pxboard machine mode" >&2
    exit 1
  fi
  grep -Fq "no longer supported" "$stderr_path" || {
    echo "pxboard rejection did not explain the removal" >&2
    exit 1
  }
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
  SERVICE_NAME="rsnode-ci-node"
  LEGACY_SERVICE_NAME="rsnode-anytls-ci-node"
  install_management_support "$ROOT_DIR/scripts"
  make_fake_binary_stub "$PREFIX/lib/rsnode/rsnode"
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
  make_fake_command "$PREFIX/lib/rsnode/install.sh" '#!/usr/bin/env bash
echo "helper $* env-key=${RSNODE_PANEL_KEY:+set}"'
  make_fake_command "$PREFIX/lib/rsnode/install-openrc.sh" '#!/usr/bin/env bash
echo "helper-openrc $* env-key=${RSNODE_PANEL_KEY:+set}"'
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
  [[ -x "$tmp_root/prefix/lib/rsnode/rsnode" ]] || {
    echo "install-only did not install the binary" >&2
    exit 1
  }
  [[ ! -e "$tmp_root/prefix/lib/rsnode/${OLD_NAME}" && ! -e "$tmp_root/prefix/lib/${OLD_NAME}" ]] || {
    echo "install-only left a pre-rename binary/support behind" >&2
    exit 1
  }
  [[ -x "$tmp_root/prefix/bin/rsnode" && ! -e "$tmp_root/prefix/bin/${OLD_NAME}" ]] || {
    echo "install-only did not install the rsnode manager" >&2
    exit 1
  }
  if compgen -G "$tmp_root/config/machines/*.toml" >/dev/null; then
    echo "install-only wrote an instance config without a binding" >&2
    exit 1
  fi

  # Unbound menu footer mirrors xbnode: 未启动 / 否 / 关闭, never 未知.
  printf '0\n' | RSNODE_MENU_FORCE=1 "$tmp_root/prefix/bin/rsnode" \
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

# Rename migration: an install made before the rename (old
# config/state/log/run/support directories, old unit names and
# service user, real manager at bin/<old> with bin/rsnode
# symlinking to it) must migrate cleanly via upgrade, via
# install-only, and via a binding install (the menu bind path),
# ending with rsnode paths/units/user only, old trees removed
# after healthy restart, and a rollback backup kept. With
# --no-service the old layout is kept for running processes and
# cleaned up by the next service-restarting run.
test_rename_migration_from_old_layout() (
  local tmp_root bundle_root fake_bin stdout_path stderr_path
  local old_unit1 old_unit2 new_unit1 new_unit2 bound_unit
  local prefix2 config2 state2 prefix3 config3 state3
  tmp_root="$(mktemp -d)"
  old_unit1="/etc/systemd/system/${OLD_NAME}-1-123456789.service"
  old_unit2="/etc/systemd/system/${OLD_NAME}-2-987654321.service"
  new_unit1="/etc/systemd/system/rsnode-1-123456789.service"
  new_unit2="/etc/systemd/system/rsnode-2-987654321.service"
  # Phase C's binding install also creates the hash-named unit for
  # machine 1; leaving it behind breaks the unbound-menu test on
  # the next run.
  bound_unit="/etc/systemd/system/rsnode-$(machine_instance_id "https://panel.example.com" 1).service"
  cleanup_migration_test() {
    rm -f "$old_unit1" "$old_unit2" "$new_unit1" "$new_unit2" "$bound_unit"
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
  *) echo "systemctl $*" >> "$RSNODE_FAKE_SYSTEMCTL_LOG" ;;
esac'
  make_fake_command "$fake_bin/id" '#!/usr/bin/env bash
if [ "$1" = "-u" ]; then echo 0; else exit 0; fi'
  make_fake_command "$fake_bin/chown" '#!/usr/bin/env bash
exit 0'
  : > "$tmp_root/systemctl.log"
  stdout_path="$tmp_root/stdout"
  stderr_path="$tmp_root/stderr"

  make_old_layout() {
    # $1 = prefix, $2 = config dir, $3 = instance id, $4 = unit
    # path, $5 = state dir (optional), $6 = unit user (optional)
    local state_dir="${5:-$tmp_root/state}" unit_user="${6:-customuser}"
    install -d "$1/bin" "$1/lib/${OLD_NAME}" "$2/machines" "$state_dir" /etc/systemd/system
    make_fake_binary_stub "$1/lib/${OLD_NAME}/${OLD_NAME}"
    echo "# old-binary" >> "$1/lib/${OLD_NAME}/${OLD_NAME}"
    printf '#!/usr/bin/env bash\nPROG_NAME="rsnode"\nacquire_install_lock() { :; }\n' > "$1/bin/${OLD_NAME}"
    chmod 0755 "$1/bin/${OLD_NAME}"
    ln -sf "$OLD_NAME" "$1/bin/rsnode"
    cat > "$2/machines/$3.toml" <<EOF
health_port = 0
cert_path = "$state_dir/node.example.com/fullchain.pem"

[panel]
type = "xboard"
api = "https://panel.example.com"
key = "bind-key"
machine_id = ${3%%-*}
EOF
    chmod 600 "$2/machines/$3.toml"
    cat > "$4" <<EOF
[Unit]
Description=RsNode service

[Service]
Type=simple
User=$unit_user
Group=$unit_user
WorkingDirectory=$state_dir
ExecStart=$1/lib/${OLD_NAME}/${OLD_NAME} $2/machines/$3.toml
EOF
  }

  assert_migrated() {
    # $1 = prefix, $2 = new unit path, $3 = old unit path
    assert_contains "# new-binary" "$1/lib/rsnode/rsnode" "migration did not install the new rsnode binary"
    [[ ! -e "$1/lib/${OLD_NAME}" ]] || {
      echo "migration left the pre-rename support tree behind" >&2
      exit 1
    }
    assert_contains "ExecStart=$1/lib/rsnode/rsnode" "$2" "migration did not rewrite unit ExecStart to the rsnode binary"
    [[ ! -e "$3" ]] || {
      echo "migration left the pre-rename unit behind" >&2
      exit 1
    }
    [[ -f "$1/bin/rsnode" && ! -L "$1/bin/rsnode" ]] || {
      echo "migration did not flip bin/rsnode to the real manager script" >&2
      exit 1
    }
    assert_contains "RsNode manager script" "$1/bin/rsnode" "migrated manager script missing its marker"
    [[ ! -e "$1/bin/${OLD_NAME}" && ! -L "$1/bin/${OLD_NAME}" ]] || {
      echo "migration left a pre-rename manager alias behind" >&2
      exit 1
    }
  }

  # Phase A: upgrade a full pre-rename layout (old config/state/
  # log/run directories and old service user), invoked with the
  # old paths exactly as the old manager would pass them.
  PREFIX="$tmp_root/prefix"
  local old_config="$tmp_root/etc/${OLD_NAME}/anytls"
  local old_state="$tmp_root/var/lib/${OLD_NAME}/anytls"
  local old_log="$tmp_root/var/log/${OLD_NAME}"
  local old_run="$tmp_root/run/${OLD_NAME}"
  local new_config="$tmp_root/etc/rsnode/anytls"
  local new_state="$tmp_root/var/lib/rsnode/anytls"
  local new_log="$tmp_root/var/log/rsnode"
  install -d "$old_log" "$old_run"
  echo "state-data" > "$tmp_root/state-marker"
  make_old_layout "$PREFIX" "$old_config" "1-123456789" "$old_unit1" "$old_state" "$OLD_NAME"
  cp "$tmp_root/state-marker" "$old_state/state.txt"
  echo "old log line" > "$old_log/${OLD_NAME}-1-123456789.log"
  printf 'PREFIX=%q\nCONFIG_DIR=%q\nSTATE_DIR=%q\nSERVICE_NAME=%q\n' \
    "$PREFIX" "$old_config" "$old_state" "$OLD_NAME" > "$PREFIX/lib/${OLD_NAME}/install.env"
  PATH="$fake_bin:$PATH" RSNODE_FAKE_SYSTEMCTL_LOG="$tmp_root/systemctl.log" \
    bash "$bundle_root/upgrade.sh" \
      --prefix "$PREFIX" --config-dir "$old_config" --state-dir "$old_state" \
      --log-dir "$old_log" --run-dir "$old_run" \
      >"$stdout_path" 2>"$stderr_path"
  assert_migrated "$PREFIX" "$new_unit1" "$old_unit1"
  assert_contains "User=rsnode" "$new_unit1" "upgrade migration did not map the service user to rsnode"
  assert_contains "WorkingDirectory=$new_state" "$new_unit1" "migrated unit working directory is not the rsnode state dir"
  assert_contains "ExecStart=$PREFIX/lib/rsnode/rsnode $new_config/machines/1-123456789.toml" \
    "$new_unit1" "migrated unit config path is not under the rsnode config dir"
  [[ -f "$new_config/machines/1-123456789.toml" && ! -e "$old_config" && ! -e "$old_state" \
      && ! -e "$old_log" && ! -e "$old_run" ]] || {
    echo "upgrade migration did not move config/state/log/run to rsnode directories" >&2
    exit 1
  }
  assert_equals "state-data" "$(<"$new_state/state.txt")" "state data not copied to the rsnode state dir"
  assert_equals "old log line" "$(<"$new_log/rsnode-1-123456789.log")" "log not renamed to the rsnode unit name"
  assert_contains "cert_path = \"$new_state/node.example.com/fullchain.pem\"" \
    "$new_config/machines/1-123456789.toml" "config absolute paths not rewritten to rsnode dirs"
  assert_contains "CONFIG_DIR=$new_config" "$PREFIX/lib/rsnode/install.env" "install.env not rewritten to rsnode dirs"
  assert_contains "SERVICE_NAME=rsnode" "$PREFIX/lib/rsnode/install.env" "install.env service name not rsnode"
  local backup_dir
  backup_dir="$(compgen -G "$new_state/.pre-rename-backup-*" | head -n 1)"
  [[ -n "$backup_dir" && -f "$backup_dir/${OLD_NAME}-1-123456789.service" \
      && -f "$backup_dir/install.env.old" && -f "$backup_dir/README.txt" ]] || {
    echo "migration rollback backup missing old unit/install.env" >&2
    exit 1
  }
  assert_contains "Upgraded RsNode" "$stdout_path" "upgrade summary missing RsNode display name"
  assert_contains "systemctl restart rsnode-1-123456789" "$tmp_root/systemctl.log" "upgrade did not restart the migrated rsnode unit"
  rm -f "$new_unit1"

  # Phase B: install-only --no-service over an old layout renders
  # the rsnode unit but keeps the old unit/directories for the
  # still-running process; a following install-only run with
  # service restart finishes the cleanup.
  prefix2="$tmp_root/prefix2"
  config2="$tmp_root/config2"
  state2="$tmp_root/state2"
  install -d "$state2"
  make_old_layout "$prefix2" "$config2" "2-987654321" "$old_unit2" "$state2"
  PATH="$fake_bin:$PATH" RSNODE_FAKE_SYSTEMCTL_LOG="$tmp_root/systemctl.log" \
    bash "$bundle_root/install.sh" \
      --prefix "$prefix2" --config-dir "$config2" --state-dir "$state2" \
      --no-service </dev/null >"$stdout_path" 2>"$stderr_path"
  assert_contains "Installed RsNode" "$stdout_path" "install-only summary missing RsNode display name"
  assert_contains "已有实例配置已保留" "$stdout_path" "install-only did not preserve the existing config"
  assert_contains "kept for the running processes" "$stderr_path" "deferred cleanup not reported"
  [[ -f "$new_unit2" && -f "$old_unit2" && -d "$prefix2/lib/${OLD_NAME}" ]] || {
    echo "install-only --no-service did not defer old layout cleanup" >&2
    exit 1
  }
  PATH="$fake_bin:$PATH" RSNODE_FAKE_SYSTEMCTL_LOG="$tmp_root/systemctl.log" \
    bash "$bundle_root/install.sh" \
      --prefix "$prefix2" --config-dir "$config2" --state-dir "$state2" \
      </dev/null >"$stdout_path" 2>"$stderr_path"
  assert_migrated "$prefix2" "$new_unit2" "$old_unit2"
  assert_contains "User=customuser" "$new_unit2" "install-only migration dropped the customized service user"
  rm -f "$new_unit2"

  # Phase C: binding install (menu bind path) with a second
  # existing instance whose unit must also migrate.
  prefix3="$tmp_root/prefix3"
  config3="$tmp_root/config3"
  state3="$tmp_root/state3"
  install -d "$state3"
  make_old_layout "$prefix3" "$config3" "1-123456789" "$old_unit1" "$state3"
  make_old_layout "$prefix3" "$config3" "2-987654321" "$old_unit2" "$state3"
  PATH="$fake_bin:$PATH" RSNODE_FAKE_SYSTEMCTL_LOG="$tmp_root/systemctl.log" \
    bash "$bundle_root/install.sh" \
      --prefix "$prefix3" --config-dir "$config3" --state-dir "$state3" \
      --api https://panel.example.com --key bind-key --machine-id 1 \
      >"$stdout_path" 2>"$stderr_path"
  assert_migrated "$prefix3" "$new_unit1" "$old_unit1"
  assert_contains "ExecStart=$prefix3/lib/rsnode/rsnode" "$new_unit2" "bind install did not migrate the other instance unit"
  [[ ! -e "$old_unit2" ]] || {
    echo "bind install left the other pre-rename unit behind" >&2
    exit 1
  }
  assert_contains "Installed RsNode" "$stdout_path" "bind install summary missing RsNode display name"
  rm -f "$new_unit1" "$new_unit2"

  # Phase D: OpenRC pre-rename service script, directories and
  # service user migrate via install-openrc install-only.
  local prefix4="$tmp_root/prefix4"
  local old_config4="$tmp_root/etc4/${OLD_NAME}/anytls"
  local old_state4="$tmp_root/var4/lib/${OLD_NAME}/anytls"
  local old_log4="$tmp_root/var4/log/${OLD_NAME}"
  local old_run4="$tmp_root/run4/${OLD_NAME}"
  local initd4="$tmp_root/init.d"
  install -d "$initd4" "$old_log4" "$old_run4"
  make_old_layout "$prefix4" "$old_config4" "1-123456789" "$tmp_root/unused-unit" "$old_state4" "$OLD_NAME"
  rm -f "$tmp_root/unused-unit"
  cat > "$initd4/${OLD_NAME}-1-123456789" <<EOF
#!/sbin/openrc-run
name="${OLD_NAME}-1-123456789"
command="$prefix4/lib/${OLD_NAME}/${OLD_NAME}"
command_args="$old_config4/machines/1-123456789.toml"
command_user="${OLD_NAME}:${OLD_NAME}"
directory="$old_state4"
pidfile="$old_run4/${OLD_NAME}-1-123456789.pid"
output_log="$old_log4/${OLD_NAME}-1-123456789.log"
error_log="$old_log4/${OLD_NAME}-1-123456789.log"
EOF
  chmod 0755 "$initd4/${OLD_NAME}-1-123456789"
  echo "openrc log" > "$old_log4/${OLD_NAME}-1-123456789.log"
  make_fake_command "$fake_bin/rc-service" '#!/usr/bin/env bash
echo "rc-service $*" >> "$RSNODE_FAKE_SYSTEMCTL_LOG"
exit 0'
  make_fake_command "$fake_bin/rc-update" '#!/usr/bin/env bash
echo "rc-update $*" >> "$RSNODE_FAKE_SYSTEMCTL_LOG"
exit 0'
  make_fake_command "$fake_bin/start-stop-daemon" '#!/usr/bin/env bash
exit 0'
  PATH="$fake_bin:$PATH" RSNODE_FAKE_SYSTEMCTL_LOG="$tmp_root/systemctl.log" \
    bash "$bundle_root/install-openrc.sh" \
      --prefix "$prefix4" --config-dir "$old_config4" --state-dir "$old_state4" \
      --log-dir "$old_log4" --run-dir "$old_run4" --openrc-dir "$initd4" \
      </dev/null >"$stdout_path" 2>"$stderr_path"
  [[ -f "$initd4/rsnode-1-123456789" && ! -e "$initd4/${OLD_NAME}-1-123456789" ]] || {
    echo "openrc migration did not rename the service script" >&2
    exit 1
  }
  assert_contains "command_user=\"rsnode:rsnode\"" "$initd4/rsnode-1-123456789" "openrc service user not migrated to rsnode"
  assert_contains "command=\"$prefix4/lib/rsnode/rsnode\"" "$initd4/rsnode-1-123456789" "openrc command not migrated to rsnode binary"
  assert_contains "directory=\"$tmp_root/var4/lib/rsnode/anytls\"" "$initd4/rsnode-1-123456789" "openrc directory not migrated"
  assert_contains "export RSNODE_STATE_DIR=\"$tmp_root/var4/lib/rsnode/anytls\"" "$initd4/rsnode-1-123456789" "openrc state dir env not wired"
  [[ ! -e "$old_config4" && ! -e "$old_state4" && ! -e "$old_log4" && ! -e "$old_run4" \
      && ! -e "$prefix4/lib/${OLD_NAME}" && ! -e "$prefix4/bin/${OLD_NAME}" ]] || {
    echo "openrc migration left pre-rename directories behind" >&2
    exit 1
  }
  assert_equals "openrc log" "$(<"$tmp_root/var4/log/rsnode/rsnode-1-123456789.log")" "openrc log not renamed"
  assert_contains "rc-service rsnode-1-123456789 restart" "$tmp_root/systemctl.log" "openrc migrated service not restarted"
)


# audit15 L-23: regression guards for deferred intent (M-E),
# symlink renders (L-27), package residue (L-24), sign key
# mode (L-25) and lock FIFO fallback (L-06).
test_audit15_script_guards() (
  local tmp_root fake_bin
  tmp_root="$(mktemp -d)"
  trap 'rm -rf "$tmp_root"' EXIT
  fake_bin="$tmp_root/bin"
  mkdir -p "$fake_bin"
  ln -s "$(command -v id)" "$fake_bin/id"

  # M-E: no systemctl/rc-service and SERVICE_MANAGER unset
  # (the install.sh path) must count as deferred.
  (
    PATH="$fake_bin"
    MIGRATION_NEEDED=1
    NO_SERVICE=0
    NO_RESTART=0
    unset SERVICE_MANAGER
    migration_deferred_intent
  ) || { echo "manager-less deferred intent not detected" >&2; exit 1; }
  make_fake_command "$fake_bin/systemctl" '#!/bin/sh\nexit 0'
  # audit16 M7: systemctl binary alone (systemd not running)
  # still defers; with a runtime dir it does not. Root note:
  # migration_deferred_intent also defers for non-root, so
  # the not-deferred assertion only runs as root (CI sudo).
  mkdir -p "$tmp_root/systemd-runtime"
  (
    PATH="$fake_bin"
    # shellcheck disable=SC2034 # global consumed by install-common.sh functions under test
    MIGRATION_NEEDED=1
    # shellcheck disable=SC2034 # global consumed by install-common.sh functions under test
    NO_SERVICE=0
    # shellcheck disable=SC2034 # global consumed by install-common.sh functions under test
    NO_RESTART=0
    unset SERVICE_MANAGER
    INSTALLER_MANAGER=systemd
    export RSNODE_SYSTEMD_RUNTIME_DIR="$tmp_root/no-such-runtime"
    migration_deferred_intent
  ) || { echo "systemctl-without-systemd not deferred" >&2; exit 1; }
  if [[ "$(id -u)" -eq 0 ]]; then
    if (
      PATH="$fake_bin"
      # shellcheck disable=SC2034 # global consumed by install-common.sh functions under test
      MIGRATION_NEEDED=1
      # shellcheck disable=SC2034 # global consumed by install-common.sh functions under test
      NO_SERVICE=0
      # shellcheck disable=SC2034 # global consumed by install-common.sh functions under test
      NO_RESTART=0
      unset SERVICE_MANAGER
      INSTALLER_MANAGER=systemd
      export RSNODE_SYSTEMD_RUNTIME_DIR="$tmp_root/systemd-runtime"
      migration_deferred_intent
    ); then
      echo "deferred intent claimed despite usable systemd" >&2
      exit 1
    fi
  else
    echo "note: skipping usable-systemd assertion (non-root)" >&2
  fi
  # audit16 M7: lone rc-service (trio incomplete) defers on
  # both paths, even with systemctl present.
  make_fake_command "$fake_bin/rc-service" '#!/bin/sh\nexit 0'
  for mgr in systemd openrc; do
    (
      PATH="$fake_bin"
      # shellcheck disable=SC2034 # global consumed by install-common.sh functions under test
      MIGRATION_NEEDED=1
      # shellcheck disable=SC2034 # global consumed by install-common.sh functions under test
      NO_SERVICE=0
      # shellcheck disable=SC2034 # global consumed by install-common.sh functions under test
      NO_RESTART=0
      unset SERVICE_MANAGER
      INSTALLER_MANAGER="$mgr"
      export RSNODE_SYSTEMD_RUNTIME_DIR="$tmp_root/no-such-runtime"
      migration_deferred_intent
    ) || { echo "incomplete-manager deferred not detected ($mgr)" >&2; exit 1; }
  done
  rm -f "$fake_bin/rc-service"
  # audit17 L09: complete OpenRC trio on the openrc path must
  # NOT defer (isolates the trio check from the systemd
  # runtime confound above; root only like usable-systemd).
  if [[ "$(id -u)" -eq 0 ]]; then
    make_fake_command "$fake_bin/rc-service" '#!/bin/sh\nexit 0'
    make_fake_command "$fake_bin/rc-update" '#!/bin/sh\nexit 0'
    make_fake_command "$fake_bin/start-stop-daemon" '#!/bin/sh\nexit 0'
    if (
      PATH="$fake_bin"
      # shellcheck disable=SC2034 # global consumed by install-common.sh functions under test
      MIGRATION_NEEDED=1
      # shellcheck disable=SC2034 # global consumed by install-common.sh functions under test
      NO_SERVICE=0
      # shellcheck disable=SC2034 # global consumed by install-common.sh functions under test
      NO_RESTART=0
      unset SERVICE_MANAGER
      # shellcheck disable=SC2034 # global consumed by install-common.sh functions under test
      INSTALLER_MANAGER=openrc
      migration_deferred_intent
    ); then
      echo "deferred intent claimed despite complete OpenRC trio" >&2
      exit 1
    fi
    rm -f "$fake_bin/rc-service" "$fake_bin/rc-update" "$fake_bin/start-stop-daemon"
  fi

  # L-27: OpenRC render and install.env refuse symlinks.
  echo victim > "$tmp_root/victim"
  ln -s "$tmp_root/victim" "$tmp_root/linked-service"
  if render_openrc_service_file "$tmp_root/linked-service" inst1 \
      /etc/rsnode/inst1.toml rsnode rsnode 2>/dev/null; then
    echo "openrc render followed a symlink" >&2
    exit 1
  fi
  assert_equals "victim" "$(<"$tmp_root/victim")" "openrc render overwrote symlink target"
  ln -s "$tmp_root/victim" "$tmp_root/linked-env"
  if write_manager_install_env "$tmp_root/linked-env" 2>/dev/null; then
    echo "install.env write followed a symlink" >&2
    exit 1
  fi
  assert_equals "victim" "$(<"$tmp_root/victim")" "install.env overwrote symlink target"

  # L-24: package refuses old-tag .sha256 residue and nested
  # bundle files before touching anything else.
  mkdir -p "$tmp_root/pkg/dist/nested"
  cp "$ROOT_DIR/scripts/package-release-bundle.sh" "$tmp_root/pkg/"
  touch "$tmp_root/pkg/dist/rsnode-v0.0.1-linux-amd64.tar.gz.sha256"
  if (cd "$tmp_root/pkg" && bash package-release-bundle.sh \
      --release-tag v9.9.9 --target x86_64-unknown-linux-gnu \
      --asset-suffix linux-amd64) 2>/dev/null; then
    echo "package accepted old-tag sha256 residue" >&2
    exit 1
  fi
  rm "$tmp_root/pkg/dist/rsnode-v0.0.1-linux-amd64.tar.gz.sha256"
  touch "$tmp_root/pkg/dist/nested/rsnode-v9.9.9-linux-amd64.tar.gz"
  if (cd "$tmp_root/pkg" && bash package-release-bundle.sh \
      --release-tag v9.9.9 --target x86_64-unknown-linux-gnu \
      --asset-suffix linux-amd64) 2>/dev/null; then
    echo "package accepted nested bundle residue" >&2
    exit 1
  fi

  # L-25: setuid signing key is refused on mode alone.
  if command -v openssl >/dev/null 2>&1; then
    openssl genpkey -algorithm ed25519 -out "$tmp_root/key.pem" >/dev/null 2>&1
    chmod 4600 "$tmp_root/key.pem"
    printf '%064d  rsnode-v9.9.9-linux-amd64.tar.gz\n' 0 \
      > "$tmp_root/rsnode-v9.9.9-linux-amd64.tar.gz.sha256"
    if RSNODE_SIGNING_KEY="$tmp_root/key.pem" \
        bash "$ROOT_DIR/scripts/sign-release-assets.sh" \
        "$tmp_root/rsnode-v9.9.9-linux-amd64.tar.gz.sha256" \
        >"$tmp_root/sign.out" 2>"$tmp_root/sign.err"; then
      echo "sign accepted a setuid private key" >&2
      exit 1
    fi
    assert_contains "mode 600 or 400" "$tmp_root/sign.err" "sign setuid refusal not reported"
  else
    echo "note: skipping sign setuid guard (openssl absent)" >&2
  fi

  # L-06: FIFO lock path falls back instead of blocking on open.
  # The lock function lives in the lone scripts / generated
  # manager, not at install-common top level; extract it.
  eval "$(awk '/^acquire_install_lock\(\) \{/{p=1} p{print} p&&/^\}/{exit}' \
    "$ROOT_DIR/scripts/install.sh")"
  mkfifo "$tmp_root/lock.fifo"
  (
    export RSNODE_LOCK_FILE="$tmp_root/lock.fifo"
    export RSNODE_LOCK_FALLBACK_FILE="$tmp_root/lock-fallback"
    export RSNODE_LOCK_WAIT=0
    unset RSNODE_INSTALL_LOCK_HELD
    acquire_install_lock
  ) 2>"$tmp_root/lock.err" || {
    echo "FIFO lock path did not fall back cleanly" >&2
    cat "$tmp_root/lock.err" >&2
    exit 1
  }
  assert_contains "not a regular file" "$tmp_root/lock.err" "FIFO lock fallback not reported"

  # audit16 guards: hardlink victim unchanged by install.env,
  # symlink residue refused by package, lock fd stat -L in all
  # copies, Cargo.lock git source present.
  echo hardvictim > "$tmp_root/hard-victim"
  ln "$tmp_root/hard-victim" "$tmp_root/hard-env"
  victim_inode="$(stat -c %i "$tmp_root/hard-victim")"
  # audit17 L09: the write must succeed, land on a new inode,
  # and leave the hardlink victim untouched.
  write_manager_install_env "$tmp_root/hard-env" >/dev/null 2>&1 || {
    echo "install.env hardlink write failed outright" >&2
    exit 1
  }
  assert_equals "hardvictim" "$(<"$tmp_root/hard-victim")" "install.env wrote through hardlink"
  if [[ "$(stat -c %i "$tmp_root/hard-env")" == "$victim_inode" ]]; then
    echo "install.env did not replace the hardlinked inode" >&2
    exit 1
  fi
  assert_contains "PREFIX=" "$tmp_root/hard-env" "install.env content missing after hardlink replace"
  rm -rf "$tmp_root/pkg/dist"
  mkdir -p "$tmp_root/pkg/dist"
  ln -s /etc/hostname "$tmp_root/pkg/dist/rsnode-v0.0.1-linux-amd64.tar.gz"
  if (cd "$tmp_root/pkg" && bash package-release-bundle.sh \
      --release-tag v9.9.9 --target x86_64-unknown-linux-gnu \
      --asset-suffix linux-amd64) 2>/dev/null; then
    echo "package accepted symlink residue" >&2
    exit 1
  fi
  for f in scripts/install.sh scripts/install-openrc.sh scripts/upgrade.sh scripts/lib/install-common.sh; do
    # audit32 L32-1-2: the fd owner check uses the
    # $_held_fd/$_fd9_path variables, not the literal
    # /proc/self/fd/9 path this grep used to anchor on
    # (it matched zero files and made the suite always red).
    grep -Eq "stat -L -c '%u' \"\$_(held_fd|fd9_path)\"" "$ROOT_DIR/$f" \
      || { echo "lock fd owner check lacks stat -L in $f" >&2; exit 1; }
    # audit32 L32-1-1: tightening goes through fd 9 after
    # the inode recheck, not through the lock path.
    grep -Fq 'chmod 600 "$_fd9_path"' "$ROOT_DIR/$f" \
      || { echo "lock chmod does not go through fd 9 in $f" >&2; exit 1; }
    grep -Fq '_lock_path_inode" == "$_lock_fd_inode"' "$ROOT_DIR/$f" \
      || { echo "lock chmod lacks inode recheck in $f" >&2; exit 1; }
  done
  grep -q '^source = "git+https://github.com/emmaforge/Rust-Aerion' "$ROOT_DIR/Cargo.lock" \
    || { echo "Cargo.lock aerion git source missing" >&2; exit 1; }
)

test_audit25_guards() (
  # M11: IPv6 panel URL spellings normalize identically.
  assert_equals "$(normalized_panel_api 'https://[2001:db8::1]')" \
    "$(normalized_panel_api 'https://[2001:db8::1]:0443/')" \
    "IPv6 panel URL normalization forks instances"
  assert_equals "https://User:Pass@example.com/x" \
    "$(normalized_panel_api 'https://User:Pass@EXAMPLE.com:443/x')" \
    "userinfo must not be lowercased"
  # L06: empty =value / duplicate flag before --help fails.
  if bash "$ROOT_DIR/scripts/install.sh" --key= --help >/dev/null 2>&1; then
    echo "--key= --help unexpectedly succeeded" >&2; exit 1
  fi
  if bash "$ROOT_DIR/scripts/install.sh" --version v1 --version v2 --help >/dev/null 2>&1; then
    echo "duplicate --version before --help unexpectedly succeeded" >&2; exit 1
  fi
  # M2: fake pubkey assignment outside the marker block is
  # refused by the sign parser.
  local tmp_root
  tmp_root="$(mktemp -d)"
  trap 'rm -rf "$tmp_root"' EXIT
  cp "$ROOT_DIR/scripts/sign-release-assets.sh" "$ROOT_DIR/scripts/install.sh" "$tmp_root/"
  printf 'f() {\nRSNODE_RELEASE_PUBKEYS+=("%s")\n}\n' "$(printf 'a%.0s' {1..64})" > "$tmp_root/fake.sh"
  cat "$tmp_root/install.sh" >> "$tmp_root/fake.sh"
  mv "$tmp_root/fake.sh" "$tmp_root/install.sh"
  printf '%s  rsnode-v1-linux-amd64.tar.gz\n' "$(printf 'b%.0s' {1..64})" \
    > "$tmp_root/rsnode-v1-linux-amd64.tar.gz.sha256"
  if bash "$tmp_root/sign-release-assets.sh" --verify-only --allow-subset \
      "$tmp_root/rsnode-v1-linux-amd64.tar.gz.sha256" >/dev/null 2>&1; then
    echo "sign parser accepted fake pubkey assignment" >&2; exit 1
  fi
)

test_audit31_guards() (
  # M31-S1: validate_args refuses --all/--purge with a
  # selector and install-only flags under --uninstall.
  local _va
  for _va in all purge pxboard version health allow-uninstall \
      install-health install-skip install-allow node-type-triple \
      target-long; do
    if (
      PANEL_API=""; PANEL_KEY=""; PANEL_MACHINE_ID=""; PANEL_NODE_ID=""
      PANEL_NODE_TYPE=""; PANEL_TYPE="xboard"; UNINSTALL=1
      REMOVE_ALL=0; PURGE=0; VERSION="latest"; HEALTH_PORT_SET=0
      NO_SERVICE=0; NO_RESTART=0; SKIP_PANEL_CHECK=0
      ALLOW_INSECURE_PANEL=0
      XBOARD_SPECS=(); TARGET_MACHINE_IDS=("1")
      TARGET_NODE_IDS=(); TARGET_INSTANCE_IDS=()
      case "$_va" in
        all) REMOVE_ALL=1 ;;
        purge) PURGE=1 ;;
        pxboard) PANEL_TYPE="pxboard"; TARGET_MACHINE_IDS=() ;;
        version) VERSION="v1.2.3" ;;
        # export: HEALTH_PORT is read by validate_args (SC2034)
        health) HEALTH_PORT_SET=1; export HEALTH_PORT=65530 ;;
        # audit32 relevance: allow-insecure with no panel
        # address under uninstall; binding-scoped flags
        # with no binding under install; node-type next to
        # a triplet (partial application); overlong target.
        allow-uninstall) ALLOW_INSECURE_PANEL=1 ;;
        install-health)
          UNINSTALL=0; TARGET_MACHINE_IDS=()
          HEALTH_PORT_SET=1; HEALTH_PORT=65530 ;;
        install-skip)
          UNINSTALL=0; TARGET_MACHINE_IDS=(); SKIP_PANEL_CHECK=1 ;;
        install-allow)
          UNINSTALL=0; TARGET_MACHINE_IDS=(); ALLOW_INSECURE_PANEL=1 ;;
        node-type-triple)
          UNINSTALL=0; TARGET_MACHINE_IDS=()
          PANEL_API="https://panel.example.com"; PANEL_KEY="tok"
          PANEL_NODE_ID="1"; PANEL_NODE_TYPE="vless"
          XBOARD_SPECS=("https://other.example.com|tok|2|xboard|machine|") ;;
        target-long) TARGET_MACHINE_IDS=("1234567890123456789") ;;
      esac
      validate_args
    ) >/dev/null 2>&1; then
      echo "validate_args accepted audit31/32 case: $_va" >&2
      exit 1
    fi
  done
  # audit32 L32-1-3: --version latest under uninstall is
  # the allowed default spelling.
  # shellcheck disable=SC2034 # globals below are read by validate_args
  (
    PANEL_API=""; PANEL_KEY=""; PANEL_MACHINE_ID=""; PANEL_NODE_ID=""
    PANEL_NODE_TYPE=""; PANEL_TYPE="xboard"; UNINSTALL=1
    REMOVE_ALL=0; PURGE=0; VERSION="latest"; HEALTH_PORT_SET=0
    NO_SERVICE=0; NO_RESTART=0; SKIP_PANEL_CHECK=0
    ALLOW_INSECURE_PANEL=0
    XBOARD_SPECS=(); TARGET_MACHINE_IDS=("1")
    TARGET_NODE_IDS=(); TARGET_INSTANCE_IDS=()
    validate_args
  ) >/dev/null 2>&1 || {
    echo "validate_args refused --uninstall --version latest" >&2
    exit 1
  }

  local tmp_root stdout_path stderr_path
  tmp_root="$(mktemp -d)"
  trap 'rm -rf "$tmp_root"' EXIT
  stdout_path="$tmp_root/stdout"
  stderr_path="$tmp_root/stderr"

  # M31-S2/L31-5-2: installer prescan value/combination
  # failures happen before the lock (lock file absent).
  local _case
  for _case in \
      "--uninstall --all --machine-id 1 --yes" \
      "--health-port 99999" \
      "--api https://panel.example.com" \
      "--all" \
      "--version ../x" \
      "--panel-type bogus" \
      "--uninstall --machine-id abc" \
      "--machine https://panel.example.com tok 1 --machine https://panel.example.com tok 1" \
      "--api http://panel.example.com --key tok --machine-id 1" \
      "--health-port 65530" \
      "--skip-panel-check" \
      "--allow-insecure-panel" \
      "--uninstall --all --allow-insecure-panel --yes" \
      "--api https://panel.example.com --key --help --machine-id 1" \
      "--machine https://panel.example.com --help 1" \
      "--help --bogus-new" \
      "--bogus-new --help" \
      "--uninstall --machine-id 1234567890123456789" \
      "--api https://panel.example.com --key tok --node-id 1 --node-type vless --machine https://other.example.com tok 2"; do
    rm -f "$tmp_root/lock"
    # shellcheck disable=SC2086
    if RSNODE_LOCK_FILE="$tmp_root/lock" \
        RSNODE_LOCK_FALLBACK_FILE="$tmp_root/lock-fb" \
        env -u RSNODE_PANEL_KEY bash "$ROOT_DIR/scripts/install.sh" $_case \
        >"$stdout_path" 2>"$stderr_path"; then
      echo "installer prescan accepted: $_case" >&2
      exit 1
    fi
    if [[ -e "$tmp_root/lock" ]]; then
      echo "installer prescan took the lock before refusing: $_case" >&2
      exit 1
    fi
  done
  if bash "$ROOT_DIR/scripts/upgrade.sh" --version ../x \
      >"$stdout_path" 2>"$stderr_path"; then
    echo "upgrade accepted a traversal version" >&2
    exit 1
  fi

  # M31-S4/S5 + audit32 M32-1-1/M32-5-1/M32-5-2: guard
  # passes on the tree and goes red on synchronous
  # deletion, comment/multi-line-string/heredoc masking,
  # return/if-false/echo impersonation, bundle polarity
  # swap, verify-chain deletion, usage drift, unanchored
  # flags, assignment swaps and =value breakage (mutated
  # copies in tmp; each guard run is a few seconds).
  python3 "$ROOT_DIR/scripts/check-installer-guards.py" "$ROOT_DIR" \
    >"$stdout_path" 2>"$stderr_path" || {
      echo "installer guards failed on the real tree" >&2
      cat "$stderr_path" >&2
      exit 1
    }
  local _mut
  for _mut in sync-delete comment-mask bootstrap-exit bootstrap-callsite \
      multiline-string heredoc-callsite return-before-exit exec-if-false \
      bundle-swap verify-delete-all usage-delete-option new-flag-main \
      all-purge-swap equals-valid-break pattern-multiline help-masks \
      verify-gut extract-gut bundle-gut resolve-pin-break sig-url-host \
      curl-hardening usage-dead-heredoc upgrade-flag-delete \
      arith-hide-bogus numeric-heredoc-callsite; do
    local mut_root="$tmp_root/mut-$_mut"
    mkdir -p "$mut_root/scripts/lib"
    cp "$ROOT_DIR/scripts/install.sh" "$ROOT_DIR/scripts/install-openrc.sh" \
      "$ROOT_DIR/scripts/upgrade.sh" "$ROOT_DIR/scripts/sign-release-assets.sh" \
      "$mut_root/scripts/"
    cp "$ROOT_DIR/scripts/lib/install-common.sh" "$mut_root/scripts/lib/"
    python3 - "$mut_root" "$_mut" <<'PYEOF'
import pathlib, re, sys
root, mut = pathlib.Path(sys.argv[1]), sys.argv[2]
files = [root / "scripts/install.sh", root / "scripts/install-openrc.sh",
         root / "scripts/upgrade.sh", root / "scripts/lib/install-common.sh"]
if mut == "sync-delete":
    for f in (files[0], files[1], files[3]):
        f.write_text(f.read_text().replace("--health-port", "--health-pxrt"))
elif mut == "comment-mask":
    for f in (files[0], files[1]):
        s = f.read_text().replace("|--health-port", "")
        s = s.replace("bootstrap_args_only() {",
                      "bootstrap_args_only() {\n  # --health-port)")
        f.write_text(s)
    files[3].write_text(files[3].read_text().replace("|--health-port", ""))
elif mut == "bootstrap-exit":
    for f in files[:3]:
        s = f.read_text()
        i = s.index('if [[ -n "${RSNODE_BOOTSTRAPPED:-}" ]]')
        j = s.index("exit 1", i)
        f.write_text(s[:j] + "true #" + s[j + 6:])
elif mut == "bootstrap-callsite":
    for f in files[:3]:
        s = f.read_text()
        idx = s.rindex('bootstrap_release "$@"')
        start = s.rindex("\n", 0, idx) + 1
        end = s.index("\n", idx)
        f.write_text(s[:start] + s[end + 1:])
elif mut == "multiline-string":
    for f in files[:3]:
        s = f.read_text()
        i = s.index('if [[ -n "${RSNODE_BOOTSTRAPPED:-}" ]]')
        j = s.index("exit 1", i)
        fake = '_fake="\nexit 1\nfi\n"\n        true #'
        f.write_text(s[:j] + fake + s[j + 6:])
elif mut == "heredoc-callsite":
    for f in files[:2]:
        s = f.read_text()
        s = s.replace(
            '  bootstrap_args_only "$@"\n  bootstrap_release "$@"\n}',
            '  bootstrap_args_only "$@"\n  cat <<\'EOF\'\n'
            'bootstrap_release "$@"\nEOF\n}', 1)
        f.write_text(s)
elif mut == "return-before-exit":
    for f in files[:3]:
        s = f.read_text()
        s = s.replace("    exit 1\n  fi\n  need_cmd curl",
                      "    return 0\n    exit 1\n  fi\n  need_cmd curl", 1)
        f.write_text(s)
elif mut == "exec-if-false":
    for f in files[:3]:
        s = f.read_text()
        s = s.replace(
            '  RSNODE_BOOTSTRAPPED=1 RSNODE_BOOTSTRAP_TMP_ROOT="$TMP_ROOT"'
            ' exec bash "$bundle_script" "$@"\n}',
            '  if false; then\n'
            '    RSNODE_BOOTSTRAPPED=1'
            ' RSNODE_BOOTSTRAP_TMP_ROOT="$TMP_ROOT"'
            ' exec bash "$bundle_script" "$@"\n  fi\n}', 1)
        f.write_text(s)
elif mut == "bundle-swap":
    f = files[0]
    s = f.read_text()
    s = s.replace('printf \'%s\\n\' "$1/install-openrc.sh"',
                  'printf \'%s\\n\' "$1/install.sh"', 1)
    idx = s.rindex('printf \'%s\\n\' "$1/install.sh"')
    s = (s[:idx] + 'printf \'%s\\n\' "$1/install-openrc.sh"'
         + s[idx + len('printf \'%s\\n\' "$1/install.sh"'):])
    f.write_text(s)
elif mut == "verify-delete-all":
    for f in files[:3]:
        s = f.read_text()
        i = s.index("  verify_release_signature ")
        j = s.index("\n", i)
        f.write_text(s[:i] + "  true" + s[j:])
elif mut == "usage-delete-option":
    for f in files[:2]:
        lines = [l for l in f.read_text().splitlines(True)
                 if not l.startswith("  --health-port ")]
        s = "".join(lines)
        s = s.replace("--uninstall --all",
                      "--uninstall --all --health-port 65530", 1)
        f.write_text(s)
elif mut == "new-flag-main":
    for f in files[:2]:
        s = f.read_text()
        s = s.replace("main() {\n",
                      'main() {\n  if [[ "${1:-}" == "--bogus-new" ]];'
                      ' then return 0; fi\n', 1)
        f.write_text(s)
elif mut == "all-purge-swap":
    for f in files[:2]:
        s = f.read_text()
        s = s.replace("--all) remove_all=1 ;;", "--all) purge=1 ;;")
        s = s.replace("--purge) purge=1 ;;", "--purge) remove_all=1 ;;")
        f.write_text(s)
    s = files[3].read_text()
    s = s.replace("--all) REMOVE_ALL=1 ;;", "--all) PURGE=1 ;;")
    s = s.replace("--purge) PURGE=1 ;;", "--purge) REMOVE_ALL=1 ;;")
    files[3].write_text(s)
elif mut == "equals-valid-break":
    for f in files[:2]:
        s = f.read_text()
        s = s.replace(
            "      --prefix=*|--config-dir=*|--state-dir=*|--log-dir=*|"
            "--run-dir=*|--openrc-dir=*|--api=*|--panel-type=*|--key=*|"
            "--machine-id=*|--node-id=*|--node-type=*|--instance-id=*|"
            "--health-port=*)\n        if [[ -z \"${1#*=}\" ]]; then",
            "      --health-port=*)\n"
            "        echo \"Unknown argument: $1\" >&2\n"
            "        exit 1\n        ;;\n"
            "      --prefix=*|--config-dir=*|--state-dir=*|--log-dir=*|"
            "--run-dir=*|--openrc-dir=*|--api=*|--panel-type=*|--key=*|"
            "--machine-id=*|--node-id=*|--node-type=*|--instance-id=*)\n"
            "        if [[ -z \"${1#*=}\" ]]; then", 1)
        f.write_text(s)
elif mut == "pattern-multiline":
    for f in files[:2]:
        s = f.read_text().replace("|--health-port", "", 1)
        s = s.replace("bootstrap_args_only() {",
                      'bootstrap_args_only() {\n  local _fake="\n'
                      '--health-port)\n"\n  : "$_fake"', 1)
        f.write_text(s)
elif mut == "help-masks":
    for f in files[:2]:
        s = f.read_text()
        s = s.replace("        help_seen=1\n        ;;",
                      "        return 0\n        ;;", 1)
        f.write_text(s)
# audit33: implementation-body gutting in ALL copies must
# go red on the guard's true probes (not just the diff).
elif mut in ("verify-gut", "extract-gut", "bundle-gut"):
    fn = {"verify-gut": "verify_release_signature",
          "extract-gut": "extract_release_archive",
          "bundle-gut": "bundle_layout_ok"}[mut]
    for f in files[:3]:
        lines = f.read_text().splitlines(True)
        out, skipping = [], False
        for line in lines:
            if line.startswith(fn + "() {"):
                out.append(line)
                out.append("  return 0\n")
                skipping = True
                continue
            if skipping:
                if line.rstrip("\n") == "}":
                    out.append(line)
                    skipping = False
                continue
            out.append(line)
        f.write_text("".join(out))
elif mut == "resolve-pin-break":
    for f in files[:3]:
        s = f.read_text()
        s = s.replace('if [[ "$VERSION" != "latest" ]]; then',
                      'if [[ "$VERSION" == "never" ]]; then', 1)
        f.write_text(s)
elif mut == "sig-url-host":
    for f in files[:3]:
        s = f.read_text()
        s = s.replace(
            '"https://github.com/${REPOSITORY}/releases/download/${tag}/${package_name}.tar.gz.sha256.sig"',
            '"https://evil.example.com/${package_name}.tar.gz.sha256.sig"', 1)
        f.write_text(s)
elif mut == "curl-hardening":
    for f in files[:3]:
        s = f.read_text()
        s = s.replace("--proto-redir '=https' ", "", 1)
        s = s.replace("--max-filesize 1073741824 ", "", 1)
        f.write_text(s)
elif mut == "usage-dead-heredoc":
    for f in files[:2]:
        lines = [l for l in f.read_text().splitlines(True)
                 if not l.startswith("  --health-port ")]
        s = "".join(lines)
        s = s.replace("usage() {\n",
                      "usage() {\n  local _dead=\"\n"
                      "  --health-port <port>\n\"\n"
                      "  : \"$_dead\"\n", 1)
        f.write_text(s)
elif mut == "upgrade-flag-delete":
    f = files[2]
    s = f.read_text().replace("--no-restart", "--no-rxstart")
    f.write_text(s)
elif mut == "arith-hide-bogus":
    for f in files[:2]:
        s = f.read_text()
        s = s.replace("main() {\n",
                      "main() {\n  ((1<<true))\n"
                      '  if [[ "${1:-}" == "--bogus-new" ]];'
                      " then return 0; fi\n", 1)
        f.write_text(s)
elif mut == "numeric-heredoc-callsite":
    for f in files[:2]:
        s = f.read_text()
        s = s.replace(
            '  bootstrap_args_only "$@"\n  bootstrap_release "$@"\n}',
            '  bootstrap_args_only "$@"\n  cat <<123\n'
            'bootstrap_release "$@"\n123\n}', 1)
        f.write_text(s)
PYEOF
    if python3 "$ROOT_DIR/scripts/check-installer-guards.py" "$mut_root" \
        >"$stdout_path" 2>"$stderr_path"; then
      echo "installer guard stayed green on mutation: $_mut" >&2
      exit 1
    fi
  done

  # Lock: hardlink victim mode untouched; an owned past
  # deadline fails fast instead of a fresh full wait.
  eval "$(awk '/^acquire_install_lock\(\) \{/{p=1} p{print} p&&/^\}/{exit}' \
    "$ROOT_DIR/scripts/install.sh")"
  echo victim > "$tmp_root/victim"
  chmod 644 "$tmp_root/victim"
  ln "$tmp_root/victim" "$tmp_root/lock-hard"
  (
    export RSNODE_LOCK_FILE="$tmp_root/lock-hard"
    export RSNODE_LOCK_FALLBACK_FILE="$tmp_root/lock-fallback"
    export RSNODE_LOCK_WAIT=0
    unset RSNODE_INSTALL_LOCK_HELD _RSNODE_LOCK_DEADLINE \
      _RSNODE_LOCK_DEADLINE_OWNED
    acquire_install_lock
  ) 2>"$stderr_path" || {
    echo "hardlink lock did not fall back" >&2
    exit 1
  }
  assert_equals "644" "$(stat -c %a "$tmp_root/victim")" \
    "hardlink victim mode was chmodded"
  # audit32 L32-1-1: an owned wide-mode lock file is
  # tightened to 600 (through fd 9 after the inode
  # recheck; the path is never chmodded in the fd branch).
  echo x > "$tmp_root/lock-wide"
  chmod 644 "$tmp_root/lock-wide"
  (
    export RSNODE_LOCK_FILE="$tmp_root/lock-wide"
    export RSNODE_LOCK_FALLBACK_FILE="$tmp_root/lock-fallback"
    export RSNODE_LOCK_WAIT=0
    unset RSNODE_INSTALL_LOCK_HELD _RSNODE_LOCK_DEADLINE \
      _RSNODE_LOCK_DEADLINE_OWNED
    acquire_install_lock
  ) 2>"$stderr_path" || {
    echo "wide lock file was not acquired" >&2
    cat "$stderr_path" >&2
    exit 1
  }
  assert_equals "600" "$(stat -c %a "$tmp_root/lock-wide")" \
    "wide lock file was not tightened to 600"
  echo x > "$tmp_root/lock-held"
  chmod 600 "$tmp_root/lock-held"
  flock "$tmp_root/lock-held" sleep 5 &
  local _holder=$!
  sleep 1
  local _start _elapsed
  _start="$(date +%s)"
  if (
    export RSNODE_LOCK_FILE="$tmp_root/lock-held"
    export RSNODE_LOCK_FALLBACK_FILE="$tmp_root/lock-fb2"
    export RSNODE_LOCK_WAIT=30
    unset RSNODE_INSTALL_LOCK_HELD
    export _RSNODE_LOCK_DEADLINE=$(( $(date +%s) - 10 ))
    export _RSNODE_LOCK_DEADLINE_OWNED=1
    acquire_install_lock
  ) 2>"$stderr_path"; then
    echo "owned past deadline acquired a held lock" >&2
    kill "$_holder" 2>/dev/null || true
    exit 1
  fi
  _elapsed=$(( $(date +%s) - _start ))
  kill "$_holder" 2>/dev/null || true
  wait "$_holder" 2>/dev/null || true
  if [[ "$_elapsed" -ge 3 ]]; then
    echo "owned past deadline waited ${_elapsed}s instead of failing fast" >&2
    exit 1
  fi

  # audit32 M32-5-3: uninstall selectors are a union. An
  # id selector plus a same-id triplet for another panel
  # removes both the exact instance and the id glob; the
  # glob is skipped only when the id is the --api binding
  # component itself. Repeated selectors de-duplicate.
  eval "$(awk '/^uninstall\(\) \{/{p=1} p{print} p&&/^\}/{exit}' \
    "$ROOT_DIR/scripts/install.sh")"
  run_uninstall_case() {
    (
      require_linux() { :; }
      prepare_legacy_uninstall_paths() { :; }
      binding_instance_id() { echo "$4-$2-hash"; }
      remove_single_node() { echo "SINGLE:$1"; }
      remove_machine_instances() { echo "GLOB-M:$1"; }
      remove_node_instances() { echo "GLOB-N:$1"; }
      systemctl() { :; }
      REMOVE_ALL=0; PURGE=0; ASSUME_YES=1
      PANEL_API=""; PANEL_KEY=""; PANEL_MACHINE_ID=""; PANEL_NODE_ID=""
      TARGET_MACHINE_IDS=(); TARGET_NODE_IDS=(); TARGET_INSTANCE_IDS=()
      XBOARD_SPECS=()
      eval "$1"
      uninstall
    )
  }
  run_uninstall_case '
    TARGET_MACHINE_IDS=("1")
    XBOARD_SPECS=("https://b.example.com|tok|1|xboard|machine|")
  ' >"$stdout_path" 2>"$stderr_path"
  assert_contains "SINGLE:machine-1-hash" "$stdout_path" \
    "union uninstall lost the exact triplet instance"
  assert_contains "GLOB-M:1" "$stdout_path" \
    "union uninstall swallowed --machine-id glob next to triplet"
  run_uninstall_case '
    TARGET_NODE_IDS=("1")
    XBOARD_SPECS=("https://b.example.com|tok|1|xboard|node|")
  ' >"$stdout_path" 2>"$stderr_path"
  assert_contains "GLOB-N:1" "$stdout_path" \
    "union uninstall swallowed --node-id glob next to triplet"
  run_uninstall_case '
    PANEL_API="https://a.example.com"; PANEL_KEY="tok"
    PANEL_MACHINE_ID="1"; TARGET_MACHINE_IDS=("1")
    XBOARD_SPECS=("https://a.example.com|tok|1|xboard|machine|")
  ' >"$stdout_path" 2>"$stderr_path"
  assert_contains "SINGLE:machine-1-hash" "$stdout_path" \
    "api-binding uninstall lost the exact instance"
  if grep -q "GLOB-M" "$stdout_path"; then
    echo "api-binding uninstall widened to the id glob" >&2
    exit 1
  fi
  run_uninstall_case '
    TARGET_MACHINE_IDS=("1" "1")
  ' >"$stdout_path" 2>"$stderr_path"
  assert_equals "1" "$(grep -c 'GLOB-M:1' "$stdout_path")" \
    "repeated --machine-id globbed more than once"

  # Manager entries: prevalidate/service/block/bind/config
  # refusals happen before the lock; help short-circuits.
  PREFIX="$tmp_root/prefix"
  CONFIG_DIR="$tmp_root/config"
  STATE_DIR="$tmp_root/state"
  LOG_DIR="$tmp_root/log"
  RUN_DIR="$tmp_root/run"
  OPENRC_DIR="$tmp_root/openrc"
  SERVICE_NAME="rsnode"
  LEGACY_SERVICE_NAME="rsnode-anytls"
  install -d "$CONFIG_DIR/machines" "$STATE_DIR" "$LOG_DIR" "$RUN_DIR" \
    "$OPENRC_DIR" "$tmp_root/fakebin"
  cat > "$CONFIG_DIR/machines/1-123456789.toml" <<'TOML'
health_port = 65531
[panel]
type = "xboard"
api = "https://panel.example.com"
key = "secret-key"
machine_id = 1
TOML
  touch "$OPENRC_DIR/rsnode-1-123456789"
  local _cmd
  for _cmd in rc-service rc-update start-stop-daemon journalctl systemctl; do
    make_fake_command "$tmp_root/fakebin/$_cmd" \
      "#!/usr/bin/env bash
echo \"$_cmd \$*\" >> \"$tmp_root/svc.log\""
  done
  : > "$tmp_root/svc.log"
  install_management_support "$ROOT_DIR/scripts"
  make_fake_binary_stub "$PREFIX/lib/rsnode/rsnode"
  for _cmd in install.sh install-openrc.sh upgrade.sh; do
    make_fake_command "$PREFIX/lib/rsnode/$_cmd" \
      "#!/usr/bin/env bash
echo \"helper-$_cmd \$*\""
  done
  run_mgr() {
    PATH="$tmp_root/fakebin:$PATH" \
      RSNODE_SYSTEMD_RUNTIME_DIR="$tmp_root/no-systemd" \
      RSNODE_LOCK_FILE="$tmp_root/mgr.lock" \
      RSNODE_LOCK_FALLBACK_FILE="$tmp_root/mgr-fb.lock" \
      env -u RSNODE_PANEL_KEY -u RSNODE_INSTALL_LOCK_HELD \
      "$PREFIX/bin/rsnode" "$@"
  }
  local _mgr_case
  for _mgr_case in \
      "uninstall --all --machine-id 1 --yes" \
      "uninstall --machine-id abc" \
      "uninstall --api https://panel.example.com" \
      "uninstall --version v1 --yes" \
      "update --version ../x" \
      "start no-such-selector" \
      "enable no-such-selector" \
      "block-ads no-such on" \
      "update-ads no-such" \
      "bind add-node --panel-url https://panel.example.com --token tok --node-id 5 --node-type=" \
      "bind add-node --panel-url http://panel.example.com --token tok --node-id 5" \
      "config init --mode standalone --protocol bogusproto --server-port 443 --uuid 11111111-2222-3333-4444-555555555555" \
      "config init --mode node --panel-url http://panel.example.com --token tok --node-id 5" \
      "uninstall --all --allow-insecure-panel --yes" \
      "uninstall --api https://panel.example.com --key --help --machine-id 1" \
      "uninstall --machine https://panel.example.com --help 1" \
      "uninstall --machine-id 1234567890123456789" \
      "start bogus --help" \
      "service status bogus --help" \
      "block-ads bogus --help" \
      "health bogus --help" \
      "list --bogus --help" \
      "bind add-node --panel-url https://panel.example.com --token --help --node-id 5"; do
    rm -f "$tmp_root/mgr.lock"
    # shellcheck disable=SC2086
    if run_mgr $_mgr_case >"$stdout_path" 2>"$stderr_path"; then
      echo "manager accepted audit31/32 case: $_mgr_case" >&2
      exit 1
    fi
    if [[ -e "$tmp_root/mgr.lock" ]]; then
      echo "manager took the lock before refusing: $_mgr_case" >&2
      exit 1
    fi
  done
  local _help_case
  for _help_case in \
      "start --help" "service --help" "health --help" "list --help" \
      "instance --help" "bind add-node --help" "config --help" \
      "block-ads --help" "update-ads --help" "log --help"; do
    # shellcheck disable=SC2086
    run_mgr $_help_case >"$stdout_path" 2>"$stderr_path" || {
      echo "manager help failed: $_help_case" >&2
      cat "$stderr_path" >&2
      exit 1
    }
    assert_contains "Usage: rsnode" "$stdout_path" \
      "manager help missing usage: $_help_case"
  done
  run_mgr uninstall --machine-id 1 --yes >"$stdout_path" 2>"$stderr_path"
  assert_contains "--uninstall --machine-id 1 --yes" "$stdout_path" \
    "targeted uninstall did not dispatch"
  # audit32: --version latest and --abc binding keys are
  # legitimate uninstall spellings and must dispatch.
  run_mgr uninstall --version latest --machine-id 1 --yes \
    >"$stdout_path" 2>"$stderr_path"
  assert_contains "--uninstall --version latest --machine-id 1 --yes" \
    "$stdout_path" "uninstall --version latest did not dispatch"
  run_mgr uninstall --api https://panel.example.com --key --abc \
    --machine-id 1 --yes >"$stdout_path" 2>"$stderr_path"
  assert_contains "--key --abc" "$stdout_path" \
    "uninstall --key --abc did not dispatch"
  run_mgr uninstall --machine https://panel.example.com --abc 1 --yes \
    >"$stdout_path" 2>"$stderr_path"
  assert_contains "--machine https://panel.example.com --abc 1" \
    "$stdout_path" "uninstall triplet --abc key did not dispatch"
  # audit32 L32-5-4: empty service selector is the same
  # loud error as start "".
  if run_mgr service status "" >"$stdout_path" 2>"$stderr_path"; then
    echo "manager accepted service status empty selector" >&2
    exit 1
  fi
  assert_contains "empty selector" "$stderr_path" \
    "service status empty selector error caliber drift"
  # audit33 L33-5-2/L33-5-3: explicit empty selector must
  # not widen to all instances; bind help must not mask
  # relevance/value errors; token-env duplicates refuse.
  if run_mgr block-ads "" on >"$stdout_path" 2>"$stderr_path"; then
    echo "manager accepted block-ads empty selector" >&2; exit 1
  fi
  assert_contains "empty selector" "$stderr_path" \
    "block-ads empty selector error drift"
  if run_mgr block-rules "" ads on >"$stdout_path" 2>"$stderr_path"; then
    echo "manager accepted block-rules empty selector" >&2; exit 1
  fi
  assert_contains "empty selector" "$stderr_path" \
    "block-rules empty selector error drift"
  if run_mgr update-ads "" >"$stdout_path" 2>"$stderr_path"; then
    echo "manager accepted update-ads empty selector" >&2; exit 1
  fi
  assert_contains "empty selector" "$stderr_path" \
    "update-ads empty selector error drift"
  if run_mgr bind remove --token x --help \
      >"$stdout_path" 2>"$stderr_path"; then
    echo "bind remove --token --help masked relevance" >&2; exit 1
  fi
  if run_mgr bind add-node --panel-url notaurl --help \
      >"$stdout_path" 2>"$stderr_path"; then
    echo "bind add-node bad panel-url --help masked value" >&2; exit 1
  fi
  if run_mgr bind add-node --panel-url https://panel.example.com \
      --token tok --node-id 5 --node-type --help \
      >"$stdout_path" 2>"$stderr_path"; then
    echo "bind --node-type --help accepted as type" >&2; exit 1
  fi
  export BIND_TOKEN33=tok-a BIND_TOKEN33_B=tok-b
  if run_mgr bind add-node --panel-url https://panel.example.com \
      --token-env BIND_TOKEN33 --token-env BIND_TOKEN33_B \
      --node-id 5 >"$stdout_path" 2>"$stderr_path"; then
    echo "bind repeated --token-env last-won" >&2; exit 1
  fi
  if run_mgr bind add-node --panel-url https://panel.example.com \
      --token tok --token-env BIND_TOKEN33 \
      --node-id 5 >"$stdout_path" 2>"$stderr_path"; then
    echo "bind --token plus --token-env last-won" >&2; exit 1
  fi
  unset BIND_TOKEN33 BIND_TOKEN33_B
  # Legitimate help still shows usage.
  run_mgr block-ads --help >"$stdout_path" 2>"$stderr_path" || {
    echo "block-ads --help failed" >&2; exit 1; }
  run_mgr update-ads --help >"$stdout_path" 2>"$stderr_path" || {
    echo "update-ads --help failed" >&2; exit 1; }
  run_mgr bind add-node --help >"$stdout_path" 2>"$stderr_path" || {
    echo "bind add-node --help failed" >&2; exit 1; }
  run_mgr start 1-123456789 >"$stdout_path" 2>"$stderr_path"
  assert_contains "rc-service rsnode-1-123456789 start" "$tmp_root/svc.log" \
    "valid start did not dispatch"
)

test_audit33_guards() (
  # audit33: upgrade/package help masking, binding-id
  # first-model union, drift script (release path), lock
  # chmod/deadline failure semantics.
  local tmp_root stdout_path stderr_path
  tmp_root="$(mktemp -d)"
  trap 'rm -rf "$tmp_root"' EXIT
  stdout_path="$tmp_root/stdout"
  stderr_path="$tmp_root/stderr"

  local _case
  for _case in \
      "upgrade.sh --help --bogus-new" \
      "upgrade.sh --bogus-new --help" \
      "upgrade.sh --help --help" \
      "upgrade.sh -h --help" \
      "upgrade.sh --help --version" \
      "upgrade.sh --help --version ../x" \
      "upgrade.sh --help --no-restart=x" \
      "package-release-bundle.sh --help --bogus-new" \
      "package-release-bundle.sh --bogus-new --help" \
      "package-release-bundle.sh --help --help" \
      "package-release-bundle.sh --help --release-tag" \
      "package-release-bundle.sh --help --release-tag ../x" \
      "package-release-bundle.sh --help --target x86_64-unknown-linux-gnu --asset-suffix linux-arm64" \
      "install.sh --api https://panel.example.com --key tok --node-id 1 --node-type --help" \
      "install.sh --uninstall --api https://panel.example.com --key tok --machine-id 1 --machine-id 2 --machine https://panel.example.com tok 1 --yes"; do
    # shellcheck disable=SC2086
    if env -u RSNODE_PANEL_KEY bash "$ROOT_DIR/scripts/"$_case \
        >"$stdout_path" 2>"$stderr_path"; then
      echo "audit33 help/binding case accepted: $_case" >&2
      exit 1
    fi
  done
  # Valid help spellings still show usage.
  bash "$ROOT_DIR/scripts/upgrade.sh" --help \
    >"$stdout_path" 2>"$stderr_path" || {
    echo "upgrade --help failed" >&2; exit 1; }
  assert_contains "Usage: upgrade.sh" "$stdout_path" \
    "upgrade --help missing usage"
  PREFIX=relative bash "$ROOT_DIR/scripts/upgrade.sh" --help \
    >"$stdout_path" 2>"$stderr_path" || {
    echo "PREFIX=relative upgrade --help failed" >&2; exit 1; }
  assert_contains "Usage: upgrade.sh" "$stdout_path" \
    "relative-env upgrade --help missing usage"
  if PREFIX=relative bash "$ROOT_DIR/scripts/upgrade.sh" \
      >"$stdout_path" 2>"$stderr_path"; then
    echo "PREFIX=relative upgrade without help accepted" >&2
    exit 1
  fi
  bash "$ROOT_DIR/scripts/package-release-bundle.sh" --help \
    >"$stdout_path" 2>"$stderr_path" || {
    echo "package --help failed" >&2; exit 1; }
  assert_contains "Usage: package-release-bundle.sh" \
    "$stdout_path" "package --help missing usage"
  # Empty values are missing values, help or not.
  local _empty_flag
  for _empty_flag in --release-tag --target --asset-suffix; do
    if bash "$ROOT_DIR/scripts/package-release-bundle.sh" \
        "$_empty_flag" "" --help \
        >"$stdout_path" 2>"$stderr_path"; then
      echo "package $_empty_flag empty value masked by help" >&2
      exit 1
    fi
    assert_contains "$_empty_flag requires a value." \
      "$stderr_path" "package empty value error drift"
  done
  # Binding-first union spellings pass prescan (refused
  # later only by the lock/layout, so use --help to stop
  # after validation): repeated binding id and a triplet
  # matching the glob id are not duplicates.
  env -u RSNODE_PANEL_KEY bash "$ROOT_DIR/scripts/install.sh" \
    --uninstall --api https://panel.example.com --key tok \
    --machine-id 1 --machine-id 1 --yes --help \
    >"$stdout_path" 2>"$stderr_path" || {
    echo "repeated binding id union spelling refused" >&2
    cat "$stderr_path" >&2; exit 1; }
  env -u RSNODE_PANEL_KEY bash "$ROOT_DIR/scripts/install.sh" \
    --uninstall --api https://panel.example.com --key tok \
    --machine-id 2 --machine-id 1 \
    --machine https://panel.example.com tok 1 --yes --help \
    >"$stdout_path" 2>"$stderr_path" || {
    echo "triplet matching glob id refused" >&2
    cat "$stderr_path" >&2; exit 1; }

  # Uninstall union attribution follows the first id.
  eval "$(awk '/^uninstall\(\) \{/{p=1} p{print} p&&/^\}/{exit}' \
    "$ROOT_DIR/scripts/install.sh")"
  run_uninstall_case33() {
    # shellcheck disable=SC2034 # globals below are read by eval-extracted uninstall
    (
      require_linux() { :; }
      prepare_legacy_uninstall_paths() { :; }
      binding_instance_id() { echo "$4-$2-hash"; }
      remove_single_node() { echo "SINGLE:$1"; }
      remove_machine_instances() { echo "GLOB-M:$1"; }
      remove_node_instances() { echo "GLOB-N:$1"; }
      systemctl() { :; }
      REMOVE_ALL=0; PURGE=0; ASSUME_YES=1
      PANEL_API="https://a.example.com"; PANEL_KEY="tok"
      PANEL_MACHINE_ID=""; PANEL_NODE_ID=""
      TARGET_MACHINE_IDS=(); TARGET_NODE_IDS=()
      TARGET_INSTANCE_IDS=(); XBOARD_SPECS=()
      eval "$1"
      uninstall
    )
  }
  # --machine-id 1 --machine-id 1 with binding A/1: exact
  # plus glob (the previously inexpressible union).
  run_uninstall_case33 '
    PANEL_MACHINE_ID="1"; TARGET_MACHINE_IDS=("1" "1")
    XBOARD_SPECS=("https://a.example.com|tok|1|xboard|machine|")
  ' >"$stdout_path" 2>"$stderr_path"
  assert_contains "SINGLE:machine-1-hash" "$stdout_path" \
    "union repeat lost exact instance"
  assert_equals "1" "$(grep -c 'GLOB-M:1' "$stdout_path")" \
    "union repeat did not glob exactly once"
  # First id binds, second globs, in either order.
  run_uninstall_case33 '
    PANEL_MACHINE_ID="1"; TARGET_MACHINE_IDS=("1" "2")
    XBOARD_SPECS=("https://a.example.com|tok|1|xboard|machine|")
  ' >"$stdout_path" 2>"$stderr_path"
  assert_contains "GLOB-M:2" "$stdout_path" \
    "binding-first 1,2 lost glob 2"
  if grep -q "GLOB-M:1" "$stdout_path"; then
    echo "binding-first 1,2 widened to glob 1" >&2; exit 1
  fi
  run_uninstall_case33 '
    PANEL_MACHINE_ID="2"; TARGET_MACHINE_IDS=("2" "1")
    XBOARD_SPECS=("https://a.example.com|tok|2|xboard|machine|")
  ' >"$stdout_path" 2>"$stderr_path"
  assert_contains "SINGLE:machine-2-hash" "$stdout_path" \
    "binding-first 2,1 lost exact 2"
  assert_contains "GLOB-M:1" "$stdout_path" \
    "binding-first 2,1 lost glob 1"
  if grep -q "GLOB-M:2" "$stdout_path"; then
    echo "binding-first 2,1 widened to glob 2" >&2; exit 1
  fi

  # Drift script: passes on the tree, red on single-copy
  # gutting and on eval/source additions (release path).
  bash "$ROOT_DIR/scripts/check-bootstrap-drift.sh" "$ROOT_DIR" \
    >"$stdout_path" 2>"$stderr_path" || {
    echo "bootstrap drift checks failed on the real tree" >&2
    cat "$stderr_path" >&2; exit 1; }
  local _drift_mut
  for _drift_mut in single-verify-gut eval-add source-add; do
    local mut_root="$tmp_root/drift-$_drift_mut"
    mkdir -p "$mut_root/scripts/lib" "$mut_root/.github/workflows"
    cp "$ROOT_DIR/scripts/install.sh" \
      "$ROOT_DIR/scripts/install-openrc.sh" \
      "$ROOT_DIR/scripts/upgrade.sh" \
      "$ROOT_DIR/scripts/sign-release-assets.sh" \
      "$mut_root/scripts/"
    cp "$ROOT_DIR/scripts/lib/install-common.sh" \
      "$mut_root/scripts/lib/"
    cp "$ROOT_DIR/.github/workflows/release.yml" \
      "$mut_root/.github/workflows/"
    case "$_drift_mut" in
      single-verify-gut)
        python3 - "$mut_root/scripts/install.sh" <<'PYEOF'
import pathlib, sys
p = pathlib.Path(sys.argv[1])
lines = p.read_text().splitlines(True)
out, skipping = [], False
for line in lines:
    if line.startswith("verify_release_signature() {"):
        out.append(line); out.append("  return 0\n")
        skipping = True; continue
    if skipping:
        if line.rstrip("\n") == "}":
            out.append(line); skipping = False
        continue
    out.append(line)
p.write_text("".join(out))
PYEOF
        ;;
      eval-add)
        printf '\neval "echo pwned"\n' >> "$mut_root/scripts/upgrade.sh"
        ;;
      source-add)
        printf '\nsource /tmp/evil.sh\n' >> "$mut_root/scripts/upgrade.sh"
        ;;
    esac
    if bash "$ROOT_DIR/scripts/check-bootstrap-drift.sh" \
        "$mut_root" >"$stdout_path" 2>"$stderr_path"; then
      echo "drift checks stayed green on mutation: $_drift_mut" >&2
      exit 1
    fi
  done

  # Lock: chmod failure rotates to a tight inode;
  # chmod+mv failure refuses loudly instead of holding a
  # wide lock; a huge preset deadline is discarded.
  eval "$(awk '/^acquire_install_lock\(\) \{/{p=1} p{print} p&&/^\}/{exit}' \
    "$ROOT_DIR/scripts/install.sh")"
  echo x > "$tmp_root/lock-chmod"
  chmod 644 "$tmp_root/lock-chmod"
  (
    chmod() { return 1; }
    export RSNODE_LOCK_FILE="$tmp_root/lock-chmod"
    export RSNODE_LOCK_FALLBACK_FILE="$tmp_root/lock-fb33"
    export RSNODE_LOCK_WAIT=0
    unset RSNODE_INSTALL_LOCK_HELD _RSNODE_LOCK_DEADLINE \
      _RSNODE_LOCK_DEADLINE_OWNED
    acquire_install_lock
  ) 2>"$stderr_path" || {
    echo "chmod-failure lock did not rotate/acquire" >&2
    cat "$stderr_path" >&2; exit 1; }
  assert_equals "600" "$(stat -c %a "$tmp_root/lock-chmod")" \
    "chmod-failure lock not rotated to a 600 inode"
  assert_contains "could not tighten" "$stderr_path" \
    "chmod failure was silent"
  echo x > "$tmp_root/lock-wide-held"
  chmod 644 "$tmp_root/lock-wide-held"
  if (
    chmod() { return 1; }
    mv() { return 1; }
    export RSNODE_LOCK_FILE="$tmp_root/lock-wide-held"
    export RSNODE_LOCK_FALLBACK_FILE="$tmp_root/lock-fb33"
    export RSNODE_LOCK_WAIT=0
    unset RSNODE_INSTALL_LOCK_HELD _RSNODE_LOCK_DEADLINE \
      _RSNODE_LOCK_DEADLINE_OWNED
    acquire_install_lock
  ) 2>"$stderr_path"; then
    echo "wide lock held despite failed rotation" >&2
    exit 1
  fi
  assert_contains "wide lock" "$stderr_path" \
    "wide-lock refusal not reported"
  echo x > "$tmp_root/lock-deadline33"
  chmod 600 "$tmp_root/lock-deadline33"
  flock "$tmp_root/lock-deadline33" sleep 2 &
  local _holder33=$!
  sleep 1
  local _start33 _elapsed33
  _start33="$(date +%s)"
  (
    export RSNODE_LOCK_FILE="$tmp_root/lock-deadline33"
    export RSNODE_LOCK_FALLBACK_FILE="$tmp_root/lock-fb33"
    export RSNODE_LOCK_WAIT=10
    unset RSNODE_INSTALL_LOCK_HELD
    export _RSNODE_LOCK_DEADLINE=9999999999999999999
    export _RSNODE_LOCK_DEADLINE_OWNED=1
    acquire_install_lock
  ) 2>"$stderr_path" || {
    echo "huge preset deadline did not wait/acquire" >&2
    cat "$stderr_path" >&2
    kill "$_holder33" 2>/dev/null || true
    exit 1; }
  _elapsed33=$(( $(date +%s) - _start33 ))
  kill "$_holder33" 2>/dev/null || true
  wait "$_holder33" 2>/dev/null || true
  if [[ "$_elapsed33" -lt 1 ]]; then
    echo "huge preset deadline read as expired (no wait)" >&2
    exit 1
  fi
)


main() {
  # audit20 L11: unknown args must not silently run the suite;
  # RSNODE_TEST_SYSTEMD_DIR/OPENRC_DIR only widen the precheck
  # scan -- the test body still writes /etc/systemd/system.
  if [[ $# -gt 0 ]]; then
    echo "usage: RSNODE_TEST_MANAGEMENT=1 $0 (no arguments; writes real unit files under /etc/systemd/system and /etc/init.d)" >&2
    exit 1
  fi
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
  test_upgrade_respects_install_lock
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
  test_audit15_script_guards
  test_audit25_guards
  test_audit31_guards
  test_audit33_guards
}

main "$@"
