#!/usr/bin/env bash
set -euo pipefail

# Release signing public keys (ed25519, raw 32-byte hex). The
# .sha256 file of every release bundle is signed with the matching
# private key (kept offline, never in this repo); the signature is
# published as <bundle>.tar.gz.sha256.sig next to the bundle.
# Rotation: add the new public key here first and ship it, then sign
# with the new private key; drop the old key a release later. Any
# one listed key verifying is enough.
# Template contract (sign-release-assets.sh + CI enforce it):
# the marker block below must stay the first executable thing
# in the script (only shebang, blank lines, comments and the
# exact `set -euo pipefail` before it), key lines are bare
# quoted 64-hex, and outside the block the array may only be
# read by the exact `for pubkey in ...` template (plus an
# optional exact `readonly` line and comments). Any other
# mention -- including quoted/escaped fragment spellings --
# refuses signing. Rotate by editing only the key lines.
# BEGIN RSNODE_RELEASE_PUBKEYS (sign-release-assets.sh parses only this block)
RSNODE_RELEASE_PUBKEYS=(
  "9d1109c5e95ed88c5f1792ab5d0129df9614cd943a2bc0eabb73711fc46b9b8a"
)
# END RSNODE_RELEASE_PUBKEYS

# Pre-rename name, kept only to migrate/uninstall old installs
# and to fetch legacy release assets; everything canonical is
# rsnode / RSNODE_*.
OLD_NAME="noders"
OLD_ENV_PREFIX="$(printf '%s' "$OLD_NAME" | tr '[:lower:]' '[:upper:]')"
_legacy_repository_var="${OLD_ENV_PREFIX}_REPOSITORY"
REPOSITORY="${RSNODE_REPOSITORY:-${!_legacy_repository_var:-emmaforge/Rust-RsNode}}"
unset _legacy_repository_var
if [[ ! "$REPOSITORY" =~ ^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?/[A-Za-z0-9_.-]+$ || "$REPOSITORY" == *".."* || "$REPOSITORY" == */. || "$REPOSITORY" == */- || ${#REPOSITORY} -gt 100 ]]; then
  echo "Invalid RSNODE_REPOSITORY: expected owner/repo" >&2
  exit 1
fi
DEFAULT_REPOSITORY="emmaforge/Rust-RsNode"
# audit28 L19: GitHub owner/repo names are case-insensitive.
if [[ "${REPOSITORY,,}" == "${DEFAULT_REPOSITORY,,}" ]]; then REPOSITORY="$DEFAULT_REPOSITORY"; fi
if [[ "$REPOSITORY" != "$DEFAULT_REPOSITORY" ]]; then
  echo "WARNING: RSNODE_REPOSITORY=$REPOSITORY is not the default $DEFAULT_REPOSITORY." >&2
  echo "         Release bundles will be downloaded from that repository and run as root." >&2
fi
# Only trust sibling files (lib/install-common.sh, the release
# bundle layout, install-openrc.sh) when this script itself is a
# real .sh file on disk. Under `curl ... | bash`, $0 is just
# "bash" and dirname would resolve to the caller's cwd, letting a
# planted lib/install-common.sh in cwd be sourced (as root).
# Point SCRIPT_DIR nowhere then: load_common_or_bootstrap falls
# through to downloading the signature-verified bundle.
case "$0" in
  *.sh)
    if [[ -f "$0" ]]; then
      SCRIPT_DIR="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)"
    else
      SCRIPT_DIR="/nonexistent/rsnode-bootstrap"
    fi
    ;;
  *)
    SCRIPT_DIR="/nonexistent/rsnode-bootstrap"
    ;;
esac
COMMON_LIB_PATH="$SCRIPT_DIR/lib/install-common.sh"
# shellcheck disable=SC2034 # global consumed by sourced install-common.sh / caller
INSTALLER_MANAGER="openrc" # audit16 M7: deferred probe is per-path
PREFIX="${PREFIX:-/usr/local}"
CONFIG_DIR="${CONFIG_DIR:-/etc/rsnode/anytls}"
STATE_DIR="${STATE_DIR:-/var/lib/rsnode/anytls}"
# audit25 M12: manager passes the installed service identity
# through the environment; validate before unit/glob use.
SERVICE_NAME="${SERVICE_NAME:-rsnode}"
[[ "$SERVICE_NAME" =~ ^[A-Za-z0-9]([A-Za-z0-9_-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9_-]*[A-Za-z0-9])?)*$ ]] || SERVICE_NAME="rsnode"
LEGACY_SERVICE_NAME="${LEGACY_SERVICE_NAME:-${SERVICE_NAME}-anytls}"
[[ "$LEGACY_SERVICE_NAME" =~ ^[A-Za-z0-9]([A-Za-z0-9_-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9_-]*[A-Za-z0-9])?)*$ ]] || LEGACY_SERVICE_NAME="${SERVICE_NAME}-anytls"
SERVICE_USER="${SERVICE_USER:-rsnode}"
[[ "$SERVICE_USER" =~ ^[A-Za-z_]([A-Za-z0-9_-]*[A-Za-z0-9_])?$ && ${#SERVICE_USER} -le 32 ]] || SERVICE_USER="rsnode"
SERVICE_GROUP="${SERVICE_GROUP:-$SERVICE_USER}"
[[ "$SERVICE_GROUP" =~ ^[A-Za-z_]([A-Za-z0-9_-]*[A-Za-z0-9_])?$ && ${#SERVICE_GROUP} -le 32 ]] || SERVICE_GROUP="$SERVICE_USER"
OPENRC_DIR="${OPENRC_DIR:-/etc/init.d}"
RUN_DIR="${RUN_DIR:-/run/rsnode}"
LOG_DIR="${LOG_DIR:-/var/log/rsnode}"
VERSION="latest"
NO_SERVICE=0
NO_RESTART=0
UNINSTALL=0
REMOVE_ALL=0
PANEL_TYPE="xboard"
# shellcheck disable=SC2034 # global consumed by sourced install-common.sh / caller
PANEL_API=""
# shellcheck disable=SC2034 # global consumed by sourced install-common.sh / caller
PANEL_KEY=""
# shellcheck disable=SC2034 # global consumed by sourced install-common.sh / caller
PANEL_MACHINE_ID=""
# shellcheck disable=SC2034 # global consumed by sourced install-common.sh / caller
PANEL_NODE_ID=""
# shellcheck disable=SC2034 # global consumed by sourced install-common.sh / caller
PANEL_NODE_TYPE=""
# shellcheck disable=SC2034 # global consumed by sourced install-common.sh / caller
HEALTH_PORT=""
# shellcheck disable=SC2034 # global consumed by sourced install-common.sh / caller
HEALTH_PORT_SET=0
# shellcheck disable=SC2034 # global consumed by sourced install-common.sh / caller
SKIP_PANEL_CHECK=0
# shellcheck disable=SC2034 # global consumed by sourced install-common.sh / caller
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

# Source the sibling lib only inside a complete release-bundle
# layout (binary + config example + unit template + all three
# scripts, none of them symlinks). A lone downloaded install.sh
# sitting in a directory with a planted lib/install-common.sh
# must bootstrap the verified bundle instead of executing the
# planted file as root before any verification.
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
bundle_layout_ok() {
  local f d
  # audit21 L10: parent directories must not be symlinks either
  # (lib -> /elsewhere would load a planted install-common).
  for d in "$SCRIPT_DIR" "$SCRIPT_DIR/lib" "$SCRIPT_DIR/packaging" "$SCRIPT_DIR/packaging/systemd"; do
    [[ -d "$d" && ! -L "$d" ]] || return 1
  done
  # audit22 L10: ancestors of SCRIPT_DIR must not be symlinks
  # either (a linked parent redirects the whole bundle).
  d="$SCRIPT_DIR"
  while [[ "$d" != "/" && "$d" != "." ]]; do
    [[ ! -L "$d" ]] || return 1
    d="$(dirname "$d")"
  done
  for f in rsnode install.sh install-openrc.sh upgrade.sh \
      lib/install-common.sh packaging/systemd/rsnode.service; do
    [[ -f "$SCRIPT_DIR/$f" && ! -L "$SCRIPT_DIR/$f" ]] || return 1
  done
  # audit30 M30-4-6: an empty executable rsnode passes
  # --version/config-check via bash ENOEXEC fallback.
  [[ -x "$SCRIPT_DIR/rsnode" && -s "$SCRIPT_DIR/rsnode" ]] || return 1
  # audit25 M8: installed support layout (install.env) is a
  # valid local layout even before config.example.toml was
  # copied there; owner/mode checks below still apply.
  if [[ -f "$SCRIPT_DIR/config.example.toml" && ! -L "$SCRIPT_DIR/config.example.toml" ]]; then
    :
  elif [[ -f "$SCRIPT_DIR/install.env" && ! -L "$SCRIPT_DIR/install.env" ]]; then
    :
  else
    return 1
  fi
  [[ -x "$SCRIPT_DIR/rsnode" ]] || return 1
  # audit23 L01/L10: a bundle another user can write must not
  # be sourced/executed as root; fall through to the verified
  # bootstrap instead. Owner must be the effective user (so a
  # user-extracted bundle run under sudo is NOT trusted), and
  # no bundle dir/file may be group/other-writable.
  local _path _owner _mode
  # audit26 L04: config.example/install.env themselves are
  # checked (owner/mode/ACL), and a symlinked either rejects.
  [[ ! -L "$SCRIPT_DIR/config.example.toml" && ! -L "$SCRIPT_DIR/install.env" ]] || return 1
  # audit27: a directory named install.env/config.example
  # is not a bundle file.
  if [[ -e "$SCRIPT_DIR/install.env" && ! -f "$SCRIPT_DIR/install.env" ]]; then return 1; fi
  if [[ -e "$SCRIPT_DIR/config.example.toml" && ! -f "$SCRIPT_DIR/config.example.toml" ]]; then return 1; fi
  for _path in "$SCRIPT_DIR" "$SCRIPT_DIR/lib" "$SCRIPT_DIR/packaging" \
      "$SCRIPT_DIR/packaging/systemd" "$SCRIPT_DIR/rsnode" \
      "$SCRIPT_DIR/install.sh" \
      "$SCRIPT_DIR/install-openrc.sh" "$SCRIPT_DIR/upgrade.sh" \
      "$SCRIPT_DIR/lib/install-common.sh" \
      "$SCRIPT_DIR/config.example.toml" "$SCRIPT_DIR/install.env" \
      "$SCRIPT_DIR/packaging/systemd/rsnode.service"; do
    [[ -e "$_path" ]] || continue
    _owner="$(stat -c '%u' "$_path" 2>/dev/null || echo '')"
    _mode="$(stat -c '%a' "$_path" 2>/dev/null || echo '')"
    [[ "$_owner" == "$(id -u)" ]] || return 1
    [[ "$_mode" =~ ^[0-7]+$ ]] || return 1
    if (( (8#$_mode & 8#022) != 0 )); then return 1; fi
    # audit24 L21: setuid/setgid bundle members and ACL
    # write grants are not a trustworthy bundle either.
    if (( (8#$_mode & 8#6000) != 0 )); then return 1; fi
    if command -v getfacl >/dev/null 2>&1; then
      _acl="$(getfacl -cp "$_path" 2>/dev/null)" || return 1
      if printf '%s\n' "$_acl" | grep -Eq '^(user|group):[^:]+:.*w'; then
        return 1
      fi
    fi
  done
  # Ancestors of SCRIPT_DIR: a group/other-writable
  # non-sticky ancestor lets another user swap bundle files
  # between check and source.
  d="$(dirname "$SCRIPT_DIR")"
  while [[ "$d" != "/" && "$d" != "." ]]; do
    _mode="$(stat -c '%a' "$d" 2>/dev/null || echo '')"
    [[ "$_mode" =~ ^[0-7]+$ ]] || return 1
    if (( (8#$_mode & 8#022) != 0 && (8#$_mode & 8#1000) == 0 )); then
      return 1
    fi
    if command -v getfacl >/dev/null 2>&1; then
      _acl="$(getfacl -cp "$d" 2>/dev/null)" || return 1
      if printf '%s\n' "$_acl" | grep -Eq '^(user|group):[^:]+:.*w'; then
        return 1
      fi
    fi
    d="$(dirname "$d")"
  done
}
if bundle_layout_ok; then
  # shellcheck source=/dev/null
  source "$COMMON_LIB_PATH"
fi

# Serialize concurrent install/upgrade runs: two bootstraps
# extracting/installing over each other corrupt the tree.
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

cleanup() {
  # audit16 L25: only rm -rf a temp root that looks like ours:
  # rsnode.* basename, not a symlink, owned by euid, and
  # carrying bundle layout (or empty). An env-pointed
  # */rsnode.* user directory must survive.
  local dir
  for dir in "${TMP_ROOT:-}" "${RSNODE_BOOTSTRAP_TMP_ROOT:-}"; do
    [[ -n "$dir" && -d "$dir" && ! -L "$dir" ]] || continue
    [[ "$(basename -- "$dir")" == rsnode.* ]] || continue
    [[ "$(stat -c '%u' "$dir" 2>/dev/null || echo '')" == "$(id -u)" ]] || continue
    # audit24 L21: only dirs carrying our creation marker
    # (content = the dir basename) are removed; an env
    # pointing at a lookalike user directory survives.
    if [[ -f "$dir/.rsnode-tmp-marker" && ! -L "$dir/.rsnode-tmp-marker" \
        && "$(cat "$dir/.rsnode-tmp-marker" 2>/dev/null)" == "$(basename -- "$dir")":* ]]; then
      rm -rf "$dir"
    fi
  done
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
    # audit24 L21: relative RSNODE_TMP_DIR would follow cwd.
    [[ "$base" == /* ]] || continue
    # A pre-planted symlink at a predictable base path would
    # redirect the root-owned download/extract tree.
    # audit24 L21: ancestors of the base included.
    [[ -L "$base" ]] && continue
    local _base_ancestor="$base" _base_bad=0
    while [[ "$_base_ancestor" != "/" && "$_base_ancestor" != "." ]]; do
      if [[ -L "$_base_ancestor" ]]; then _base_bad=1; break; fi
      if [[ -d "$_base_ancestor" ]]; then
        local _anc_mode
        _anc_mode="$(stat -c '%a' "$_base_ancestor" 2>/dev/null || echo '')"
        if [[ "$_anc_mode" =~ ^[0-7]+$ ]] \
            && (( (8#$_anc_mode & 8#022) != 0 && (8#$_anc_mode & 8#1000) == 0 )); then
          _base_bad=1; break
        fi
      fi
      _base_ancestor="$(dirname -- "$_base_ancestor")"
    done
    [[ "$_base_bad" -eq 0 ]] || continue
    mkdir -p "$base" 2>/dev/null || continue
    [[ -L "$base" || ! -w "$base" ]] && continue
    # Group/other-writable non-sticky base: another user
    # could pre-plant/swap entries in the download tree.
    local _base_mode
    _base_mode="$(stat -c '%a' "$base" 2>/dev/null || echo '')"
    if [[ "$_base_mode" =~ ^[0-7]+$ ]] \
        && (( (8#$_base_mode & 8#022) != 0 && (8#$_base_mode & 8#1000) == 0 )); then
      continue
    fi
    # Disk preflight: bundle + extraction needs headroom; a
    # full disk mid-extract leaves a half-written tree.
    local avail_kb
    avail_kb="$(df -Pk "$base" 2>/dev/null | awk 'NR==2 {print $4}')"
    if [[ "$avail_kb" =~ ^[0-9]+$ ]] && (( avail_kb < 524288 )); then
      continue
    fi
    local _tmp_created
    _tmp_created="$(mktemp -d "$base/rsnode.XXXXXX" 2>/dev/null)" || continue
    # audit24 L21: marker binding cleanup to dirs this
    # installer created (env-pointed lookalikes survive).
    printf '%s:%s%s\n' "$(basename -- "$_tmp_created")" "$$" "$RANDOM$RANDOM" > "$_tmp_created/.rsnode-tmp-marker" 2>/dev/null || true
    printf '%s\n' "$_tmp_created"
    return 0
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
  --panel-type <type>         Panel type: xboard only (pxboard removed; legacy uninstall selector only)
  --api <url>                 Panel API address
  --key <token>               Panel machine key (prefer RSNODE_PANEL_KEY env:
                              argv is visible in ps and shell history)
  --machine-id <id>           Panel machine id; with --uninstall it removes all local instances for that machine id (with --api/--key, the first --machine-id is the binding id and any further --machine-id, even the same id again, is an extra all-panels selector)
  --node-id <id>              Panel node id (node mode, server_token as --key); with --uninstall it removes all local instances for that node id (with --api/--key, the first --node-id is the binding id and any further --node-id, even the same id again, is an extra all-panels selector)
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
  --no-restart                Install units but do not stop/restart services
  -h, --help                  Show this help message

Environment:
  RSNODE_REPOSITORY           Release repository, default: emmaforge/Rust-RsNode
  RSNODE_PANEL_KEY            Panel machine key (preferred over --key)

Examples:
  RSNODE_PANEL_KEY=token bash install-openrc.sh --api https://api.example.com --machine-id 1
  bash install-openrc.sh --machine https://secapi.example.com tokenA 10 --machine https://api.example.com tokenB 10
  RSNODE_PANEL_KEY=token bash install-openrc.sh --api https://api.example.com --machine-id 171 --uninstall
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
      if grep -qi 'musl' <<<"$output"; then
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
    if [[ ! "$VERSION" =~ ^[A-Za-z0-9][A-Za-z0-9._+-]*$ ]] || [[ "$VERSION" == *".."* ]]; then
      echo "Invalid version: $VERSION" >&2
      exit 1
    fi
    printf '%s\n' "$VERSION"
    return
  fi
  need_cmd curl
  local tag
  # Prefer the releases/latest redirect: it does not count against the
  # unauthenticated GitHub API rate limit (60/hour/IP), which shared or
  # NAT egress IPs hit easily and then every install/update fails 403.
  # audit24 L20: curl -I -L prints every hop's headers; the
  # LAST Location is the final one. Strip query/fragment and
  # percent-decode before validating (a tag with + arrives
  # as %2B and was discarded).
  tag="$(curl --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 60 -fsSI "https://github.com/$REPOSITORY/releases/latest" 2>/dev/null \
    | sed -n 's/^[Ll]ocation:[[:space:]]*[^?#]*\/releases\/tag\///p' | tr -d '\r' | tail -n1)"
  tag="${tag%%[?#]*}"
  tag="${tag%%/*}"
  # Percent-decode only tag-safe characters; %5C etc. stay
  # encoded and fail validation below (no printf %b escapes).
  local _tag_decoded="" _tag_rest="$tag" _hex _ch
  while [[ "$_tag_rest" =~ %([0-9A-Fa-f][0-9A-Fa-f]) ]]; do
    _hex="${BASH_REMATCH[1]}"
    _tag_decoded+="${_tag_rest%%\%*}"
    printf -v _ch "\\x${_hex}"
    case "$_ch" in
      [A-Za-z0-9._+-]) _tag_decoded+="$_ch" ;;
      *) _tag_decoded+="%$_hex" ;;
    esac
    _tag_rest="${_tag_rest#*%$_hex}"
  done
  tag="${_tag_decoded}${_tag_rest}"
  case "$tag" in
    *[!A-Za-z0-9._+-]*) tag="" ;;
  esac
  if [[ -z "$tag" ]]; then
    # First tag_name field only (greedy sed took the last
    # occurrence on a minified one-line JSON body).
    tag="$(curl --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 60 -fsSL "https://api.github.com/repos/$REPOSITORY/releases/latest" 2>/dev/null | grep -o '"tag_name"[[:space:]]*:[[:space:]]*"[^"]*"' | head -n1 | sed 's/.*: *"//; s/"$//')"
  fi
  if [[ ! "$tag" =~ ^[A-Za-z0-9][A-Za-z0-9._+-]*$ ]] || [[ "$tag" == *".."* ]]; then
    tag=""
  fi
  [[ -n "$tag" ]] || {
    echo "Unable to detect the latest release tag for $REPOSITORY" >&2
    echo "Retry later, or pin a version: --version vX.Y.Z" >&2
    exit 1
  }
  printf '%s\n' "$tag"
}


# verify_release_signature <sha256_file> <sig_url>
# Fail closed when a signature is published but does not verify.
# Releases before signing existed have no .sig asset: warn loudly
# and fall back to https+sha256 so existing nodes are not blocked
# from updating, unless RSNODE_REQUIRE_SIGNATURE=1 forces it.
verify_release_signature() {
  local sha256_file="$1" sig_url="$2" sig_file
  sig_file="$(mktemp "$(dirname -- "$sha256_file")/.rsnode-sig.XXXXXX")" || exit 1
  # Only a definitive HTTP 404 means "this release predates
  # signing" and may use the https+sha256 compatibility
  # fallback. A network error / 5xx / rate limit must NOT
  # downgrade verification (an attacker who can block the .sig
  # request could otherwise strip signature checking): retry,
  # then fail closed.
  local attempt http_code curl_status downloaded=0
  for attempt in 1 2 3; do
    http_code="$(curl --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 60 --max-filesize 1048576 -sSL -w '%{http_code}' -o "$sig_file" "$sig_url" 2>/dev/null)" && curl_status=0 || curl_status=$?
    if [[ "$curl_status" -eq 0 && "$http_code" == "200" ]]; then
      downloaded=1
      break
    fi
    if [[ "$http_code" == "404" ]]; then
      if [[ "${RSNODE_REQUIRE_SIGNATURE:-0}" == "1" ]]; then
        echo "Release signature missing and RSNODE_REQUIRE_SIGNATURE=1; refusing to install" >&2
        exit 1
      fi
      if [[ "$REPOSITORY" != "$DEFAULT_REPOSITORY" \
            && "${RSNODE_ALLOW_UNSIGNED_CUSTOM_REPOSITORY:-0}" != "1" ]]; then
        echo "Release signature missing for custom repository $REPOSITORY; refusing unsigned bundle." >&2
        echo "Set RSNODE_ALLOW_UNSIGNED_CUSTOM_REPOSITORY=1 only if you trust that repository." >&2
        exit 1
      fi
      echo "WARNING: no release signature (.sig) for this version; falling back to https+sha256 only." >&2
      echo "         Signed releases verify the checksum file against the built-in release key." >&2
      echo "         Set RSNODE_REQUIRE_SIGNATURE=1 to refuse unsigned releases instead." >&2
      return 0
    fi
    echo "Release signature download failed (attempt $attempt/3, http ${http_code:-none}); retrying..." >&2
    sleep 2
  done
  if [[ "$downloaded" -ne 1 ]]; then
    echo "Could not download the release signature; refusing to install without verification." >&2
    echo "Check the network and re-run. (Only a 404 .sig uses the unsigned compatibility fallback.)" >&2
    exit 1
  fi
  need_cmd openssl
  local pubkey der_hex pem_file
  pem_file="$(mktemp "$(dirname -- "$sha256_file")/.rsnode-pub.XXXXXX")" || exit 1
  for pubkey in "${RSNODE_RELEASE_PUBKEYS[@]}"; do
    # Wrap the raw ed25519 key in a SubjectPublicKeyInfo DER prefix.
    der_hex="302a300506032b6570032100${pubkey}"
    local i byte
    : > "${pem_file}.der"
    for ((i = 0; i < ${#der_hex}; i += 2)); do
      byte="${der_hex:i:2}"
      printf "\\x${byte}" >> "${pem_file}.der"
    done
    openssl base64 -A -in "${pem_file}.der" > "${pem_file}.b64" 2>/dev/null || continue
    {
      echo "-----BEGIN PUBLIC KEY-----"
      fold -w 64 "${pem_file}.b64"
      echo
      echo "-----END PUBLIC KEY-----"
    } > "$pem_file"
    if openssl pkeyutl -verify -pubin -inkey "$pem_file" -rawin \
        -in "$sha256_file" -sigfile "$sig_file" >/dev/null 2>&1; then
      echo "Release signature verified (ed25519)."
      return 0
    fi
  done
  echo "Release signature verification FAILED; refusing to install" >&2
  exit 1
}

# Extract a release archive after rejecting path-traversal
# members (absolute paths, ../ components) and link members.
# The bundle is signature+checksum verified before this runs,
# but tar implementations differ in how they sanitize member
# names (GNU strips ../, others may not), so check explicitly.
extract_release_archive() {
  local archive_path="$1" dest_dir="$2" member listing tar_quoting=()
  # A member name containing a newline (or other control
  # characters) splits the line-based listing and can hide
  # path components from the checks below on tar
  # implementations that print names literally. Ask GNU tar
  # for escaped quoting so control characters show up as
  # backslash escapes, then reject any member containing a
  # backslash or a raw control character: legitimate release
  # bundle paths contain neither. Tars without
  # --quoting-style fall back to the plain listing (the
  # backslash/control rejection still applies to what they
  # print; only a literal-newline name remains split-checked
  # there, and the bundle is signature-verified beforehand).
  if listing="$(tar --quoting-style=escape -tzf "$archive_path" 2>/dev/null)"; then
    tar_quoting=(--quoting-style=escape)
  else
    listing="$(tar -tzf "$archive_path")" || {
      echo "Release archive is unreadable: $archive_path" >&2
      exit 1
    }
  fi
  if [[ -z "${listing//[[:space:]]/}" ]]; then
    echo "Release archive is empty: $archive_path" >&2
    exit 1
  fi
  while IFS= read -r member; do
    case "$member" in
      /*|../*|*/../*|*/..|..)
        echo "Release archive contains unsafe member path: $member" >&2
        exit 1
        ;;
      *\\*)
        echo "Release archive contains member path with backslash/control character: $member" >&2
        exit 1
        ;;
    esac
    if [[ "$member" =~ [[:cntrl:]] ]]; then
      echo "Release archive contains member path with control character: $member" >&2
      exit 1
    fi
  done <<<"$listing"
  # No symlink/hardlink members in a release bundle; a link
  # could redirect a later member outside the destination.
  # Likewise no device (b/c) or fifo (p) members: extraction
  # runs as root, and mknod'ing a device node from a bundle is
  # never legitimate. tar -tv type chars: l/h links, b/c
  # block/char devices, p fifo; only - (file) and d (dir) pass.
  # audit17 L22: capture first; grep -q on a pipe under
  # pipefail can be SIGPIPE-masked into a false negative.
  local verbose_listing
  verbose_listing="$(tar "${tar_quoting[@]}" -tvzf "$archive_path")" || {
    echo "Release archive is unreadable: $archive_path" >&2
    exit 1
  }
  # audit24 L20: allowlist, not denylist -- only regular
  # files (-) and directories (d) may extract as root.
  if grep -qv '^[-d]' <<<"$verbose_listing" \
      || grep -Eq '^[-d][rwx-]{2}[sS]' <<<"$verbose_listing" \
      || grep -Eq '^[-d][rwx-]{5}[sS]' <<<"$verbose_listing" \
      || grep -Eq '^[-d][rwx-]{8}[tT]' <<<"$verbose_listing"; then
    echo "Release archive contains non-regular members; refusing to extract" >&2
    exit 1
  fi
  # Every member must live under the single package root
  # (archive basename minus .tar.gz): a member at the dest
  # top level could overwrite the downloaded archive /
  # checksum / signature sitting beside the extraction.
  local _pkg_root
  _pkg_root="$(basename -- "$archive_path")"
  _pkg_root="${_pkg_root%.tar.gz}"
  while IFS= read -r member; do
    local _norm="$member"
    while [[ "$_norm" == ./* ]]; do _norm="${_norm#./}"; done
    case "$_norm" in
      "$_pkg_root"|"$_pkg_root/"*) ;;
      *)
        echo "Release archive member outside package root: $member" >&2
        exit 1
        ;;
    esac
  done <<<"$listing"
  # Zip-bomb / overwrite guards: bounded member count, no
  # duplicate member names (later copy silently wins), bounded
  # total uncompressed size.
  local member_count total_bytes
  member_count="$(printf '%s\n' "$listing" | grep -c . || true)"
  if (( member_count > 1000 )); then
    echo "Release archive has too many members ($member_count); refusing to extract" >&2
    exit 1
  fi
  local duplicates
  # audit18 L15: normalize before duplicate comparison --
  # ./pkg/x, pkg//x and pkg/./x extract onto pkg/x, so the
  # raw listing comparison let a later copy silently win.
  duplicates="$(printf '%s\n' "$listing" | awk '
    {
      name = $0
      while (sub(/^\.\//, "", name)) {}
      while (gsub(/\/\/+/, "/", name)) {}
      while (gsub(/\/\.\//, "/", name)) {}
      sub(/\/$/, "", name)
      print name
    }' | sort | uniq -d)"
  if [[ -n "$duplicates" ]]; then
    echo "Release archive contains duplicate member names; refusing to extract" >&2
    exit 1
  fi
  total_bytes="$(tar -tvzf "$archive_path" | awk '$3 !~ /^[0-9]+$/ {bad=1} {s += $3} END {print (bad ? -1 : s + 0)}')"
  if [[ ! "$total_bytes" =~ ^[0-9]+$ ]] || (( total_bytes > 2147483648 )); then
    echo "Release archive uncompressed size too large ($total_bytes); refusing to extract" >&2
    exit 1
  fi
  tar --no-same-owner --no-same-permissions -xzf "$archive_path" -C "$dest_dir"
}

# audit32 M32-1-2: the per-script bundle choice lives in
# this helper so bootstrap_release itself is byte-identical
# across install.sh / install-openrc.sh / upgrade.sh and CI
# diffs the whole download+verify+exec chain. The guard
# probes this helper's polarity behaviourally.
bootstrap_bundle_script() {
  printf '%s\n' "$1/install-openrc.sh"
}

bootstrap_release() {
  # audit29 M15: one bootstrap hop maximum. If the downloaded
  # bundle still cannot trust its own layout (missing member,
  # owner/mode/ACL), its script lands here again; without this
  # marker it re-downloaded and re-exec'd forever, holding the
  # install lock and leaking a tmp root per hop.
  if [[ -n "${RSNODE_BOOTSTRAPPED:-}" ]]; then
    echo "Release bundle layout is still not trusted after one bootstrap download; refusing to download again." >&2
    echo "Check the bundle files' ownership, permissions and ACLs, or re-download the release bundle manually." >&2
    echo "(If RSNODE_BOOTSTRAPPED was set in your environment by hand, unset it and retry.)" >&2
    exit 1
  fi
  need_cmd curl
  need_cmd tar
  need_cmd mktemp

  local tag asset_suffix package_name archive_path package_root bundle_script
  tag="$(resolve_release_tag)"
  asset_suffix="$(detect_asset_suffix)"
  TMP_ROOT="$(make_disk_tmp_root)"
  # Current asset name is rsnode-<tag>-<suffix>; releases from
  # before the rename use the pre-rename asset name.
  package_name="rsnode-${tag}-${asset_suffix}"
  archive_path="$TMP_ROOT/${package_name}.tar.gz"
  echo "Downloading ${package_name}.tar.gz from GitHub Release ${tag}"
  # audit24 L20: legacy-name fallback only on a definitive
  # 404; a network/5xx failure must not silently switch the
  # asset being installed.
  local _dl_code _dl_rc=0
  _dl_code="$(curl --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 600 --max-filesize 1073741824 -sSL -w '%{http_code}' -o "$archive_path" "https://github.com/${REPOSITORY}/releases/download/${tag}/${package_name}.tar.gz")" || _dl_rc=$?
  if [[ "$_dl_rc" -ne 0 || "$_dl_code" != "200" ]]; then
    if [[ "$_dl_code" != "404" ]]; then
      echo "Unable to download the RsNode release bundle for ${tag} (${asset_suffix}) (http ${_dl_code:-none})." >&2
      exit 1
    fi
    package_name="${OLD_NAME}-${tag}-${asset_suffix}"
    archive_path="$TMP_ROOT/${package_name}.tar.gz"
    echo "Downloading ${package_name}.tar.gz from GitHub Release ${tag} (legacy asset name)"
    curl --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 600 --max-filesize 1073741824 -fL -o "$archive_path" "https://github.com/${REPOSITORY}/releases/download/${tag}/${package_name}.tar.gz" || {
      echo "Unable to download the RsNode release bundle for ${tag} (${asset_suffix})." >&2
      case "$asset_suffix" in
        *-musl) echo "Note: musl/old-glibc assets are only available if that release published them; check the release assets or build from source." >&2 ;;
      esac
      exit 1
    }
  fi
  # Verify integrity before extracting/executing anything from the
  # archive. Fail closed: no checksum file or a mismatch aborts.
  # The .sha256 file itself is ed25519-signed; verify_release_signature
  # checks it against the built-in release key before it is trusted.
  need_cmd sha256sum
  curl --proto '=https' --proto-redir '=https' --connect-timeout 15 --max-time 60 --max-filesize 1048576 -fsSL -o "${archive_path}.sha256" "https://github.com/${REPOSITORY}/releases/download/${tag}/${package_name}.tar.gz.sha256" || {
    echo "Checksum file missing for ${package_name}.tar.gz; refusing to install unverified package" >&2
    exit 1
  }
  verify_release_signature "${archive_path}.sha256" "https://github.com/${REPOSITORY}/releases/download/${tag}/${package_name}.tar.gz.sha256.sig"
  # Compare hashes directly: `sha256sum -c` would resolve the
  # recorded path against the download temp dir, where it does
  # not exist. But the recorded NAME must bind to the bundle
  # being installed: the signature covers the whole .sha256
  # file, so without the name check a signed checksum from an
  # old version/architecture could be replayed under a new
  # asset name and still verify. A legacy dist/ prefix on the
  # recorded name is stripped before comparing basenames.
  local expected_sha256 actual_sha256 recorded_name
  expected_sha256="$(awk 'NR == 1 {print $1}' "${archive_path}.sha256")"
  recorded_name="$(awk 'NR == 1 {print $2}' "${archive_path}.sha256")"
  recorded_name="${recorded_name#\*}"
  if [[ "$recorded_name" != "${package_name}.tar.gz" \
      && "$recorded_name" != "./${package_name}.tar.gz" ]]; then
    echo "Checksum file names ${recorded_name:-<none>}, not ${package_name}.tar.gz; refusing to install" >&2
    exit 1
  fi
  actual_sha256="$(sha256sum "$archive_path" | awk '{print $1}')"
  [[ "$expected_sha256" =~ ^[0-9a-fA-F]{64}$ && "${expected_sha256,,}" == "$actual_sha256" ]] || {
    echo "Checksum verification FAILED for ${package_name}.tar.gz; refusing to install" >&2
    exit 1
  }
  extract_release_archive "$archive_path" "$TMP_ROOT"
  package_root="$TMP_ROOT/$package_name"
  bundle_script="$(bootstrap_bundle_script "$package_root")"
  [[ -d "$package_root" && -f "$bundle_script" && -f "$package_root/lib/install-common.sh" ]] || {
    echo "Release package layout is invalid under $package_root" >&2
    exit 1
  }

  RSNODE_BOOTSTRAPPED=1 RSNODE_BOOTSTRAP_TMP_ROOT="$TMP_ROOT" exec bash "$bundle_script" "$@"
}

# audit31 M31-S2/L31-5-2: value-range and combination
# pre-validation, run before the install lock and before
# any bootstrap download. The prescan loops above only
# checked flag names/duplicates/emptiness, so a typo such
# as --health-port 99999 or --api without --key queued
# behind the lock (default wait 1300s) and, for a lone
# script, downloaded the whole bundle before parse_args /
# validate_args refused it. This mirrors validate_args in
# lib/install-common.sh (the authority); keep the two in
# sync. Returns 1 with a message instead of exiting so
# both prescan callers can use it. Identical in
# install.sh and install-openrc.sh (CI diffs it).
prescan_validate_panel_api() {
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

# Canonical-enough panel address for duplicate-instance
# detection before the lib is sourced: trailing slashes
# stripped, scheme/host lowercased, default port dropped.
# Exotic spellings still fall through to validate_args.
prescan_normalized_api() {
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
  hostport="${hostport,,}"
  host="$hostport"; port=""
  if [[ "$hostport" == \[*\] ]]; then
    host="${hostport%%]*}]"
    if [[ "$hostport" == *"]:"* ]]; then port="${hostport##*]:}"; fi
  elif [[ "$hostport" == *:* ]]; then
    host="${hostport%:*}"; port="${hostport##*:}"
  fi
  while [[ "$host" == *. && "$host" != \[* ]]; do host="${host%.}"; done
  if [[ "$port" =~ ^[0-9]+$ ]]; then
    while [[ "$port" == 0?* ]]; do port="${port#0}"; done
    if [[ ( "$scheme" == "https" && "$port" == "443" ) \
        || ( "$scheme" == "http" && "$port" == "80" ) ]]; then
      port=""
    fi
  fi
  if [[ -n "$port" ]]; then
    printf '%s://%s:%s%s\n' "$scheme" "$host" "$port" "$path"
  else
    printf '%s://%s%s\n' "$scheme" "$host" "$path"
  fi
}

prescan_validate_args() {
  local uninstall=0 remove_all=0 purge=0 assume_yes=0
  local allow_insecure=0 skip_panel_check=0 no_service=0 no_restart=0
  local panel_type="xboard" panel_type_set=0
  local api="" api_set=0 key_set=0 node_type="" node_type_set=0
  local health_port="" health_port_set=0 version_set=0 version_value=""
  local help_seen=0
  local -a machine_ids=() node_ids=() instance_ids=()
  local -a spec_modes=() spec_apis=() spec_ids=()
  local seen=" "
  local arg flag value has_value
  # The key may come from the environment (preferred over
  # --key); parse_args fills PANEL_KEY from it, so the
  # combination rules must see it too.
  local env_key="${RSNODE_PANEL_KEY:-}"
  if [[ -z "$env_key" ]]; then
    local _legacy_key_var="${OLD_ENV_PREFIX}_PANEL_KEY"
    env_key="${!_legacy_key_var:-}"
  fi
  while [[ $# -gt 0 ]]; do
    arg="$1"; shift
    flag="$arg"; value=""; has_value=0
    case "$arg" in
      --*=*) flag="${arg%%=*}"; value="${arg#*=}"; has_value=1 ;;
    esac
    case "$flag" in
      -h|--help)
        # audit32 L32-5-2/3: help does not mask an invalid
        # argument or combination elsewhere on the line;
        # record it and keep validating, callers show usage
        # only after this returns 0. Duplicate help (incl.
        # -h/--help cross) is a duplicate flag.
        if [[ "$seen" == *" --help "* ]]; then
          echo "--help was given more than once." >&2
          return 1
        fi
        seen="${seen}--help "
        help_seen=1
        ;;
      --machine|--node)
        if [[ "$has_value" -eq 1 ]]; then
          echo "$flag takes separate <url> <key> <id> values." >&2
          return 1
        fi
        if [[ $# -lt 3 || -z "$1" || -z "$2" || -z "$3" ]]; then
          echo "$flag requires <url> <key> <id>." >&2
          return 1
        fi
        # audit32 L32-5-2: a help token in the key position
        # is a missing key, not a key literally named
        # --help (use --api/--key=--help for that key). A
        # key starting with -- is otherwise legitimate.
        if [[ "$2" == "-h" || "$2" == "--help" ]]; then
          echo "$flag requires <url> <key> <id>." >&2
          return 1
        fi
        if [[ "$2" =~ [[:space:][:cntrl:]\|\"\'\\] ]]; then
          echo "Binding key must not contain whitespace, |, quotes, backslashes or control characters." >&2
          return 1
        fi
        if [[ ! "$3" =~ ^[1-9][0-9]*$ ]] || [[ ${#3} -gt 18 ]]; then
          printf '%s_id must be a positive decimal integer: %q\n' "${flag#--}" "$3" >&2
          return 1
        fi
        spec_modes+=("${flag#--}")
        spec_apis+=("$1")
        spec_ids+=("$3")
        shift 3
        ;;
      --version|--prefix|--config-dir|--state-dir|--log-dir|--run-dir|--openrc-dir|--api|--panel-type|--key|--machine-id|--node-id|--node-type|--instance-id|--health-port)
        case "$flag" in
          --machine-id|--node-id|--instance-id) ;;
          *)
            if [[ "$seen" == *" $flag "* ]]; then
              echo "$flag was given more than once." >&2
              return 1
            fi
            seen="${seen}$flag "
            ;;
        esac
        if [[ "$has_value" -eq 0 ]]; then
          if [[ $# -lt 1 ]]; then
            echo "$flag requires a value." >&2
            return 1
          fi
          value="$1"; shift
        fi
        if [[ -z "$value" ]]; then
          echo "$flag requires a non-empty value." >&2
          return 1
        fi
        # audit32 L32-5-2: separate-value --key --help is a
        # missing key; --key=--help remains the explicit
        # spelling for a key literally named --help, and a
        # key starting with -- is otherwise legitimate
        # (audit32 L32-1-4).
        if [[ "$flag" == "--key" && "$has_value" -eq 0 \
            && ( "$value" == "-h" || "$value" == "--help" ) ]]; then
          echo "--key requires a value." >&2
          return 1
        fi
        case "$flag" in
          --version)
            version_set=1
            version_value="$value"
            if [[ ! "$value" =~ ^[A-Za-z0-9][A-Za-z0-9._+-]*$ ]] || [[ "$value" == *".."* ]]; then
              echo "Invalid version: $value" >&2
              return 1
            fi
            ;;
          --prefix|--config-dir|--state-dir|--log-dir|--run-dir|--openrc-dir)
            if [[ "$value" != /* || "$value" == "/" ]]; then
              echo "$flag must be an absolute path other than /: $value" >&2
              return 1
            fi
            ;;
          --api) api="$value"; api_set=1 ;;
          --panel-type) panel_type="${value,,}"; panel_type_set=1 ;;
          --key)
            key_set=1
            if [[ "$value" =~ [[:space:][:cntrl:]\|\"\'\\] ]]; then
              echo "Binding key must not contain whitespace, |, quotes, backslashes or control characters." >&2
              return 1
            fi
            ;;
          --machine-id)
            if [[ ! "$value" =~ ^[1-9][0-9]*$ ]] || [[ ${#value} -gt 18 ]]; then
              printf 'binding id must be a positive decimal integer: %q\n' "$value" >&2
              return 1
            fi
            machine_ids+=("$value")
            ;;
          --node-id)
            if [[ ! "$value" =~ ^[1-9][0-9]*$ ]] || [[ ${#value} -gt 18 ]]; then
              printf 'binding id must be a positive decimal integer: %q\n' "$value" >&2
              return 1
            fi
            node_ids+=("$value")
            ;;
          --node-type)
            # audit33 L33-5-3: --help/-h is a missing value
            # here, not a protocol literally named --help
            # (the node-type charset contains '-').
            if [[ "$value" == "-h" || "$value" == "--help" ]]; then
              echo "--node-type requires a value." >&2
              return 1
            fi
            node_type="$value"; node_type_set=1
            if [[ ! "$value" =~ ^[A-Za-z0-9_-]{1,32}$ ]]; then
              echo "node_type must be a short protocol name (letters, digits, - or _)." >&2
              return 1
            fi
            ;;
          --instance-id)
            if [[ ! "$value" =~ ^[A-Za-z0-9][A-Za-z0-9_-]*$ ]]; then
              printf 'instance id is invalid: %q\n' "$value" >&2
              return 1
            fi
            instance_ids+=("$value")
            ;;
          --health-port)
            health_port_set=1
            if [[ ! "$value" =~ ^[0-9]{1,5}$ ]] || [[ "$((10#$value))" -gt 65535 ]]; then
              echo "--health-port must be an integer between 0 and 65535 (0 disables the health endpoint)." >&2
              return 1
            fi
            health_port="$((10#$value))"
            ;;
        esac
        ;;
      --skip-panel-check|--allow-insecure-panel|--uninstall|--all|--purge|--yes|-y|--no-service|--no-restart)
        if [[ "$has_value" -eq 1 ]]; then
          echo "$flag takes no value." >&2
          return 1
        fi
        local bool_name="$flag"
        [[ "$bool_name" == "-y" ]] && bool_name="--yes"
        if [[ "$seen" == *" $bool_name "* ]]; then
          echo "$bool_name was given more than once." >&2
          return 1
        fi
        seen="${seen}$bool_name "
        case "$bool_name" in
          --skip-panel-check) skip_panel_check=1 ;;
          --allow-insecure-panel) allow_insecure=1 ;;
          --uninstall) uninstall=1 ;;
          --all) remove_all=1 ;;
          --purge) purge=1 ;;
          --yes) assume_yes=1 ;;
          --no-service) no_service=1 ;;
          --no-restart) no_restart=1 ;;
        esac
        ;;
      *)
        echo "Unknown argument: $arg" >&2
        return 1
        ;;
    esac
  done

  case "$panel_type" in
    xboard) ;;
    pxboard)
      if [[ "$uninstall" -ne 1 ]]; then
        echo "--panel-type pxboard is no longer supported; RsNode supports rust-xboard (xboard) only." >&2
        return 1
      fi
      ;;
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

  # --api/--key binding combination (validate_args parity).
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
  elif [[ "$uninstall" -ne 1 && ( ${#machine_ids[@]} -gt 0 || ${#node_ids[@]} -gt 0 ) ]]; then
    echo "--api and --key must be provided together with --machine-id or --node-id." >&2
    return 1
  fi

  local selector_count=$(( ${#machine_ids[@]} + ${#node_ids[@]} + ${#instance_ids[@]} + ${#spec_ids[@]} ))
  if [[ -n "$binding_mode" ]]; then
    selector_count=$((selector_count + 1))
  fi

  if [[ "$uninstall" -eq 1 ]]; then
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
    # audit32 L32-1-3: --version latest is the default
    # spelling validate_args allows with --uninstall; only
    # a pinned version is install-only.
    if [[ "$version_set" -eq 1 && "$version_value" != "latest" ]]; then
      echo "--version is not valid together with --uninstall." >&2
      return 1
    fi
    if [[ "$node_type_set" -eq 1 ]]; then
      echo "--node-type is not valid together with --uninstall." >&2
      return 1
    fi
    if [[ "$health_port_set" -eq 1 ]]; then
      echo "--health-port is not valid together with --uninstall." >&2
      return 1
    fi
    if [[ "$no_service" -eq 1 ]]; then
      echo "--no-service is not valid together with --uninstall." >&2
      return 1
    fi
    if [[ "$no_restart" -eq 1 ]]; then
      echo "--no-restart is not valid together with --uninstall." >&2
      return 1
    fi
    if [[ "$skip_panel_check" -eq 1 ]]; then
      echo "--skip-panel-check is not valid together with --uninstall." >&2
      return 1
    fi
    # audit32 L32-5-1: --allow-insecure-panel only means
    # something next to a panel address; with no --api and
    # no triplet it was silently swallowed.
    if [[ "$allow_insecure" -eq 1 && "$api_set" -ne 1 && ${#spec_ids[@]} -eq 0 ]]; then
      echo "--allow-insecure-panel is only valid together with a panel address (--api or --machine/--node)." >&2
      return 1
    fi
  else
    if [[ "$remove_all" -eq 1 ]]; then
      echo "--all is only valid together with --uninstall." >&2
      return 1
    fi
    if [[ "$assume_yes" -eq 1 ]]; then
      echo "--yes is only valid together with --uninstall." >&2
      return 1
    fi
    if [[ "$purge" -eq 1 ]]; then
      echo "--purge is only valid together with --uninstall." >&2
      return 1
    fi
    if [[ ${#instance_ids[@]} -gt 0 ]]; then
      echo "--instance-id is only valid together with --uninstall." >&2
      return 1
    fi
    if [[ ${#machine_ids[@]} -gt 1 ]]; then
      echo "--machine-id was given more than once; use --machine for multiple bindings." >&2
      return 1
    fi
    if [[ ${#node_ids[@]} -gt 1 ]]; then
      echo "--node-id was given more than once; use --node for multiple bindings." >&2
      return 1
    fi
    # audit32 L32-5-1: triplets cannot carry a node type,
    # so --node-type next to any triplet would apply to
    # only part of the install; refuse instead of silently
    # applying it to the --api spec alone.
    if [[ "$node_type_set" -eq 1 && ( "$binding_mode" != "node" || ${#spec_ids[@]} -gt 0 ) ]]; then
      echo "--node-type is only valid together with a single node binding (--api/--key/--node-id) and no --machine/--node triplets." >&2
      return 1
    fi
    local spec_count=${#spec_ids[@]}
    if [[ -n "$binding_mode" ]]; then
      spec_count=$((spec_count + 1))
    fi
    # audit32 L32-5-1: with no binding at all (install-only,
    # bind later from the menu) these flags have nothing to
    # act on and were silently swallowed -- the health port
    # in particular was not persisted for the later bind.
    if [[ "$spec_count" -eq 0 ]]; then
      if [[ "$health_port_set" -eq 1 ]]; then
        echo "--health-port is only valid together with a panel binding (--api/--key with --machine-id/--node-id, or --machine/--node); it is not saved for a later menu bind." >&2
        return 1
      fi
      if [[ "$skip_panel_check" -eq 1 ]]; then
        echo "--skip-panel-check is only valid together with a panel binding (--api/--key with --machine-id/--node-id, or --machine/--node)." >&2
        return 1
      fi
      if [[ "$allow_insecure" -eq 1 ]]; then
        echo "--allow-insecure-panel is only valid together with a panel binding (--api/--key with --machine-id/--node-id, or --machine/--node)." >&2
        return 1
      fi
    fi
    if [[ "$health_port_set" -eq 1 && "$health_port" -gt 0 && "$spec_count" -gt 1 \
        && $((health_port + spec_count - 1)) -gt 65535 ]]; then
      echo "--health-port $health_port leaves no room for $spec_count instances (ports would exceed 65535)." >&2
      return 1
    fi
  fi

  # Panel addresses: http is allowed for uninstall
  # identification and with --allow-insecure-panel.
  local allow_http=0
  if [[ "$allow_insecure" -eq 1 || "$uninstall" -eq 1 ]]; then
    allow_http=1
  fi
  if [[ "$api_set" -eq 1 ]]; then
    prescan_validate_panel_api "$api" "$allow_http" || return 1
  fi
  local i
  for i in "${!spec_apis[@]}"; do
    prescan_validate_panel_api "${spec_apis[$i]}" "$allow_http" || return 1
  done

  # Duplicate instance (same panel/mode/id) is refused by
  # validate_args; catch the common spellings here too.
  local -a instance_keys=()
  if [[ -n "$binding_mode" ]]; then
    instance_keys+=("$binding_mode|$(prescan_normalized_api "$api")|$binding_id")
  fi
  for i in "${!spec_ids[@]}"; do
    instance_keys+=("${spec_modes[$i]}|$(prescan_normalized_api "${spec_apis[$i]}")|${spec_ids[$i]}")
  done
  local j
  for i in "${!instance_keys[@]}"; do
    for ((j = i + 1; j < ${#instance_keys[@]}; j++)); do
      if [[ "${instance_keys[$i]}" == "${instance_keys[$j]}" ]]; then
        echo "The same instance was given more than once." >&2
        return 1
      fi
    done
  done
  # panel_type_set/node_type are tracked for combination
  # rules above; reference them so shellcheck stays quiet
  # about the recorded values.
  : "$panel_type_set" "$node_type" "$help_seen"
  return 0
}

bootstrap_args_only() {
  local -a _orig_args=("$@")
  local _seen_version=0
  local _seen_bools=""
  local _help_seen=0
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --version)
        if [[ $# -lt 2 ]]; then
          echo "--version requires a value." >&2
          exit 1
        fi
        if [[ "$_seen_version" -eq 1 ]]; then echo "--version was given more than once." >&2; exit 1; fi
        _seen_version=1
        VERSION="$2"
        shift 2
        ;;
      --prefix|--config-dir|--state-dir|--log-dir|--run-dir|--openrc-dir|--api|--panel-type|--key|--machine-id|--node-id|--node-type|--instance-id|--health-port)
        # Skip the value too, so a key that happens to read
        # "--version" is never mistaken for the flag.
        if [[ $# -lt 2 || -z "$2" ]]; then
          echo "$1 requires a non-empty value." >&2
          exit 1
        fi
        shift 2
        ;;
      --machine|--node)
        if [[ $# -lt 4 || -z "$2" || -z "$3" || -z "$4" ]]; then
          echo "$1 requires <url> <key> <id>." >&2
          exit 1
        fi
        shift 4
        ;;
      -h|--help)
        # audit32 L32-5-3: help does not mask an unknown or
        # invalid argument elsewhere; keep scanning and
        # show usage only after prescan validation passes.
        case " $_seen_bools " in
          *" --help "*) echo "--help was given more than once." >&2; exit 1 ;;
        esac
        _seen_bools="$_seen_bools --help"
        _help_seen=1
        shift
        ;;
      --version=*)
        # audit24 M6: lone-script --version=<tag> must select
        # that release for bootstrap, not silently latest.
        if [[ "$_seen_version" -eq 1 ]]; then echo "--version was given more than once." >&2; exit 1; fi
        _seen_version=1
        VERSION="${1#--version=}"
        if [[ -z "$VERSION" ]]; then
          echo "--version requires a non-empty value." >&2
          exit 1
        fi
        shift
        ;;
      --prefix=*|--config-dir=*|--state-dir=*|--log-dir=*|--run-dir=*|--openrc-dir=*|--api=*|--panel-type=*|--key=*|--machine-id=*|--node-id=*|--node-type=*|--instance-id=*|--health-port=*)
        if [[ -z "${1#*=}" ]]; then
          echo "${1%%=*} requires a non-empty value." >&2
          exit 1
        fi
        shift
        ;;
      --skip-panel-check|--allow-insecure-panel|--uninstall|--all|--purge|--yes|-y|--no-service|--no-restart)
        # audit29 L03: prescan rejects duplicate booleans
        # like parse_args, before any download/lock.
        local _bool_name="$1"
        [[ "$_bool_name" == "-y" ]] && _bool_name="--yes"
        case " $_seen_bools " in
          *" $_bool_name "*) echo "$_bool_name was given more than once." >&2; exit 1 ;;
        esac
        _seen_bools="$_seen_bools $_bool_name"
        shift
        ;;
      --skip-panel-check=*|--allow-insecure-panel=*|--uninstall=*|--all=*|--purge=*|--yes=*|--no-service=*|--no-restart=*)
        echo "${1%%=*} takes no value." >&2
        exit 1
        ;;
      *)
        # audit25 L06: unknown flag (and its value) must not
        # select a bootstrap release before parse_args runs.
        echo "Unknown argument: $1" >&2
        exit 1
        ;;
    esac
  done
  # audit31 M31-S2: value/combination validation before
  # the bootstrap download (main prescan already ran it
  # before the lock; this keeps the lone-script entry
  # honest if reached directly).
  prescan_validate_args "${_orig_args[@]}" || exit 1
  if [[ "$_help_seen" -eq 1 ]]; then
    usage
    exit 0
  fi
}

load_common_or_bootstrap() {
  if declare -F parse_args >/dev/null 2>&1; then
    return
  fi

  bootstrap_args_only "$@"
  bootstrap_release "$@"
}

ensure_directories() {
  # audit23 M1: install -d chmods a symlinked dir's target.
  local _d
  for _d in "$PREFIX/bin" "$(support_root_dir)" "$CONFIG_DIR" "$STATE_DIR" "$CONFIG_DIR/machines" "$LOG_DIR" "$RUN_DIR"; do
    # audit24 M3: ancestors too -- $CONFIG_DIR itself may be
    # a real dir under a planted symlink (e.g. /etc/rsnode ->
    # /etc), and install -d -m 700 would chmod the target.
    local _a="$_d"
    while [[ "$_a" != "/" && "$_a" != "." ]]; do
      if [[ -L "$_a" ]]; then
        echo "Refusing symlinked install directory: $_d" >&2
        return 1
      fi
      _a="$(dirname -- "$_a")"
    done
  done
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
  # audit20 L04: mirror of install.sh -- warn when systemd
  # units already exist instead of silently shadowing them.
  local systemd_existing=()
  local _ng_saved_1; _ng_saved_1="$(shopt -p nullglob || true)"; shopt -s nullglob
  systemd_existing=(
    "/etc/systemd/system/${SERVICE_NAME}.service" "/etc/systemd/system/${SERVICE_NAME}-"*.service
    "/etc/systemd/system/${LEGACY_SERVICE_NAME}.service" "/etc/systemd/system/${LEGACY_SERVICE_NAME}-"*.service
    "/etc/systemd/system/${OLD_SERVICE_NAME}.service" "/etc/systemd/system/${OLD_SERVICE_NAME}-"*.service
    "/etc/systemd/system/${OLD_LEGACY_SERVICE_NAME}.service" "/etc/systemd/system/${OLD_LEGACY_SERVICE_NAME}-"*.service
  )
  eval "$_ng_saved_1"
  if [[ ${#systemd_existing[@]} -gt 0 ]]; then
    local systemd_shown=() _p
    for _p in "${systemd_existing[@]:0:5}"; do systemd_shown+=("$(printf '%q' "$(basename "$_p")")"); done
    echo "Warning: ${#systemd_existing[@]} systemd RsNode unit(s) already exist (${systemd_shown[*]}); installing OpenRC units will shadow them. Stop/remove the systemd service if that is not intended." >&2
  fi

  IFS='|' read -r service_user service_group <<<"$(service_account_spec)"
  if id "$service_user" >/dev/null 2>&1; then
    for _d in "$STATE_DIR" "$CONFIG_DIR" "$LOG_DIR" "$RUN_DIR"; do
      chown_tree_safe "$service_user:$service_group" "$_d"
    done
  fi
  # audit22 M1: chmod must not follow a planted machines symlink.
  for _d in "$STATE_DIR" "$CONFIG_DIR" "$CONFIG_DIR/machines" "$LOG_DIR" "$RUN_DIR"; do
    [[ -d "$_d" && ! -L "$_d" ]] && chmod 700 "$_d"
  done
  local existing_log
  local _ng_saved_2; _ng_saved_2="$(shopt -p nullglob || true)"; shopt -s nullglob
  for existing_log in "${LOG_DIR%/}/"*.log; do
    # audit21 L10: never chmod through a planted symlink.
    [[ -f "$existing_log" && ! -L "$existing_log" ]] || continue
    chmod 600 "$existing_log"
  done
  eval "$_ng_saved_2"

  for spec in "${XBOARD_SPECS[@]}"; do
    IFS='|' read -r panel_api _ machine_id spec_panel_type spec_mode _ <<<"$spec"
    instance_id="$(binding_instance_id "$panel_api" "$machine_id" "${spec_panel_type:-xboard}" "${spec_mode:-machine}")"
    config_path="$(node_config_path "$instance_id")"
    service_path="$(node_service_path "$instance_id")"
    service_unit="${SERVICE_NAME}-${instance_id}"
    MIGRATION_SKIP_INSTANCES+=("$instance_id")
    # audit27 M6: --no-restart must not stop superseded units.
    if [[ "${NO_RESTART:-0}" -eq 0 ]]; then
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
    fi
    render_service_file "$service_path" "$instance_id" "$config_path" "$service_user" "$service_group"
    INSTALLED_SERVICES+=("$service_unit")
  done

  for service_unit in "${INSTALLED_SERVICES[@]}"; do
    rc-update add "$service_unit" default 9>&- 7>&- >/dev/null 2>&1 || true
    if [[ "${NO_RESTART:-0}" -eq 1 ]]; then
      echo "Service $service_unit installed; restart skipped because --no-restart was used."
      continue
    fi
    if ! rc-service "$service_unit" restart >/dev/null 2>&1 9>&- 7>&- && ! rc-service "$service_unit" start 9>&- 7>&-; then
      echo "Failed to start $service_unit." >&2
      rollback_failed_install
      exit 1
    fi
  done
  if [[ "${NO_RESTART:-0}" -eq 0 ]]; then
    SERVICES_STARTED=1
  fi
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
    rc-service "$unit_name" stop 9>&- 7>&- >/dev/null 2>&1 || true
  fi
  if command -v rc-update >/dev/null 2>&1; then
    for _rl in default boot sysinit shutdown nonetwork; do
      rc-update del "$unit_name" "$_rl" 9>&- 7>&- >/dev/null 2>&1 || true
    done
  fi
  local _openrc_trimmed="${OPENRC_DIR:-/etc/init.d}"; while [[ "$_openrc_trimmed" == */ && "$_openrc_trimmed" != "/" ]]; do _openrc_trimmed="${_openrc_trimmed%/}"; done; [[ -n "$_openrc_trimmed" && "$_openrc_trimmed" != "/" ]] || _openrc_trimmed="/etc/init.d"
  for _rl_link in "$(dirname "$_openrc_trimmed")/runlevels/"*/"$unit_name"; do
    [[ -d "$_rl_link" && ! -L "$_rl_link" ]] || rm -f "$_rl_link"
  done
  rm_file_not_dir "$service_path"
  # audit20 L04: remove paths pass "both" so a systemd unit of
  # the same name is stopped/removed too (mirror of install.sh;
  # rollback of a fresh OpenRC install leaves systemd untouched).
  if [[ "${2:-}" == "both" && ( -e "/etc/systemd/system/${unit_name}.service" || -L "/etc/systemd/system/${unit_name}.service" ) ]]; then
    if command -v systemctl >/dev/null 2>&1; then
      systemctl disable --now "$unit_name" 9>&- 7>&- >/dev/null 2>&1 || true
    fi
    rm_file_not_dir "/etc/systemd/system/${unit_name}.service"
  fi
}

remove_service_account() {
  local account group
  # Only accounts this installer creates; a customized
  # SERVICE_USER belongs to the operator.
  local _uid _shell
  for account in rsnode "$OLD_SERVICE_USER"; do
    if id "$account" >/dev/null 2>&1; then
      _uid="$(id -u "$account" 2>/dev/null || echo 99999)"
      _shell="$(getent passwd "$account" 2>/dev/null | cut -d: -f7 || true)"
      if [[ "$_uid" -ge 1000 || "$_shell" != *nologin* ]]; then
        echo "Keeping pre-existing account $account (not an installer system account)." >&2
        continue
      fi
      if command -v deluser >/dev/null 2>&1; then
        deluser "$account" >/dev/null 2>&1 || true
      elif command -v userdel >/dev/null 2>&1; then
        userdel "$account" >/dev/null 2>&1 || true
      fi
    fi
  done
  # audit22 L10: only delete empty installer system groups.
  local _gid _members _primary
  for group in rsnode "$OLD_SERVICE_USER"; do
    _gid="$(getent group "$group" 2>/dev/null | cut -d: -f3 || true)"
    _members="$(getent group "$group" 2>/dev/null | cut -d: -f4 || true)"
    _primary=""
    if [[ "$_gid" =~ ^[0-9]+$ ]]; then
      _primary="$(getent passwd 2>/dev/null | awk -F: -v gid="$_gid" '$4 == gid {print $1; exit}')"
    fi
    if [[ ! "$_gid" =~ ^[0-9]+$ || "$_gid" -ge 1000 || -n "$_members" || -n "$_primary" ]]; then
      [[ -n "$_gid" ]] && echo "Keeping group $group (not an empty installer system group)." >&2
      continue
    fi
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

  stop_disable_unit "$unit_name" both
  stop_disable_unit "${LEGACY_SERVICE_NAME}-${instance_id}" both
  stop_disable_unit "${OLD_SERVICE_NAME}-${instance_id}" both
  stop_disable_unit "${OLD_LEGACY_SERVICE_NAME}-${instance_id}" both
  if [[ -n "$machine_id" && "$instance_id" != pxboard-* && "$instance_id" != node-* ]]; then
    stop_disable_unit "${SERVICE_NAME}-${machine_id}" both
    stop_disable_unit "${LEGACY_SERVICE_NAME}-${machine_id}" both
    stop_disable_unit "${OLD_SERVICE_NAME}-${machine_id}" both
    stop_disable_unit "${OLD_LEGACY_SERVICE_NAME}-${machine_id}" both
    rm_file_not_dir "$(legacy_node_config_path "$machine_id")"
    if [[ -n "${MIGRATION_OLD_CONFIG_DIR:-}" ]]; then
      rm_file_not_dir "${MIGRATION_OLD_CONFIG_DIR%/}/machines/${machine_id}.toml"
    fi
  fi
  rm_file_not_dir "$config_path" "$log_path" "$pid_path" \
    "${LOG_DIR%/}/${OLD_SERVICE_NAME}-${instance_id}.log" \
    "${RUN_DIR%/}/${OLD_SERVICE_NAME}-${instance_id}.pid" \
    "${LOG_DIR%/}/${OLD_LEGACY_SERVICE_NAME}-${instance_id}.log" \
    "${RUN_DIR%/}/${OLD_LEGACY_SERVICE_NAME}-${instance_id}.pid"
  if [[ -n "${MIGRATION_OLD_CONFIG_DIR:-}" ]]; then
    rm_file_not_dir "${MIGRATION_OLD_CONFIG_DIR%/}/machines/${instance_id}.toml"
  fi
  if [[ -n "${MIGRATION_OLD_LOG_DIR:-}" ]]; then
    rm_file_not_dir "${MIGRATION_OLD_LOG_DIR%/}/${OLD_SERVICE_NAME}-${instance_id}.log" \
      "${MIGRATION_OLD_LOG_DIR%/}/${SERVICE_NAME}-${instance_id}.log"
  fi
  if [[ -n "${MIGRATION_OLD_RUN_DIR:-}" ]]; then
    rm_file_not_dir "${MIGRATION_OLD_RUN_DIR%/}/${OLD_SERVICE_NAME}-${instance_id}.pid" \
      "${MIGRATION_OLD_RUN_DIR%/}/${SERVICE_NAME}-${instance_id}.pid"
  fi
}

remove_machine_instances() {
  local machine_id unit_path unit_name config_path log_path pid_path
  machine_id="$1"
  if [[ "${PANEL_TYPE:-xboard}" == "pxboard" && "$machine_id" =~ ^[0-9]+$ ]]; then machine_id="pxboard-$machine_id"; fi

  local _ng_saved_3; _ng_saved_3="$(shopt -p nullglob || true)"; shopt -s nullglob
  for unit_path in \
    "${OPENRC_DIR%/}/${SERVICE_NAME}-${machine_id}" \
    "${OPENRC_DIR%/}/${SERVICE_NAME}-${machine_id}-"* \
    "${OPENRC_DIR%/}/${LEGACY_SERVICE_NAME}-${machine_id}" \
    "${OPENRC_DIR%/}/${LEGACY_SERVICE_NAME}-${machine_id}-"* \
    "${OPENRC_DIR%/}/${OLD_SERVICE_NAME}-${machine_id}" \
    "${OPENRC_DIR%/}/${OLD_SERVICE_NAME}-${machine_id}-"* \
    "${OPENRC_DIR%/}/${OLD_LEGACY_SERVICE_NAME}-${machine_id}" \
    "${OPENRC_DIR%/}/${OLD_LEGACY_SERVICE_NAME}-${machine_id}-"*; do
    [[ -e "$unit_path" || -L "$unit_path" ]] || continue
    unit_name="$(basename "$unit_path")"
    stop_disable_unit "$unit_name" both
  done
  # audit21 M1: systemd side too, but machine-scoped like
  # install.sh -- a targeted removal must not stop/delete
  # other machines' systemd units.
  for unit_path in \
    /etc/systemd/system/${SERVICE_NAME}-${machine_id}.service \
    /etc/systemd/system/${SERVICE_NAME}-${machine_id}-*.service \
    /etc/systemd/system/${LEGACY_SERVICE_NAME}-${machine_id}.service \
    /etc/systemd/system/${LEGACY_SERVICE_NAME}-${machine_id}-*.service \
    /etc/systemd/system/${OLD_SERVICE_NAME}-${machine_id}.service \
    /etc/systemd/system/${OLD_SERVICE_NAME}-${machine_id}-*.service \
    /etc/systemd/system/${OLD_LEGACY_SERVICE_NAME}-${machine_id}.service \
    /etc/systemd/system/${OLD_LEGACY_SERVICE_NAME}-${machine_id}-*.service; do
    [[ -e "$unit_path" || -L "$unit_path" ]] || continue
    unit_name="$(basename "$unit_path" .service)"
    stop_disable_unit "$unit_name" both
  done
  eval "$_ng_saved_3"

  rm_file_not_dir "$(legacy_node_config_path "$machine_id")"
  local _ng_saved_4; _ng_saved_4="$(shopt -p nullglob || true)"; shopt -s nullglob
  for config_path in "${CONFIG_DIR%/}/machines/${machine_id}-"*.toml \
      "${MIGRATION_OLD_CONFIG_DIR:-/nonexistent}/machines/${machine_id}-"*.toml; do
    rm_file_not_dir "$config_path"
  done
  for log_path in "${LOG_DIR%/}/${SERVICE_NAME}-${machine_id}-"*.log \
      "${LOG_DIR%/}/${OLD_SERVICE_NAME}-${machine_id}-"*.log \
      "${MIGRATION_OLD_LOG_DIR:-/nonexistent}/${SERVICE_NAME}-${machine_id}-"*.log \
      "${MIGRATION_OLD_LOG_DIR:-/nonexistent}/${OLD_SERVICE_NAME}-${machine_id}-"*.log; do
    rm_file_not_dir "$log_path"
  done
  for pid_path in "${RUN_DIR%/}/${SERVICE_NAME}-${machine_id}-"*.pid \
      "${RUN_DIR%/}/${OLD_SERVICE_NAME}-${machine_id}-"*.pid \
      "${MIGRATION_OLD_RUN_DIR:-/nonexistent}/${SERVICE_NAME}-${machine_id}-"*.pid \
      "${MIGRATION_OLD_RUN_DIR:-/nonexistent}/${OLD_SERVICE_NAME}-${machine_id}-"*.pid; do
    rm_file_not_dir "$pid_path"
  done
  eval "$_ng_saved_4"
  rm_file_not_dir \
    "${LOG_DIR%/}/${SERVICE_NAME}-${machine_id}.log" \
    "${RUN_DIR%/}/${SERVICE_NAME}-${machine_id}.pid" \
    "${LOG_DIR%/}/${LEGACY_SERVICE_NAME}-${machine_id}.log" \
    "${RUN_DIR%/}/${LEGACY_SERVICE_NAME}-${machine_id}.pid" \
    "${LOG_DIR%/}/${OLD_SERVICE_NAME}-${machine_id}.log" \
    "${RUN_DIR%/}/${OLD_SERVICE_NAME}-${machine_id}.pid" \
    "${LOG_DIR%/}/${OLD_LEGACY_SERVICE_NAME}-${machine_id}.log" \
    "${RUN_DIR%/}/${OLD_LEGACY_SERVICE_NAME}-${machine_id}.pid"
  if [[ -n "${MIGRATION_OLD_CONFIG_DIR:-}" ]]; then
    rm_file_not_dir "${MIGRATION_OLD_CONFIG_DIR%/}/machines/${machine_id}.toml"
  fi
}

# Node-mode instances live under node-<node_id>-<hash>; the same
# glob removal applies with that prefix.
remove_node_instances() {
  remove_machine_instances "node-$1"
}

remove_all_nodes() {
  local unit_path unit_name
  local _ng_saved_5; _ng_saved_5="$(shopt -p nullglob || true)"; shopt -s nullglob
  for unit_path in \
    "${OPENRC_DIR%/}/${SERVICE_NAME}" \
    "${OPENRC_DIR%/}/${SERVICE_NAME}-"* \
    "${OPENRC_DIR%/}/${LEGACY_SERVICE_NAME}" \
    "${OPENRC_DIR%/}/${LEGACY_SERVICE_NAME}-"* \
    "${OPENRC_DIR%/}/${OLD_SERVICE_NAME}" \
    "${OPENRC_DIR%/}/${OLD_SERVICE_NAME}-"* \
    "${OPENRC_DIR%/}/${OLD_LEGACY_SERVICE_NAME}" \
    "${OPENRC_DIR%/}/${OLD_LEGACY_SERVICE_NAME}-"*; do
    [[ -e "$unit_path" || -L "$unit_path" ]] || continue
    unit_name="$(basename "$unit_path")"
    stop_disable_unit "$unit_name" both
  done
  # audit20 L04 + audit21 M1: systemd side too, incl. exact
  # legacy/old names (remove-all only; targeted removal above
  # stays machine-scoped).
  for unit_path in \
    /etc/systemd/system/${SERVICE_NAME}.service /etc/systemd/system/${SERVICE_NAME}-*.service \
    /etc/systemd/system/${LEGACY_SERVICE_NAME}.service /etc/systemd/system/${LEGACY_SERVICE_NAME}-*.service \
    /etc/systemd/system/${OLD_SERVICE_NAME}.service /etc/systemd/system/${OLD_SERVICE_NAME}-*.service \
    /etc/systemd/system/${OLD_LEGACY_SERVICE_NAME}.service /etc/systemd/system/${OLD_LEGACY_SERVICE_NAME}-*.service; do
    [[ -e "$unit_path" || -L "$unit_path" ]] || continue
    unit_name="$(basename "$unit_path" .service)"
    stop_disable_unit "$unit_name" both
  done
  # audit22 L10: do not leak nullglob to the caller.
  eval "$_ng_saved_5"

  local _rm_path
  for _rm_path in "$(runtime_binary_path)" "$(legacy_runtime_binary_path)" \
      "$PREFIX/bin/${SERVICE_NAME}-anytls" "$PREFIX/bin/${OLD_LEGACY_SERVICE_NAME}"; do
    [[ -d "$_rm_path" && ! -L "$_rm_path" ]] || rm -f "$_rm_path"
  done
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
    # Only our own pid files: RUN_DIR may be a shared directory.
    local pid_file
    local _ng_saved_6; _ng_saved_6="$(shopt -p nullglob || true)"; shopt -s nullglob
    for pid_file in "${RUN_DIR%/}/${SERVICE_NAME}"*.pid \
        "${RUN_DIR%/}/${LEGACY_SERVICE_NAME}"*.pid \
        "${RUN_DIR%/}/${OLD_SERVICE_NAME}"*.pid \
        "${RUN_DIR%/}/${OLD_LEGACY_SERVICE_NAME}"*.pid \
        "${MIGRATION_OLD_RUN_DIR:-/nonexistent}/${SERVICE_NAME}"*.pid \
        "${MIGRATION_OLD_RUN_DIR:-/nonexistent}/${OLD_SERVICE_NAME}"*.pid \
        "${MIGRATION_OLD_RUN_DIR:-/nonexistent}/${OLD_LEGACY_SERVICE_NAME}"*.pid; do
      [[ -d "$pid_file" && ! -L "$pid_file" ]] || rm -f "$pid_file"
    done
    eval "$_ng_saved_6"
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
  local spec panel_api machine_id instance_id skip_machine_id spec_panel_type spec_mode node_id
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

  # audit32 M32-5-3: multiple selectors are a union. The
  # glob removal for an id selector is skipped only when
  # that id is the --api/--key binding component itself
  # (the exact spec above already removed that instance,
  # and globbing would widen to other panels' instances
  # with the same id). An independent --machine/--node
  # triplet with the same id must NOT swallow the id
  # selector: --machine-id 1 plus a triplet for panel B
  # removes the exact B instance and every machine 1
  # instance. Repeated selectors are de-duplicated.
  # audit33 M33-5-2/L33-1-4: the binding component is the
  # FIRST --machine-id/--node-id (prescan, manager
  # prevalidate, parse_args and validate_args all use the
  # first). Only that first occurrence is skipped here;
  # every further occurrence -- including the same id
  # written again -- is an independent all-panels glob
  # selector, so the union spelling
  # --api A --key k --machine-id 1 --machine-id 1 removes
  # the exact A/1 instance and every machine 1 instance.
  local _seen_instance_ids=" " _seen_machine_ids=" " _seen_node_ids=" "
  for instance_id in "${TARGET_INSTANCE_IDS[@]}"; do
    case "$_seen_instance_ids" in
      *" $instance_id "*) continue ;;
    esac
    _seen_instance_ids="${_seen_instance_ids}$instance_id "
    remove_single_node "$instance_id" ""
    echo "Removed instance ${instance_id}."
  done

  local _target_index=0
  for machine_id in "${TARGET_MACHINE_IDS[@]}"; do
    skip_machine_id=0
    if [[ "$_target_index" -eq 0 && -n "${PANEL_API:-}" \
        && -n "${PANEL_KEY:-}" \
        && "${PANEL_MACHINE_ID:-}" == "$machine_id" ]]; then
      skip_machine_id=1
    fi
    _target_index=$((_target_index + 1))
    if [[ "$skip_machine_id" -eq 1 ]]; then
      continue
    fi
    case "$_seen_machine_ids" in
      *" $machine_id "*) continue ;;
    esac
    _seen_machine_ids="${_seen_machine_ids}$machine_id "
    remove_machine_instances "$machine_id"
    echo "Removed all machine ${machine_id} instances."
  done

  _target_index=0
  for node_id in "${TARGET_NODE_IDS[@]}"; do
    skip_machine_id=0
    if [[ "$_target_index" -eq 0 && -n "${PANEL_API:-}" \
        && -n "${PANEL_KEY:-}" \
        && "${PANEL_NODE_ID:-}" == "$node_id" ]]; then
      skip_machine_id=1
    fi
    _target_index=$((_target_index + 1))
    if [[ "$skip_machine_id" -eq 1 ]]; then
      continue
    fi
    case "$_seen_node_ids" in
      *" $node_id "*) continue ;;
    esac
    _seen_node_ids="${_seen_node_ids}$node_id "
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
    _bin_tmp="$(mktemp "$(dirname -- "$(runtime_binary_path)")/.rsnode-bin.XXXXXX")"
    install -m 0755 "$staging_binary" "$_bin_tmp"
    mv -f "$_bin_tmp" "$(runtime_binary_path)"
  fi
  if [[ "${INSTALL_ONLY:-0}" -eq 1 ]]; then
    refresh_existing_openrc_units
    refresh_existing_systemd_units "$(systemd_template_path "$staging_dir")"
    if [[ "$NO_SERVICE" -eq 0 && "${NO_RESTART:-0}" -eq 0 && "$(id -u)" -eq 0 ]]; then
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
      # Same deferral rule as the bind path: --no-service
      # keeps the old layout even when no old unit is active,
      # because nothing proved the migrated services healthy.
      if [[ "$any_active" -eq 1 || "$NO_SERVICE" -eq 1 || "${NO_RESTART:-0}" -eq 1 ]]; then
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
      health_wait_deadline_end
      rollback_failed_install
      exit 1
    fi
    health_wait_deadline_end
    finalize_legacy_migration
  else
    local i any_active=0
    for i in "${!MIGRATION_UNIT_WAS_ACTIVE[@]}"; do
      if [[ "${MIGRATION_UNIT_WAS_ACTIVE[$i]}" -eq 1 ]]; then any_active=1; fi
    done
    if [[ "$any_active" -eq 1 || "$NO_SERVICE" -eq 1 || "${NO_RESTART:-0}" -eq 1 ]]; then
      # shellcheck disable=SC2034 # global consumed by sourced install-common.sh / caller
      MIGRATION_DIRS_DEFERRED=1
    fi
    finalize_legacy_migration
  fi
  remove_legacy_runtime_binary
  print_summary
}

main() {
  # --help must not queue behind a peer's download lock
  # (audit13 L-16).
  # audit17 L27: skip flag values so `--key --help` is not
  # misread as a help request succeeding.
  local -a argv=("$@")
  local i=0
  local _help_seen=0
  while [[ $i -lt ${#argv[@]} ]]; do
    # audit24 M6: --flag=value is accepted by parse_args, so
    # the prescan must recognize it too (a lone script with
    # --version=<tag> was rejected / bootstrapped latest).
    case "${argv[$i]}" in
      --version=*|--prefix=*|--config-dir=*|--state-dir=*|--log-dir=*|--run-dir=*|--openrc-dir=*|--api=*|--panel-type=*|--key=*|--machine-id=*|--node-id=*|--node-type=*|--instance-id=*|--health-port=*)
        if [[ -z "${argv[$i]#*=}" ]]; then
          echo "${argv[$i]%%=*} requires a non-empty value." >&2
          return 1
        fi
        case " ${_prescan_seen:-} " in
          *" ${argv[$i]%%=*} "*)
            case "${argv[$i]%%=*}" in
              --machine-id|--node-id|--instance-id) ;;
              *) echo "${argv[$i]%%=*} was given more than once." >&2; return 1 ;;
            esac ;;
        esac
        _prescan_seen="${_prescan_seen:-} ${argv[$i]%%=*}"
        i=$((i + 1))
        continue
        ;;
    esac
    case "${argv[$i]}" in
      -h|--help)
        # audit32 L32-5-3: help does not mask an unknown or
        # invalid argument elsewhere; keep scanning and
        # show usage only after prescan validation passes
        # (still before the lock).
        case " ${_prescan_seen:-} " in
          *" --help "*)
            echo "--help was given more than once." >&2
            return 1
            ;;
        esac
        _prescan_seen="${_prescan_seen:-} --help"
        _help_seen=1
        i=$((i + 1))
        ;;
      --version|--prefix|--config-dir|--state-dir|--log-dir|--run-dir|--openrc-dir|--api|--panel-type|--key|--machine-id|--node-id|--node-type|--instance-id|--health-port)
        if [[ $((i + 1)) -ge ${#argv[@]} || -z "${argv[$((i + 1))]}" ]]; then
          echo "${argv[$i]} requires a non-empty value." >&2
          return 1
        fi
        case " ${_prescan_seen:-} " in
          *" ${argv[$i]} "*)
            case "${argv[$i]}" in
              --machine-id|--node-id|--instance-id) ;;
              *) echo "${argv[$i]} was given more than once." >&2; return 1 ;;
            esac ;;
        esac
        _prescan_seen="${_prescan_seen:-} ${argv[$i]}"
        i=$((i + 2))
        ;;
      --machine|--node)
        if [[ $((i + 3)) -ge ${#argv[@]} || -z "${argv[$((i + 1))]}" || -z "${argv[$((i + 2))]}" || -z "${argv[$((i + 3))]}" ]]; then
          echo "${argv[$i]} requires <url> <key> <id>." >&2
          return 1
        fi
        i=$((i + 4))
        ;;
      --skip-panel-check|--allow-insecure-panel|--uninstall|--all|--purge|--yes|-y|--no-service|--no-restart)
        local _bool_name="${argv[$i]}"
        [[ "$_bool_name" == "-y" ]] && _bool_name="--yes"
        case " ${_prescan_seen:-} " in
          *" $_bool_name "*) echo "$_bool_name was given more than once." >&2; return 1 ;;
        esac
        _prescan_seen="${_prescan_seen:-} $_bool_name"
        i=$((i + 1))
        ;;
      --skip-panel-check=*|--allow-insecure-panel=*|--uninstall=*|--all=*|--purge=*|--yes=*|--no-service=*|--no-restart=*)
        echo "${argv[$i]%%=*} takes no value." >&2
        return 1
        ;;
      *)
        # audit18 L15: an unknown argument before --help is
        # an error, not a successful help print (--bogus
        # --help used to exit 0).
        echo "Unknown argument: ${argv[$i]}" >&2
        return 1
        ;;
    esac
  done
  # audit31 M31-S2/L31-5-2: value-range/combination
  # validation before the lock and any bootstrap download.
  prescan_validate_args "$@" || return 1
  if [[ "$_help_seen" -eq 1 ]]; then
    usage
    return 0
  fi
  acquire_install_lock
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
