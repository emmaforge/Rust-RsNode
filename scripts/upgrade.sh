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

# Source the sibling lib only inside a complete release-bundle
# layout (binary + config example + unit template + all three
# scripts, none of them symlinks). A lone downloaded install.sh
# sitting in a directory with a planted lib/install-common.sh
# must bootstrap the verified bundle instead of executing the
# planted file as root before any verification.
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

parse_args() {
  # audit20/23 L10: same guards as install-common parse_args:
  # --flag=value, no repeated single/boolean flags, absolute
  # paths (environment values included).
  # audit33 L33-1-3/L33-5-1: help does not mask an unknown,
  # duplicate or invalid argument elsewhere on the line,
  # and a relative environment directory does not mask
  # --help either (installer main shows usage first);
  # environment directories are validated after parsing,
  # so an explicit flag can override a bad environment
  # value, and only a valid line shows usage.
  local -A seen_args=()
  local _help_seen=0
  local _arg _flag _value _has_value
  while [[ $# -gt 0 ]]; do
    _arg="$1"; _flag="$1"; _value=""; _has_value=0
    case "$_arg" in --*=*) _flag="${_arg%%=*}"; _value="${_arg#*=}"; _has_value=1 ;; esac
    case "$_flag" in
      --version|--prefix|--config-dir|--state-dir|--log-dir|--run-dir|--openrc-dir)
        if [[ -n "${seen_args[$_flag]:-}" ]]; then echo "duplicate argument: $_flag" >&2; exit 1; fi
        seen_args["$_flag"]=1
        if [[ "$_has_value" -eq 0 ]]; then
          if [[ $# -lt 2 ]]; then echo "$_flag requires a value." >&2; exit 1; fi
          _value="$2"; shift
        fi
        if [[ -z "$_value" ]]; then echo "$_flag requires a non-empty value." >&2; exit 1; fi
        if [[ "$_flag" != "--version" && ( "$_value" != /* || "$_value" == "/" ) ]]; then
          echo "$_flag requires an absolute path other than /: $_value" >&2; exit 1
        fi
        ;;
      --no-restart)
        if [[ "$_has_value" -eq 1 ]]; then echo "--no-restart takes no value." >&2; exit 1; fi
        if [[ -n "${seen_args[$_flag]:-}" ]]; then echo "duplicate argument: $_flag" >&2; exit 1; fi
        seen_args["$_flag"]=1 ;;
    esac
    case "$_flag" in
      --version)
        # audit31 M31-S2: shape-check before the lock and
        # any bootstrap download (resolve_release_tag used
        # to be the first check, after acquire_install_lock).
        if [[ ! "$_value" =~ ^[A-Za-z0-9][A-Za-z0-9._+-]*$ ]] || [[ "$_value" == *".."* ]]; then
          echo "Invalid version: $_value" >&2; exit 1
        fi
        VERSION="$_value" ;;
      --prefix) PREFIX="$_value" ;;
      --config-dir) CONFIG_DIR="$_value" ;;
      --state-dir) STATE_DIR="$_value" ;;
      --log-dir) LOG_DIR="$_value" ;;
      --run-dir) RUN_DIR="$_value" ;;
      --openrc-dir)
        OPENRC_DIR="$_value"
        while [[ "$OPENRC_DIR" == */ && "$OPENRC_DIR" != "/" ]]; do OPENRC_DIR="${OPENRC_DIR%/}"; done
        if [[ -z "$OPENRC_DIR" || "$OPENRC_DIR" == "/" || "$OPENRC_DIR" != /* ]]; then
          echo "--openrc-dir must be an absolute directory path: $_value" >&2; exit 1
        fi ;;
      --no-restart) NO_RESTART=1 ;;
      -h|--help)
        if [[ "$_has_value" -eq 1 ]]; then echo "Unknown argument: $_arg" >&2; usage >&2; exit 1; fi
        if [[ -n "${seen_args[--help]:-}" ]]; then echo "--help was given more than once." >&2; exit 1; fi
        seen_args[--help]=1
        _help_seen=1 ;;
      *) echo "Unknown argument: $_arg" >&2; usage >&2; exit 1 ;;
    esac
    shift
  done
  if [[ "$_help_seen" -eq 1 ]]; then
    usage
    exit 0
  fi
  local _name _value_env
  for _name in PREFIX CONFIG_DIR STATE_DIR LOG_DIR RUN_DIR OPENRC_DIR; do
    _value_env="${!_name:-}"
    if [[ "$_value_env" != /* || "$_value_env" == "/" ]]; then
      echo "$_name must be an absolute directory path other than /: $_value_env" >&2
      exit 1
    fi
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
  printf '%s\n' "$1/upgrade.sh"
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

ensure_existing_installation() {
  local installed_binary
  installed_binary="$(installed_runtime_binary_path)"
  if [[ ! -f "$installed_binary" || ! -x "$installed_binary" || ! -s "$installed_binary" || -L "$installed_binary" ]] && [[ "$MIGRATION_NEEDED" -ne 1 ]]; then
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
  # audit30 M30-4-6: empty/directory/symlink staging binary
  # must not pass (empty file --version exits 0 via bash
  # ENOEXEC fallback); version output must be non-empty.
  if [[ ! -f "$staging_binary" || ! -x "$staging_binary" || ! -s "$staging_binary" || -L "$staging_binary" ]]; then
    echo "Downloaded RsNode binary is missing or empty; upgrade aborted, existing installation untouched." >&2
    exit 1
  fi
  # audit22 L10: bound staging binary probes.
  local -a _ver_cmd=( "$staging_binary" --version )
  if command -v timeout >/dev/null 2>&1; then _ver_cmd=( timeout -k 2 10 "${_ver_cmd[@]}" ); fi
  if [[ -z "$("${_ver_cmd[@]}" 2>/dev/null)" ]]; then
    echo "Downloaded RsNode binary does not run on this host; upgrade aborted, existing installation untouched." >&2
    exit 1
  fi
  local _ng_saved_1; _ng_saved_1="$(shopt -p nullglob || true)"; shopt -s nullglob
  # audit19 L16: instance configs only; a stray unrelated
  # toml at the config root must not block the upgrade.
  for config_path in "${CONFIG_DIR%/}/machines/"*.toml; do
    local -a _cc_cmd=( "$staging_binary" config-check "$config_path" )
    if command -v timeout >/dev/null 2>&1; then _cc_cmd=( timeout -k 2 30 "${_cc_cmd[@]}" ); fi
    if ! "${_cc_cmd[@]}" >/dev/null; then
      eval "$_ng_saved_1"
      echo "Downloaded RsNode binary rejects existing config $config_path; upgrade aborted, existing installation untouched." >&2
      exit 1
    fi
  done
  eval "$_ng_saved_1"
}

discover_units() {
  # audit17 L23: scan both managers and pick by usable manager
  # + actually-present units. A systemctl binary on an OpenRC
  # host (systemd not running) used to hide OpenRC instances.
  DISCOVERED_UNITS=()
  local -a systemd_units=() openrc_units=()
  local unit_path service_path unit_name
  local _ng_saved_2; _ng_saved_2="$(shopt -p nullglob || true)"; shopt -s nullglob
  for unit_path in \
    /etc/systemd/system/${SERVICE_NAME}.service \
    /etc/systemd/system/${SERVICE_NAME}-*.service \
    /etc/systemd/system/${LEGACY_SERVICE_NAME}.service \
    /etc/systemd/system/${LEGACY_SERVICE_NAME}-*.service \
    /etc/systemd/system/${OLD_SERVICE_NAME}.service \
    /etc/systemd/system/${OLD_SERVICE_NAME}-*.service \
    /etc/systemd/system/${OLD_LEGACY_SERVICE_NAME}.service \
    /etc/systemd/system/${OLD_LEGACY_SERVICE_NAME}-*.service; do
    [[ -f "$unit_path" && ! -L "$unit_path" ]] || continue
    systemd_units+=("$(basename "$unit_path" .service)")
  done
  for service_path in \
    "${OPENRC_DIR%/}/${SERVICE_NAME}" \
    "${OPENRC_DIR%/}/${SERVICE_NAME}"-* \
    "${OPENRC_DIR%/}/${LEGACY_SERVICE_NAME}" \
    "${OPENRC_DIR%/}/${LEGACY_SERVICE_NAME}"-* \
    "${OPENRC_DIR%/}/${OLD_SERVICE_NAME}" \
    "${OPENRC_DIR%/}/${OLD_SERVICE_NAME}"-* \
    "${OPENRC_DIR%/}/${OLD_LEGACY_SERVICE_NAME}" \
    "${OPENRC_DIR%/}/${OLD_LEGACY_SERVICE_NAME}"-*; do
    [[ -f "$service_path" && ! -L "$service_path" ]] || continue
    openrc_units+=("$(basename "$service_path")")
  done
  eval "$_ng_saved_2"
  local systemd_usable=0 openrc_usable=0
  if command -v systemctl >/dev/null 2>&1 \
      && [[ -d "${RSNODE_SYSTEMD_RUNTIME_DIR:-/run/systemd/system}" ]]; then
    systemd_usable=1
  fi
  if command -v rc-service >/dev/null 2>&1 \
      && command -v rc-update >/dev/null 2>&1 \
      && command -v start-stop-daemon >/dev/null 2>&1; then
    openrc_usable=1
  fi
  if [[ $systemd_usable -eq 1 && ${#systemd_units[@]} -gt 0 ]]; then
    SERVICE_MANAGER="systemd"
  elif [[ $openrc_usable -eq 1 && ${#openrc_units[@]} -gt 0 ]]; then
    SERVICE_MANAGER="openrc"
  elif [[ $systemd_usable -eq 1 ]]; then
    SERVICE_MANAGER="systemd"
  elif [[ $openrc_usable -eq 1 ]]; then
    SERVICE_MANAGER="openrc"
  elif [[ ${#openrc_units[@]} -gt 0 && ${#systemd_units[@]} -eq 0 ]]; then
    SERVICE_MANAGER="openrc"
  elif [[ ${#systemd_units[@]} -gt 0 ]]; then
    SERVICE_MANAGER="systemd"
  else
    SERVICE_MANAGER="none"
  fi
  # audit18 M1: both managers have units -- warn, the other
  # side is not restarted by this upgrade.
  if [[ ${#systemd_units[@]} -gt 0 && ${#openrc_units[@]} -gt 0 ]]; then
    echo "Warning: RsNode units exist for both systemd (${systemd_units[*]}) and OpenRC (${openrc_units[*]}); using ${SERVICE_MANAGER} only." >&2
  fi
  local -a chosen=()
  case "$SERVICE_MANAGER" in
    systemd) chosen=("${systemd_units[@]}") ;;
    openrc) chosen=("${openrc_units[@]}") ;;
  esac
  for unit_name in "${chosen[@]}"; do
    append_unique_service_unit "$unit_name"
  done
}

discover_active_units() {
  ACTIVE_UNITS=()

  local unit_name
  case "$SERVICE_MANAGER" in
    systemd)
      for unit_name in "${DISCOVERED_UNITS[@]}"; do
        if systemctl is-active --quiet "$unit_name" 9>&- 7>&-; then
          ACTIVE_UNITS+=("$unit_name")
        fi
      done
      ;;
    openrc)
      for unit_name in "${DISCOVERED_UNITS[@]}"; do
        if rc-service "$unit_name" status 9>&- 7>&- >/dev/null 2>&1; then
          ACTIVE_UNITS+=("$unit_name")
        fi
      done
      ;;
  esac
}

openrc_unit_enabled() {
  # audit19 L16: derive from OPENRC_DIR (custom --openrc-dir
  # keeps runlevels beside it).
  local d="${OPENRC_DIR:-/etc/init.d}"; d="${d%/}"; [[ -e "$(dirname "$d")/runlevels/default/$1" || -L "$(dirname "$d")/runlevels/default/$1" ]]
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
        case "$(systemctl show -p ActiveState --value "$unit_name" 29>&- 7>&- >/dev/null || true)" in
          active|activating|reloading|failed)
            RESTART_TARGET_UNITS+=("$unit_name")
            ;;
        esac
      done
      ;;
    openrc)
      for unit_name in "${DISCOVERED_UNITS[@]}"; do
        unit_is_migration_handled "$unit_name" && continue
        # Only restart services that are actually running:
        # an enabled-but-manually-stopped service must stay
        # stopped (systemd branch uses ActiveState likewise).
        if rc-service "$unit_name" status 9>&- 7>&- >/dev/null 2>&1; then
          RESTART_TARGET_UNITS+=("$unit_name")
        fi
      done
      ;;
  esac
}

backup_current_binary() {
  local current_binary
  current_binary="$(installed_runtime_binary_path)"
  if [[ -f "$current_binary" && -x "$current_binary" && -s "$current_binary" && ! -L "$current_binary" ]]; then
    need_cmd mktemp
    TMP_ROOT="${TMP_ROOT:-$(make_disk_tmp_root)}"
    BACKUP_BINARY="$TMP_ROOT/rsnode.previous"
    [[ ! -L "$BACKUP_BINARY" ]] || rm -f "$BACKUP_BINARY"
    cp "$current_binary" "$BACKUP_BINARY"
  else
    BACKUP_BINARY=""
  fi
}

restore_previous_binary() {
  # audit26 M4: never install through a leaf symlink; write
  # beside + rename, with ancestor check.
  [[ -n "$BACKUP_BINARY" && -f "$BACKUP_BINARY" && ! -L "$BACKUP_BINARY" ]] || return 0
  local _target _tmp
  _target="$(runtime_binary_path)"
  if [[ -L "$_target" ]] || ! ancestor_symlink_free "$_target"; then
    echo "Refusing to restore binary through symlinked path: $_target" >&2
    return 1
  fi
  _tmp="$(mktemp "$(dirname "$_target")/.rsnode-restore.XXXXXX")" || return 1
  if install -m 0755 "$BACKUP_BINARY" "$_tmp" && [[ ! -L "$_target" ]]; then
    mv -f "$_tmp" "$_target"
  else
    rm -f "$_tmp"
    return 1
  fi
}

discover_openrc_service_account() {
  OPENRC_SERVICE_USER="rsnode"
  OPENRC_SERVICE_GROUP="rsnode"

  local unit_path command_user
  local _ng_saved_3; _ng_saved_3="$(shopt -p nullglob || true)"; shopt -s nullglob
  for unit_path in \
    "${OPENRC_DIR%/}/${SERVICE_NAME}" \
    "${OPENRC_DIR%/}/${SERVICE_NAME}"-* \
    "${OPENRC_DIR%/}/${LEGACY_SERVICE_NAME}" \
    "${OPENRC_DIR%/}/${LEGACY_SERVICE_NAME}"-* \
    "${OPENRC_DIR%/}/${OLD_SERVICE_NAME}" \
    "${OPENRC_DIR%/}/${OLD_SERVICE_NAME}"-* \
    "${OPENRC_DIR%/}/${OLD_LEGACY_SERVICE_NAME}" \
    "${OPENRC_DIR%/}/${OLD_LEGACY_SERVICE_NAME}"-*; do
    [[ -f "$unit_path" && ! -L "$unit_path" ]] || continue
    # audit29 M12: use the shared identity reader (later
    # wins, quotes/comments/export, tightened validation)
    # instead of the old first-wins double-quote-only sed.
    if declare -F openrc_command_user >/dev/null 2>&1; then
      command_user="$(openrc_command_user "$unit_path")"
    else
      command_user=""
    fi
    if [[ -n "$command_user" ]]; then
      IFS=':' read -r OPENRC_SERVICE_USER OPENRC_SERVICE_GROUP <<<"$command_user"
      if [[ ! "$OPENRC_SERVICE_USER" =~ ^[A-Za-z_]([A-Za-z0-9_-]*[A-Za-z0-9_])?$ ]] || [[ ${#OPENRC_SERVICE_USER} -gt 32 ]] \
        || { [[ -n "${OPENRC_SERVICE_GROUP:-}" ]] && { [[ ! "$OPENRC_SERVICE_GROUP" =~ ^[A-Za-z_]([A-Za-z0-9_-]*[A-Za-z0-9_])?$ ]] || [[ ${#OPENRC_SERVICE_GROUP} -gt 32 ]]; }; }; then
        OPENRC_SERVICE_USER="rsnode"; OPENRC_SERVICE_GROUP="rsnode"
        continue
      fi
      OPENRC_SERVICE_USER="$(mapped_service_account "$OPENRC_SERVICE_USER")"
      OPENRC_SERVICE_GROUP="$(mapped_service_account "${OPENRC_SERVICE_GROUP:-$OPENRC_SERVICE_USER}")"
      break
    fi
  done
  eval "$_ng_saved_3"
}

repair_openrc_permissions() {
  [[ "$SERVICE_MANAGER" == "openrc" ]] || return 0
  [[ "$(id -u)" -eq 0 ]] || return 0

  discover_openrc_service_account
  ensure_service_account "$OPENRC_SERVICE_USER" "$OPENRC_SERVICE_GROUP"

  local path log_path
  for path in "$STATE_DIR" "$CONFIG_DIR" "$CONFIG_DIR/machines" "$LOG_DIR" "$RUN_DIR"; do
    [[ -e "$path" ]] || continue
    # audit22 M1: never chown/chmod through a planted symlink.
    # audit24 M3: ancestors included.
    [[ -L "$path" ]] && continue
    ancestor_symlink_free "$path/x" || continue
    if id "$OPENRC_SERVICE_USER" >/dev/null 2>&1; then
      chown_tree_safe "$OPENRC_SERVICE_USER:$OPENRC_SERVICE_GROUP" "$path"
    fi
    chmod 700 "$path"
  done
  # audit24 M3: do not glob/chmod logs through a symlinked
  # LOG_DIR ancestor.
  if [[ -L "${LOG_DIR%/}" ]] || ! ancestor_symlink_free "${LOG_DIR%/}/x"; then
    return 0
  fi
  local _ng_saved_4; _ng_saved_4="$(shopt -p nullglob || true)"; shopt -s nullglob
  for log_path in "${LOG_DIR%/}/"*.log; do
    [[ -f "$log_path" && ! -L "$log_path" ]] || continue
    chmod 600 "$log_path"
  done
  eval "$_ng_saved_4"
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

  # audit23 M1: install -d (no -m) chmods a symlinked dir's
  # target to 755; refuse planted links.
  local _d
  for _d in "$PREFIX/bin" "$CONFIG_DIR" "$CONFIG_DIR/machines" "$STATE_DIR"; do
    # audit24 M3: full ancestor chain, not just the leaf.
    local _a="$_d"
    while [[ "$_a" != "/" && "$_a" != "." ]]; do
      if [[ -L "$_a" ]]; then
        echo "Refusing symlinked install directory: $_d" >&2
        return 1
      fi
      _a="$(dirname -- "$_a")"
    done
  done
  install -d "$PREFIX/bin" "$CONFIG_DIR/machines" "$STATE_DIR"
  chmod 700 "$CONFIG_DIR" "$CONFIG_DIR/machines" "$STATE_DIR" 2>/dev/null || true
  install_management_support "$staging_dir"
  if [[ -e "$runtime_binary" && "$staging_binary" -ef "$runtime_binary" ]]; then
    :
  else
    _bin_tmp="$(mktemp "$(dirname -- "$runtime_binary")/.rsnode-bin.XXXXXX")"
    install -m 0755 "$staging_binary" "$_bin_tmp"
    mv -f "$_bin_tmp" "$runtime_binary"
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
  local -a _rollback_units=("${RESTARTED_UNITS[@]:-}")
  if [[ ${#_rollback_units[@]} -eq 0 ]]; then
    _rollback_units=("${RESTART_TARGET_UNITS[@]:-}")
  fi
  for unit_name in "${_rollback_units[@]:-}"; do
    [[ -n "$unit_name" ]] || continue
    if [[ "$SERVICE_MANAGER" == "systemd" ]]; then
      systemctl restart "$unit_name" >/dev/null 2>&1 9>&- 7>&- || true
    elif [[ "$SERVICE_MANAGER" == "openrc" ]]; then
      rc-service "$unit_name" restart >/dev/null 2>&1 9>&- 7>&- || rc-service "$unit_name" start >/dev/null 2>&1 9>&- 7>&- || true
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
    systemctl daemon-reload 9>&- 7>&-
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
      if ! systemctl restart "$unit_name" 9>&- 7>&-; then
        echo "Restart failed for $unit_name; rolling upgrade back." >&2
        rollback_upgrade
        exit 1
      fi
    else
      if ! rc-service "$unit_name" restart >/dev/null 2>&1 9>&- 7>&- && ! rc-service "$unit_name" start >/dev/null 2>&1 9>&- 7>&-; then
        echo "Restart failed for $unit_name; rolling upgrade back." >&2
        rollback_upgrade
        exit 1
      fi
    fi
    RESTARTED_UNITS+=("$unit_name")
  done

  # xbnode parity: a restart that comes up unhealthy rolls the
  # upgrade back instead of leaving a crash-looping new version.
  # audit22 L10: one shared health budget for migrated + all
  # restarted units.
  health_wait_deadline_begin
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
  health_wait_deadline_end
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
  # Serialize against concurrent install/upgrade/uninstall:
  # two bootstraps extracting/installing over each other
  # corrupt the tree. The manager CLI/menu paths and the
  # bootstrap exec re-enter with RSNODE_INSTALL_LOCK_HELD=1
  # and the inherited fd, so this never self-deadlocks.
  acquire_install_lock
  require_linux

  # audit29 M16: bundle_layout_ok decides whether the lib was
  # sourced; release_layout_present alone let an untrusted
  # bundle (owner/mode/ACL) skip bootstrap and then crash on
  # undefined lib functions (rc=127). Align with install:
  # no lib -> bootstrap the verified release package.
  if ! declare -F staging_binary_path >/dev/null 2>&1 || ! release_layout_present; then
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
      # shellcheck disable=SC2034 # global consumed by sourced install-common.sh / caller
      MIGRATION_DIRS_DEFERRED=1
      ;;
  esac
  finalize_legacy_migration
  remove_legacy_runtime_binary
  print_summary
}

main "$@"
