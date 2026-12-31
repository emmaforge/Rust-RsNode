# Install & Upgrade

[简体中文](../zh/install.md) | [English](../en/install.md)

RsNode runs on Linux only. The install scripts detect `x86_64` / `aarch64` and `glibc` (2.36+) / `musl`, then pick the matching release bundle automatically. Use `install.sh` on systemd systems and `install-openrc.sh` on OpenRC-only distributions (such as Alpine).

rust-xboard / Xboard only. PxBoard compatibility was removed: binding with `--panel-type pxboard` is refused loudly; legacy PxBoard instances keep only the `--uninstall --panel-type pxboard` cleanup selector, and an upgrade that finds a PxBoard config aborts with the old binary untouched — uninstall or migrate that instance first.

## System Requirements

| Item | Requirement |
| --- | --- |
| OS | Linux (systemd or OpenRC) |
| Architecture | `x86_64` / `aarch64` |
| libc | glibc 2.36+ or musl |
| Network | The node must reach the panel API; the panel must reach the node's listen ports |

## One-command Install

Pass the machine key via `RSNODE_PANEL_KEY` (below) rather than `--key`: argv is visible in `ps` and shell history. To avoid typing the key inline at all, read it without echo first: `read -rsp 'Machine key: ' RSNODE_PANEL_KEY; echo; export RSNODE_PANEL_KEY`, run the install, then `unset RSNODE_PANEL_KEY`.

```bash
curl -fsSL https://raw.githubusercontent.com/emmaforge/Rust-RsNode/main/scripts/install.sh | RSNODE_PANEL_KEY='MACHINE_KEY' bash -s -- \
  --api https://api.example.com \
  --machine-id 1
```

> The install script above follows the `main` branch; `--version` pins only the downloaded bundle, not the script itself. For production, replace `main` in the script URL with the target release tag (e.g. `vX.Y.Z`) and pass `--version vX.Y.Z`, or download and review the script before running it.
>
> Trust chain: the `curl ... | bash` script itself is not signature-verified; it comes from the GitHub repository's `main` branch (or the tag you pin). The bundle the script downloads is checked against its sha256 and an ed25519 signature with a built-in public key. A missing signature warns and proceeds by default (old-release compatibility); set `RSNODE_REQUIRE_SIGNATURE=1` to refuse installation without a signature.

OpenRC:

```bash
curl -fsSL https://raw.githubusercontent.com/emmaforge/Rust-RsNode/main/scripts/install-openrc.sh | RSNODE_PANEL_KEY='MACHINE_KEY' bash -s -- \
  --api https://api.example.com \
  --machine-id 1
```

To connect one server to multiple panels, repeat `--machine <url> <key> <id>`; different APIs may share the same `machine_id` because instance names are derived from an `api + machine_id` hash:

```bash
curl -fsSL https://raw.githubusercontent.com/emmaforge/Rust-RsNode/main/scripts/install.sh | bash -s -- \
  --machine https://secapi.example.com KEY_A 10 \
  --machine https://api.example.com KEY_B 10
```

> `--machine`/`--node` triplets still carry keys in argv (visible in `ps`/history). For multiple panels, prefer installing first and binding each machine from the interactive menu (`rsnode`, menu 2), where the key is read without echo.

## Installer Options

| Option | Description |
| --- | --- |
| `--version <tag>` | Release tag to install, default `latest` |
| `--prefix <path>` | Binary installation prefix, default `/usr/local` |
| `--config-dir <path>` | Config directory, default `/etc/rsnode/anytls` |
| `--state-dir <path>` | Working directory, default `/var/lib/rsnode/anytls` |
| `--panel-type <type>` | `xboard` only (default); `pxboard` was removed and survives only as a legacy uninstall selector |
| `--api <url>` | Root address of the selected panel |
| `RSNODE_PANEL_KEY` env | Machine key from the selected panel (preferred: keeps the key out of argv/`ps`/shell history; read it with `read -rsp` instead of typing it inline) |
| `--key <token>` | Same key via argv — still accepted, but visible in `ps` and shell history; prefer the env var |
| `--machine-id <id>` | Machine ID; targeted uninstall removes that ID's instances within the selected panel type |
| `--machine <url> <key> <id>` | Add one machine triplet, may be repeated; with `--uninstall`, removes exactly that instance |
| `--node-id <id>` | Node ID for node mode (`--key` carries the server_token); with `--uninstall`, removes that node ID's local instances |
| `--node-type <type>` | Optional node type hint for node mode |
| `--node <url> <key> <id>` | Add one node triplet (node mode), may be repeated; with `--uninstall`, removes exactly that instance |
| `--instance-id <id>` | With `--uninstall`, remove exactly this instance ID |
| `--health-port <port>` | Local `/healthz` port written to instance configs, default `65530` (next free port for extra instances; `0` disables) |
| `--skip-panel-check` | Do not validate panel reachability/machine key before installing (offline installs) |
| `--allow-insecure-panel` | Allow `http://` panel addresses (local testing only) |
| `--log-dir <path>` | Log directory (OpenRC), default `/var/log/rsnode` |
| `--run-dir <path>` | Run/pid directory (OpenRC), default `/run/rsnode` |
| `--openrc-dir <path>` | OpenRC service directory, default `/etc/init.d` |
| `--uninstall` | Remove installed services, binaries, and related files (configs and state are preserved by default, see below) |
| `--all` | With `--uninstall`, remove all instances (cannot be combined with instance selectors such as `--machine-id`/`--node-id`/`--instance-id`/`--machine`/`--node`; the combination is refused) |
| `--purge` | With `--uninstall`, also delete configs and state (preserved by default for reinstall) |
| `--yes` | With `--uninstall`, do not ask for confirmation |
| `--no-service` | Install files only, skip service registration |
| `-h, --help` | Show help |

With no binding arguments the installer installs only the binary and the manager ("install first, bind later"): afterwards run `rsnode` and pick menu 1 (bind node) or 2 (bind machine). Partial binding arguments are refused. On a non-systemd host with OpenRC available, `install.sh` switches to the OpenRC installer automatically.

Uninstall preserves configs and state by default so a reinstall can reuse them; add `--purge` to delete them. `--all` means "all instances", not "all data". Multiple uninstall selectors are a union: `--machine-id 1` together with a `--machine <B> <key> 1` triplet removes panel B's instance and every machine 1 instance; only the `--api`/`--key`/`--machine-id` binding form itself removes exactly the named instance; in that form the first `--machine-id`/`--node-id` is the binding id and any further id of the same kind (including writing the binding id again) is an independent all-panels selector, so `--api A --key k --machine-id 1 --machine-id 1 --uninstall` removes panel A's machine 1 instance and every machine 1 instance. `--health-port`/`--skip-panel-check`/`--allow-insecure-panel` require a binding (with no binding they are refused, not silently swallowed or saved for a later menu bind); `--node-type` only goes with a single `--api`/`--key`/`--node-id` node binding, never with triplets. With `--uninstall`, `--version latest` is accepted (the default spelling) and a pinned version is refused. A key may start with `--`; `--key --help` counts as a missing key, so write `--key=--help` for a key literally named `--help`.

When run from the repo or a raw URL the script downloads the release bundle automatically; when run inside an already-unpacked release bundle it installs from local files without downloading.

Install and upgrade download releases from `emmaforge/Rust-RsNode` by default. Set `RSNODE_REPOSITORY` to a different `owner/repo` for an individual command:

```bash
RSNODE_PANEL_KEY='MACHINE_KEY' RSNODE_REPOSITORY=owner/Rust-RsNode bash scripts/install.sh --version vX.Y.Z \
  --api https://panel.example.com --machine-id 1
RSNODE_REPOSITORY=owner/Rust-RsNode rsnode update --version vX.Y.Z
```

The override selects the release source for that command without changing the panel type. After installation or upgrade, management scripts use the default source from the new package.

### Upgrading a pre-rename install

Installs made before the RsNode rename (old default directories, unit names, support directory and service user) migrate automatically on the next install or upgrade: just run `rsnode update` or the installer as usual. Config, state, certificates and logs are copied to `/etc/rsnode/anytls`, `/var/lib/rsnode/anytls`, `/var/log/rsnode` and `/run/rsnode`, support files move to `$PREFIX/lib/rsnode`, units become `rsnode-<instance>` and the service user becomes `rsnode` (a customized service user is preserved). Absolute paths inside instance configs are rewritten to the new directories.

The old files are kept until the migrated services restart healthy, so a failed upgrade rolls back to the old units and binary; a backup of the old units and install metadata is left under the new state directory as `.pre-rename-backup-*`. With `--no-service`, `--no-restart` or a non-root run the old layout is kept for the still-running processes and the script says so; re-running install/upgrade with service restart finishes the cleanup. The old service account is kept for rollback and removed by a purge uninstall. Environment variables are now spelled `RSNODE_*`; the old spellings are still read as a fallback.

## Logs and rotation (OpenRC note)

On systemd installs, logs go to journald and are rotated by the system. On OpenRC installs, each instance writes to `/var/log/rsnode/rsnode-<instance>.log` (directory `0700`, file `0600`, owned by the `rsnode` service user; `--log-dir` changes the directory).

**The installer does not currently install a logrotate config**, so OpenRC logs grow without bound unless you add rotation yourself. For example, on a host with logrotate, create `/etc/logrotate.d/rsnode`:

```
/var/log/rsnode/*.log {
    daily
    rotate 7
    compress
    missingok
    notifempty
    copytruncate
    su rsnode rsnode
}
```

`copytruncate` matters because supervise-daemon keeps the log file open; rename-based rotation would leave it writing to the old file. If you used a custom `--log-dir` or service user, adjust the path and the `su` line. On Alpine, install logrotate first and make sure a cron job actually runs it.

## Local Config File

Each instance has a local TOML config at `/etc/rsnode/anytls/machines/<machine_id>-<api_hash>.toml`, generated by the installer, containing only the panel connection info (`config.example.toml`):

```toml
[panel]
type = "xboard"
api = "https://xboard.example.com"
key = "replace-me"
machine_id = 1
```

`key` must be that machine's machine key. Nodes, users, listen address, port, and TLS are all provisioned from the panel (`url` / `token` are accepted as aliases for `api` / `key`). After editing this file by hand, run `rsnode restart`.

Omitting `type` selects Xboard; a legacy config with `type = "pxboard"` is refused at startup (PxBoard was removed) and must be uninstalled or migrated to rust-xboard.

The daemon is started as `rsnode <config path>` (falling back to `config.toml` in the working directory); the installed service already passes the right path, so you rarely need to run it manually.

## Building from Source

Requires Rust (edition 2024, latest stable recommended):

```bash
git clone https://github.com/emmaforge/Rust-RsNode.git
cd Rust-RsNode
cargo build --release
```

The binary lands at `target/release/rsnode`. `scripts/verify-pure-rust.sh` checks dependency purity and `scripts/package-release-bundle.sh` assembles the release bundle layout.

## Upgrade

Upgrade to the latest release with the management command:

```bash
rsnode update
# pin a version / skip restarting afterwards
rsnode update --version vX.Y.Z
rsnode update --no-restart
```

Or with the script (machine configs, certificates, ACME accounts, and state are preserved; legacy `rsnode-anytls` binaries and `rsnode-<machine_id>` names are migrated to the current instance names before the binary is swapped):

```bash
curl -fsSL https://raw.githubusercontent.com/emmaforge/Rust-RsNode/main/scripts/upgrade.sh | bash -s --
```

## Uninstall

Remove every local Xboard instance of a machine by `machine_id`; add `--panel-type pxboard` only to clean up a legacy PxBoard instance:

```bash
curl -fsSL https://raw.githubusercontent.com/emmaforge/Rust-RsNode/main/scripts/install.sh | bash -s -- \
  --uninstall \
  --machine-id 1
```

When several APIs share the same `machine_id`, pass the original `--machine <url> <key> <id>` to remove just that one instance:

```bash
curl -fsSL https://raw.githubusercontent.com/emmaforge/Rust-RsNode/main/scripts/install.sh | bash -s -- \
  --uninstall \
  --machine https://api.example.com MACHINE_KEY 1
```

Remove every instance from this host (configs and state are still preserved; add `--purge --yes` to delete the data too):

```bash
curl -fsSL https://raw.githubusercontent.com/emmaforge/Rust-RsNode/main/scripts/install.sh | bash -s -- \
  --uninstall \
  --all
```

## Xboard Sync Endpoints

| API | Purpose |
| --- | --- |
| `/api/v2/server/machine/nodes` | Node membership |
| `/api/v2/server/config` | Node settings |
| `/api/v2/server/user` | Users |
| `/api/v2/server/report` | Traffic and alive IPs |
| `/api/v2/server/machine/status` | Host status |
| `/api/v2/server/handshake` | WebSocket; falls back to HTTP polling when empty |


Protocols are served by Aerion: AnyTLS, Flux, Hysteria2, Mieru, Naive, Shadowsocks, Sudoku, Trojan, TUIC, VLESS, VMess. Wire-level limits are documented in the [Aerion docs](https://github.com/emmaforge/Rust-Aerion/blob/main/docs/limitations.md).
