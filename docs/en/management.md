# Management CLI

[简体中文](../zh/management.md) | [English](../en/management.md)

The installer places a management command at `/usr/local/bin/rsnode` for administering every RsNode instance on the host. Running it with no arguments opens an interactive menu.

```bash
rsnode
```

## Subcommands

```
Usage: rsnode <command> [options] [selector...]
```

| Command | Description |
| --- | --- |
| `rsnode update [--version <tag>] [--no-restart]` | Upgrade the installed binary |
| `rsnode start [all\|selector...]` | Start services |
| `rsnode stop [all\|selector...]` | Stop services |
| `rsnode restart [all\|selector...]` | Restart services |
| `rsnode log [-f\|--follow] [-n\|--lines <count>] [all\|selector...]` | Show logs |
| `rsnode uninstall [--panel-type xboard\|pxboard] [--all \| --machine-id <id> \| --machine <url> <key> <id>]` | Select a panel type for targeted uninstall, or remove the whole installation |
| `rsnode help` | Show help |

Without a selector, commands apply to **every** instance discovered on the host.

## Selectors

Selectors narrow an operation to a subset of instances:

| Form | Example |
| --- | --- |
| Full service name | `rsnode-1-123456789` |
| machine ID | `1` |
| PxBoard machine | `pxboard-1` |
| Instance suffix | `1-123456789` |
| `all` | Every instance |

```bash
rsnode restart 1              # restart only instances with machine_id = 1
rsnode log -f 1-123456789     # follow one instance's logs
rsnode stop all               # stop everything
rsnode restart pxboard-1      # restart only PxBoard machine 1
```

Numeric service selectors match the machine number across panel types. Targeted uninstall defaults to Xboard; use `rsnode uninstall --panel-type pxboard --machine-id 1` for PxBoard. A full PxBoard instance suffix is `pxboard-<machine_id>-<api_hash>`.

## Interactive Menu

Running `rsnode` in a terminal opens an interactive menu with: update, uninstall, start, stop, restart, and view logs. Uninstalling everything requires typing `YES` to confirm.

## Paths

| Item | Path |
| --- | --- |
| Binary | `/usr/local/lib/rsnode/rsnode` |
| Management command | `/usr/local/bin/rsnode` |
| Machine configs | `/etc/rsnode/anytls/machines/<machine_id>-<api_hash>.toml` |
| Runtime data | `/var/lib/rsnode/anytls` |
| ACME certificates | `/var/lib/rsnode/anytls/acme/<domain>/` |
| Service name | `rsnode-<machine_id>-<api_hash>` |

Services run as a dedicated `rsnode` user and keep only `CAP_NET_BIND_SERVICE` (so low ports can be bound).

## systemd / OpenRC

You can also bypass `rsnode` and drive the system service manager directly (replace `rsnode-1-123456789` with your actual service name):

systemd:

```bash
systemctl status rsnode-1-123456789 --no-pager -l
journalctl -u rsnode-1-123456789 -f
systemctl restart rsnode-1-123456789
```

OpenRC:

```bash
rc-service rsnode-1-123456789 status
rc-service rsnode-1-123456789 restart
tail -f /var/log/rsnode/rsnode-1-123456789.log
```
