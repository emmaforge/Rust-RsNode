# RsNode

Sudoku nodes are supported through Aerion. Xboard sends a `sudoku` settings
object; user UUIDs are independent PSKs. Limits, traffic accounting and user
revocation use the existing core. HTTPMask supports legacy and WebSocket;
HTTPS must terminate at a fronting reverse proxy. Stream/poll/auto HTTPMask
modes are explicitly rejected.

English | [简体中文](README.md)

RsNode is a Linux node agent for Xboard and PxBoard, independently maintained by emmaforge with [Aerion](https://github.com/emmaforge/Rust-Aerion) as its protocol core. One command joins a server to the panel; nodes, users, listen ports, and certificates are then provisioned from the panel, and the local configuration only holds the panel type, API address, machine key, and `machine_id`. One process manages every node on the machine, with low idle memory, fast connection setup, exact billing and device-limit enforcement, and forced periodic alive reporting so online counts never drift.

[![Release](https://img.shields.io/github/v/release/emmaforge/Rust-RsNode?style=flat-square)](https://github.com/emmaforge/Rust-RsNode/releases)
[![CI](https://img.shields.io/github/actions/workflow/status/emmaforge/Rust-RsNode/ci.yml?style=flat-square&label=CI)](https://github.com/emmaforge/Rust-RsNode/actions/workflows/ci.yml)
[![License](https://img.shields.io/github/license/emmaforge/Rust-RsNode?style=flat-square)](LICENSE)

## Features

- Works with Xboard machine mode (`/api/v2/server/*`, `/api/v2/server/machine/*`); node membership, user sync, traffic, and online status are reported automatically
- Supports PxBoard's native machine API with `--panel-type pxboard`; Xboard remains the default
- One process runs every node attached to the same machine — install once and you're done
- Local panel connection settings; the panel controls node configuration and certificates
- Certificates come from the panel's `cert_config`: file paths, inline PEM, Let's Encrypt HTTP-01 / DNS-01 (Cloudflare, AliDNS), or local self-signed
- Multi-user, device limits, and `speed_limit` are enforced at protocol runtime
- Idle memory and connection latency measured ahead of mainstream cores; unbounded buffering, replay, and cross-user injection are systematically closed
- Prebuilt amd64 / arm64 GNU (glibc 2.36+) packages, with architecture detected by the installer
- Panel fields a protocol doesn't use are logged and skipped; only real problems (a missing password, a bad cipher) block startup

## Protocols

| Protocol | TCP | UDP | Notes |
| --- | :---: | :---: | --- |
| AnyTLS | ✓ | UoT | Multiplexing, padding |
| Hysteria2 | ✓ | Native | Salamander, BBR |
| Mieru | ✓ | Native / in-stream | TCP and UDP underlay |
| Naive | ✓ | UoT | HTTP/1.1, H2, H3 |
| Shadowsocks | ✓ | ✓ | AEAD / 2022 |
| Trojan | ✓ | In-stream | WS / H2 / gRPC / XHTTP |
| TUIC v5 | ✓ | Native / stream | QUIC |
| VLESS | ✓ | ✓ | TLS, REALITY, Vision |
| VMess | ✓ | ✓ | AEAD |

Wire-level limits are documented in the [Aerion docs](https://github.com/emmaforge/Rust-Aerion).

SS-2022 AES-128 and AES-256 support multiple users over TCP, UDP, and UoT, with per-user traffic accounting, rate limits, and device limits. User keys come from the panel's Base64 `password`, or from the first 16/32 bytes of the UUID encoded as Base64, matching Xboard. AES clients always use `server_key:user_key`, regardless of user count. ChaCha20 supports a single user only; use AES for Xboard multi-user nodes, matching the official node's support.

## Quick Start

Create a machine in Xboard and note the machine ID and machine key. Attach your nodes to it and configure ports, protocols, and certificates, then run this on the server:

```bash
curl -fsSL https://raw.githubusercontent.com/emmaforge/Rust-RsNode/main/scripts/install.sh | bash -s -- \
  --api https://api.example.com \
  --key MACHINE_KEY \
  --machine-id 1
```

On Alpine or other non-systemd distros, use [install-openrc.sh](scripts/install-openrc.sh) instead. For multiple panels on one server, pinning a version, and custom paths, see the [install docs](docs/en/install.md).

For PxBoard, obtain the machine number and key from its Machines page, then install a PxBoard-capable RsNode bundle:

```bash
curl -fsSL https://raw.githubusercontent.com/emmaforge/Rust-RsNode/main/scripts/install.sh | bash -s -- \
  --version v0.1.49 --panel-type pxboard \
  --api https://panel.example.com --key MACHINE_KEY --machine-id 1
```

See [PxBoard integration](docs/en/pxboard.md) for the API contract, bundle requirements, and traffic retry behavior.

After the install, watch the logs — once your nodes are listening, you're done:

```bash
rsnode log -f
```

Running `rsnode` with no arguments opens an interactive menu. From here on, nodes, ports, and certificates are managed in the panel; RsNode picks up the changes on its own.

## Handy Commands

```bash
rsnode restart 1            # restart only machine_id = 1; no argument means every instance
rsnode update               # upgrade to the latest release
rsnode uninstall --all      # uninstall
```

The full command list and selector syntax live in the [management CLI docs](docs/en/management.md).

## Documentation

| Document | Description |
| --- | --- |
| [Getting-started tutorial](docs/en/tutorial.md) | The full path from panel to a working node |
| [Install & upgrade](docs/en/install.md) | Installer options, building from source |
| [PxBoard integration](docs/en/pxboard.md) | Native machine API, configuration, traffic retries |
| [Management CLI](docs/en/management.md) | `rsnode` subcommands and selectors |
| [Certificates](docs/en/certificates.md) | `cert_config` modes and DNS-01 |
| [FAQ](docs/en/faq.md) | Nodes offline, startup failures, and other troubleshooting |

## Related Projects

- [Aerion](https://github.com/emmaforge/Rust-Aerion) — protocol core
- [Upstream client XBClient](https://github.com/MoeclubM/XBClient) — Xboard client (upstream project, Android / Windows / Linux)
- [Xboard](https://github.com/cedar2025/Xboard) — the panel

## License

RsNode is a fork of [MoeclubM/NodeRS](https://github.com/MoeclubM/NodeRS), now independently maintained by emmaforge; both the upstream project and this repository are MIT-licensed. See [LICENSE](LICENSE).
