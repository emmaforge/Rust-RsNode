# RsNode

[English](README.en.md) | 简体中文

RsNode 是跑在 Linux 上的 Xboard（rust-xboard）节点端。在服务器上执行一条命令接入面板，之后节点、用户、监听端口、证书全部由面板下发，本机只保留对接类型、API 地址、机器密钥和 `machine_id`。协议由 [Aerion](https://github.com/emmaforge/Rust-Aerion) 提供，与 [XBClient](https://github.com/MoeclubM/XBClient) 共用同一套实现。

[![Release](https://img.shields.io/github/v/release/emmaforge/Rust-RsNode?style=flat-square)](https://github.com/emmaforge/Rust-RsNode/releases)
[![CI](https://img.shields.io/github/actions/workflow/status/emmaforge/Rust-RsNode/ci.yml?style=flat-square&label=CI)](https://github.com/emmaforge/Rust-RsNode/actions/workflows/ci.yml)
[![License](https://img.shields.io/github/license/emmaforge/Rust-RsNode?style=flat-square)](LICENSE)

## 特性

- 兼容 Xboard 机器模式（`/api/v2/server/*`、`/api/v2/server/machine/*`），节点增减、用户同步、流量与在线状态自动回报
- 兼容 Xboard 单节点模式（`node_id` + 面板 `server_token`，菜单 1 / `rsnode bind add-node`），以及无面板的 standalone 本地模式（TOML/YAML 本地节点与用户）
- `custom_config` 深度合并（sing-box/xray JSON 或 YAML 的 dns / outbounds / rules，位于私有 IP 与禁止规则之后）
- 只对接 rust-xboard / Xboard；PxBoard 兼容已移除，`--panel-type pxboard` 会明确报错（存量 PxBoard 实例仅保留卸载选择器）
- 一机一进程，挂在同一台机器上的所有节点都由一个 RsNode 管理
- 本地只配置面板连接信息，节点运行与证书签发由面板管理
- 证书由面板 `cert_config` 决定：文件路径、内联 PEM、Let's Encrypt HTTP-01 / DNS-01（21 家 DNS 服务商，含 Cloudflare、AliDNS）、本机自签
- 多用户、设备数限制和 `speed_limit` 在协议运行时生效
- Release 自带 amd64 / arm64 的 GNU（glibc 2.36+）与 musl 包，脚本自动识别架构和 libc
- 面板里协议用不到的字段打告警后忽略，缺密码、cipher 错误这类真问题才会挡启动

## 协议

| 协议 | TCP | UDP | 说明 |
| --- | :---: | :---: | --- |
| AnyTLS | ✓ | UoT | 多路复用、padding |
| Hysteria2 | ✓ | 原生 | Salamander、BBR |
| Hysteria v1 | ✓ | 原生 | 面板 `hysteria` 配 `version: 1`（或 `hy1`） |
| Mieru | ✓ | 原生 / 流内 | TCP 与 UDP underlay |
| Sudoku | ✓ | UoT | 独立用户 PSK、KIP、经典/packed 下行、HTTPMask legacy / WS |
| Flux | ✓ | 数据报通道 | 多路复用流通道 |
| Naive | ✓ | UoT | HTTP/1.1、H2、H3 |
| Shadowsocks | ✓ | ✓ | AEAD / 2022 |
| Trojan | ✓ | 流内 | WS / H2 / gRPC / XHTTP |
| TUIC v5 | ✓ | 原生 / 流 | QUIC |
| VLESS | ✓ | ✓ | TLS、REALITY、Vision |
| VMess | ✓ | ✓ | AEAD |
| SOCKS5 / HTTP 代理 | ✓ | SOCKS UDP | 面板 `socks` / `http` 入站 |

协议能力边界见 [Aerion 文档](https://github.com/emmaforge/Rust-Aerion)。

SS-2022 的 AES-128、AES-256 支持 TCP、UDP 和 UoT 多用户，按用户统计流量并执行限速、设备数限制。用户密钥优先使用面板下发的 Base64 `password`；只下发 UUID 时，按 Xboard 规则取 UUID 前 16/32 字节后进行 Base64 编码。AES 节点始终使用 `server_key:用户密钥` 连接，用户数量变化不会改变密钥格式。ChaCha20 仅支持单用户，Xboard 多用户节点请使用 AES，与官方节点的支持范围一致。

## 快速开始

在 Xboard 里创建机器，记下机器 ID 和机器密钥，把节点挂到这台机器上并配好端口、协议、证书，然后在服务器上执行：

```bash
curl -fsSL https://raw.githubusercontent.com/emmaforge/Rust-RsNode/main/scripts/install.sh | RSNODE_PANEL_KEY='机器密钥' bash -s -- \
  --api https://api.example.com \
  --machine-id 1
```

上面是跟随 main 的便捷安装方式；生产环境建议固定版本安装（加 `--version vX.Y.Z`），并先下载脚本核对内容再执行。脚本本身没有签名校验（来自 GitHub `main`），它下载的发布包会校验 sha256 与 ed25519 签名；`RSNODE_REQUIRE_SIGNATURE=1` 可强制要求签名。安装健康检查次数/间隔可用脚本侧环境变量 `RSNODE_HEALTH_ATTEMPTS` / `RSNODE_HEALTH_INTERVAL` 调整（总等待有上限）。机器密钥通过环境变量传入，不要写进命令行参数（会进 shell history 和进程列表）。

Alpine 等没有 systemd 的系统用 [install-openrc.sh](scripts/install-openrc.sh) 代替。一台服务器对接多个面板、指定版本、自定义路径等用法见[安装文档](docs/zh/install.md)。

安装完成后看一眼日志，节点开始监听就说明跑通了：

```bash
rsnode log -f
```

单节点模式把 `--machine-id` 换成 `--node-id 节点ID`、`RSNODE_PANEL_KEY` 填面板的 `server_token` 即可；装好后也可用 `rsnode bind add-node --panel-url https://api.example.com --token <server_token> --node-id 7` 追加绑定，`rsnode bind remove-node` 解绑。

不带参数运行 `rsnode` 是交互菜单（菜单 1 绑定节点、菜单 2 绑定机器）。之后节点增减、改端口、换证书都回面板操作，RsNode 自动跟上。

## 常用命令

```bash
rsnode restart 1            # 只重启 machine_id = 1，不带参数则作用于全部实例
rsnode update               # 升级到最新 Release
rsnode uninstall --all      # 卸载
```

完整命令与选择器写法见[管理命令](docs/zh/management.md)。

## 文档

| 文档 | 说明 |
| --- | --- |
| [从零搭建教程](docs/zh/tutorial.md) | 从面板到节点跑通全流程 |
| [安装与升级](docs/zh/install.md) | 脚本参数、源码编译 |
| [管理命令](docs/zh/management.md) | `rsnode` 子命令与选择器 |
| [证书配置](docs/zh/certificates.md) | `cert_config` 各模式与 DNS-01 |
| [常见问题](docs/zh/faq.md) | 节点离线、启动失败等排查 |

## 相关项目

- [Aerion](https://github.com/emmaforge/Rust-Aerion) — 协议与 TUN 核心
- [XBClient](https://github.com/MoeclubM/XBClient) — Xboard 用户端（Android / Windows / Linux）
- [Xboard](https://github.com/cedar2025/Xboard) — 面板

## 许可

RsNode 是 [MoeclubM/NodeRS](https://github.com/MoeclubM/NodeRS) 的 fork，上游项目与本仓库均以 MIT 许可发布。详见 [LICENSE](LICENSE)。
