# 安装与升级

[简体中文](../zh/install.md) | [English](../en/install.md)

RsNode 只在 Linux 上运行。安装脚本会识别 `x86_64` / `aarch64` 以及 `glibc`（2.36+）/ `musl`，并自动选择对应的 Release 包。有 systemd 用 `install.sh`，只有 OpenRC（如 Alpine）用 `install-openrc.sh`。

默认对接 Xboard。对接 PxBoard 时增加 `--panel-type pxboard`，并使用支持 PxBoard 的安装包，详见 [PxBoard 接入](pxboard.md)。

## 系统要求

| 项目 | 要求 |
| --- | --- |
| 操作系统 | Linux（systemd 或 OpenRC） |
| 架构 | `x86_64` / `aarch64` |
| libc | glibc 2.36+ 或 musl |
| 网络 | 能访问面板 API；面板能访问节点监听端口 |

## 一键安装

```bash
curl -fsSL https://raw.githubusercontent.com/emmaforge/Rust-RsNode/main/scripts/install.sh | bash -s -- \
  --api https://api.example.com \
  --key 机器密钥 \
  --machine-id 1
```

OpenRC：

```bash
curl -fsSL https://raw.githubusercontent.com/emmaforge/Rust-RsNode/main/scripts/install-openrc.sh | bash -s -- \
  --api https://api.example.com \
  --key 机器密钥 \
  --machine-id 1
```

同一台服务器对接多个面板时，重复 `--machine <url> <key> <id>`；不同 API 可以共用同一个 `machine_id`，实例名由 `api + machine_id` 哈希生成，不会冲突：

```bash
curl -fsSL https://raw.githubusercontent.com/emmaforge/Rust-RsNode/main/scripts/install.sh | bash -s -- \
  --machine https://secapi.example.com 密钥A 10 \
  --machine https://api.example.com 密钥B 10
```

## 安装脚本参数

| 参数 | 说明 |
| --- | --- |
| `--version <tag>` | 安装指定的 Release 标签，默认 `latest` |
| `--prefix <path>` | 二进制安装前缀，默认 `/usr/local` |
| `--config-dir <path>` | 配置目录，默认 `/etc/rsnode/anytls` |
| `--state-dir <path>` | 工作目录，默认 `/var/lib/rsnode/anytls` |
| `--panel-type <type>` | 对接类型：`xboard`（默认）或 `pxboard` |
| `--api <url>` | 所选面板的根地址 |
| `--key <token>` | 所选面板的机器密钥 |
| `--machine-id <id>` | 机器 ID；配合 `--uninstall` 时删除所选面板类型中该 ID 的全部本地实例 |
| `--machine <url> <key> <id>` | 添加一组机器三元组，可重复；配合 `--uninstall` 时只删除该实例 |
| `--node-id <id>` | 节点模式的节点 ID（`--key` 传 server_token）；配合 `--uninstall` 时删除该节点 ID 的全部本地实例 |
| `--node-type <type>` | 节点模式的可选节点类型提示 |
| `--node <url> <key> <id>` | 添加一组节点三元组（节点模式），可重复；配合 `--uninstall` 时只删除该实例 |
| `--instance-id <id>` | 配合 `--uninstall`，只删除该实例 ID |
| `--health-port <port>` | 写入实例配置的本地 `/healthz` 端口，默认 `65530`（多实例自动顺延，`0` 关闭） |
| `--skip-panel-check` | 安装前不校验面板连通性/机器密钥（离线安装） |
| `--allow-insecure-panel` | 允许 `http://` 面板地址（仅本地测试） |
| `--log-dir <path>` | 日志目录（OpenRC），默认 `/var/log/rsnode` |
| `--run-dir <path>` | 运行/pid 目录（OpenRC），默认 `/run/rsnode` |
| `--openrc-dir <path>` | OpenRC 服务目录，默认 `/etc/init.d` |
| `--uninstall` | 卸载已安装的服务、二进制和相关文件（默认保留配置与状态，见下） |
| `--all` | 配合 `--uninstall`，删除全部实例 |
| `--purge` | 配合 `--uninstall`，连配置与状态一并删除（默认保留以便重装复用） |
| `--yes` | 配合 `--uninstall`，不询问确认 |
| `--no-service` | 只装文件，不注册服务 |
| `-h, --help` | 显示帮助 |

不带任何绑定参数运行时，只安装二进制和管理脚本（先安装、后绑定）：之后运行 `rsnode`，选菜单 1（绑定节点）或 2（绑定机器）。绑定参数只给一部分会被拒绝。`install.sh` 在没有 systemd、但有 OpenRC 的机器上会自动切换到 OpenRC 安装流程。

卸载默认保留配置与状态，重装可直接复用；要彻底删除需加 `--purge`。`--all` 只表示删除全部实例，不等于删除数据。

脚本直接从仓库或 raw URL 运行时会自动下载 Release 包；如果已经在解压好的 Release 包内运行，则直接使用本地文件，不再下载。

安装和升级默认从 `emmaforge/Rust-RsNode` 获取发布包，可用环境变量 `RSNODE_REPOSITORY` 为本次命令指定其他 `owner/repo`。例如：

```bash
RSNODE_REPOSITORY=owner/Rust-RsNode bash scripts/install.sh --version v0.1.50 \
  --panel-type pxboard --api https://panel.example.com --key 机器密钥 --machine-id 1
RSNODE_REPOSITORY=owner/Rust-RsNode rsnode update --version v0.1.50
```

覆盖发布源只影响本次命令，不修改对接类型。安装或升级后，管理脚本使用新包中的默认发布源；PxBoard 实例仍要求下载的程序支持 PxBoard。

### 从更名前的安装升级

更名前安装的旧默认目录、服务名、支持目录和服务用户，会在下一次安装或升级时自动迁移：照常执行 `rsnode update` 或安装脚本即可。配置、状态、证书和日志复制到 `/etc/rsnode/anytls`、`/var/lib/rsnode/anytls`、`/var/log/rsnode`、`/run/rsnode`，支持文件移到 `$PREFIX/lib/rsnode`，服务名变为 `rsnode-<实例>`，服务用户变为 `rsnode`（自定义的服务用户会保留）。实例配置里的绝对路径也会改写为新目录。

旧文件会保留到迁移后的服务健康重启为止，升级失败可回滚到旧服务与旧二进制；旧服务文件与安装元数据的备份留在新状态目录下的 `.pre-rename-backup-*`。使用 `--no-service`、`--no-restart` 或非 root 运行时，旧布局会为仍在运行的进程保留，脚本会明确提示；再次以重启服务方式运行安装/升级即可完成清理。旧服务账号为回滚保留，彻底卸载（purge）时删除。环境变量现为 `RSNODE_*` 拼写，旧拼写仍可作为回退读取。

## 日志与轮转（OpenRC 注意）

systemd 安装的日志走 journald，由系统统一轮转。OpenRC 安装则把每个实例的输出写到 `/var/log/rsnode/rsnode-<实例>.log`（目录 `0700`、文件 `0600`，属主为服务用户 `rsnode`；可用 `--log-dir` 改目录）。

**安装脚本目前不会安装 logrotate 配置**，OpenRC 日志会一直增长，需要自己加轮转。例如在装有 logrotate 的机器上创建 `/etc/logrotate.d/rsnode`：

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

`copytruncate` 是因为 supervise-daemon 一直持有日志文件句柄，改名轮转后进程仍会往旧文件写。如果用了自定义 `--log-dir` 或服务用户，把路径和 `su` 一行改成实际值。Alpine 需先安装 logrotate 并确认有定时任务在跑它。

## 本地配置文件

每个实例有一份本地 TOML 配置，路径为 `/etc/rsnode/anytls/machines/<machine_id>-<api_hash>.toml`，由安装脚本生成，内容只有面板连接信息（`config.example.toml`）：

```toml
[panel]
type = "xboard"
api = "https://xboard.example.com"
key = "replace-me"
machine_id = 1
```

`key` 必须是该机器的机器密钥。节点、用户、监听地址、端口和证书全部由面板下发（`api`/`key` 也接受别名 `url`/`token`）。手动改这个文件后需要 `rsnode restart` 生效。

`type` 省略时为 `xboard`。PxBoard 实例配置与服务名增加 `pxboard-` 前缀，接口和运行数据说明见 [PxBoard 接入](pxboard.md)。

守护进程的启动方式是 `rsnode <配置文件路径>`（省略时使用工作目录下的 `config.toml`）；安装好的服务已带好该参数，一般不需要手动运行。

## 从源码编译

需要 Rust（edition 2024，建议最新 stable）：

```bash
git clone https://github.com/emmaforge/Rust-RsNode.git
cd Rust-RsNode
cargo build --release
```

构建产物在 `target/release/rsnode`。仓库中的 `scripts/verify-pure-rust.sh` 用于校验依赖的纯 Rust 情况，打包脚本 `scripts/package-release-bundle.sh` 用于组装 Release 包结构。

## 升级

管理命令升级到最新 Release：

```bash
rsnode update
# 指定版本 / 升级后不重启
rsnode update --version v0.1.50
rsnode update --no-restart
```

或使用脚本（会保留机器配置、证书、ACME 账号和状态；旧的 `rsnode-anytls`、`rsnode-<machine_id>` 命名会先迁移到当前实例名再换二进制）：

```bash
curl -fsSL https://raw.githubusercontent.com/emmaforge/Rust-RsNode/main/scripts/upgrade.sh | bash -s --
```

## 卸载

按 `machine_id` 删除该机器在本机的全部 Xboard 实例；PxBoard 增加 `--panel-type pxboard`：

```bash
curl -fsSL https://raw.githubusercontent.com/emmaforge/Rust-RsNode/main/scripts/install.sh | bash -s -- \
  --uninstall \
  --machine-id 1
```

多个 API 共用同一个 `machine_id` 时，带上原来的 `--machine <url> <key> <id>` 只删那一个实例：

```bash
curl -fsSL https://raw.githubusercontent.com/emmaforge/Rust-RsNode/main/scripts/install.sh | bash -s -- \
  --uninstall \
  --machine https://api.example.com 机器密钥 1
```

删除本机全部实例（配置与状态仍保留；连数据一起清空再加 `--purge --yes`）：

```bash
curl -fsSL https://raw.githubusercontent.com/emmaforge/Rust-RsNode/main/scripts/install.sh | bash -s -- \
  --uninstall \
  --all
```

## Xboard 同步接口

| API | 用途 |
| --- | --- |
| `/api/v2/server/machine/nodes` | 节点列表 |
| `/api/v2/server/config` | 节点配置 |
| `/api/v2/server/user` | 用户 |
| `/api/v2/server/report` | 流量与在线 IP |
| `/api/v2/server/machine/status` | 主机状态 |
| `/api/v2/server/handshake` | WebSocket；面板未启用时回退 HTTP 轮询 |

PxBoard 使用统一的 `POST /rpc/v1/nodes/server.*` 接口与 `Authorization: Bearer pxm_<machineId>.<key>` 认证，完整约定见 [PxBoard 接入](pxboard.md)。

协议由 Aerion 提供：AnyTLS、Flux、Hysteria2、Mieru、Naive、Shadowsocks、Sudoku、Trojan、TUIC、VLESS、VMess。协议在线上的限制见 [Aerion 文档](https://github.com/emmaforge/Rust-Aerion/blob/main/docs/limitations.md)。
