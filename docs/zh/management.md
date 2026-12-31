# 管理命令

[简体中文](../zh/management.md) | [English](../en/management.md)

安装脚本会在 `/usr/local/bin/rsnode` 放一个管理命令，用于在本机管理全部 RsNode 实例。直接不带参数运行打开交互菜单。

```bash
rsnode
```

## 子命令

```
用法: rsnode <command> [options] [selector...]
```

| 命令 | 说明 |
| --- | --- |
| `rsnode update [--version <tag>] [--no-restart]` | 升级已安装的二进制 |
| `rsnode start [all\|selector...]` | 启动服务 |
| `rsnode stop [all\|selector...]` | 停止服务 |
| `rsnode restart [all\|selector...]` | 重启服务 |
| `rsnode log [-f\|--follow] [-n\|--lines <count>] [all\|selector...]` | 查看日志 |
| `rsnode uninstall [--panel-type xboard\|pxboard] [--all \| --machine-id <id> \| --node-id <id> \| --instance-id <id> \| --machine <url> <key> <id> \| --node <url> <key> <id>]` | 按面板类型卸载一个实例或整个安装 |
| `rsnode bind add-node --panel-url <url> --token <server_token> --node-id <id>` | 绑定单个节点（节点模式） |
| `rsnode bind add-machine --panel-url <url> --token <key> --machine-id <id>` | 绑定机器 |
| `rsnode bind remove <instance-id>` / `remove-node` / `remove-machine` | 解绑一个实例 |
| `rsnode config init --mode node\|machine\|standalone ...` | 生成实例配置 |
| `rsnode list [--output json]` / `rsnode health [selector...]` | 实例列表 / 健康检查 |
| `rsnode help` | 显示帮助 |

不传选择器时，命令作用于本机发现的**全部**实例。

## 选择器

选择器用于把操作范围缩小到部分实例：

| 写法 | 示例 |
| --- | --- |
| 完整服务名 | `rsnode-1-123456789` |
| machine_id | `1` |
| 存量 PxBoard 机器（仅清理） | `pxboard-1` |
| 节点实例 | `node-7`（或完整实例 id `node-7-<api_hash>`） |
| 实例后缀 | `1-123456789` |
| `all` | 作用于全部实例 |

```bash
rsnode restart 1              # 只重启 machine_id = 1 的实例
rsnode log -f 1-123456789     # 跟踪一个实例的日志
rsnode stop all               # 停止全部
rsnode uninstall --panel-type pxboard --machine-id 1  # 清理存量 PxBoard 实例（绑定已移除）
```

数字选择器会选择两种面板中相同编号的机器。卸载指定机器时默认查找 Xboard；存量 PxBoard 实例用 `rsnode uninstall --panel-type pxboard --machine-id 1` 清理（PxBoard 绑定已移除，不能再新建）。完整 PxBoard 实例后缀为 `pxboard-<machine_id>-<api_hash>`。

## 交互菜单

在终端直接运行 `rsnode`（或 `rsnode`）会进入交互菜单：菜单 1 绑定节点、菜单 2 绑定机器，另有启停、状态、日志、更新、卸载、去广告与路由禁止规则等。

## 路径

| 项目 | 路径 |
| --- | --- |
| 程序 | `/usr/local/lib/rsnode/rsnode` |
| 管理命令 | `/usr/local/bin/rsnode` |
| 实例配置 | 机器：`/etc/rsnode/anytls/machines/<machine_id>-<api_hash>.toml`；节点：`node-<node_id>-<api_hash>.toml` |
| 运行数据 | `/var/lib/rsnode/anytls` |
| ACME 证书 | `/var/lib/rsnode/anytls/acme/<域名>/` |
| 服务名 | `rsnode-<machine_id>-<api_hash>` |

服务以专用用户 `rsnode` 运行，只保留 `CAP_NET_BIND_SERVICE`（允许绑定低位端口）。

## systemd / OpenRC

也可以绕过 `rsnode`，直接用系统服务管理器操作（把 `rsnode-1-123456789` 换成实际服务名）：

systemd：

```bash
systemctl status rsnode-1-123456789 --no-pager -l
journalctl -u rsnode-1-123456789 -f
systemctl restart rsnode-1-123456789
```

OpenRC：

```bash
rc-service rsnode-1-123456789 status
rc-service rsnode-1-123456789 restart
tail -f /var/log/rsnode/rsnode-1-123456789.log
```
