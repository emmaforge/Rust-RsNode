# Rust-RsNode（rsnode）

单内核 Rust 节点后端，对接 Xboard / Rust-Xboard 面板。协议核心为 [Rust-Aerion](https://github.com/emmaforge/Rust-Aerion)，一个二进制集成全部协议与传输，不需要在 sing-box / xray 之间切换内核。

> 本项目 fork 自 [emmaforge/Rust-RsNode](https://github.com/emmaforge/Rust-RsNode)（MIT），在其基础上补齐与 xbnode 的功能对齐：ML-KEM 量子加密、路由引擎、mux、证书、计费与快速阻断等。感谢原作者 MoeclubM。

## 功能

- **协议**：VLESS（Reality / TLS / ML-KEM VLESS Encryption / Vision）、VMess、Trojan（Reality / TLS）、Shadowsocks（2022 / legacy / chacha 多用户）、Hysteria2（masquerade）、Hysteria1、AnyTLS、TUIC、Naive、SOCKS / HTTP 入站
- **传输**：TCP、WebSocket、gRPC、HTTPUpgrade、XHTTP（stream-one / stream-up / packet-up / auto 全模式）、tcp+http header 伪装、smux / yamux / h2mux
- **路由**：域名后缀 / CIDR / geoip / geosite、协议嗅探（SNI / Host / BT / DHT / DNS）、私网拦截、广告拦截与六条阻断规则（BT / PT / SMTP / 杀毒 / 竞品 / 滥用域名，均带开关）、custom_outbounds（含 chaining / WireGuard 出站）、custom_routes
- **证书**：文件 / 内联 / ACME HTTP-01 / ACME DNS-01（21 家 DNS 服务商）/ 自签名（指纹持久化），自动续期、热重载
- **计费**：流量上报幂等去重（batch_id）、在线用户 / 存活 IP / 设备数上报、速度与设备限制、流量耗尽快速切断（面板推送 + 自适应上报，额度剩 <5% 时 10 秒一报）
- **安全**：面板连接强制 HTTPS/WSS、密钥文件 0600、systemd 沙箱、自更新 sha256 + ed25519 签名校验（fail-closed）
- **运维**：xbnode 式编号交互菜单（`rsnode` 一键呼出）、多面板/多实例、健康检查、卸载保留配置

### 明确不支持（显式拒绝，不静默降级）

- Hy2 Brutal（需内核模块）、Hy2 Gecko（无公开规格）
- `.mrs` 规则格式（mihomo 客户端格式，面板不下发）
- PxBoard 路由下发格式
- Shadowsocks multiplex

遇到以上配置会明确报错，而不是悄悄降级运行。

## 快速安装

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/emmaforge/Rust-RsNode/main/scripts/install.sh)
```

安装脚本会下载最新 release、校验 sha256 与 ed25519 签名、安装 systemd 服务并创建 `rsnode` 命令。支持 systemd 与 OpenRC。

## 绑定面板

### 方式一：机器模式（推荐）

面板后台添加机器后，拿到机器 ID 与对接密钥，安装时传入：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/emmaforge/Rust-RsNode/main/scripts/install.sh) \
  --panel-api https://你的面板域名 \
  --panel-key 机器对接密钥 \
  --machine-id 机器ID
```

机器模式下，面板把节点分配给机器即可自动下发，一台机器可承载多个节点。

### 方式二：节点模式

单个节点直接对接：

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/emmaforge/Rust-RsNode/main/scripts/install.sh) \
  --panel-api https://你的面板域名 \
  --panel-key 节点对接密钥 \
  --node-id 节点ID --node-type vless
```

### 方式三：安装后用菜单绑定

先无参数安装，再运行 `rsnode`，选菜单 **1** 按提示绑定面板/机器/节点。

> 面板地址必须为 HTTPS（本地调试可用 `--allow-insecure-panel`，生产环境不要开）。

## rsnode 菜单

运行 `rsnode` 打开交互菜单（编号与 xbnode 一致）：

| 编号 | 功能 |
|---|---|
| 1 | 绑定面板 / 机器 / 节点 |
| 2 | 查看实例列表 |
| 3 | 查看实例状态 |
| 4 | 启动实例 |
| 5 | 停止实例 |
| 6 | 重启实例 |
| 7 | 查看日志 |
| 8 | 修改配置 |
| 9 | 健康检查 |
| 10 | 查看内核版本（Aerion 核心 + rsnode 版本） |
| 11 | 更新 rsnode |
| 12 | 卸载（保留配置，`--purge` 才全删） |
| 16 | 广告拦截开关 |
| 17 | 更新广告规则 |
| 18 | 阻断规则开关（BT/PT/SMTP 等） |
| 0 | 退出 |

多实例时先编号选择实例（0 = 全部，单实例直接回车）。也可以用子命令：`rsnode status`、`rsnode restart`、`rsnode block-rules` 等，`rsnode --help` 查看全部。

## 配置

- 主配置：`/etc/rsnode/` 下各实例目录，TOML/YAML 均可
- 状态与证书：`/var/lib/rsnode/`（权限 0700，密钥 0600）
- 独立模式（standalone）：不接面板、本地配置文件直接运行，见 `config.example.toml`
- 常用开关：`adaptive_traffic_reporting`（自适应上报，默认开）、`allow_insecure_panel`（默认关）

## 更新与卸载

```bash
rsnode          # 菜单 11 更新（签名校验，失败自动回滚）
rsnode          # 菜单 12 卸载（默认保留配置与证书）
```

## 核心版本

rsnode 固定引用 Rust-Aerion 的某个 tag 版本（见 `Cargo.toml` 的 `aerion` 依赖），每个 rsnode release 说明中注明所用核心版本。菜单 10 可查看当前核心版本。

## 常见问题

**Q：节点连不上 / 面板显示离线？**
A：先 `rsnode` 菜单 9 健康检查，再菜单 7 看日志；确认面板域名 HTTPS 可达、机器/节点 ID 与密钥无误、服务器时间准确（Reality/ML-KEM 对时间敏感）。

**Q：证书签发失败？**
A：HTTP-01 需 80 端口可达且域名解析到本机；DNS-01 检查服务商 API 凭据环境变量是否填对。

**Q：流量用完多久切断？**
A：配合 Rust-Xboard 面板主动推送 + 自适应上报，最坏约 10 秒；旧面板约 60–120 秒。

**Q：占用多少资源？**
A：单二进制 Rust 实现，空载内存约几十 MB，远低于双内核方案。

## 许可证

MIT。原项目 © MoeclubM，见 [LICENSE](LICENSE)。
