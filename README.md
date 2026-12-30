# actix-warp-subconverter

基于 actix-web 的本地订阅转换服务：把 Cloudflare WARP 的 WireGuard / MASQUE 转换为第三方客户端的完整配置或分享链接，支持消费者版 / 团队版（Zero Trust）多账号池、AmneziaWG、优选 IP 与配置热更新。

## 支持目标

| target | wg | masque | AmneziaWG(AWG) | 链式代理[与wg/masque/OpenVPN] |
|---|:-:|:-:|:-:|:-:|
| `mihomo` | ✅ | ✅ | ✅ | ✅ |
| `singbox` | ✅ | ✅ | ✅ | ✅ |
| `hiddify` | ✅ | ✅ | ✅ | ❌ |
| `throne` | ✅ | ✅ | ✅ | ❌ |
| `v2rayn` / `v2rayng` | ✅ | ✅ | ❌ | ❌ |
| `shadowrocket`（iOS） | ✅ | ✅ | ✅ | ❌ |
| `shadowrocket_apk` / `shadowrocket_pc` | ✅ | ❌ | ❌ | ❌ |
| `nextbox` | ✅ | ✅ | ❌ | ❌ |
| `rover` | ✅ | ❌ | ❌ | ❌ |
| `veloce` | ✅ | ❌ | ✅ | ❌ |
| `meowrs` | ✅ | ✅ | ❌ | ❌ |
| `sn` | ✅ | ✅ | ❌ | ❌ |
| `nyamebox` | ✅ | ❌ | ✅ | ❌ |
| `clashrs` | ✅ | ❌ | ❌ | ❌ |
| `nekoray` | ✅ | ❌ | ❌ | ❌ |

- 别名：`mihomo` = `clash`；`singbox` = `sing-box`；`clashrs` = `clash-rs`；`meowrs` = `meow-rs`；`v2rayn` = `v2ray` / `wireguard`；`shadowrocket` = `shadowrocket_ipa`；`shadowrocket` 转换器另有别名 `shadowrocket_apk`（Pawdroid 安卓，仅 wg）与 `shadowrocket_pc`（Pawdroid 桌面，仅 wg）；`nekoray` = `nekobox`（旧版/历史版本）；`rover` = `rover-desktop`；`veloce` = `veloce-desktop`。
- 小火箭三端区分：`shadowrocket`（= `shadowrocket_ipa`）为 iOS 小火箭，输出 `wg://` 与 `masque://`（H3 默认），整份订阅正文为标准 Base64；wg 默认是普通 WireGuard，加 `&amnezia=random`（或固定参数串）才启用 AmneziaWG 混淆，与其它转换器一致；`shadowrocket_apk` / `shadowrocket_pc` 复用 v2rayNG 的 `wireguard://`，目前仅 wg（masque 预留空位）。三个目标的提示都只写服务端日志，不注入 `#` 注释。
- 输出形式：`mihomo` / `clashrs` / `meowrs` 为 YAML，`singbox` / `nextbox` / `rover` / `veloce` 为 JSON，其余为逐行分享链接。
- `protocol=wg|masque` 相互独立；`mix` 表示两者都可用，不单独列出。
- wg-only 目标（clashrs / nekoray / nyamebox / rover / veloce）：protocol 未显式指定时自动回退 wg 并提示（`sn` 已支持 wg/masque/mix，不再回退）；显式指定不支持的协议返回 400。
- AmneziaWG 只作用于 wg 节点（`amnezia=off|random|固定参数串`）；`nyamebox` 开启后改为 `wg://` 长键名格式，`singbox` 需 sing-box-lx 构建。
- `nextbox` 的 masque 走 NextBox-core 专有的 `masque-client`（`cloudflare` 设备密钥，默认 H3），与 `singbox`（sing-box-lx 的 `type=masque`）不是同一格式；不支持 AmneziaWG。
- `rover` 只读取 `outbounds`，输出 legacy `wireguard` outbound（`local_address`、`peers[].server/server_port`），需 Rover 内置 sing-box ≤1.12.16，且 1.12.x 启动内核时必须带 `ENABLE_DEPRECATED_WIREGUARD_OUTBOUND=true`（否则报 `to continuing using this feature, set environment variable ENABLE_DEPRECATED_WIREGUARD_OUTBOUND=true`）；**无需修改 Rover 源码**，在启动 Rover 的环境里设置该变量即可（TUN/RoverService 模式需系统环境变量并重启服务）。Rover 1.13+ 已移除 wireguard outbound 且不支持 `endpoints`/MASQUE，因此本目标仅 wg、不支持 AmneziaWG。
- `veloce` 输出 `{"endpoints":[wireguard/awg]}`（Veloce 的 `nativeWireGuard`/`unpack` 与 Hiddify Core 均按 endpoint 识别）；仅 wg/AmneziaWG，不支持 MASQUE。Veloce 客户端里的 MASQUE 是通用 `masque-client`（CONNECT-IP，username/password），不是 Cloudflare WARP 设备格式；Veloce 的 WARP 走内置 Aether 核心（自己注册身份），不是订阅导入的 WARP 账号节点。
- 仅 `v2rayn` / `v2rayng` 的 masque 分享链接需要证书指纹（`CertSha` / `pcs`），默认自动抓取并缓存，可用 `cert_sha=` 覆盖；其余目标交给内核校验。`v2rayn` 的 masque 需 v8.0.0+，`v2rayng` 的 masque 需 v2.4.0+，旧版请加 `protocol=wg`。
- `target=sn` 正文不写 `#` 注释，防止导入失败，数据源回退/账号过期等提示只写服务端日志。
- 账号池：有四种类型 `consumer-wg` / `team-wg` / `consumer-masque` / `team-masque`，也就是消费者账号（`consumer-*`）和团队账号(`team-*`)两大类，不能跨账户类型使用，但是可以跨协议 wg/masque使用。
- 链式代理仅 `mihomo` / `singbox` 支持 `chain=on`，其余目标带该参数会返回 400；组合方式与参数见 `src/chain/README.md`。
- 转化目标为 mihomo，有的客户端，适配不完美，尤其 gitHub.com/junliangdg/quick-clash 这个客户端，要换成无 rule-providers (远程规则集 URL 的)，也不能远程更新 OpenVPN 那个订阅的(需要时间长，超时报错了，手动改配置内容可以)

## 架构

![Cloudflare WARP 订阅转换示意图](images/转换示意图.png)

分层、请求主流程、数据源决策与链式代理分支见 [架构.md](架构.md)。

## 使用

1. 无参数运行即启动 Web 服务（默认 `0.0.0.0:18081`，见 `config.yaml` 的 `server` 段）。
2. 账号、默认值、数据源、客户端上限都在 `config.yaml`，保存即热更新。
3. 订阅：`http://127.0.0.1:18081/sub?target=mihomo`；运行期帮助见 `http://127.0.0.1:18081/`。
4. 本地 HTTPS：`server.tls: true` 后同时监听 `server.tls_port`（默认 18443），
   `https://127.0.0.1:18443/sub?target=mihomo` 可用。首次启动自动生成本地 CA（`data/tls/ca.cer`），各设备可访问 `http://<本机IP>:18081/ca.cer` 下载并导入“受信任的根证书颁发机构”，之后即可消除证书告警；用其他域名/IP 访问时把它们加到`server.tls_sans`。

常用参数：`protocol`、`mode`、`ipver`、`no_ipv6`、`filedata`、`amnezia`、`chain`、`cert_sha`、`with_wg`、`nodecount`，完整说明见服务首页帮助。

## 文档

- `架构.md` —— 分层流程图、`/sub` 主流程、账号与数据源决策、转换器注册表。
- `src/register/README.md` —— 账号注册、reuse/fill/fresh 模式与凭证策略。
- `src/chain/README.md` —— 链式代理的组合、参数与生成规则。
- `支持的客户端与内核.md` —— 各客户端或内核的下载链接。
- 《使用说明.txt》—— `/` 路由返回的运行期帮助文本。

## 构建

```
cargo build --release   # target/release/actix-warp-subconverter.exe
```
