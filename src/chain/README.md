# src/chain — 链式代理通用模块

把两层代理（内层拨号 + 外层）组合成**配置型输出**（YAML / JSON），而非分享链接。`chain=off`（默认）维持原有分享链接；`chain=on` 时走本模块。

## 一、目录与职责

| 文件 | 职责 |
|---|---|
| `mod.rs` | `ChainConfig { combo, endpoint }` 结构 + 默认值、枚举 re-export |
| `combo.rs` | 6 种组合定义、`combo=` 解析、内/外层协议与账号种类推导、配对校验 |
| `pair.rs` | 账号随机抽取：每对独立随机，可跨对复用；同 kind 双层只要求本对私钥不同 |
| `endpoint.rs` | `endpoint=same/different`：同 kind 双层共用同一 ip:port 或各取不同；跨 kind 忽略 |
| `openvpn.rs` | VPN Gate 在线抓取 → 解析 → 中性 `OpenVpnNode`（复用 `utils::http`，端点去重）|
| `render.rs` | 装配 `Plan`（账号配 + 端点全局去重）并分发 mihomo(YAML) / singbox(JSON)；hiddify 不支持链式 |
| `README.md` | 本设计规范 |

## 二、链式拓扑（请求流从前到后）

```
client → 内层(WARP 拨号) → 外层        （WARP 内部四组）
client → 内层(WARP 拨号) → openvpn      （ovpn-* 两组）
```

- **内层**默认 = 拨号层，永远是 WARP（wg 或 masque）账号节点，直连 Cloudflare。
- **外层** = 承载层：WARP 内部组合时是另一个 WARP 账号节点，`detour/dialer-proxy` 指向内层 tag；ovpn-* 组合时外层是 VPN Gate openvpn，同样经由内层 WARP 拨号。

对齐参考项目 cfwarp-converter：openvpn 被阻断时靠内层 wg/masque 拨号承载，故 openvpn 固定为外层，`mode` 控制用哪一类账号可选。

## 三、六种组合（combo）

| combo | 内层 | 外层 | 同类双账号 |
|---|---|---|---|
| `wg-wg` | wg | wg | 是（不同私钥）|
| `masque-masque` | masque | masque | 是（不同私钥）|
| `wg-masque` | wg | masque | 否 |
| `masque-wg` | masque | wg | 否 |
| `ovpn-wg` | wg | openvpn | 否（openvpn 无账号）|
| `ovpn-masque` | masque | openvpn | 否 |

`combo=kinds(mode)` 返回 (内层账号种类, 外层账号种类)，按 mode 推导：consumer/team × wg/masque 四类账号池随机。

## 四、URL 参数

| 参数 | 取值 | 默认 | 说明 |
|---|---|---|---|
| `chain` | `on`/`off` | `off` | `on` 走配置型输出 |
| `combo` | 六种之一 | `wg-wg` | 组合切换 |
| `endpoint` | `same`/`different` | `same` | 仅同 kind 双层：一对内 ip:port 同/异 |
| `mode` | `consumer`/`team` | `consumer` | 用哪类账号（复用请求级 mode）|

## 四点五、多对生成规则（用户锁定）

- **对数** = `min(floor(客户端节点上限 / 2), 可用端点组数)`；开放的节点上限即当前 target 的 `limits` 值（再受 `limits.max_total_nodes` 硬上限约束）。取到的端点少于上限时按实际数量少生成，**不会为了凑数复用端点**。
- **账号可跨对复用**：每对独立从对应 kind 的 enabled 池随机抽取；同 kind 双层只要求**这一对**两个账号 `private_key` 不同，允许不同对抽到同一对账号。
- **端点全局唯一**：整份输出里（含 `detour` / `dialer-proxy` 的 JSON/YAML）除 `endpoint=same` 的本对内层/外层外，不允许出现重复 `ip:port`。同 kind `different` 每对占 2 个端点；跨 kind 内/外各占 1 个；ovpn-* 每对占 1 个内层端点。
- **ovpn-* 配对**：先抓 VPN Gate 节点，再按节点数选等量内层 WARP 端点；每对 = 本对内层 WARP + 一个 openvpn，openvpn 的 `detour` / `dialer-proxy` 指向**本对**内层。

## 五、输出格式

- mihomo → YAML（解析模板 → 填 `proxies` / 显式展开分组 → 重新序列化，避免手写缩进出错）
- singbox → JSON（模板 `endpoints`/`outbounds` + 外层 `detour`；openvpn-client 属 endpoint）
- hiddify → **不支持 `chain=on`**（400 并提示改 `target=singbox` 或 `chain=off` 用分享链接）

### 命名与分组

- 名称 `【序号】ip(port)`；只有**外层**（带 `detour` / `dialer-proxy` 的链式出口）追加 `🔗`，内层保持原格式。序号本身已保证唯一，`🔗` 只用于在客户端里一眼区分出口与拨号器。
- 模板里的 `include-all` / `include-all-proxies` 会被显式化，避免把所有节点（含内层拨号器）自动塞进分组：
  - `select` → 只追加链式出口（手动选择）；
  - `url-test` / `fallback` / `load-balance` 等自动组 → 只追加**直连内层**，绝不收链式出口，自动测速不会经链路、不会形成环路。

## 六、分层原则

1. `build_plan`：唯一与 config/账号/端点/amnezia/sni/mtu 打交道的阶段，产出已物化的中性节点（`LinkNode::Wg/Masque` + `OpenVpnNode`），不再持有账号/端点选择逻辑。
2. 各 `render_*`：只按目标格式把中性节点填进模板，不做任何业务装配。
3. openvpn 抓取走通用 `utils::http`；TLS 后端按平台：Windows 用 schannel（native-tls，vpngate.net 服务器只支持 TLS1.2 CBC 老套件，rustls 无 CBC 实现无法与之握手），其他平台用 rustls；http 仅用于公开数据/本地镜像。`build_plan` 为同步函数，routes 中放入 `web::block` 执行，避免在线抓取的阻塞/重试拖住 async worker。
4. 调试/离线验证可把 `defaults.chain.openvpn.api_url` 指向本地镜像（`http://127.0.0.1:端口/xxx.csv`，返回同样的 VPN Gate CSV 头 + base64 ovpn 列），无需真实连通 VPN Gate。

## 六点五、附加分组（仅 ovpn-* 链式组合）

链式输出（mihomo / singbox）在**含 openvpn 的组合**（ovpn-wg / ovpn-masque）注入一个附加分组（字段在 `defaults.chain.openvpn`，中性字段、用途自定）：成员 = 链式出口节点，规则集流量指向该分组。其他组合（wg-wg 等）不注入。

- `group_name`：分组名（mihomo select / sing-box selector）；留空 = 不注入分组与规则；
- `mihomo_rules_urls`：rule-provider 列表（可多条，behavior=classical，按序命名 extra-group-1/2...，RULE-SET 按同序插在 rules 首位）；
- `singbox_rules_urls`：remote rule-set 列表（source 格式，按序命名，route 规则合并为一条 rule_set 数组；**不带 download_detour**——sing-box 1.14+ 已弃用，下载走 route.default_domain_resolver / 默认路由）；
- URL 列表留空 = 只加分组、不注入规则；换规则集/改分组名只改 config.yaml，代码不感知。

## 七、后续可扩展

- `endpoint=different` 细分为「不同 IP」与「不同 IP+端口」两档。
- openvpn 独立使用（非链式 or 作内层）预留。