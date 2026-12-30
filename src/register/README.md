# register 模块

注册 Cloudflare WARP 账号并追加到 `config.yaml` 的 `accounts` 列表；每次 `register` 命令只注册四类账号中的**一类**：

- `consumer-wg`：消费者 WireGuard
- `consumer-masque`：消费者 MASQUE
- `team-wg`：Zero Trust 团队版 WireGuard
- `team-masque`：Zero Trust 团队版 MASQUE

订阅转换主线（server / core / converters）对本模块无感知。

## 命令

```bash
# 消费者版（无需 Access 凭证）
actix-warp-subconverter register --kind consumer-wg
actix-warp-subconverter register --kind consumer-masque

# 团队版（需要 Zero Trust 团队名 + Access 凭证）
actix-warp-subconverter register --kind team-wg --team <my-org>
actix-warp-subconverter register --kind team-masque --team <my-org>

# 团队版（传临时 token 值或回调地址给 --access-jwt）
actix-warp-subconverter register --kind team-wg --team <my-org> --access-jwt <浏览器获取到的token值>
actix-warp-subconverter register --kind team-masque --team <my-org> --access-jwt <浏览器获取到的token值>

# 兼容规划中的写法（不管它）
actix-warp-subconverter register --kind consumer --protocol wg
actix-warp-subconverter register --kind team --protocol masque --team <my-org>
```

传临时 token 值或回调地址示例（真实有效期几十秒至两分钟）

```cmd
方法1、直接贴回调地址（com.cloudflare.warp://<team>...）
actix-warp-subconverter register --kind team-wg --team 团队名 --access-jwt com.cloudflare.warp://<my-org>.cloudflareaccess.com/auth?token=eyJh......
actix-warp-subconverter register --kind team-masque --team 团队名 --access-jwt com.cloudflare.warp://<my-org>.cloudflareaccess.com/auth?token=eyJh......

方法2、直接贴裸 JWT（eyJ...）
actix-warp-subconverter register --kind team-wg --team 团队名 --access-jwt eyJhbGciOiJSUzI1NiIsImtp......
actix-warp-subconverter register --kind team-masque --team 团队名 --access-jwt eyJhbGciOiJSUzI1NiIsImtp......

方法3、组合命令（设环境变量CF_ACCESS_JWT，加执行注册命令）
set CF_ACCESS_JWT=eyJ...
set CF_ACCESS_JWT=com.cloudflare.warp://<team>.cloudflareaccess.com/auth?token=eyJ...
actix-warp-subconverter register --kind team-wg --team 团队名
actix-warp-subconverter register --kind team-masque --team 团队名

方法4、交互粘贴(先执行`set CF_ACCESS_JWT=` 清空设置的值，避免读取它的值，导致进不去交互逻辑)
cargo run register --kind team-wg --team 团队名
cargo run register --kind team-masque --team 团队名
请粘贴回调地址或 Access JWT：_______________________________________
```

不传类型且处于交互终端时进入菜单；`--config` 可指定其他配置文件（默认`config.yaml`）；`--show` 会在写入后打印 YAML 块（含私钥，勿分享）。团队版注册太多了，不想用了，可以在 cloudflare 官网中删除。

## 注册模式（reuse / fill / fresh）

在 `config.yaml` 的 `defaults.register_mode` 配置，**只对消费者版生效**（`consumer-wg` / `consumer-masque`）；团队版（`team-wg` / `team-masque`）不走复用逻辑，每次都全新注册。

```yaml
defaults:
  register_mode: reuse   # reuse（默认）| fill | fresh
```

| 模式 | 行为 | token 是否写入 config.yaml |
|---|---|---|
| `reuse` | 串行链式：取**配置文件里最后一个**可用账号的 token，在其名下注册新设备，新设备接在链尾 | 是 |
| `fill` | 从**第一个**可用账号开始自上而下探测，第一个注册成功就停止；返回 4xx（账号被拒绝）时在该账号 `reg_token` 行备注“不再尝试”，继续探测下一个 | 是 |
| `fresh` | 每次全新注册，生成独立的 Cloudflare 账号 | 否（注册完就丢弃） |

每次执行 `register` 只注册 **1 台设备**。fill 不是“一次填满所有账号”，而是“本次找一个还能用的账号注册一台”；第一个账号还有余量时，后续每次 fill 都会继续挂在它名下。

### 账号共用关系（重要）

- `config.yaml` 里的**一行 = 一台设备**（独立的私钥、地址、token），不是一个Cloudflare 账号。
- `reuse` / `fill` 注册出来的新设备，都挂在**被复用 token 所属的那个 Cloudflare 账号**下，与该账号原有设备共用：套餐（Warp+ / 免费）、流量 `quota`、单账号设备数上限、风控与封禁状态。
- 因此：**该 Cloudflare 账号被封禁/停用，它名下所有设备（原始 + 复用的）会一起失效**；账号流量配额用尽，设备们也会一起受限。这是共用账号的固有风险。
- 单账号能挂多少设备由 Cloudflare 服务端决定，本地不限制也不预判；只有收到 4xx 时才会备注该账号“不再尝试”。
- `reuse` 的“串行链式”不是把多个 Cloudflare 账号串起来：每次都用链尾设备的 token，新设备仍属于同一个 Cloudflare 账号。所以长期跑 reuse 实际是在**同一个账号下不断堆设备**，它挂了会一起挂。
- `fill` 只有在第一个账号返回 4xx（通常表示设备已满/被拒）后才会换到下一个账号，从而把设备分散到多个 Cloudflare 账号，降低“一起挂”的风险。
- 本地 `expire` 到期只会把**该行**改成 `enabled: false`（保留注释与缩进），不会连带停用同账号下的其他设备；但该行不再作为复用候选，后续注册会换下一个。某台设备的 token 失效/被删，也只影响它自己，其他设备照常工作。
- 想彻底避免共用账号风险，只能用 `fresh`：每台设备一个独立 Cloudflare 账号、独立配额，代价是不能共享 Warp+ 额度。

### 相关日志

- 启动时打印本次实际生效的模式，例如`[*] 注册模式：fill（逐个账号探测，填满再换）`；
- 非法 `register_mode`、配置读取失败、团队版，都会提示后按 `fresh` 执行；
- 复用失败会打印中文摘要（如“账号设备或流量配额已满（error_code=1017）”），不直接回显 Cloudflare 原始报错；429 限流不属于账号拒绝，会停止探测并回退 fresh，且不会给账号加“不再尝试”备注。

## 凭证策略

| 凭证 | 来源 | 是否写入 config.yaml |
|---|---|---|
| `CF_CLIENT_ID` / `CF_CLIENT_SECRET` | 环境变量或 `--access-client-id/--access-client-secret` | **否** |
| Access JWT（短时效） | `CF_ACCESS_JWT` 环境变量、`--access-jwt`，或交互粘贴回调地址 | **否** |
| 团队名 | `--team` | 写入账号的 `team` 字段（非密钥） |

优先级：命令行 > 环境变量 > 交互粘贴。团队版不提供任何凭证时会提示在浏览器
打开 `https://<team>.cloudflareaccess.com/warp`，登录后粘贴`com.cloudflare.warp://.../auth?token=...` 回调地址或 Access JWT。

> 建议用环境变量而不是命令行明文，避免命令历史泄露；`CF_CLIENT_ID` / `CF_CLIENT_SECRET` 是长期密钥，**不要**写进 config.yaml（该文件通常会纳入版本管理，且 Web 服务会热加载它）。

```powershell
$env:CF_CLIENT_ID = "..."
$env:CF_CLIENT_SECRET = "..."
# 或者短时效 JWT，速度一定要快，用记事本准备好要执行的命令行
$env:CF_ACCESS_JWT = "com.cloudflare.warp://<team>.cloudflareaccess.com/auth?token=..."
```

## 写入约定

- 只向 `accounts` **插入**新条目，不改写/删除任何已有账号、注释、空行；
- 按 kind 追加：同类型账号追加在该类型最后一个账号之后；
- 该类型还没有账号时，按 `consumer-wg → consumer-masque → team-wg → team-masque` 的顺序插入；
- `accounts:` 为空或写成 `accounts: []` 时也能直接写入；
- 写入前用 `serde_norway` 做 YAML 语法校验，失败则不落盘；
- 写入后 Web 服务通过 mtime 热更新自动生效，无需重启；
- 网络把响应拦腰截断时会自动重试；`POST /reg` 重试会**重新生成密钥**，避免 Cloudflare 把同一公钥的重复注册判为 `Invalid public key`（上一次可能已建成孤儿设备）。

字段顺序与现有配置一致：

```yaml
- id: cwg-<自动生成>
  kind: consumer-wg
  label: 消费者 WG-<序号>
  enabled: true
  expire: "2026-12-31 23:59:59"   # 本机时区；消费者版 = API ttl 换算
  private_key: "..."
  public_key: "..."
  reserved: [121, 102, 72]
  addresses: [172.16.0.2/32, 2606:4700:110:.../128]
```

- 消费者版 `expire` 取注册 API 的 `account.ttl` 并换算成本机时区（`YYYY-MM-DD HH:MM:SS`）；
- 团队版额外写 `team: <团队名>`；`expire` **优先取响应中的 `account.ttl`**，没有 ttl 时，按本机当前时间 + 100 年估算（Zero Trust 后台通常不会删除设备，避免写成“+1 年”误判过期）；
- `expire` 由主服务校验：启动/热加载时把已过期的启用账号就地改成 `enabled: false`（`writer::disable_accounts`，保留注释与缩进），并在输出首行/日志提示；已 `enabled: false` 的过期账号不再重复提示；选取账号时也会跳过过期账号。留空或无法解析 = 不判过期，不做自动删除。

## 实现文件

- `mod.rs`：CLI 解析、交互菜单、凭证优先级、注册模式（reuse/fill/fresh）、注册结果落盘；
- `cf_api.rs`：Cloudflare 消费者/Zero Trust 注册流程、Access JWT 解析与过期检查、错误响应中文摘要；
- `keys.rs`：X25519（WireGuard）与 P-256（MASQUE）密钥生成；
- HTTPS 请求由 `src/utils/http.rs` 提供（原 `register/http.rs` 已下沉复用）；
- `timeutil.rs`：UTC/本机时区换算、团队版 expire 兜底时间（+100 年）；
- `writer.rs`：config.yaml `accounts` 的按类型插入与 YAML 校验。
