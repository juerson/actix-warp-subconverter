# VPN Gate SSTP → sing-box

使用不稳定，有时几乎没有一个可用的，原因未知。

## 原理

VPN Gate 的公开服务器支持 SSTP（443 端口，用户名/密码都是 `vpn`）。脚本从 VPN Gate API 或域名枚举拿到服务器 IP，生成 sing-box 的 `sstp-client` 节点，注入 `../templates/sing-box.json` 模板，输出一份可直接运行的 sing-box 配置。

```
VPN Gate API / DoH 枚举 / 网段扫描
        ↓
  候选 IP 列表
        ↓  --probe 可选过滤
sstp-client endpoints
        ↓  注入模板，替换 {all}
vpngate_sstp.json
        ↓  sing-box.exe run
本地代理 127.0.0.1:2080
```

## 环境要求

- Python 3 + `requests`
- sing-box **1.15.0-beta.2 或更高**，且编译带 `with_sstp`（当前目录的 `sing-box.exe` 是 1.15.0-beta.5，已确认支持）
- 模板 `../templates/sing-box.json`（相对 `vpngate/` 目录）必须包含 `endpoints` 字段和 `{all}` 占位符

## 四种模式

### 模式一：API 模式（默认）

老老实实抓 VPN Gate API 当前展示的约 100 个节点（包含 `public-vpn-N.opengw.net` 和 `vpn<9位数字>.opengw.net` 两类），自动解析每个节点的 SSTP 端口（来自 API 的 OpenVPN TCP 端口），跳过不支持 SSTP 的纯 UDP 节点，`--probe` 过滤不可达节点并按延迟排序。

```bash
python main.py --probe -n 50 -o vpngate_sstp.json
```

### 模式二：纯枚举模式（不抓 API）

不请求 API，只通过 `dns.google` DoH 枚举 `public-vpn-1..N.opengw.net`，解析出 IP 后再用 `--probe` 过滤。

```bash
python main.py --no-api --enumerate 300 --probe -n 50 -o vpngate_sstp.json
```

- 只能枚举 `public-vpn-N`，N 是连续数字。
- `vpn<随机数字>` 的数字是 9 位随机数（约 9 亿空间），随机猜中可用节点的概率基本为 0，不推荐尝试。
- `--no-api` 必须配合 `--enumerate N` 或 `--scan CIDR`，否则报错退出。

### 模式三：合并模式

不加 `--no-api` 时，API 节点和枚举出的新 IP 会合并去重，再一起探测。

```bash
python main.py --enumerate 300 --probe -n 50 -o vpngate_sstp.json
```

### 模式四：网段扫描模式（--scan）

直接扫描指定 IPv4 网段，自动探测 443/TLS 并过滤不可达节点，不依赖 DNS。VPN Gate 的日本 public-vpn 集群集中在 `219.100.37.0/24`，实测扫这个网段能找出 20-30 个可用节点，其中很多不在 API 列表里。

```bash
# 纯扫描（不抓 API、不枚举）
python main.py --no-api --scan 219.100.37.0/24 -n 50 -o vpngate_sstp.json

# API + 扫描合并
python main.py --scan 219.100.37.0/24 -n 50 -o vpngate_sstp.json
```

- `--scan` 会自动执行 `--probe`，不需要再手动加。
- 可以重复指定多个网段：`--scan 219.100.37.0/24 --scan 1.2.3.0/24`。
- 扫描节点国家标记为 `SCAN`，用 `-c` 过滤时记得带上，例如 `-c JP,SCAN`。
- 扫描 `/24` 约需 30-60 秒（大量 IP 会超时）。

## 参数速查

| 参数 | 说明 | 默认值 |
| --- | --- | --- |
| `-p, --proxy` | HTTP 代理，API 和 DoH 请求都走它，例如 `http://127.0.0.1:7890` | 无 |
| `-t, --template` | sing-box 配置模板 | `../templates/sing-box.json` |
| `-o, --output` | 输出配置文件 | `vpngate_sstp.json` |
| `-c, --country` | 国家代码过滤，如 `JP`、`JP,KR`；枚举节点标记为 `EXT`，扫描节点标记为 `SCAN`，需要时写 `-c JP,EXT,SCAN` | 不过滤 |
| `-n, --limit` | 最多生成多少个节点；配合 `--probe` 时作用于可用节点 | 50 |
| `--username` | SSTP 用户名 | `vpn` |
| `--password` | SSTP 密码 | `vpn` |
| `--port` | 枚举/扫描节点的默认 SSTP 端口（API 节点自动使用 API 中的端口） | 443 |
| `--mtu` | 隧道 MTU | 1400 |
| `--probe` | 并发探测 443/TCP+TLS（校验 `opengw.net` 证书），只验证到 TLS 层，不验证 SSTP/PPP 登录；过滤不可达并按延迟排序 | 关闭 |
| `--detour TAG` | 让 SSTP 拨号走指定出站/端点（如 `warp-wg`），用于 WARP/WireGuard 链式拨号（需要补齐warp-wg节点，它已经删除了，单靠加cli参数没有用） | 无 |
| `--enumerate N` | 通过 `dns.google` DoH 枚举 `public-vpn-1..N.opengw.net` | 关闭 |
| `--scan CIDR` | 扫描 IPv4 网段并自动探测 443/TLS，可重复指定 | 关闭 |
| `--no-api` | 跳过 VPN Gate API，只用枚举或扫描节点 | 关闭 |
| `--serve [PORT]` | 启动本地 HTTP 服务，在浏览器以纯文本显示配置；不写文件 | 关闭（默认端口 8080） |

## 运行与验证

```bash
cd vpngate

# 1. 生成配置
python main.py --probe -n 50 -o vpngate_sstp.json

# 2. 校验配置
.\sing-box.exe check -c vpngate_sstp.json

# 3. 启动
.\sing-box.exe run -c vpngate_sstp.json

# 4. 另开终端测试代理
curl -x http://127.0.0.1:2080 https://api.ipify.org
```

- mixed 入站：`127.0.0.1:2080`（模板里监听 `0.0.0.0:2080`）
- Clash API：`127.0.0.1:9090`
- services API：`127.0.0.1:9091`
- 返回 VPN Gate 的出口 IP 即说明代理生效。
- 首次运行会下载远程规则集、dashboard，并生成 `cache.db`，需要网络。

## 浏览器查看配置（--serve）

不想写文件时，加 `--serve` 启动本地 HTTP 服务，浏览器打开后直接显示纯文本 JSON（`Content-Type: text/plain; charset=utf-8`，没有任何 HTML 标签），复制即可使用。

```bash
cd vpngate
python main.py --probe -n 50 --serve
```

- 默认监听 `127.0.0.1:8080`，可指定端口：`--serve 9000`。
- 浏览器打开 `http://127.0.0.1:8080/`（`/config.json`、`/vpngate_sstp.json` 也可以）。
- 使用 `--serve` 时默认不写文件；如果同时传了 `-o`，会额外写一份文件。
- 配置在启动时生成一次，节点失效时按 `Ctrl+C` 停止后重新运行即可。
- 服务只监听本机 `127.0.0.1`，不会暴露到局域网。

## 关键原理与注意点

- **为什么 `server` 填 IP 而不是域名**：`<HostName>.opengw.net` 确实能解析到同一 IP（DoH 验证 API 里 99 个节点全部一致），但国内 DNS 对 `*.opengw.net` 被污染，223.5.5.5、119.29.29.29、8.8.8.8 UDP 都会返回随机 IP。模板里默认 DNS 是 `dns_cn`（AliDNS DoH，223.5.5.5 / `dns.alidns.com`），填域名仍可能被污染或解析到错误 IP。用 IP 最稳。
- **SSTP 端口不是统一 443**：VPN Gate 网页上每个节点会显示 `SSTP Hostname: host:port`，很多 `vpn<digits>` 节点的端口是 995、1236、1834、1971 等非 443。API 没有单独的 SSTP 端口字段，但 API 返回的 OpenVPN 配置（`OpenVPN_ConfigData_Base64`）里的 TCP `remote <IP> <PORT>` 端口与 SSTP 端口完全一致（实测 82/82 对应）。脚本现在会自动解析这个端口；只有 UDP 配置、不支持 TCP 的节点会被跳过，因为它们不支持 SSTP。
- **`--scan` 不需要 sing-box 核心**：扫描和探测用的是 Python 自带的 `socket` + `ssl` 做 TLS 握手，sing-box 只在最后运行生成的配置时才需要。
- **`vpn<digits>` 不能枚举**：数字是 9 位随机 ID，PTR 是各家运营商分配的（GMO、bbexcite、Vodafone、so-net、OCN 等），IP 分散在全球住宅宽带里，没有统一网段，只能靠 API 或 VPN Gate 网页获取。`--scan` 只适合扫 `public-vpn` 集群的 `219.100.37.0/24`，不要拿它去扫整个公网。
- **为什么 `tls.server_name` 填 `opengw.net`**：VPN Gate 的 SSTP 证书是 Let's Encrypt 签发的 `CN=opengw.net`，SAN 为 `*.opengw.net, opengw.net`。用 `opengw.net` 或 `public-vpn-255.opengw.net` 都能通过校验，用 IP 会报证书不匹配。
- **模板里的 `{all}`**：会被替换成所有节点 tag，`🚀代理` selector 和 `⚡自动` urltest 都会自动挂上节点；模板缺少 `{all}` 会直接报错。
- **MTU**：1400 是保守默认值，sing-box 默认是 1500。SSTP 是 PPP over TCP/TLS，需要给各层头部留余量；实测 1400 和 1500 都能正常使用，可用 `--mtu` 调整。
- **公共节点不稳定**：很多节点 443 端口超时，`--probe` 可以过滤，但节点随时可能掉线，掉线后重新生成即可。
- **枚举节点国家标记为 `EXT`**：因为无法确定国家，用 `-c` 过滤时记得带上 `EXT`。
- **`public-nat-N` 和 `public-vpn-A-B` 是什么**：
  - `public-nat-11.vpngate.v4.open.ad.jp` 是 NAT 出口 IP（如 `219.100.37.243`），只负责出站流量，443 端口拒绝连接，不能作为 SSTP 节点，枚举它没有用。
  - 服务器 IP 的反向解析是 `public-vpn-A-B.vpngate.v4.open.ad.jp`，和 IP 有固定对应关系：`219.100.37.((A-1)*16+B)`，例如 `public-vpn-14-16` 就是 `219.100.37.224`。
  - `public-vpn-N.opengw.net` 里的 N 只是别名序号，和 `public-nat-11` 的 11 没有对应关系。
  - 因为映射固定，直接 `--scan 219.100.37.0/24` 比枚举域名更快，覆盖的也是同一批节点。
- **耗时**：`--enumerate`、`--scan` 和 `--probe` 节点多时会比较慢（约 1-2 分钟），因为大量节点超时。

## 通过 WARP/WireGuard 链式拨号 SSTP

- `sstp-client` 支持 `detour`，可以让 SSTP 的 TCP/TLS 连接先走 WARP WireGuard 端点，再连 VPN Gate 节点。
- **首先在模板里加入可用**的 `warp-wg` 端点，默认不放进代理分组，只作为拨号 detour。
- 用法：

  ```bash
  python main.py --detour warp-wg --probe -n 20 -o vpngate_sstp.json
  ```

- 实测：4 个直连超时的 SSTP 节点，通过 `warp-wg` 拨号后全部在 2 秒内 `connected via SSTP`。
- 注意：`--probe` 目前是直连 TCP/TLS 探测，不会走 `--detour`；如果节点直连被墙但 WARP 能通，直连探测会把它过滤掉。可以先用 `--probe` 选节点再 `--detour warp-wg` 生成，或者后续把 probe 改成走 WARP。
- `wg-masque.json` 里的 `type: "masque"` outbound 在 sing-box 1.15 已改为 `masque-client` endpoint，不能直接使用；本机网络下 MASQUE 端点 TLS 被重置/超时，WireGuard 端点可用。

## 规则集缓存与 sing-box-lx 兼容

- 远程规则集不会写成当前目录的 `.srs` 文件，而是缓存在 `experimental.cache_file.path` 指定的 `cache.db`（bbolt）里。模板里是相对路径 `cache.db`，相对于**启动 sing-box 时的工作目录**，不是配置文件所在目录。建议始终 `cd vpngate` 后再运行；否则会在别的目录新建 `cache.db` 并重新下载规则集。

- `sing-box check` 只校验配置，不会下载规则集；`sing-box run` 首次启动（或 `cache.db` 不存在/过期）时才会下载。想强制重新下载，删除 `cache.db` 或缩短 `update_interval`。

- 模板已为每个远程规则集显式设置 `http_client: "download"` 和 `format: "binary"`，并在 `route.default_http_client` 指定默认客户端，避免 1.15 的隐式默认客户端弃用告警。

- 面板下载地址已从失效的 `ghfast.top` 换成 `gh-proxy.com`；本地已有 `dashboard` / `dashboard-metacubexd` 目录时会直接使用本地文件，不会触发下载。

- `sing-box-lx` 的默认 `LX_TAGS`（`Makefile.lx`）不包含 `with_sstp`，默认构建会报 `SSTP is not included in this build, rebuild with -tags with_sstp`。要用 VPN Gate 的 SSTP 节点，需要把 `with_sstp` 加进 `LX_TAGS` 重新构建，例如：

  ```bash
  make -f Makefile.lx lx-build LX_TAGS="$(make -f Makefile.lx lx-print-tags),with_sstp"
  ```

## 常见问题

| 现象 | 原因 / 处理 |
| --- | --- |
| `sing-box check` 报未知 endpoint 类型 `sstp-client` | 核心版本太低，需要 1.15.0-beta.2+ 且带 `with_sstp` |
| `--no-api` 报错 | 需要同时加 `--enumerate N` 或 `--scan CIDR` |
| 代理不通 | 先加 `--probe` 重新生成；或换 `-c` 国家；或检查 2080 端口是否被占用 |
| DoH 枚举失败 | `dns.google` 可能无法直连，加 `-p http://127.0.0.1:7890` 走代理 |
| 生成的配置里没有节点 | 过滤后没有可用服务器，放宽 `-c` 或去掉 `--probe` 重试 |
| `--serve` 端口被占用 | 换端口，例如 `--serve 9000` |

## 目录结构

```
actix-warp-subconverter/
├── templates/
│   └── sing-box.json        # sing-box 配置模板（含 {all} 占位符）
└── vpngate/
    ├── main.py              # 主脚本
    ├── sing-box.exe         # sing-box 1.15.0-beta.5（带 with_sstp）
    ├── libcronet.dll        # sing-box 运行依赖
    ├── LICENSE
    ├── README.md            # 本文档
    └── vpngate_sstp.json    # 生成的配置（运行后产生，另有 cache.db/dashboard 等运行时产物）
```
## 截图

<img src="images\1.png" title="sing-box SFW" />

<img src="images\2.png" title="sing-box-lx SFW" />
