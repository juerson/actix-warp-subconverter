#!/usr/bin/env python3

import argparse
import base64
import csv
import io
import ipaddress
import json
import re
import socket
import ssl
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import requests

API_URL = "https://www.vpngate.net/api/iphone/"
DOH_URL = "https://dns.google/resolve"
TLS_SERVER_NAME = "opengw.net"
DEFAULT_MTU = 1400
DEFAULT_TEMPLATE = (
    Path(__file__).resolve().parent.parent / "templates" / "sing-box.json"
)


def fetch_vpngate(proxy=None, timeout=30):
    proxies = None

    if proxy:
        proxies = {"http": proxy, "https": proxy}

    headers = {"User-Agent": "Mozilla/5.0", "Accept": "*/*"}

    response = requests.get(API_URL, headers=headers, proxies=proxies, timeout=timeout)
    response.raise_for_status()
    response.encoding = "utf-8"

    return response.text


def parse_openvpn_config(config_b64):
    try:
        text = base64.b64decode(config_b64).decode("utf-8", "replace")
    except (ValueError, TypeError):
        return None, None

    proto = None
    port = None

    for line in text.splitlines():
        parts = line.split()

        if not parts:
            continue

        if parts[0] == "proto" and len(parts) > 1:
            proto = parts[1].lower()
        elif parts[0] == "remote" and len(parts) > 2:
            if parts[2].isdigit():
                port = int(parts[2])
            if len(parts) > 3:
                proto = parts[3].lower()

    return proto, port


def parse_servers(content):
    lines = content.splitlines()

    header_index = None
    headers = None

    # 自动寻找 CSV 表头
    for i, line in enumerate(lines):
        if "HostName" in line and ",IP," in line:
            header_index = i
            headers = next(csv.reader([line]))
            break

    if header_index is None:
        raise ValueError("无法识别 VPN Gate API CSV 格式")

    headers = [h.strip().lstrip("#") for h in headers]

    servers = []

    reader = csv.DictReader(
        io.StringIO("\n".join(lines[header_index + 1 :])), fieldnames=headers
    )

    for row in reader:
        host = (row.get("HostName") or "").strip()
        ip = (row.get("IP") or "").strip()
        country = (row.get("CountryShort") or "").strip()
        country_name = (row.get("CountryLong") or "").strip()

        # HostName 拼上 .opengw.net 虽然能解析到同一 IP，但本地 DNS 容易被污染，
        # 直接用 IP 列作为连接地址最稳妥。
        address = ip or host

        if not address:
            continue

        if not re.match(r"^[a-zA-Z0-9.-]+$", address):
            continue

        # SSTP 端口与 OpenVPN 配置里的 TCP 端口一致；只有 UDP 的节点不支持 SSTP。
        proto, port = parse_openvpn_config(
            (row.get("OpenVPN_ConfigData_Base64") or "").strip()
        )

        if proto != "tcp" or not port:
            continue

        servers.append(
            {
                "host": host,
                "ip": ip,
                "address": address,
                "port": port,
                "country": country,
                "country_name": country_name,
            }
        )

    return servers


def build_endpoints(
    servers, username, password, port=443, mtu=DEFAULT_MTU, detour=None
):
    endpoints = []

    for index, server in enumerate(servers, 1):
        address = server["address"]
        server_port = server.get("port") or port

        endpoint = {
            "type": "sstp-client",
            "tag": f"vpngate-{index}-{server['country'].lower()}",
            "server": address,
            "server_port": server_port,
            "tls": {"enabled": True, "server_name": TLS_SERVER_NAME},
            "username": username,
            "password": password,
            "auth_methods": ["mschapv2"],
            "mppe": True,
            "mtu": mtu,
        }

        if detour:
            endpoint["detour"] = detour

        endpoints.append(endpoint)

    return endpoints


def probe_server(address, port=443, timeout=6):
    context = ssl.create_default_context()
    start = time.monotonic()

    try:
        with socket.create_connection((address, port), timeout=timeout) as sock:  # noqa: SIM117
            with context.wrap_socket(sock, server_hostname=TLS_SERVER_NAME):
                pass
    except OSError:
        return None

    return int((time.monotonic() - start) * 1000)


def probe_servers(servers, port=443, timeout=6, workers=20):
    def check(server):
        return server, probe_server(
            server["address"], server.get("port") or port, timeout
        )

    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(check, servers))

    alive = [(server, latency) for server, latency in results if latency is not None]
    alive.sort(key=lambda item: item[1])

    for server, latency in alive:
        server["latency"] = latency

    return [server for server, _ in alive]


def enumerate_public_vpn(count, proxy=None, timeout=10):
    proxies = None

    if proxy:
        proxies = {"http": proxy, "https": proxy}

    def resolve(index):
        name = f"public-vpn-{index}.opengw.net"

        try:
            response = requests.get(
                DOH_URL,
                params={"name": name, "type": "A"},
                headers={"accept": "application/dns-json"},
                proxies=proxies,
                timeout=timeout,
            )
            data = response.json()
        except (requests.RequestException, ValueError):
            return []

        return [
            answer["data"]
            for answer in data.get("Answer", [])
            if answer.get("type") == 1
        ]

    with ThreadPoolExecutor(max_workers=10) as pool:
        answers = list(pool.map(resolve, range(1, count + 1)))

    addresses = []
    seen = set()

    for ips in answers:
        for ip in ips:
            if ip not in seen:
                seen.add(ip)
                addresses.append(ip)

    return addresses


def strip_urltest_outbounds(config):
    outbounds = config.get("outbounds") or []
    urltest_tags = {
        outbound.get("tag")
        for outbound in outbounds
        if outbound.get("type") == "urltest" and outbound.get("tag")
    }
    if not urltest_tags:
        return config

    kept = []
    for outbound in outbounds:
        if outbound.get("type") == "urltest":
            continue
        if isinstance(outbound.get("outbounds"), list):
            outbound["outbounds"] = [
                tag for tag in outbound["outbounds"] if tag not in urltest_tags
            ]
        if outbound.get("default") in urltest_tags:
            outbound.pop("default", None)
        kept.append(outbound)

    config["outbounds"] = kept
    fallback = next(
        (
            outbound.get("tag")
            for outbound in kept
            if outbound.get("type") == "selector" and outbound.get("tag")
        ),
        "DIRECT",
    )

    route = config.get("route")
    if isinstance(route, dict):
        if route.get("final") in urltest_tags:
            route["final"] = fallback
        for rule in route.get("rules") or []:
            if isinstance(rule, dict) and rule.get("outbound") in urltest_tags:
                rule["outbound"] = fallback

    dns = config.get("dns")
    if isinstance(dns, dict):
        for server in dns.get("servers") or []:
            if isinstance(server, dict) and server.get("detour") in urltest_tags:
                server["detour"] = fallback

    return config


def build_config(template, endpoints):
    tags = [endpoint["tag"] for endpoint in endpoints]
    replaced = False

    def expand(node):
        nonlocal replaced

        if isinstance(node, list):
            result = []
            for item in node:
                if item == "{all}":
                    replaced = True
                    result.extend(tags)
                else:
                    result.append(expand(item))
            return result

        if isinstance(node, dict):
            return {key: expand(value) for key, value in node.items()}

        return node

    config = expand(template)

    if not replaced:
        raise ValueError("模板中缺少 {all} 占位符，无法挂载节点")

    config["endpoints"] = list(config.get("endpoints") or []) + endpoints
    config = strip_urltest_outbounds(config)

    return config


def load_template(path):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def make_handler(body):
    data = body.encode("utf-8")

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            path = self.path.split("?", 1)[0]

            if path in ("/", "/config.json", "/vpngate_sstp.json"):
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(data)
                return

            message = b"Not Found\n"
            self.send_response(404)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(message)))
            self.end_headers()
            self.wfile.write(message)

        def log_message(self, format, *args):
            pass

    return Handler


def main():
    parser = argparse.ArgumentParser(description="VPN Gate SSTP to sing-box JSON")

    parser.add_argument("-p", "--proxy", help="HTTP代理，例如 http://127.0.0.1:7890")

    parser.add_argument(
        "-t",
        "--template",
        default=str(DEFAULT_TEMPLATE),
        help="sing-box 配置模板，默认 ../templates/sing-box.json",
    )

    parser.add_argument(
        "-o",
        "--output",
        default=None,
        help="输出JSON文件，默认 vpngate_sstp.json（仅 --serve 时不写文件）",
    )

    parser.add_argument("-c", "--country", help="国家代码过滤，例如 JP、US、KR")

    parser.add_argument(
        "-n", "--limit", type=int, default=50, help="最多生成多少个节点，默认50"
    )

    parser.add_argument("--username", default="vpn")

    parser.add_argument("--password", default="vpn")

    parser.add_argument(
        "--port",
        type=int,
        default=443,
        help="枚举/扫描节点的默认 SSTP 端口；API 节点使用 API 中的端口",
    )

    parser.add_argument(
        "--mtu", type=int, default=DEFAULT_MTU, help=f"隧道 MTU，默认 {DEFAULT_MTU}"
    )

    parser.add_argument(
        "--probe",
        action="store_true",
        help="探测 443/TLS 可用性，过滤不可达节点并按延迟排序",
    )

    parser.add_argument(
        "--detour",
        default=None,
        metavar="TAG",
        help="让 SSTP 拨号走指定出站/端点，例如 warp-wg（需模板里存在该 tag）",
    )

    parser.add_argument(
        "--enumerate",
        type=int,
        default=0,
        metavar="N",
        help="枚举 public-vpn-1..N.opengw.net 补充节点（通过 dns.google DoH）",
    )

    parser.add_argument(
        "--scan",
        action="append",
        metavar="CIDR",
        help="扫描指定 IPv4 网段（如 219.100.37.0/24），自动探测 443/TLS，可重复指定",
    )

    parser.add_argument(
        "--no-api",
        action="store_true",
        help="不抓取 VPN Gate API，仅使用 --enumerate 或 --scan 得到的节点",
    )

    parser.add_argument(
        "--serve",
        nargs="?",
        const=8080,
        type=int,
        default=None,
        metavar="PORT",
        help="启动本地 HTTP 服务，在浏览器以纯文本显示配置，默认端口 8080",
    )

    args = parser.parse_args()

    try:
        servers = []

        if args.no_api:
            if args.enumerate <= 0 and not args.scan:
                raise ValueError("--no-api 需要配合 --enumerate N 或 --scan CIDR 使用")

            print("[*] 已跳过 VPN Gate API")
        else:
            print("[*] 正在获取 VPN Gate API...")

            content = fetch_vpngate(args.proxy)

            print("[*] 正在解析服务器列表...")

            servers = parse_servers(content)

            print(f"[*] 获取服务器数量: {len(servers)}")

        if args.enumerate > 0:
            print(f"[*] 正在枚举 public-vpn-1..{args.enumerate}.opengw.net...")

            known = {s["address"] for s in servers}
            extra = [
                ip
                for ip in enumerate_public_vpn(args.enumerate, args.proxy)
                if ip not in known and re.match(r"^[0-9.]+$", ip)
            ]

            for ip in extra:
                servers.append(
                    {
                        "host": "",
                        "ip": ip,
                        "address": ip,
                        "country": "EXT",
                        "country_name": "Enumerated",
                    }
                )

            print(f"[*] 枚举新增候选: {len(extra)}")

        if args.scan:
            print("[*] 正在展开扫描网段...")

            known = {s["address"] for s in servers}
            scanned = []

            for cidr in args.scan:
                network = ipaddress.ip_network(cidr, strict=False)

                if network.version != 4:
                    raise ValueError(f"仅支持 IPv4 网段: {cidr}")

                for ip in network.hosts():
                    address = str(ip)

                    if address not in known:
                        known.add(address)
                        scanned.append(address)

            for ip in scanned:
                servers.append(
                    {
                        "host": "",
                        "ip": ip,
                        "address": ip,
                        "country": "SCAN",
                        "country_name": "Scanned",
                    }
                )

            print(f"[*] 扫描新增候选: {len(scanned)}")

        if args.country:
            countries = {x.strip().upper() for x in args.country.split(",")}

            servers = [s for s in servers if s["country"].upper() in countries]

        if args.probe or args.scan:
            print("[*] 正在探测 443/TLS 可用性...")
            servers = probe_servers(servers, args.port)
            print(f"[*] 可用节点: {len(servers)}")

        servers = servers[: max(0, args.limit)]

        if not servers:
            print("[!] 没有符合条件的服务器")
            sys.exit(1)

        template = load_template(args.template)

        endpoints = build_endpoints(
            servers, args.username, args.password, args.port, args.mtu, args.detour
        )

        config = build_config(template, endpoints)

        text = json.dumps(config, ensure_ascii=False, indent=2)

        output = args.output

        if output is None and args.serve is None:
            output = "vpngate_sstp.json"

        if output:
            with open(output, "w", encoding="utf-8") as f:
                f.write(text)

        print("[+] 配置生成成功")
        print(f"[+] SSTP 候选节点: {len(servers)}")

        if output:
            print(f"[+] 输出文件: {output}")

        for s in servers[:10]:
            latency = f" {s['latency']}ms" if "latency" in s else ""
            server_port = s.get("port") or args.port
            print(
                f"    {s['country']} "
                f"{s['country_name']} "
                f"{s['address']}:{server_port}{latency}"
            )

        if args.serve is not None:
            server = ThreadingHTTPServer(("127.0.0.1", args.serve), make_handler(text))

            print(f"[+] 本地服务: http://127.0.0.1:{args.serve}/")
            print("[*] 浏览器打开上面的地址查看纯文本配置，Ctrl+C 停止")

            try:
                server.serve_forever()
            except KeyboardInterrupt:
                print("\n[*] 已停止")
            finally:
                server.server_close()

    except requests.RequestException as e:
        print(f"[!] API 请求失败: {e}")
        sys.exit(1)

    except Exception as e:  # noqa: BLE001
        print(f"[!] 处理失败: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
