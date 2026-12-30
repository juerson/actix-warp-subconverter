# diag_proxy.py — ClientHello 指纹逼近实验（用户本机跑：python diag_proxy.py）
# 目的：找出隧道中间环节到底掐什么特征的 ClientHello。
# 背景：python 默认 TLS1.2 成功；python TLS1.3 失败(EOF)；rustls TLS1.2 也失败(EOF)。
# 变体逐项逼近 rustls 的指纹特征（cipher 集合 / ECDH 曲线）。

import socket
import ssl
import time

PROXY = ("127.0.0.1", 10808)
HOST = "www.vpngate.net"
PORT = 443
URL_PATH = "/api/iphone/"

# rustls(ring provider) TLS1.2 的 6 个 cipher suites（openssl 名称）
RUSTLS_CIPHERS = ":".join([
    "ECDHE-ECDSA-AES256-GCM-SHA384",
    "ECDHE-ECDSA-CHACHA20-POLY1305",
    "ECDHE-RSA-AES256-GCM-SHA384",
    "ECDHE-RSA-CHACHA20-POLY1305",
    "ECDHE-ECDSA-AES128-GCM-SHA256",
    "ECDHE-RSA-AES128-GCM-SHA256",
])


def test_variant(name, ciphers=None, curve=None, tls_version=None):
    print(f"\n===== {name} =====")
    try:
        s = socket.create_connection(PROXY, timeout=15)
        s.settimeout(30)
        s.sendall(f"CONNECT {HOST}:{PORT} HTTP/1.1\r\nHost: {HOST}:{PORT}\r\n\r\n".encode())
        raw = b""
        while b"\r\n\r\n" not in raw:
            chunk = s.recv(4096)
            if not chunk:
                print(">> 代理在 CONNECT 阶段关闭连接")
                return
            raw += chunk
        head, _, rest = raw.partition(b"\r\n\r\n")
        print("CONNECT:", repr(head.decode(errors="replace")[:60]), "| 额外字节:", "无" if not rest else len(rest))

        ctx = ssl.create_default_context()
        if tls_version is not None:
            ctx.minimum_version = tls_version
            ctx.maximum_version = tls_version
        if ciphers:
            ctx.set_ciphers(ciphers)
            print("cipher 集合:", ciphers[:60], "...")
        if curve:
            ctx.set_ecdh_curve(curve)
            print("ECDH 曲线:", curve)
        tls = ctx.wrap_socket(s, server_hostname=HOST)
        print("TLS 握手成功:", tls.version(), tls.cipher()[0])

        tls.sendall(
            f"GET {URL_PATH} HTTP/1.1\r\nHost: {HOST}\r\n"
            f"User-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n".encode()
        )
        data = b""
        t0 = time.time()
        while len(data) < 2_000_000 and time.time() - t0 < 60:
            try:
                chunk = tls.recv(65536)
            except TimeoutError:
                print(">> 读取超时（30s 无新数据）")
                break
            if not chunk:
                break
            data += chunk
        print(f"收到 {len(data)} bytes")
        tls.close()
    except Exception as e:  # noqa: BLE001
        print(f">> 失败: {type(e).__name__}: {e}")


V = ssl.TLSVersion
# A：python 默认 TLS1.2（对照，已知成功）
test_variant("A: TLS1.2 默认（对照）", tls_version=V.TLSv1_2)
# B：TLS1.3（已知失败，重跑验证稳定性）
test_variant("B: TLS1.3（重跑验证）", tls_version=V.TLSv1_3)
# D：TLS1.2 + rustls 的 6 个套件（验证 cipher 集合是否触发掐断）
test_variant("D: TLS1.2 + rustls cipher 集合", ciphers=RUSTLS_CIPHERS, tls_version=V.TLSv1_2)
# E：TLS1.2 + 仅 X25519 曲线（rustls 首选曲线）
test_variant("E: TLS1.2 + 仅 X25519", curve="X25519", tls_version=V.TLSv1_2)
# F：TLS1.2 + 仅 P-256 曲线
test_variant("F: TLS1.2 + 仅 P-256", curve="prime256v1", tls_version=V.TLSv1_2)
# G：TLS1.2 + 单一最常见 GCM 套件（无 CBC）。若也 EOF => 服务器对任何"无 CBC 的 offer"直接断连，
#    即 D 的失败不是"rustls 6 套件指纹被掐"，而是服务器选不到套件。
test_variant("G: TLS1.2 + 仅 ECDHE-RSA-AES128-GCM-SHA256", ciphers="ECDHE-RSA-AES128-GCM-SHA256", tls_version=V.TLSv1_2)
# H：TLS1.2 + rustls 6 套件 + 追加服务器实际所选的 CBC 套件。若成功 => 证明套件列表本身没被掐。
test_variant("H: TLS1.2 + rustls6 + CBC", ciphers=RUSTLS_CIPHERS + ":ECDHE-RSA-AES256-SHA384", tls_version=V.TLSv1_2)
# E2：TLS1.2 + 仅 X25519 + 仅 ECDHE 套件（排除 DHE 回落干扰）。区分 E 的 DH_KEY_TOO_SMALL 是本地 seclevel 还是网络。
test_variant("E2: TLS1.2 + 仅 X25519 + 仅 ECDHE 套件",
             ciphers="ECDHE-RSA-AES256-SHA384:ECDHE-RSA-AES128-GCM-SHA256",
             curve="X25519", tls_version=V.TLSv1_2)

print("\n判读（2026-12-18 实测修正）：")
print("  G 失败 + H 成功 => D 的 EOF 不是 cipher 指纹被掐，而是 vpngate(SoftEther) 服务器在")
print("    offer 里选不到套件就直接断 TCP：它只认 TLS1.2 + CBC 套件（A/H 实际所选 ECDHE-RSA-AES256-SHA384）。")
print("  E2 失败 + F 成功 => 服务器不支持 X25519，ECDHE 只能用 P-256；")
print("    原 E 的 DH_KEY_TOO_SMALL 是本地 OpenSSL seclevel 拒绝服务器回落 DHE 的 1024bit 参数，非网络掐断。")
print("  统一根因：rustls(ring) TLS1.2 只有 GCM/CHACHA 套件 + X25519 曲线，与服务器无任何交集 => EOF；")
print("    TLS1.3 EOF 同理（服务器不支持）。Rust 项目访问 vpngate.net 必须走 native-tls(schannel)，")
print("    rustls 无解（rustls 从不实现 CBC 套件）。")