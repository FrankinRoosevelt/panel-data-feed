#!/usr/bin/env python3
# 家宽节点探测服务（主人 2026-12-22）
# 每 TEST_INTERVAL_MIN 分钟一轮：拉 cleanip 名单，按分片测自己那份，
# 套前置真连每个节点（出口 IP + 谷歌 204），结果 POST 回 Worker /report-test。
# 环境变量：
#   TEST_FRONT_PASS         前置 HY2 密码（必填）
#   TEST_REPORT_KEY         上报钥匙（必填）
#   TEST_SHARD=0/6          分片：第几台 / 共几台（默认 0/1 全测）
#   TEST_INTERVAL_MIN=30    轮次间隔分钟（默认 30）
#   TEST_SOURCE=railway     来源标记
#   TEST_WORKER=https://cleanip.15yu.kdns.fr
#   PORT=3000               门面网页端口
import os
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"homeip tester running\n"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args):
        pass

def _serve():
    port = int(os.environ.get("PORT", "3000"))
    HTTPServer(("0.0.0.0", port), _Handler).serve_forever()

threading.Thread(target=_serve, daemon=True).start()
os.environ.setdefault("TEST_ENABLE", "true")

import gzip as _gzip
import json as _json
import os as _os
import platform as _platform
import socket as _socket
import subprocess as _sp
import threading as _th
import time as _time
import urllib.request as _urlreq

def _tester_log(msg):
    print(f"[tester] {msg}", flush=True)

def _ensure_mihomo():
    path = _os.path.join(_os.getcwd(), "mihomo")
    if _os.path.exists(path):
        return path
    arch = "arm64" if _platform.machine() in ("aarch64", "arm64") else "amd64"
    url = (f"https://github.com/MetaCubeX/mihomo/releases/download/"
           f"v1.19.35/mihomo-linux-{arch}-v1.19.35.gz")
    _tester_log(f"下载 mihomo {arch} ...")
    data = _urlreq.urlopen(_urlreq.Request(url, headers={"User-Agent":"Mozilla/5.0"}), timeout=120).read()
    with open(path, "wb") as f:
        f.write(_gzip.decompress(data))
    _os.chmod(path, 0o755)
    return path

def _yaml_escape(s):
    return _json.dumps(str(s), ensure_ascii=False)

def _build_config(nodes, front_pass):
    lines = [
        "mixed-port: 17890",
        "external-controller: 127.0.0.1:19090",
        "allow-lan: false",
        "mode: rule",
        "log-level: warning",
        "ipv6: false",
        "dns:",
        "  enable: true",
        "  ipv6: false",
        "  enhanced-mode: fake-ip",
        "  fake-ip-range: 198.18.0.1/16",
        "  default-nameserver: [1.1.1.1, 8.8.8.8]",
        "  nameserver: [https://dns.google/dns-query]",
        "proxies:",
        "  - name: FRONT",
        "    type: hysteria2",
        "    server: 65.21.143.240",
        "    port: 25852",
        f"    password: {_yaml_escape(front_pass)}",
        "    sni: www.apple.com",
        "    skip-cert-verify: true",
        "    udp: true",
    ]
    names = []
    for i, n in enumerate(nodes):
        name = f"N{i}"
        names.append(name)
        lines += [
            f"  - name: {name}",
            "    type: openvpn",
            f"    server: {n['ip']}",
            f"    port: {n['port']}",
            f"    proto: {n.get('proto') or 'tcp'}",
            "    udp: true",
            "    username: vpn",
            "    password: vpn",
            "    dialer-proxy: FRONT",
        ]
        if n.get("cipher"):
            lines.append(f"    cipher: {_yaml_escape(n['cipher'])}")
        if n.get("data_ciphers"):
            lines.append(f"    data-ciphers: {_json.dumps(n['data_ciphers'])}")
        if n.get("auth"):
            lines.append(f"    auth: {_yaml_escape(n['auth'])}")
        for k in ("ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2"):
            if n.get(k):
                lines.append(f"    {k}: |")
                for ln in str(n[k]).strip().splitlines():
                    lines.append(f"      {ln}")
        if n.get("key_direction") is not None:
            lines.append(f"    key-direction: {n['key_direction']}")
    lines += [
        "proxy-groups:",
        "  - name: EXIT",
        "    type: select",
        f"    proxies: {_json.dumps(names)}",
        "rules:",
        "  - MATCH,EXIT",
    ]
    return "\n".join(lines) + "\n", names

def _switch(name):
    req = _urlreq.Request(
        "http://127.0.0.1:19090/proxies/EXIT",
        data=_json.dumps({"name": name}).encode(),
        headers={"Content-Type": "application/json"}, method="PUT")
    _urlreq.urlopen(req, timeout=5).read()

def _curl(url, timeout=12):
    t0 = _time.time()
    r = _sp.run(["curl", "-s", "-m", str(timeout), "-x",
                 "http://127.0.0.1:17890", url],
                capture_output=True, text=True)
    return r.stdout.strip(), int((_time.time() - t0) * 1000)

def _test_round(worker, front_pass, report_key, shard_idx, shard_total, source):
    data = _json.loads(_urlreq.urlopen(_urlreq.Request(
        worker + "/chain-data.json",
        headers={"User-Agent": "Mozilla/5.0"}), timeout=30).read())
    nodes = data.get("nodes") or []
    mine = [n for i, n in enumerate(nodes) if i % shard_total == shard_idx]
    _tester_log(f"名单 {len(nodes)} 台，本台分片测 {len(mine)} 台")
    if not mine:
        return
    cfg, names = _build_config(mine, front_pass)
    cfg_path = _os.path.join(_os.getcwd(), "tester-config.yaml")
    with open(cfg_path, "w") as f:
        f.write(cfg)
    proc = _sp.Popen([_ensure_mihomo(), "-f", cfg_path],
                     stdout=_sp.DEVNULL, stderr=_sp.DEVNULL)
    try:
        _time.sleep(3)
        results = []
        for n, name in zip(mine, names):
            ok, exit_ip, delay = False, "", None
            try:
                _switch(name)
                _time.sleep(0.5)
                exit_ip, delay = _curl("https://api.ipify.org", 12)
                if exit_ip and exit_ip[0].isdigit():
                    code, _ = _curl(
                        "https://www.google.com/generate_204", 12)
                    ok = True  # 出口 IP 拿到即隧道通；204 只是加分项
            except Exception as e:
                _tester_log(f"{n['ip']} 测试异常 {e}")
            results.append({
                "ip": n["ip"], "port": n["port"],
                "proto": n.get("proto") or "tcp",
                "ok": ok, "exit_ip": exit_ip or None,
                "delay_ms": delay, "ts": int(_time.time()),
            })
            _tester_log(f"{n['ip']}:{n['port']} {n.get('proto')} "
                        f"{'OK 出口 ' + exit_ip if ok else 'FAIL'}")
        body = _json.dumps({"source": source, "results": results}).encode()
        req = _urlreq.Request(
            worker + "/report-test", data=body,
            headers={"Content-Type": "application/json", "User-Agent": "Mozilla/5.0",
                     "X-Notify-Key": report_key}, method="POST")
        resp = _urlreq.urlopen(req, timeout=30).read().decode()
        _tester_log(f"上报完成: {resp[:200]}")
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()

def _tester_loop():
    worker = _os.environ.get("TEST_WORKER",
                             "https://cleanip.15yu.kdns.fr").rstrip("/")
    front_pass = _os.environ.get("TEST_FRONT_PASS", "")
    report_key = _os.environ.get("TEST_REPORT_KEY", "")
    interval = max(5, int(_os.environ.get("TEST_INTERVAL_MIN", "30"))) * 60
    # 偏移是周期内的固定槽位（分钟），按墙钟对齐，不是启动后延时：
    # 三台分别占 0/10/20 分槽位，每轮在槽位时刻开测，测试耗时
    # 不再叠加进间隔，偏移不会漂移撞车（2026-12-23 修正）。
    offset = (int(_os.environ.get("TEST_OFFSET_MIN", "0")) * 60) % interval
    shard = _os.environ.get("TEST_SHARD", "0/1")
    try:
        shard_idx, shard_total = (int(x) for x in shard.split("/"))
    except Exception:
        shard_idx, shard_total = 0, 1
    source = _os.environ.get("TEST_SOURCE") or _socket.gethostname()
    if not front_pass or not report_key:
        _tester_log("缺 TEST_FRONT_PASS 或 TEST_REPORT_KEY，探测不启动")
        return
    _tester_log(f"探测启动 source={source} 分片 {shard_idx}/{shard_total} "
                f"间隔 {interval // 60} 分钟 槽位 {offset // 60} 分")
    last_slot = None
    while True:
        # 等到下一个槽位时刻再开测；本轮若超时跨过槽位，
        # 自动顺延到再下一个，不补跑、不撞车。
        now = int(_time.time())
        slot = now - now % interval + offset
        if slot <= now or slot == last_slot:
            slot += interval
        last_slot = slot
        wait = slot - now
        _tester_log(f"等槽位 {wait} 秒后开测")
        _time.sleep(wait)
        try:
            _test_round(worker, front_pass, report_key,
                        shard_idx, shard_total, source)
        except Exception as e:
            _tester_log(f"本轮失败: {e}")

_th.Thread(target=_tester_loop, daemon=True).start()
# 主线程保活
import time as _keepalive
while True:
    _keepalive.sleep(3600)
