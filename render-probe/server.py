#!/usr/bin/env python3
"""Handshake-level connectivity probe service (Render free tier, no TUN).

Pulls candidates.json, picks <=20 by UDP > purity(estimated) > ping,
sends an OpenVPN P_CONTROL_HARD_RESET_CLIENT_V2 and waits for the
server's hard-reset reply. This proves the endpoint speaks OpenVPN and
is reachable; it is NOT a full tunnel/egress verification (that layer
runs elsewhere with the official client).
Stdlib only.
"""
import base64, concurrent.futures, json, os, re, secrets, socket, struct, time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CAND_URL = os.environ.get(
    "CANDIDATES_URL",
    "https://raw.githubusercontent.com/FrankinRoosevelt/panel-data-feed/main/state/candidates.json")
LIMIT = int(os.environ.get("PROBE_LIMIT", "20"))
TIMEOUT = float(os.environ.get("PROBE_TIMEOUT", "5"))
TOKEN = os.environ.get("PROBE_TOKEN", "")
PORT = int(os.environ.get("PORT", "10000"))

_state = {"last": None, "running": False}


def hard_reset_packet():
    # opcode 7 (P_CONTROL_HARD_RESET_CLIENT_V2) << 3 | key_id 0,
    # 8-byte session id, ack-array length 0, 4-byte message packet id
    return bytes([7 << 3]) + secrets.token_bytes(8) + b"\x00" + struct.pack(">I", 0)


def parse_remote(node):
    try:
        cfg = base64.b64decode(node["OpenVPN_ConfigData_Base64"]).decode("utf-8", "replace")
    except Exception:
        return None
    proto = (re.search(r"(?m)^\s*proto\s+(\S+)", cfg) or [None, node.get("proto", "udp")])[1].lower()
    m = re.search(r"(?m)^\s*remote\s+(\S+)\s+(\d+)", cfg)
    if not m:
        return None
    return proto, m.group(1), int(m.group(2))


def probe(node):
    parsed = parse_remote(node)
    res = {"ip": node.get("IP"), "country": node.get("CountryShort"),
           "proto": node.get("proto"), "purity": node.get("purity"),
           "purity_estimated": True, "ok": False, "stage": "parse",
           "latency_ms": None, "level": "handshake"}
    if not parsed:
        return res
    proto, host, port = parsed
    res["proto"] = proto
    pkt = hard_reset_packet()
    t0 = time.time()
    try:
        if proto.startswith("udp"):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(TIMEOUT)
                s.sendto(pkt, (host, port))
                data, _ = s.recvfrom(2048)
        else:
            with socket.create_connection((host, port), timeout=TIMEOUT) as s:
                s.settimeout(TIMEOUT)
                s.sendall(struct.pack(">H", len(pkt)) + pkt)
                head = s.recv(2)
                if len(head) < 2:
                    res["stage"] = "tcp_no_reply"
                    return res
                data = s.recv(struct.unpack(">H", head)[0])
    except socket.timeout:
        res["stage"] = "timeout"
        return res
    except OSError as e:
        res["stage"] = "error:" + type(e).__name__
        return res
    res["latency_ms"] = round((time.time() - t0) * 1000)
    opcode = data[0] >> 3 if data else None
    # 8 = P_CONTROL_HARD_RESET_SERVER_V2; any control reply proves OpenVPN
    res["ok"] = opcode in (8, 7, 4, 5)
    res["stage"] = "hard_reset_reply" if res["ok"] else f"unexpected_opcode_{opcode}"
    return res


def run_round():
    req = urllib.request.Request(CAND_URL, headers={"User-Agent": "data-sync/1.0"})
    with urllib.request.urlopen(req, timeout=30) as r:
        nodes = json.load(r).get("nodes") or []
    # three-level priority: UDP first, purity desc, ping asc
    nodes.sort(key=lambda n: (0 if str(n.get("proto", "")).startswith("udp") else 1,
                              -(n.get("purity") or 0),
                              float(n.get("Ping") or 10**9)))
    picked = nodes[:LIMIT]
    t0 = time.time()
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        results = list(ex.map(probe, picked))
    results.sort(key=lambda r: (0 if str(r["proto"]).startswith("udp") else 1,
                                -(r.get("purity") or 0),
                                r["latency_ms"] if r["latency_ms"] is not None else 10**9))
    payload = {"level": "handshake connectivity only, not tunnel egress",
               "ranking": "UDP first, then purity(estimated) desc, then latency asc",
               "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
               "tested": len(results),
               "passed": sum(1 for r in results if r["ok"]),
               "elapsed_s": round(time.time() - t0, 1),
               "results": results}
    _state["last"] = payload
    return payload


class Handler(BaseHTTPRequestHandler):
    def _json(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/healthz":
            self._json(200, {"ok": True, "has_results": _state["last"] is not None})
        elif self.path == "/results":
            self._json(200, _state["last"] or {"tested": 0, "passed": 0, "results": []})
        else:
            self._json(404, {"error": "not found"})

    def do_POST(self):
        if self.path.split("?")[0] != "/run":
            return self._json(404, {"error": "not found"})
        given = self.headers.get("X-Probe-Token", "")
        if TOKEN and not secrets.compare_digest(given, TOKEN):
            return self._json(403, {"error": "bad token"})
        if _state["running"]:
            return self._json(409, {"error": "already running"})
        _state["running"] = True
        try:
            self._json(200, run_round())
        except Exception as e:
            self._json(500, {"error": type(e).__name__ + ": " + str(e)[:200]})
        finally:
            _state["running"] = False

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
