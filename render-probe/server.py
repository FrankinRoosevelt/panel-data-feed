#!/usr/bin/env python3
"""Handshake-level connectivity probe service (free-tier container, no TUN).

Direct probe, no Usque/WARP: pulls candidates.json, picks a small batch
by UDP > purity(estimated) > ping, sends an OpenVPN
P_CONTROL_HARD_RESET_CLIENT_V2 and waits for the server's hard-reset
reply. This proves the endpoint speaks OpenVPN and is reachable; it is
NOT a full tunnel/egress verification (that layer runs on AWS with the
official client).

Pacing (learned from GeorgeXie2333/vpngate-list-mirror's operations):
small batches on a 30-minute trigger, per-node retest interval,
fail-closed result merging, batch deadline brake, per-batch byte
brake (stop dispatching once probe traffic exceeds 2.35 MB),
one control node. Stdlib only.
"""
import base64, concurrent.futures, json, os, re, secrets, socket, struct, time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

CAND_URL = os.environ.get(
    "CANDIDATES_URL",
    "https://raw.githubusercontent.com/FrankinRoosevelt/panel-data-feed/main/state/candidates.json")
LIMIT = int(os.environ.get("PROBE_LIMIT", "10"))          # per batch
CONCURRENCY = int(os.environ.get("PROBE_CONCURRENCY", "8"))
TIMEOUT = float(os.environ.get("PROBE_TIMEOUT", "5"))     # per node
BATCH_DEADLINE = float(os.environ.get("PROBE_BATCH_DEADLINE", "45"))  # brake
BYTE_LIMIT = int(os.environ.get("PROBE_BYTE_LIMIT", "2350000"))  # 2.35 MB/batch
RETEST_OK_H = float(os.environ.get("PROBE_RETEST_OK_HOURS", "11"))
RETEST_FAIL_H = float(os.environ.get("PROBE_RETEST_FAIL_HOURS", "1"))
STATE_FILE = os.environ.get("PROBE_STATE_FILE", "/tmp/probe-state.json")
TOKEN = os.environ.get("PROBE_TOKEN", "")
PORT = int(os.environ.get("PORT", "10000"))
# Publish-back to the cleanip Worker: it already exposes POST /chain-data
# guarded by X-Notify-Key (same endpoint the old private fine pass used).
# PUBLISH_URL = full .../chain-data URL, PUBLISH_KEY = that key.
# Both unset -> publishing disabled (probe-only mode).
PUBLISH_URL = os.environ.get("PUBLISH_URL", "")
PUBLISH_KEY = os.environ.get("PUBLISH_KEY", "")
PUBLISH_MIN = int(os.environ.get("PUBLISH_MIN", "5"))       # fail-closed floor
PUBLISH_FRESH_H = float(os.environ.get("PUBLISH_FRESH_HOURS", "12"))

_state = {"last": None, "running": False}


def _load_state():
    try:
        with open(STATE_FILE) as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def _save_state(records):
    try:
        tmp = STATE_FILE + ".tmp"
        with open(tmp, "w") as f:
            json.dump(records, f)
        os.replace(tmp, STATE_FILE)
    except Exception:
        pass  # ephemeral FS on free tiers; in-memory copy still works


_records = _load_state()  # key "ip|proto" -> last result + timestamps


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
           "latency_ms": None, "level": "handshake", "bytes_used": 0}
    if not parsed:
        return res
    proto, host, port = parsed
    res["proto"] = proto
    res["port"] = port
    pkt = hard_reset_packet()
    t0 = time.time()
    try:
        if proto.startswith("udp"):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(TIMEOUT)
                res["bytes_used"] += s.sendto(pkt, (host, port))
                data, _ = s.recvfrom(2048)
                res["bytes_used"] += len(data)
        else:
            with socket.create_connection((host, port), timeout=TIMEOUT) as s:
                s.settimeout(TIMEOUT)
                framed = struct.pack(">H", len(pkt)) + pkt
                s.sendall(framed)
                res["bytes_used"] += len(framed)
                head = s.recv(2)
                res["bytes_used"] += len(head)
                if len(head) < 2:
                    res["stage"] = "tcp_no_reply"
                    return res
                data = s.recv(struct.unpack(">H", head)[0])
                res["bytes_used"] += len(data)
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


def _key(node):
    return f"{node.get('IP')}|{str(node.get('proto','')).lower()}"


def _due(node, now):
    rec = _records.get(_key(node))
    if not rec or not rec.get("last_attempt"):
        return True
    wait_h = RETEST_OK_H if rec.get("ok") else RETEST_FAIL_H
    return now - rec["last_attempt"] >= wait_h * 3600


def _ovpn_fields(node):
    """Parse the candidate's OpenVPN config into chain-data node fields
    (same shape core.chain_nodes_payload produces for the old pipeline)."""
    try:
        cfg = base64.b64decode(node["OpenVPN_ConfigData_Base64"]).decode("utf-8", "ignore")
    except Exception:
        cfg = ""
    info = {}
    for tag in ("ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2"):
        m = re.search(rf"<{tag}>\s*(.*?)\s*</{tag}>", cfg, re.S)
        info[tag] = m.group(1).strip() if m else ""
    for line in cfg.splitlines():
        parts = line.strip().split()
        if not parts or parts[0].startswith(("#", ";", "<")):
            continue
        k, rest = parts[0].lower(), parts[1:]
        if k in ("cipher", "auth", "data-ciphers", "key-direction") and rest:
            info[k] = rest[0]
    return info


def _chain_node(idx, cand, rec):
    o = _ovpn_fields(cand)
    cc = (cand.get("CountryShort") or "").upper()
    proto = str(rec.get("proto") or cand.get("proto") or "tcp").lower()
    return {
        "name": f"🏠 {cc}-{idx:02d} [{proto.upper()}] {cand.get('HostName','')}",
        "ip": cand.get("IP"), "country": cc,
        "isp": (cand.get("ipapi") or {}).get("isp") or "",
        "grade": (cand.get("verdict") or {}).get("grade") or "",
        "delay_ms": rec.get("latency_ms"), "exit_ip": "",
        "port": rec.get("port") or 1194, "proto": proto,
        "cipher": o.get("cipher") or "",
        "data_ciphers": [c.strip() for c in (o.get("data-ciphers") or "").split(":") if c.strip()],
        "auth": o.get("auth") or "",
        "ca": o.get("ca") or "", "cert": o.get("cert") or "", "key": o.get("key") or "",
        "tls-auth": o.get("tls-auth") or "", "tls-crypt": o.get("tls-crypt") or "",
        "tls-crypt-v2": o.get("tls-crypt-v2") or "",
        "key_direction": o.get("key-direction") or "",
        # handshake-level only: honest flag, not full-tunnel verified
        "verified": False, "verify_level": "handshake",
        "speed_mbps": round(float(cand.get("Speed") or 0) / 1e6),
        "sessions": int(float(cand.get("NumVpnSessions") or 0)),
        "confidence": (cand.get("verdict") or {}).get("confidence"),
        "purity": cand.get("purity"), "purity_estimated": True,
    }


def publish(pool, cand_by_key, now, suspect):
    """POST fresh passed nodes (UDP > purity > latency) to cleanip
    /chain-data. Fail-closed: disabled, suspect round, or too few
    fresh passers -> keep old published data, publish nothing."""
    if not PUBLISH_URL or not PUBLISH_KEY:
        return {"published": False, "reason": "publish not configured"}
    if suspect:
        return {"published": False, "reason": "suspect round, kept old"}
    fresh = [r for r in pool if r.get("ok") and r.get("last_success")
             and now - r["last_success"] <= PUBLISH_FRESH_H * 3600
             and f"{r['ip']}|{str(r['proto']).lower()}" in cand_by_key]
    if len(fresh) < PUBLISH_MIN:
        return {"published": False,
                "reason": f"only {len(fresh)} fresh passers < {PUBLISH_MIN}, kept old"}
    nodes = [_chain_node(i, cand_by_key[f"{r['ip']}|{str(r['proto']).lower()}"], r)
             for i, r in enumerate(fresh, 1)]
    from collections import Counter
    payload = {"generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)),
               "nodes": nodes,
               "stats": {"source": "railway-probe", "level": "handshake",
                         "ranking": "UDP first, purity(estimated) desc, latency asc",
                         "passed": len(nodes),
                         "protos": dict(Counter(n["proto"] for n in nodes)),
                         "countries": dict(Counter(n["country"] for n in nodes))}}
    req = urllib.request.Request(
        PUBLISH_URL, data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json", "X-Notify-Key": PUBLISH_KEY,
                 "User-Agent": "data-sync/1.0"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            body = resp.read().decode("utf-8", "ignore")
            ok = resp.status == 200 and '"success":true' in body.replace(" ", "")
            return {"published": ok, "nodes": len(nodes), "http": resp.status}
    except Exception as e:
        return {"published": False, "reason": type(e).__name__}


def _rank(nodes):
    # three-level priority: UDP first, purity desc, ping asc
    return sorted(nodes, key=lambda n: (
        0 if str(n.get("proto", "")).startswith("udp") else 1,
        -(n.get("purity") or 0),
        float(n.get("Ping") or 10**9)))


def run_round():
    now = time.time()
    req = urllib.request.Request(CAND_URL, headers={"User-Agent": "data-sync/1.0"})
    with urllib.request.urlopen(req, timeout=30) as r:
        nodes = json.load(r).get("nodes") or []
    ranked = _rank(nodes)
    due = [n for n in ranked if _due(n, now)]
    picked = due[:LIMIT]
    skipped_recent = len(ranked) - len(due)

    # control node: most recently successful known node still in pool,
    # retested every round to detect probe-side/infrastructure failure
    control_node = None
    ok_recs = [(rec.get("last_success") or 0, k) for k, rec in _records.items() if rec.get("ok")]
    if ok_recs:
        _, ck = max(ok_recs)
        control_node = next((n for n in ranked if _key(n) == ck), None)
    batch = list(picked)
    if control_node is not None and all(_key(n) != _key(control_node) for n in batch):
        batch.append(control_node)

    t0 = time.time()
    results, deadline_hit = [], False
    bytes_used, byte_limit_hit = 0, False
    if batch:
        # Dispatch incrementally (not all at once) so the byte brake can
        # actually stop new nodes: once cumulative probe send+receive
        # exceeds BYTE_LIMIT, submit nothing more; in-flight probes may
        # finish and completed results are kept (fail-closed merging
        # below still applies).
        ex = concurrent.futures.ThreadPoolExecutor(max_workers=CONCURRENCY)
        pending, queue = set(), iter(batch)
        for _ in range(min(CONCURRENCY, len(batch))):
            pending.add(ex.submit(probe, next(queue)))
        while pending:
            remaining = BATCH_DEADLINE - (time.time() - t0)
            if remaining <= 0:
                deadline_hit = True  # brake: keep what finished
                break
            done, pending = concurrent.futures.wait(
                pending, timeout=remaining,
                return_when=concurrent.futures.FIRST_COMPLETED)
            if not done:
                deadline_hit = True
                break
            for fut in done:
                r = fut.result()
                results.append(r)
                bytes_used += r.get("bytes_used") or 0
            if bytes_used > BYTE_LIMIT:
                byte_limit_hit = True  # stop dispatching new nodes
                continue
            for _ in range(len(done)):
                nxt = next(queue, None)
                if nxt is None:
                    break
                pending.add(ex.submit(probe, nxt))
        ex.shutdown(wait=False, cancel_futures=True)

    control_res = None
    if control_node is not None:
        control_res = next((r for r in results
                            if f"{r['ip']}|{str(r['proto']).lower()}" == _key(control_node)), None)
    # fail-closed: if the control node also fails, suspect our side and
    # do not overwrite previous good results with this round's failures
    suspect = bool(control_res is not None and not control_res["ok"]
                   and results and not any(r["ok"] for r in results))

    tested = 0
    for r in results:
        k = f"{r['ip']}|{str(r['proto']).lower()}"
        old = _records.get(k, {})
        if suspect and old.get("ok") and not r["ok"]:
            continue  # keep old good result
        rec = dict(r)
        rec["last_attempt"] = now
        rec["last_success"] = now if r["ok"] else old.get("last_success")
        _records[k] = rec
        tested += 1
    _save_state(_records)

    pool = sorted(_records.values(), key=lambda r: (
        0 if str(r.get("proto", "")).startswith("udp") else 1,
        -(r.get("purity") or 0),
        r["latency_ms"] if r.get("latency_ms") is not None else 10**9))
    payload = {"level": "handshake connectivity only, not tunnel egress",
               "ranking": "UDP first, then purity(estimated) desc, then latency asc",
               "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
               "batch_limit": LIMIT, "concurrency": CONCURRENCY,
               "retest_ok_hours": RETEST_OK_H, "retest_fail_hours": RETEST_FAIL_H,
               "tested": tested,
               "passed": sum(1 for r in results if r["ok"]),
               "skipped_recent": skipped_recent,
               "deadline_hit": deadline_hit,
               "bytes_used": bytes_used,
               "byte_limit": BYTE_LIMIT,
               "byte_limit_hit": byte_limit_hit,
               "control_ok": (control_res or {}).get("ok"),
               "suspect_round_kept_old": suspect,
               "elapsed_s": round(time.time() - t0, 1),
               "publish": publish(pool, {_key(n): n for n in ranked}, now, suspect),
               "pool_size": len(pool),
               "pool_passed": sum(1 for r in pool if r.get("ok")),
               "results": pool}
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
            self._json(200, {"ok": True, "has_results": _state["last"] is not None,
                             "pool_size": len(_records)})
        elif self.path == "/results":
            self._json(200, _state["last"] or
                       {"tested": 0, "passed": 0, "results": list(_records.values())})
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
            # fail-closed: keep previous results visible on error
            self._json(500, {"error": type(e).__name__ + ": " + str(e)[:200],
                             "kept_previous": _state["last"] is not None})
        finally:
            _state["running"] = False

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
