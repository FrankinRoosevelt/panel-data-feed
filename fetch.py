#!/usr/bin/env python3
"""Coarse pass: fetch public server directory, filter likely residential
broadband nodes, publish candidates.json. No connection testing here;
verification runs on an external host (three-pipeline design)."""
import base64, csv, io, json, re, time, urllib.request
from pathlib import Path

SRC = "https://www.vpngate.net/api/iphone/"
OUT = Path(__file__).parent / "state" / "candidates.json"
CAP = 40
PREFER = {"JP": 0, "KR": 1, "TH": 2, "VN": 3, "TW": 4, "HK": 5, "SG": 6}
HOSTING_WORDS = ("amazon", "google", "microsoft", "azure", "digitalocean",
                 "linode", "vultr", "ovh", "hetzner", "cloud", "hosting",
                 "datacenter", "data center", "university", "college")

def fetch_rows():
    req = urllib.request.Request(SRC, headers={"User-Agent": "data-sync/1.0"})
    text = urllib.request.urlopen(req, timeout=60).read().decode("utf-8", "replace")
    lines = [l for l in text.splitlines() if l and not l.startswith("*")]
    lines[0] = lines[0].lstrip("#")
    return list(csv.DictReader(io.StringIO("\n".join(lines))))

def proto_of(row):
    try:
        cfg = base64.b64decode(row["OpenVPN_ConfigData_Base64"]).decode("utf-8", "replace")
    except Exception:
        return ""
    m = re.search(r"(?m)^\s*proto\s+(\S+)", cfg)
    return m.group(1).lower() if m else "udp"

def port_of(row):
    try:
        cfg = base64.b64decode(row["OpenVPN_ConfigData_Base64"]).decode("utf-8", "replace")
    except Exception:
        return 0
    m = re.search(r"(?m)^\s*remote\s+\S+\s+(\d+)", cfg)
    return int(m.group(1)) if m else 0

def num(row, key):
    try:
        return float(row.get(key) or 0)
    except ValueError:
        return 0.0

DC_WORDS = ("amazon","aws","google cloud","microsoft","azure","oracle cloud","alibaba","tencent","digitalocean","vultr","linode","akamai","hetzner","ovh","scaleway","contabo","hostinger","cloudflare","fastly","leaseweb","datacenter","data center","hosting","vps","university","academic","college","tsukuba")
RES_WORDS = ("telecom","broadband","cable","fiber","fibre","ftth","dsl","korea telecom","sk broadband","lg uplus","ntt","softbank","kddi","chunghwa","hinet","singtel","starhub","pldt","viettel","vnpt","fpt","true internet","ais fibre","vodafone","orange","comcast","spectrum","verizon","rogers","telstra","maxis","unifi","indihome","myrepublic")

def check_ip_api(ips):
    fields = "status,countryCode,city,isp,org,as,proxy,hosting,mobile,query"
    out = {}
    for start in range(0, len(ips), 60):
        chunk = ips[start:start+60]
        payload = json.dumps([{"query": ip, "fields": fields} for ip in chunk]).encode()
        try:
            req = urllib.request.Request("http://ip-api.com/batch", data=payload,
                headers={"Content-Type": "application/json", "User-Agent": "data-sync/1.0"})
            for r in json.loads(urllib.request.urlopen(req, timeout=60).read()):
                if r.get("status") == "success":
                    out[r["query"]] = r
        except Exception as e:
            print(f"ip-api batch failed: {e!r}")
    return out

def classify(node):
    """Same grading as existing pipeline core.classify (single-source variant):
    A/B = likely home broadband, X = reject. Returns verdict dict."""
    api = node.get("ipapi") or {}
    isp_text = " ".join(str(api.get(k) or "") for k in ("isp","org","as")).lower()
    if any(w in isp_text for w in DC_WORDS):
        return {"grade": "X", "confidence": 0, "reasons": ["datacenter/机构特征"]}
    if api.get("hosting") is True:
        return {"grade": "X", "confidence": 0, "reasons": ["hosting=true"]}
    if api.get("mobile") is True:
        return {"grade": "X", "confidence": 0, "reasons": ["mobile=true"]}
    vg = (node.get("CountryShort") or "").upper()
    ac = (api.get("countryCode") or "").upper()
    if ac and vg and ac != vg:
        return {"grade": "X", "confidence": 0, "reasons": ["国家不一致"]}
    conf, reasons = 0, []
    if ac and ac == vg:
        conf += 18; reasons.append("原生判定(单源)")
    if api.get("hosting") is False:
        conf += 30; reasons.append("hosting=false")
    if api.get("mobile") is False:
        conf += 5
    res = any(w in isp_text for w in RES_WORDS)
    if res:
        conf += 20; reasons.append("宽带接入商")
    if api.get("proxy") is False:
        conf += 5; reasons.append("未标记代理")
    if api.get("hosting") is False and conf >= 65 and res:
        grade = "A"
    elif conf >= 45:
        grade = "B"
    else:
        grade = "X"; reasons.append("家宽证据不足")
    return {"grade": grade, "confidence": min(conf, 100), "reasons": reasons}

def purity_of(node):
    conf = (node.get("verdict") or {}).get("confidence")
    if conf is None:
        return None
    return max(5, min(98, int(conf
        - (25 if (node.get("ipapi") or {}).get("proxy") else 0)
        - min(int(float(node.get("NumVpnSessions") or 0)), 200) / 10)))


def main():
    rows = fetch_rows()
    print(f"fetched {len(rows)} rows")
    keep = []
    for r in rows:
        if not r.get("OpenVPN_ConfigData_Base64") or not r.get("IP"):
            continue
        if num(r, "Speed") < 5_000_000 or num(r, "Ping") > 500 or num(r, "NumVpnSessions") > 400:
            continue
        op = (r.get("Operator") or "").lower()
        if any(w in op for w in HOSTING_WORDS):
            continue
        r["_proto"] = proto_of(r)
        r["_port"] = port_of(r)
        keep.append(r)
    # 粗排也 UDP 优先(UDP＞会话数＞Ping), 否则会话少的TCP会把UDP挤出分类池;
    # 取前120做IP分类(ip-api 两批, 带verdict/ipapi/purity供验证层算纯净度分层)
    keep.sort(key=lambda r: (0 if r["_proto"].startswith("udp") else 1,
                             num(r, "NumVpnSessions"), num(r, "Ping") or 10**9))
    # 去重: IP+端口+proto 相同只留排最前的一台; 同IP不同端口/proto算不同节点
    seen, deduped = set(), []
    for r in keep:
        key = (r["IP"], r["_port"], r["_proto"])
        if key in seen:
            continue
        seen.add(key)
        deduped.append(r)
    print(f"deduped {len(keep)} -> {len(deduped)}")
    pool = deduped[:120]
    api_map = check_ip_api([r["IP"] for r in pool])
    graded = []
    for r in pool:
        r["ipapi"] = api_map.get(r["IP"], {})
        r["verdict"] = classify(r)
        if r["verdict"]["grade"] == "X":
            continue
        r["purity"] = purity_of(r)
        r["purity_estimated"] = True
        graded.append(r)
    print(f"classified {len(pool)} -> kept {len(graded)}")
    # 三级优先: ①UDP最高 ②干净度(纯净度估算降序) ③延迟(Ping升序)
    graded.sort(key=lambda r: (0 if r["_proto"].startswith("udp") else 1,
                               -(r.get("purity") or 0), num(r, "Ping") or 10**9,
                               PREFER.get(r.get("CountryShort"), 9)))
    picked = graded[:CAP]
    for r in picked:
        r["proto"] = r.pop("_proto")
        r["port"] = r.pop("_port")
    if len(picked) < 5:  # fail closed: keep previous candidates
        print(f"only {len(picked)} qualified, keeping previous file")
        return
    OUT.parent.mkdir(exist_ok=True)
    OUT.write_text(json.dumps(
        {"generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
         "ranking": "UDP first, then purity (estimated) desc, then Ping asc",
         "nodes": picked}, ensure_ascii=False))
    from collections import Counter
    print("candidates", len(picked), dict(Counter(r["CountryShort"] for r in picked)),
          "udp", sum(1 for r in picked if proto_of(r).startswith("udp")))

if __name__ == "__main__":
    main()
