"""CWE-506 Embedded Malicious Code: indikator kompromi (IP publik, URL/domain C2) tertanam.

Lapisan: ekstraksi -> filter lokal (allowlist, versi, IP non-global) -> heuristik -> feed offline
         -> VirusTotal (opsional, hanya sisa kandidat yang belum jelas) -> skor.
"""
import ipaddress
import re
from urllib.parse import urlparse

from .models import Finding
from .util import clip, host_matches

SKIP_PATH = re.compile(r"(^|/)(node_modules|dist|vendor|\.git)/|\.min\.(js|css)$|\.map$|"
                       r"(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|Cargo\.lock|composer\.lock|go\.sum)$", re.I)
DOC_PATH = re.compile(r"(^|/)(docs?|tests?|__tests__|fixtures?|examples?|samples?)/|\.(md|rst|txt)$", re.I)
URL_RE = re.compile(r"https?://[^\s'\"`<>)\]},;\\]+", re.I)
IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w]|\.\d)")
VERSION_PREFIX = re.compile(r"(version|ver|requires|engines?|[@^~vV]|[<>=!]=?)\s*[\"']?\s*$", re.I)
CODE_CTX = re.compile(r"fetch|request|curl|wget|urlopen|axios|http\.get|https\.get|download|connect|socket|"
                      r"Invoke-WebRequest|iwr|irm|\.get\(|\.post\(", re.I)
COMMENT = re.compile(r"^\s*(#|//|\*|/\*|<!--|;|--)")
_DOC_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)


def _is_scannable_ip(addr) -> bool:
    return addr.is_global or any(addr in net for net in _DOC_NETS)


def _defang(t):
    return (t.replace("hxxp", "http").replace("[.]", ".").replace("(.)", ".")
             .replace("[:]", ":").replace("[://]", "://"))


def _extract(text, path, inds, from_blob=False, blob_line=0):
    text = _defang(text)
    for i, line in enumerate(text.split("\n"), 1):
        ln = blob_line if from_blob else i
        url_ips = set()
        for m in URL_RE.finditer(line):
            u = m.group().rstrip(".:!?")
            try:
                host = (urlparse(u).hostname or "").lower()
            except ValueError:
                continue
            if not host:
                continue
            try:
                ipaddress.ip_address(host); url_ips.add(host); kind_host = "ip"
            except ValueError:
                kind_host = "domain"
            key = ("url", u)
            inds.setdefault(key, {"kind": "url", "value": u, "host": host, "host_kind": kind_host, "occ": []})
            inds[key]["occ"].append((path, ln, line, from_blob))
        for m in IPV4.finditer(line):
            ip = m.group()
            if ip in url_ips:
                continue
            if VERSION_PREFIX.search(line[max(0, m.start() - 20): m.start()]):
                continue
            try:
                a = ipaddress.ip_address(ip)
            except ValueError:
                continue
            if not _is_scannable_ip(a):
                continue
            key = ("ip", ip)
            inds.setdefault(key, {"kind": "ip", "value": ip, "host": ip, "host_kind": "ip", "occ": []})
            inds[key]["occ"].append((path, ln, line, from_blob))


def _local_score(ind, cfg):
    score, why = 0, []
    host, value = ind["host"], ind["value"]
    first = ind["occ"][0]
    _, _, ctx, from_blob = first
    sus_rx = re.compile(cfg["suspicious_host_regex"], re.I)
    if ind["host_kind"] == "ip":
        try:
            if not _is_scannable_ip(ipaddress.ip_address(host)):
                return -99, ["non-global"]
        except ValueError:
            return -99, ["invalid"]
        if host in cfg["dns_allow_ips"]:
            return -99, ["dns publik"]
        score += 2 if ind["kind"] == "url" else 1
        why.append("IP mentah" + (" dalam URL" if ind["kind"] == "url" else ""))
    else:
        if host_matches(host, cfg["allowlist_domains"]):
            return -99, ["allowlist"]
        tld = host.rsplit(".", 1)[-1]
        if tld in cfg["suspicious_tlds"]:
            score += 1; why.append(f"TLD .{tld}")
        if host in cfg["url_shorteners"]:
            score += 1; why.append("URL shortener")
    if sus_rx.search(ind["value"]):
        score += 2; why.append("layanan tunnel/paste/webhook/DDNS")
    if from_blob:
        score += 2; why.append("ditemukan di dalam payload ter-decode")
    if CODE_CTX.search(ctx) and not COMMENT.match(ctx):
        score += 1; why.append("dipakai di konteks jaringan")
    if COMMENT.match(ctx) or DOC_PATH.search(first[0]):
        score -= 1
    return score, why


def scan(files, cfg, blobs=(), feeds=None, vt=None):
    inds = {}
    for f in files:
        if SKIP_PATH.search(f.path):
            continue
        _extract(f.text, f.path, inds)
    for path, ln, text in blobs:
        _extract(text, path, inds, True, ln)

    scored = {}
    for key, ind in inds.items():
        score, why = _local_score(ind, cfg)
        feed_hits = []
        if feeds is not None:
            feed_hits = feeds.match_url(ind["value"]) if ind["kind"] == "url" else feeds.match_ip(ind["value"])
            if ind["kind"] == "url" and ind["host_kind"] == "ip":
                feed_hits += feeds.match_ip(ind["host"])
        if score == -99 and not feed_hits:
            continue
        score = max(score, 0)
        for h in feed_hits:
            score += {"urlhaus": 5, "feodo": 5, "spamhaus_drop": 4, "urlhaus_host": 2}.get(h, 2)
            why.append(f"feed:{h}")
        scored[key] = [ind, score, why, feed_hits, None]

    # VirusTotal hanya untuk yang belum jelas, non-allowlist, dengan anggaran terbatas
    if vt is not None:
        pending = sorted((v for v in scored.values() if v[1] < 5), key=lambda v: -v[1])
        done_hosts = {}
        for v in pending:
            ind = v[0]
            host = ind["host"]
            if host not in done_hosts:
                kind = "ip" if ind["host_kind"] == "ip" else "domain"
                done_hosts[host] = vt.lookup(kind, host)
            res = done_hosts[host]
            v[4] = res
            if res.get("status") == "ok":
                v[1] += res["score"]
                v[2].append(f"VT score {res['score']:.1f} {res.get('stats', {})}")
            elif res.get("status") == "unknown":
                v[2].append("VT: belum pernah dilihat (bukan berarti aman)")

    out = []
    for ind, score, why, feed_hits, vtres in scored.values():
        if score >= 8: sev = "CRITICAL"
        elif score >= 5: sev = "HIGH"
        elif score >= 3: sev = "MEDIUM"
        elif score >= 2: sev = "LOW"
        else: continue
        path, ln, ctx, from_blob = ind["occ"][0]
        out.append(Finding(
            "R506_FEED_MATCH" if feed_hits else "R506_SUSPICIOUS_INDICATOR", "CWE-506", sev,
            "high" if feed_hits else "medium", path, ln, clip(ind["value"]),
            f"Indikator {ind['kind']} skor {score:.1f}: " + "; ".join(why),
            extra={"indicator": ind["value"], "score": score, "occurrences": len(ind["occ"]),
                   "feed_hits": feed_hits, "vt": vtres}))
    return out
