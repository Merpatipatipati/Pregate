"""Klien VirusTotal v3 (hanya GET; tidak pernah meng-upload/POST). Fail-open + cache + batas kuota.

Privasi: yang dikirim hanya HOST (domain/IP), bukan URL lengkap/path.
"""
import base64
import json
import os
import sqlite3
import time

import requests

SHARED_INFRA = ("cloudflare", "github", "amazon", "google", "microsoft", "fastly", "akamai", "azure", "digitalocean")


def vt_url_id(url: str) -> str:
    return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")


def score_vt(attrs: dict, kind: str) -> float:
    """Skor 0..~8. Menekan FP: rasio, infrastruktur bersama, popularitas, umur domain."""
    st = attrs.get("last_analysis_stats", {}) or {}
    total = sum(st.values()) or 1
    mal, sus = st.get("malicious", 0), st.get("suspicious", 0)
    score = 0.0
    if mal >= 5 or mal / total >= 0.10:
        score += 5
    elif mal >= 2:
        score += 3
    elif mal == 1:
        score += 1          # kemungkinan FP satu engine
    score += min(sus, 3) * 0.5
    if (attrs.get("reputation") or 0) <= -10:
        score += 1
    last = attrs.get("last_analysis_date")
    if last and time.time() - last > 365 * 86400:
        score -= 1          # hasil sangat lama
    if kind == "ip":
        owner = (attrs.get("as_owner") or "").lower()
        if any(s in owner for s in SHARED_INFRA):
            score -= 2
    else:
        if attrs.get("popularity_ranks"):
            score -= 3
        created = attrs.get("creation_date")
        if created and time.time() - created < 30 * 86400:
            score += 2
    return max(score, 0.0)


class VTClient:
    def __init__(self, apikey, vcfg):
        self.key = apikey
        self.max = vcfg["max_lookups"]
        self.interval = vcfg["min_interval"]
        self.ttl = vcfg["ttl_hours"] * 3600
        self.n, self.last, self.dead = 0, 0.0, False
        path = os.path.expanduser(vcfg["cache"])
        os.makedirs(os.path.dirname(path), exist_ok=True)
        self.db = sqlite3.connect(path)
        self.db.execute("CREATE TABLE IF NOT EXISTS c(k TEXT PRIMARY KEY, v TEXT, ts REAL)")

    def lookup(self, kind: str, value: str) -> dict:
        """kind: ip | domain. Hasil: {status: ok|unknown|skipped|error, score, stats, as_owner}"""
        k = f"{kind}:{value}"
        row = self.db.execute("SELECT v, ts FROM c WHERE k=?", (k,)).fetchone()
        if row and time.time() - row[1] < self.ttl:
            return json.loads(row[0])
        if self.dead or self.n >= self.max:
            return {"status": "skipped"}
        wait = self.interval - (time.time() - self.last)
        if wait > 0:
            time.sleep(wait)
        path = "ip_addresses" if kind == "ip" else "domains"
        try:
            self.n += 1
            self.last = time.time()
            r = requests.get(f"https://www.virustotal.com/api/v3/{path}/{value}",
                             headers={"x-apikey": self.key}, timeout=5)
        except requests.RequestException:
            return {"status": "error"}
        if r.status_code == 404:
            res = {"status": "unknown"}          # belum pernah dilihat VT != aman
        elif r.status_code in (401, 403, 429):
            self.dead = True                     # kuota habis / key salah: berhenti, fail-open
            return {"status": "error"}
        elif r.status_code != 200:
            return {"status": "error"}
        else:
            a = r.json().get("data", {}).get("attributes", {})
            res = {"status": "ok", "score": score_vt(a, kind),
                   "stats": a.get("last_analysis_stats", {}), "as_owner": a.get("as_owner")}
        self.db.execute("INSERT OR REPLACE INTO c VALUES(?,?,?)", (k, json.dumps(res), time.time()))
        self.db.commit()
        return res
