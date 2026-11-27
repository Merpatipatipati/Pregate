"""Feed threat-intel OFFLINE (diunduh berkala, dicocokkan lokal => tidak ada kebocoran data)."""
import ipaddress
import json
import os
import time
from urllib.parse import urlparse

import requests

MAX_FEED_BYTES = 40 * 1024 * 1024


class Feeds:
    def __init__(self, cfg):
        fc = cfg["feeds"]
        self.dir = os.path.expanduser(fc["dir"])
        self.ttl = fc["ttl_hours"] * 3600
        self.sources = fc["sources"]
        self.urls, self.url_hosts, self.ips, self.nets = set(), set(), set(), []
        self.loaded = []

    def _path(self, name):
        return os.path.join(self.dir, f"{name}.feed")

    def update(self, force=False, timeout=30):
        os.makedirs(self.dir, exist_ok=True)
        status = {}
        for name, url in self.sources.items():
            p = self._path(name)
            if not force and os.path.exists(p) and time.time() - os.path.getmtime(p) < self.ttl:
                status[name] = "cached"; continue
            try:
                r = requests.get(url, timeout=timeout, stream=True, headers={"User-Agent": "pregate-scanner"})
                r.raise_for_status()
                data = r.raw.read(MAX_FEED_BYTES + 1, decode_content=True)
                if len(data) > MAX_FEED_BYTES:
                    raise ValueError("feed terlalu besar")
                with open(p, "wb") as fh:
                    fh.write(data)
                status[name] = "updated"
            except (requests.RequestException, ValueError) as exc:
                status[name] = f"gagal: {exc}"
        return status

    def load(self):
        for name in self.sources:
            p = self._path(name)
            if not os.path.exists(p):
                continue
            with open(p, encoding="utf-8", errors="ignore") as fh:
                for line in fh:
                    line = line.strip()
                    if not line or line[0] in "#;":
                        continue
                    self._ingest(name, line)
            self.loaded.append(name)
        return self

    def _ingest(self, name, line):
        if name == "urlhaus":
            u = line.rstrip("/")
            self.urls.add(u)
            try:
                h = urlparse(u).hostname
            except ValueError:
                h = None
            if h:
                self.url_hosts.add(h.lower())
        elif name == "spamhaus_drop":
            try:
                cidr = json.loads(line).get("cidr") if line.startswith("{") else line.split(";")[0].strip()
                if cidr:
                    self.nets.append(ipaddress.ip_network(cidr, strict=False))
            except (ValueError, AttributeError):
                pass
        else:  # feodo & feed IP polos
            tok = line.split(",")[0].split()[0]
            try:
                ipaddress.ip_address(tok)
                self.ips.add(tok)
            except ValueError:
                pass

    def match_ip(self, ip):
        hits = []
        if ip in self.ips:
            hits.append("feodo")
        try:
            a = ipaddress.ip_address(ip)
            if any(a in n for n in self.nets if n.version == a.version):
                hits.append("spamhaus_drop")
        except ValueError:
            pass
        if ip in self.url_hosts:
            hits.append("urlhaus_host")
        return hits

    def match_url(self, url):
        hits = []
        u = url.rstrip("/")
        if u in self.urls:
            hits.append("urlhaus")
        else:
            try:
                h = (urlparse(u).hostname or "").lower()
            except ValueError:
                h = ""
            if h in self.url_hosts:
                hits.append("urlhaus_host")
        return hits
