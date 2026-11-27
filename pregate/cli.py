import argparse
import os
import sys

from . import __version__, report, yara_engine
from .config import load_config, vt_key
from .correlate import verdict
from .dotenv import load_dotenv
from .feeds import Feeds
from .fetcher import FetchError, RateLimited, fetch_bare, fetch_github, fetch_local, safe_clone
from .pipeline import run
from .vt import VTClient


def _fetch(args, cfg, sources):
    t = args.target
    if os.path.isdir(t):
        sources.append(("Sumber file", "folder lokal", "tanpa jaringan"))
        return fetch_local(t, cfg)
    if args.bare:
        sources.append(("Sumber file", "bare clone", "dipilih lewat --bare"))
        return fetch_bare(t, cfg)
    token = os.environ.get("GITHUB_TOKEN")
    try:
        files, meta = fetch_github(t, cfg, token=token)
        if token:
            sources.append(("GitHub API", "AKTIF", "memakai GITHUB_TOKEN"))
        else:
            sources.append(("GitHub API", "AKTIF tanpa token",
                            "batas 60 request/jam; isi GITHUB_TOKEN di .env untuk batas lebih besar"))
        return files, meta
    except RateLimited:
        sources.append(("GitHub API", "TIDAK DIPAKAI",
                        "rate limit habis" + ("" if token else " (GITHUB_TOKEN tidak ada)") + "; beralih ke bare clone"))
        files, meta = fetch_bare(t, cfg)
        return files, meta


def _intel(args, cfg, sources):
    """Aktifkan feed + VirusTotal otomatis bila memungkinkan; catat statusnya."""
    feeds, vt = None, None
    if args.offline:
        sources.append(("Feed threat-intel", "DIMATIKAN", "--offline"))
        sources.append(("VirusTotal", "DIMATIKAN", "--offline"))
        return feeds, vt
    try:
        fd = Feeds(cfg)
        status = fd.update(timeout=10)
        fd.load()
        if fd.loaded:
            failed = [k for k, v in status.items() if v.startswith("gagal")]
            sources.append(("Feed threat-intel", "AKTIF", f"{', '.join(fd.loaded)}"
                            + (f"; gagal diperbarui: {', '.join(failed)} (memakai salinan lama)" if failed else "")))
            feeds = fd
        else:
            sources.append(("Feed threat-intel", "TIDAK AKTIF", "feed belum ada dan gagal diunduh (cek koneksi / URL feed di config)"))
    except OSError as exc:
        sources.append(("Feed threat-intel", "TIDAK AKTIF", f"folder cache tidak bisa dipakai: {exc}"))
    key = vt_key()
    if key:
        vt = VTClient(key, cfg["vt"])
        sources.append(("VirusTotal", "AKTIF", f"maks {cfg['vt']['max_lookups']} lookup/scan, hanya host dikirim"))
    else:
        sources.append(("VirusTotal", "TIDAK AKTIF", "VT_API_KEY tidak ada (isi di file .env)"))
    return feeds, vt


def _scan(args, cfg):
    sources = []
    files, meta = _fetch(args, cfg, sources)
    feeds, vt = _intel(args, cfg, sources)
    use_yara = False
    if args.no_yara:
        sources.append(("YARA", "DIMATIKAN", "--no-yara"))
    elif yara_engine.available():
        use_yara, _ = True, sources.append(("YARA", "AKTIF", "rules/*.yar"))
    else:
        sources.append(("YARA", "TIDAK AKTIF", "yara-python belum terpasang (pip install yara-python)"))
    sources.append(("Detektor Python", "AKTIF", "CWE-494, CWE-912, CWE-94, CWE-506"))
    findings = run(files, cfg, use_yara=use_yara, feeds=feeds, vt=vt)
    meta["files_scanned"] = len(files)
    meta["sources"] = [{"name": n, "status": s, "note": d} for n, s, d in sources]
    return findings, meta


def main(argv=None):
    ap = argparse.ArgumentParser(prog="pregate", description="Pre-clone security gate")
    ap.add_argument("--version", action="version", version=__version__)
    ap.add_argument("--config")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="pindai repo; semua sumber yang tersedia dipakai otomatis")
    s.add_argument("target", help="URL repo https atau path folder lokal")
    s.add_argument("--bare", action="store_true", help="paksa bare clone, bukan API GitHub")
    s.add_argument("--offline", action="store_true", help="matikan feed & VirusTotal (mis. repo privat)")
    s.add_argument("--no-yara", action="store_true")
    s.add_argument("--json")
    s.add_argument("--sarif")

    sub.add_parser("update-feeds", help="paksa unduh ulang feed threat-intel")
    c = sub.add_parser("safe-clone", help="scan dulu, clone hanya jika lolos")
    c.add_argument("url"); c.add_argument("dest")
    c.add_argument("--allow-warn", action="store_true")
    c.add_argument("--offline", action="store_true")

    args = ap.parse_args(argv)
    load_dotenv()          # baca .env (tidak menimpa env yang sudah diset)
    cfg = load_config(args.config)
    try:
        if args.cmd == "update-feeds":
            for k, v in Feeds(cfg).update(force=True).items():
                print(f"{k}: {v}")
            return 0
        if args.cmd == "safe-clone":
            ns = argparse.Namespace(target=args.url, bare=False, offline=args.offline, no_yara=False)
            findings, meta = _scan(ns, cfg)
            code, name = verdict(findings, cfg)
            print(report.to_console(findings, name, meta))
            if code == 2 or (code == 1 and not args.allow_warn):
                print("Clone dibatalkan oleh gate.", file=sys.stderr)
                return code
            safe_clone(args.url, args.dest, cfg)
            print(f"Clone aman selesai (hook & submodule dimatikan): {args.dest}")
            return 0
        findings, meta = _scan(args, cfg)
    except FetchError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 3
    code, name = verdict(findings, cfg)
    print(report.to_console(findings, name, meta))
    if args.json:
        open(args.json, "w", encoding="utf-8").write(report.to_json(findings, name, meta))
    if args.sarif:
        open(args.sarif, "w", encoding="utf-8").write(report.to_sarif(findings))
    return code
