import argparse
import json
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
    if "://" not in t and (t.startswith((".", "/", "~")) or "/" in t):
        raise FetchError(f"Direktori lokal tidak ditemukan: {t}")

    mode = "bare" if args.bare else ("github_api" if args.github_api else cfg.get("acquisition", {}).get("default_mode", "bare"))
    if mode == "bare":
        sources.append(("Sumber file", "bare clone", "sandbox terisolasi"))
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
        return fetch_bare(t, cfg)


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
    if getattr(args, "allow_truncate", False):
        cfg = {**cfg, "limits": {**cfg["limits"], "fail_on_limit": False}}
    sources = []
    files, meta = _fetch(args, cfg, sources)
    feeds, vt = _intel(args, cfg, sources)
    use_yara = False
    if args.no_yara:
        sources.append(("YARA", "DIMATIKAN", "--no-yara"))
    elif yara_engine.available():
        use_yara = True
        sources.append(("YARA", "AKTIF", "rules/*.yar"))
    else:
        sources.append(("YARA", "TIDAK AKTIF", "yara-python belum terpasang (pip install yara-python)"))
    sources.append(("Detektor Python", "AKTIF", "CWE-494, CWE-912, CWE-94, CWE-506"))
    findings = run(files, cfg, use_yara=use_yara, feeds=feeds, vt=vt, meta=meta)
    meta["files_scanned"] = len(files)
    meta["sources"] = [{"name": n, "status": s, "note": d} for n, s, d in sources]
    return findings, meta


def _write_text(path, content):
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(content)


def _write_reports(args, findings, name, meta):
    if getattr(args, "json", None):
        _write_text(args.json, report.to_json(findings, name, meta))
    if getattr(args, "sarif", None):
        _write_text(args.sarif, report.to_sarif(findings))


def _write_error_json(args, exc):
    path = getattr(args, "json", None)
    if not path:
        return
    target = getattr(args, "target", None) or getattr(args, "url", None)
    to_err = getattr(report, "to_error_json", None)
    payload = to_err(str(exc), target=target) if to_err else json.dumps(
        {"status": "error", "verdict": "ERROR", "target": target, "error": str(exc), "findings": []},
        indent=2, ensure_ascii=False,
    )
    _write_text(path, payload)


def _confirm_review(name, dest, args):
    if args.allow_review:
        return True
    if args.no_input or not sys.stdin.isatty():
        print(f"Clone dibatalkan oleh gate (mode non-interaktif, status {name}).", file=sys.stderr)
        return False
    try:
        ans = input(f"Rekomendasi: {name}. Tetap lanjutkan clone ke {dest}? [y/N]: ")
    except (EOFError, KeyboardInterrupt):
        print("\nClone dibatalkan oleh pengguna.", file=sys.stderr)
        return False
    if ans.strip().lower() not in ("y", "yes", "ya"):
        print("Clone dibatalkan oleh pengguna.", file=sys.stderr)
        return False
    return True


def _add_scan_flags(p):
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--bare", action="store_true", help="pindai via bare clone di sandbox (default)")
    mode.add_argument("--github-api", action="store_true", help="pindai via GitHub REST API")
    p.add_argument("--offline", action="store_true", help="matikan feed & VirusTotal (mis. repo privat)")
    p.add_argument("--no-yara", action="store_true")
    p.add_argument("--allow-truncate", action="store_true", help="lanjutkan scan parsial jika batas ukuran/berkas terlampaui")
    p.add_argument("--json")
    p.add_argument("--sarif")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="pregate", description="Pre-clone security gate")
    ap.add_argument("--version", action="version", version=__version__)
    ap.add_argument("--config")
    sub = ap.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="pindai repo; semua sumber yang tersedia dipakai otomatis")
    s.add_argument("target", help="URL repo https atau path folder lokal")
    _add_scan_flags(s)

    sub.add_parser("update-feeds", help="paksa unduh ulang feed threat-intel")

    c = sub.add_parser("safe-clone", help="scan dulu, clone hanya jika lolos")
    c.add_argument("url")
    c.add_argument("dest")
    _add_scan_flags(c)
    c.add_argument("-y", "--yes", "--allow-review", "--allow-warn", dest="allow_review", action="store_true",
                   help="otomatis izinkan clone jika status Review/Warn")
    c.add_argument("--no-input", action="store_true", help="non-interaktif; tolak Review/Warn tanpa prompt")

    args = ap.parse_args(argv)
    load_dotenv()          # baca .env (tidak menimpa env yang sudah diset)
    cfg = load_config(args.config)
    try:
        if args.cmd == "update-feeds":
            for k, v in Feeds(cfg).update(force=True).items():
                print(f"{k}: {v}")
            return 0
        if args.cmd == "safe-clone":
            args.target = args.url
            findings, meta = _scan(args, cfg)
            code, name = verdict(findings, cfg)
            print(report.to_console(findings, name, meta))
            _write_reports(args, findings, name, meta)
            if code == 2:
                print("Clone diblokir oleh gate.", file=sys.stderr)
                return code
            if code == 1 and not _confirm_review(name, args.dest, args):
                return code
            safe_clone(args.url, args.dest, cfg)
            print(f"Clone aman selesai (hook, symlink, & submodule dimatikan): {args.dest}")
            return 0
        findings, meta = _scan(args, cfg)
    except FetchError as exc:
        _write_error_json(args, exc)
        print(f"ERROR: {exc}", file=sys.stderr)
        return 3
    code, name = verdict(findings, cfg)
    print(report.to_console(findings, name, meta))
    _write_reports(args, findings, name, meta)
    return code
