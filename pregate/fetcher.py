"""Pengambil file TANPA checkout & tanpa menjalankan apa pun dari repo target.

Tiga mode:
  fetch_github : API tree + raw.githubusercontent.com (tanpa git lokal)  <- paling aman
  fetch_bare   : bare clone partial (--filter=blob:limit) lalu baca via ls-tree/cat-file
  fetch_local  : pindai folder lokal (untuk pengujian / repo yang sudah diunduh)
"""
import os
import posixpath
import re
import shutil
import subprocess
import tempfile
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote, urlparse

import requests

from .models import RepoFile

BINARY_EXT = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".svgz", ".pdf", ".zip", ".gz", ".tgz",
    ".bz2", ".xz", ".7z", ".rar", ".jar", ".war", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp3",
    ".mp4", ".mov", ".avi", ".webm", ".wasm", ".so", ".dll", ".dylib", ".exe", ".bin", ".class", ".pyc",
    ".psd", ".sketch", ".lockb", ".map",
}
PRIORITY = [re.compile(p) for p in (
    r"(^|/)package\.json$", r"^\.vscode/", r"^\.devcontainer", r"^\.claude/", r"^\.cursor/",
    r"^\.(husky|githooks|git-hooks)/", r"(^|/)lefthook", r"pre-commit-config", r"(^|/)\.gitmodules$",
    r"(^|/)setup\.py$", r"(^|/)(Makefile|install\.sh|setup\.sh)$",
)]


class FetchError(Exception):
    pass


class RateLimited(FetchError):
    pass


def _check(r):
    if r.status_code in (403, 429) and r.headers.get("x-ratelimit-remaining") == "0":
        raise RateLimited("Rate limit GitHub API habis (set GITHUB_TOKEN, atau pakai --bare)")
    if r.status_code == 404:
        raise FetchError("Repo tidak ditemukan / privat (butuh GITHUB_TOKEN)")
    if r.status_code >= 400:
        raise FetchError(f"GitHub API membalas HTTP {r.status_code}")


_SEG = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")


def parse_repo_url(url: str, allowed_hosts):
    p = urlparse(url.strip())
    if p.scheme != "https" or (p.hostname or "").lower() not in allowed_hosts:
        raise FetchError(f"URL ditolak: hanya https ke {sorted(allowed_hosts)}")
    if p.username or p.password or p.query or p.fragment or p.params:
        raise FetchError("URL ditolak: kredensial/query/fragment tidak diizinkan")
    parts = [x for x in p.path.split("/") if x]
    if len(parts) < 2:
        raise FetchError("URL harus berbentuk https://host/owner/repo")
    owner, repo = parts[0], re.sub(r"\.git$", "", parts[1])
    for seg in (owner, repo):
        if not _SEG.match(seg) or seg in (".", ".."):
            raise FetchError(f"Nama owner/repo tidak valid: {seg!r}")
    host = p.hostname.lower()
    return host, owner, repo, f"https://{host}/{owner}/{repo}.git"


def _prio(path):
    for i, rx in enumerate(PRIORITY):
        if rx.search(path):
            return 0
    return 1 if "/" not in path else 2


def _select(entries, limits, meta):
    """entries: dict(path, mode, size, sha). Terapkan batas & prioritas."""
    keep, total = [], 0
    for e in sorted(entries, key=lambda e: (_prio(e["path"]), e.get("size", 0))):
        ext = posixpath.splitext(e["path"])[1].lower()
        if e["mode"] == "120000":
            meta["symlinks"].append(e["path"]); continue
        if e["mode"] == "160000":
            meta["submodules"].append(e["path"]); continue
        if ext in BINARY_EXT:
            continue
        if e.get("size", 0) > limits["max_file_bytes"]:
            meta["skipped_large"] += 1; continue
        if len(keep) >= limits["max_files"] or total + e.get("size", 0) > limits["max_total_bytes"]:
            meta["truncated"] = True; break
        total += e.get("size", 0)
        keep.append(e)
    return keep


def _decode(b: bytes):
    if b"\x00" in b[:8000]:
        return None
    return b.decode("utf-8", errors="replace")


def _new_meta():
    return {"symlinks": [], "submodules": [], "skipped_large": 0, "truncated": False, "notes": []}


def fetch_github(url, cfg, token=None):
    lim = cfg["limits"]
    host, owner, repo, _ = parse_repo_url(url, cfg["allowed_repo_hosts"])
    if host != "github.com":
        raise FetchError("fetch_github hanya untuk github.com; pakai --bare untuk host lain")
    s = requests.Session()
    s.headers["Accept"] = "application/vnd.github+json"
    s.headers["User-Agent"] = "pregate-scanner"
    if token:
        s.headers["Authorization"] = f"Bearer {token}"
    t = lim["timeout"]
    try:
        r = s.get(f"https://api.github.com/repos/{owner}/{repo}", timeout=t)
        _check(r)
        branch = r.json()["default_branch"]
        r = s.get(f"https://api.github.com/repos/{owner}/{repo}/git/trees/{quote(branch, safe='')}",
              params={"recursive": "1"}, timeout=t)
        _check(r)
    except requests.RequestException as exc:
        raise FetchError(f"Gagal menghubungi GitHub API: {exc}")
    tree = r.json()
    meta = _new_meta()
    meta["branch"] = branch
    if tree.get("truncated"):
        meta["truncated"] = True
        meta["notes"].append("Tree dipotong oleh GitHub API (repo sangat besar)")
    entries = [{"path": x["path"], "mode": x["mode"], "size": x.get("size", 0), "sha": x["sha"]}
               for x in tree["tree"] if x["type"] in ("blob", "commit")]
    keep = _select(entries, lim, meta)

    def get(e):
        raw = f"https://raw.githubusercontent.com/{owner}/{repo}/{quote(branch, safe='')}/{quote(e['path'])}"
        try:
            rr = requests.get(raw, timeout=t, headers={"User-Agent": "pregate-scanner"})
            if rr.status_code != 200:
                return None
            text = _decode(rr.content[: lim["max_file_bytes"]])
            return RepoFile(e["path"], text, e["mode"]) if text is not None else None
        except requests.RequestException:
            return None

    with ThreadPoolExecutor(max_workers=lim["workers"]) as ex:
        files = [f for f in ex.map(get, keep) if f]
    return files, meta


_GIT_ENV = {
    "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
    "GIT_ASKPASS": "echo", "GIT_LFS_SKIP_SMUDGE": "1",
}


def _git(args, cwd=None, inp=None, timeout=120):
    env = {**os.environ, **_GIT_ENV}
    return subprocess.run(["git", *args], cwd=cwd, input=inp, capture_output=True,
                          timeout=timeout, env=env, check=True)


def fetch_bare(url, cfg):
    lim = cfg["limits"]
    _, _, _, clone_url = parse_repo_url(url, cfg["allowed_repo_hosts"])
    tmp = tempfile.mkdtemp(prefix="pregate_")
    try:
        gd = os.path.join(tmp, "r.git")
        _git(["-c", f"core.hooksPath={os.devnull}", "-c", "protocol.file.allow=never",
              "-c", "protocol.ext.allow=never", "clone", "--bare", "--depth", "1", "--no-tags",
              f"--filter=blob:limit={lim['max_file_bytes']}", "--", clone_url, gd], timeout=180)
        out = _git(["--git-dir", gd, "ls-tree", "-r", "-z", "-l", "HEAD"]).stdout.decode("utf-8", "replace")
        entries = []
        for rec in filter(None, out.split("\0")):
            meta_part, path = rec.split("\t", 1)
            mode, typ, sha, size = meta_part.split()
            entries.append({"path": path, "mode": mode, "sha": sha,
                            "size": 0 if size == "-" else int(size)})
        meta = _new_meta()
        keep = _select(entries, lim, meta)
        files = []
        if keep:
            raw = _git(["--git-dir", gd, "cat-file", "--batch"],
                       inp="".join(e["sha"] + "\n" for e in keep).encode()).stdout
            pos = 0
            for e in keep:
                nl = raw.index(b"\n", pos)
                hdr = raw[pos:nl].split()
                if len(hdr) < 3 or hdr[1] == b"missing":
                    pos = nl + 1; continue
                size = int(hdr[2])
                body = raw[nl + 1: nl + 1 + size]
                pos = nl + 1 + size + 1
                text = _decode(body)
                if text is not None:
                    files.append(RepoFile(e["path"], text, e["mode"]))
        return files, meta
    except subprocess.SubprocessError as exc:
        raise FetchError(f"git gagal: {exc}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def fetch_local(root, cfg):
    lim = cfg["limits"]
    root = os.path.abspath(root)
    entries, meta = [], _new_meta()
    for dp, dn, fn in os.walk(root):
        dn[:] = [d for d in dn if d != ".git"]
        for name in fn:
            full = os.path.join(dp, name)
            rel = os.path.relpath(full, root).replace(os.sep, "/")
            if os.path.islink(full):
                meta["symlinks"].append(rel); continue
            st = os.stat(full)
            mode = "100755" if st.st_mode & 0o111 else "100644"
            entries.append({"path": rel, "mode": mode, "size": st.st_size, "sha": ""})
    files = []
    for e in _select(entries, lim, meta):
        with open(os.path.join(root, e["path"]), "rb") as fh:
            text = _decode(fh.read(lim["max_file_bytes"]))
        if text is not None:
            files.append(RepoFile(e["path"], text, e["mode"]))
    return files, meta


def safe_clone(url, dest, cfg):
    """Clone final setelah lolos gate: hook & submodule dimatikan."""
    _, _, _, clone_url = parse_repo_url(url, cfg["allowed_repo_hosts"])
    _git(["clone", "-c", f"core.hooksPath={os.devnull}", "-c", "protocol.file.allow=never",
          "-c", "protocol.ext.allow=never", "--no-recurse-submodules", "--", clone_url, dest],
         timeout=600)
