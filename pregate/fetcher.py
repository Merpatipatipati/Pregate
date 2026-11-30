"""Pengambil file TANPA checkout & tanpa menjalankan apa pun dari repo target.

Tiga mode:
  fetch_bare   : bare clone terisolasi di sandbox lalu ekstraksi objek via ls-tree/cat-file
  fetch_github : API tree + raw.githubusercontent.com (tanpa git lokal)
  fetch_local  : pindai folder lokal (untuk pengujian / repo yang sudah diunduh)
"""
import os
import posixpath
import re
import subprocess
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import quote, urlparse

import requests

from .models import RepoFile
from .sandbox import IsolatedSandbox, SandboxPathError, ensure_within_root, sanitize_repo_path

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

_SAFE_ENV_KEYS = (
    "PATH", "LANG", "LC_ALL", "LC_CTYPE", "TMPDIR",
    "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
    "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy",
)
_SEG = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
_MAX_URL_LEN = 2048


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


def parse_repo_url(url: str, allowed_hosts):
    if not isinstance(url, str):
        raise FetchError("URL harus berupa string")
    cleaned = url.strip()
    if not cleaned or len(cleaned) > _MAX_URL_LEN:
        raise FetchError("URL kosong atau terlalu panjang")
    if cleaned.startswith("-") or any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in cleaned):
        raise FetchError("URL ditolak: mengandung karakter tidak valid")

    p = urlparse(cleaned)
    try:
        _ = p.port
    except ValueError as exc:
        raise FetchError("URL ditolak: port tidak valid") from exc

    allowed = {h.lower() for h in allowed_hosts}
    host = (p.hostname or "").lower()
    if p.scheme != "https" or host not in allowed:
        raise FetchError(f"URL ditolak: hanya https ke {sorted(allowed)}")
    if p.query or p.fragment or p.params or p.netloc.lower() != host:
        raise FetchError("URL ditolak: kredensial/port/query/fragment tidak diizinkan")

    parts = [x for x in p.path.split("/") if x]
    if len(parts) != 2:
        raise FetchError("URL harus berbentuk https://host/owner/repo")

    owner = parts[0]
    raw_repo = parts[1]
    repo = raw_repo[:-4] if raw_repo.endswith(".git") else raw_repo
    for seg in (owner, repo):
        if not _SEG.match(seg) or seg in (".", "..") or seg.startswith("-"):
            raise FetchError(f"Nama owner/repo tidak valid: {seg!r}")

    return host, owner, repo, f"https://{host}/{owner}/{repo}.git"


def _prio(path):
    for rx in PRIORITY:
        if rx.search(path):
            return 0
    return 1 if "/" not in path else 2


def _select(entries, limits, meta):
    """Terapkan prioritas, filter symlink/submodule/biner, dan batas ukuran/jumlah berkas."""
    fail_on_limit = limits.get("fail_on_limit", True)
    if fail_on_limit and len(entries) > limits["max_files"]:
        raise FetchError(
            f"Jumlah berkas repositori ({len(entries)}) melebihi batas maksimal ({limits['max_files']})"
        )

    keep, total = [], 0
    for e in sorted(entries, key=lambda item: (_prio(item["path"]), item.get("size", 0), item["path"])):
        ext = posixpath.splitext(e["path"])[1].lower()
        if e["mode"] == "120000":
            meta["symlinks"].append(e["path"])
            continue
        if e["mode"] == "160000":
            meta["submodules"].append(e["path"])
            continue
        if ext in BINARY_EXT:
            continue
        size = e.get("size", 0)
        if size > limits["max_file_bytes"]:
            meta["skipped_large"] += 1
            continue
        if total + size > limits["max_total_bytes"]:
            if fail_on_limit:
                raise FetchError(
                    f"Ukuran total repositori melebihi batas maksimal ({limits['max_total_bytes']} byte)"
                )
            meta["truncated"] = True
            break
        if len(keep) >= limits["max_files"]:
            meta["truncated"] = True
            break
        total += size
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

    headers = {"Accept": "application/vnd.github+json", "User-Agent": "pregate-scanner"}
    if token:
        headers["Authorization"] = f"Bearer {token}"

    s = requests.Session()
    s.headers.update(headers)
    t = lim["timeout"]
    try:
        r = s.get(f"https://api.github.com/repos/{owner}/{repo}", timeout=t)
        _check(r)
        branch = r.json()["default_branch"]
        r = s.get(
            f"https://api.github.com/repos/{owner}/{repo}/git/trees/{quote(branch, safe='')}",
            params={"recursive": "1"},
            timeout=t,
        )
        _check(r)
        tree = r.json()
    except requests.RequestException as exc:
        raise FetchError(f"Gagal menghubungi GitHub API: {exc}") from exc
    finally:
        s.close()

    meta = _new_meta()
    meta["branch"] = branch
    if tree.get("truncated"):
        if lim.get("fail_on_limit", True):
            raise FetchError("Tree GitHub API terpotong (repositori melebihi batas)")
        meta["truncated"] = True
        meta["notes"].append("Tree dipotong oleh GitHub API (repo sangat besar)")

    entries = []
    for x in tree.get("tree", []):
        if x.get("type") not in ("blob", "commit"):
            continue
        try:
            clean_path = sanitize_repo_path(x["path"])
        except SandboxPathError as exc:
            raise FetchError(f"Path objek tidak aman dari GitHub API: {exc}") from exc
        entries.append({"path": clean_path, "mode": x["mode"], "size": x.get("size", 0), "sha": x["sha"]})

    keep = _select(entries, lim, meta)
    raw_headers = {"User-Agent": "pregate-scanner"}
    if token:
        raw_headers["Authorization"] = f"Bearer {token}"

    def get(e):
        raw = f"https://raw.githubusercontent.com/{owner}/{repo}/{quote(branch, safe='')}/{quote(e['path'])}"
        try:
            rr = requests.get(raw, timeout=t, headers=raw_headers)
            if rr.status_code != 200:
                return None
            text = _decode(rr.content[: lim["max_file_bytes"]])
            return RepoFile(e["path"], text, e["mode"]) if text is not None else None
        except requests.RequestException:
            return None

    with ThreadPoolExecutor(max_workers=lim["workers"]) as ex:
        files = [f for f in ex.map(get, keep) if f]
    return files, meta


def _safe_git_env(no_lazy_fetch: bool = False) -> dict[str, str]:
    env = {k: os.environ[k] for k in _SAFE_ENV_KEYS if k in os.environ}
    env.update({
        "GIT_TERMINAL_PROMPT": "0",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_ASKPASS": "",
        "GIT_SSH_COMMAND": "false",
        "GIT_LFS_SKIP_SMUDGE": "1",
        "GIT_ALLOW_PROTOCOL": "https",
    })
    if no_lazy_fetch:
        env["GIT_NO_LAZY_FETCH"] = "1"
    return env


def _hardened_git_config(hooks_path: str | None = None) -> list[str]:
    return [
        "-c", f"core.hooksPath={hooks_path or os.devnull}",
        "-c", "core.symlinks=false",
        "-c", "core.fsmonitor=false",
        "-c", "core.autocrlf=false",
        "-c", "submodule.recurse=false",
        "-c", "protocol.allow=never",
        "-c", "protocol.https.allow=always",
        "-c", "http.followRedirects=false",
        "-c", "credential.helper=",
    ]


def _git(args, cwd=None, inp=None, timeout=120, hooks_path=None, no_lazy_fetch=False):
    cmd = ["git", *_hardened_git_config(hooks_path), *args]
    return subprocess.run(
        cmd,
        cwd=cwd,
        input=inp,
        capture_output=True,
        timeout=timeout,
        env=_safe_git_env(no_lazy_fetch=no_lazy_fetch),
        check=True,
    )


def _check_bare_repo_size(gd: str, limits: dict, hooks_path: str | None = None) -> None:
    if not limits.get("fail_on_limit", True):
        return
    res = _git(
        ["--git-dir", gd, "count-objects", "-v"],
        timeout=limits["timeout"],
        hooks_path=hooks_path,
        no_lazy_fetch=True,
    )
    kib = 0
    for line in res.stdout.decode("utf-8", "replace").splitlines():
        if line.startswith(("size:", "size-pack:")):
            try:
                kib += int(line.split(":", 1)[1].strip())
            except ValueError:
                pass
    max_repo_bytes = limits.get("max_repo_bytes", limits["max_total_bytes"] * 2)
    if kib * 1024 > max_repo_bytes:
        raise FetchError(f"Ukuran repositori bare ({kib * 1024} byte) melebihi batas ({max_repo_bytes} byte)")


def _extract_from_bare_git_dir(gd: str, cfg: dict, hooks_path: str | None = None):
    lim = cfg["limits"]
    _check_bare_repo_size(gd, lim, hooks_path=hooks_path)

    out = _git(
        ["--git-dir", gd, "ls-tree", "-r", "-z", "-l", "HEAD"],
        timeout=lim["timeout"],
        hooks_path=hooks_path,
        no_lazy_fetch=True,
    ).stdout.decode("utf-8", "replace")

    entries = []
    for rec in filter(None, out.split("\0")):
        if "\t" not in rec:
            raise FetchError("Format entri ls-tree tidak valid")
        meta_part, raw_path = rec.split("\t", 1)
        cols = meta_part.split()
        if len(cols) < 4:
            raise FetchError("Metadata entri ls-tree tidak lengkap")
        mode, _typ, sha, size = cols[0], cols[1], cols[2], cols[3]
        try:
            clean_path = sanitize_repo_path(raw_path)
        except SandboxPathError as exc:
            raise FetchError(f"Path objek Git tidak aman: {exc}") from exc
        entries.append({
            "path": clean_path,
            "mode": mode,
            "sha": sha,
            "size": 0 if size == "-" else int(size),
        })

    meta = _new_meta()
    keep = _select(entries, lim, meta)
    files = []
    if keep:
        batch_input = "".join(f"{e['sha']}\n" for e in keep).encode("ascii")
        raw = _git(
            ["--git-dir", gd, "cat-file", "--batch"],
            inp=batch_input,
            timeout=lim["timeout"],
            hooks_path=hooks_path,
            no_lazy_fetch=True,
        ).stdout
        pos = 0
        for e in keep:
            nl = raw.index(b"\n", pos)
            hdr = raw[pos:nl].split()
            if len(hdr) < 3 or hdr[1] == b"missing":
                pos = nl + 1
                continue
            size = int(hdr[2])
            body = raw[nl + 1: nl + 1 + size]
            pos = nl + 1 + size + 1
            if hdr[1] != b"blob" or size > lim["max_file_bytes"]:
                continue
            text = _decode(body)
            if text is not None:
                files.append(RepoFile(e["path"], text, e["mode"]))
    return files, meta


def fetch_bare(url, cfg):
    lim = cfg["limits"]
    _, _, _, clone_url = parse_repo_url(url, cfg["allowed_repo_hosts"])
    clone_timeout = lim.get("clone_timeout", max(lim["timeout"], 60))

    with IsolatedSandbox() as sb:
        try:
            _git(
                [
                    "clone", "--bare", "--depth", "1", "--no-tags", "--single-branch",
                    "--no-recurse-submodules", f"--filter=blob:limit={lim['max_file_bytes']}",
                    "--", clone_url, sb.git_dir,
                ],
                timeout=clone_timeout,
                hooks_path=sb.hooks_dir,
            )
            return _extract_from_bare_git_dir(sb.git_dir, cfg, hooks_path=sb.hooks_dir)
        except subprocess.TimeoutExpired as exc:
            raise FetchError(f"Waktu pengambilan repositori terlampaui ({clone_timeout}s)") from exc
        except subprocess.SubprocessError as exc:
            raise FetchError(f"git gagal: {exc}") from exc


def fetch_local(root, cfg):
    lim = cfg["limits"]
    if not os.path.isdir(root):
        raise FetchError(f"Direktori lokal tidak ditemukan: {root}")
    real_root = os.path.realpath(root)
    entries, meta = [], _new_meta()

    for dp, dn, fn in os.walk(real_root, followlinks=False):
        kept_dirs = []
        for d in dn:
            if d == ".git":
                continue
            full_dir = os.path.join(dp, d)
            if os.path.islink(full_dir):
                rel_dir = os.path.relpath(full_dir, real_root).replace(os.sep, "/")
                meta["symlinks"].append(rel_dir)
                continue
            kept_dirs.append(d)
        dn[:] = kept_dirs

        for name in fn:
            full = os.path.join(dp, name)
            rel = os.path.relpath(full, real_root).replace(os.sep, "/")
            if os.path.islink(full):
                meta["symlinks"].append(rel)
                continue
            try:
                clean_rel = sanitize_repo_path(rel)
                safe_full = ensure_within_root(real_root, full)
            except SandboxPathError as exc:
                raise FetchError(f"Path lokal tidak aman: {exc}") from exc
            st = os.stat(safe_full)
            mode = "100755" if st.st_mode & 0o111 else "100644"
            entries.append({"path": clean_rel, "mode": mode, "size": st.st_size, "sha": ""})

    files = []
    for e in _select(entries, lim, meta):
        with open(os.path.join(real_root, e["path"]), "rb") as fh:
            text = _decode(fh.read(lim["max_file_bytes"]))
        if text is not None:
            files.append(RepoFile(e["path"], text, e["mode"]))
    return files, meta


def _validate_clone_dest(dest: str) -> str:
    if not isinstance(dest, str) or not dest.strip():
        raise FetchError("Tujuan clone tidak boleh kosong")
    if dest.startswith("-") or "\x00" in dest or any(ord(ch) < 32 for ch in dest):
        raise FetchError(f"Tujuan clone tidak valid: {dest!r}")
    abs_dest = os.path.abspath(dest)
    if os.path.exists(abs_dest):
        if not os.path.isdir(abs_dest) or os.listdir(abs_dest):
            raise FetchError(f"Tujuan clone sudah ada dan tidak kosong: {dest}")
    return abs_dest


def safe_clone(url, dest, cfg):
    """Clone final setelah lolos gate: hook, symlink, dan submodule dimatikan."""
    _, _, _, clone_url = parse_repo_url(url, cfg["allowed_repo_hosts"])
    abs_dest = _validate_clone_dest(dest)
    timeout = cfg["limits"].get("safe_clone_timeout", 600)
    try:
        _git(
            ["clone", "--no-recurse-submodules", "--", clone_url, abs_dest],
            timeout=timeout,
            hooks_path=os.devnull,
        )
    except subprocess.TimeoutExpired as exc:
        raise FetchError(f"Waktu safe-clone terlampaui ({timeout}s)") from exc
    except subprocess.SubprocessError as exc:
        raise FetchError(f"safe-clone gagal: {exc}") from exc
