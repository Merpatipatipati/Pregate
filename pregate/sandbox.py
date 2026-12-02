"""Isolasi sandbox sementara dan penjagaan path traversal untuk akuisisi pre-clone."""
import os
import re
import shutil
import stat
import tempfile

_WIN_DRIVE_RE = re.compile(r"^[A-Za-z]:")


class SandboxPathError(ValueError):
    """Dilempar saat path objek repositori atau target lokal melanggar batas keamanan."""


def sanitize_repo_path(raw_path: str) -> str:
    """Validasi dan normalkan path relatif objek Git agar bebas path traversal."""
    if not isinstance(raw_path, str) or not raw_path:
        raise SandboxPathError("Path objek repositori kosong")
    if "\x00" in raw_path or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_path):
        raise SandboxPathError(f"Path mengandung karakter kontrol/null: {raw_path!r}")
    if "\\" in raw_path or _WIN_DRIVE_RE.match(raw_path):
        raise SandboxPathError(f"Path tidak diizinkan (backslash/drive prefix): {raw_path!r}")
    if raw_path.startswith("/"):
        raise SandboxPathError(f"Path absolut tidak diizinkan: {raw_path!r}")

    parts = raw_path.split("/")
    for part in parts:
        if part in ("", ".", ".."):
            raise SandboxPathError(f"Komponen path traversal tidak valid: {raw_path!r}")
        if part.lower() == ".git":
            raise SandboxPathError(f"Komponen '.git' di dalam tree tidak diizinkan: {raw_path!r}")
    return "/".join(parts)


def ensure_within_root(root: str, target: str) -> str:
    """Pastikan target (setelah resolusi symlink) berada di dalam root."""
    real_root = os.path.realpath(root)
    real_target = os.path.realpath(target)
    try:
        common = os.path.commonpath([real_root, real_target])
    except ValueError as exc:
        raise SandboxPathError(f"Target berada di luar root sandbox: {target!r}") from exc
    if common != real_root or real_target == real_root:
        raise SandboxPathError(f"Path escape terdeteksi di luar {real_root!r}: {real_target!r}")
    return real_target


def _force_remove_readonly(func, path, exc_info):
    """Handler pembersihan untuk berkas objek Git (.git/objects/pack) yang bersifat read-only."""
    try:
        parent = os.path.dirname(path)
        if os.path.exists(parent):
            os.chmod(parent, stat.S_IRWXU)
        if os.path.exists(path):
            os.chmod(path, stat.S_IRWXU)
        func(path)
    except OSError:
        pass


def rmtree_safe(path: str) -> None:
    """Hapus direktori sementara secara menyeluruh termasuk berkas read-only."""
    if not path or not os.path.exists(path):
        return
    shutil.rmtree(path, onexc=lambda fn, p, exc: _force_remove_readonly(fn, p, exc))


class IsolatedSandbox:
    """Direktori sandbox sementara terisolasi (0700) dengan pembersihan otomatis."""

    def __init__(self, prefix: str = "pregate_"):
        self.prefix = prefix
        self.root: str | None = None
        self.git_dir: str | None = None
        self.hooks_dir: str | None = None
        self.cleaned: bool = False

    def __enter__(self) -> "IsolatedSandbox":
        self.root = tempfile.mkdtemp(prefix=self.prefix)
        os.chmod(self.root, 0o700)
        self.hooks_dir = os.path.join(self.root, "_empty_hooks")
        os.makedirs(self.hooks_dir, exist_ok=True)
        os.chmod(self.hooks_dir, 0o555)
        self.git_dir = os.path.join(self.root, "r.git")
        self.cleaned = False
        return self

    def cleanup(self) -> None:
        if not self.root:
            return
        if self.hooks_dir and os.path.exists(self.hooks_dir):
            try:
                os.chmod(self.hooks_dir, 0o700)
            except OSError:
                pass
        rmtree_safe(self.root)
        self.cleaned = not os.path.exists(self.root)

    def __exit__(self, exc_type, exc, tb) -> None:
        self.cleanup()
