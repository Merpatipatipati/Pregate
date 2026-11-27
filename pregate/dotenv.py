"""Pemuat .env minimal (tanpa dependensi). Variabel yang sudah ada di environment TIDAK ditimpa."""
import os
from pathlib import Path

ALLOWED = {"VT_API_KEY", "GITHUB_TOKEN"}
PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _parse(text):
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[7:].lstrip()
        key, _, val = line.partition("=")
        key, val = key.strip(), val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in "\"'":
            val = val[1:-1]
        elif " #" in val:
            val = val.split(" #", 1)[0].rstrip()
        yield key, val


def load_dotenv(extra_path=None):
    """Cari .env di: path eksplisit, folder kerja, lalu root proyek. Kembalikan file yang dimuat."""
    candidates = [Path(extra_path)] if extra_path else []
    candidates += [Path.cwd() / ".env", PROJECT_ROOT / ".env"]
    loaded = []
    for p in candidates:
        if p.is_file():
            for k, v in _parse(p.read_text(encoding="utf-8", errors="ignore")):
                if k in ALLOWED and v and k not in os.environ:
                    os.environ[k] = v
            loaded.append(str(p))
    return loaded
