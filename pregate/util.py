import json
import math
import re
from collections import Counter

DOC_PATH = re.compile(r"(^|/)(docs?|tests?|__tests__|fixtures?|examples?|samples?|spec)/|\.(md|rst|txt)$", re.I)
SKIP_PATH = re.compile(
    r"(^|/)(node_modules|dist|build|vendor|third_party|\.git)/|\.min\.(js|css)$|\.map$|"
    r"(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|Cargo\.lock|composer\.lock|go\.sum)$",
    re.I,
)


def strip_jsonc(s: str) -> str:
    """Hapus komentar // dan /* */ (menghormati string) lalu trailing comma."""
    out, i, n, in_str = [], 0, len(s), False
    while i < n:
        c = s[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(s[i + 1]); i += 2; continue
            if c == '"':
                in_str = False
            i += 1; continue
        if c == '"':
            in_str = True; out.append(c); i += 1; continue
        if c == "/" and i + 1 < n and s[i + 1] == "/":
            while i < n and s[i] != "\n":
                i += 1
            continue
        if c == "/" and i + 1 < n and s[i + 1] == "*":
            j = s.find("*/", i + 2)
            i = n if j == -1 else j + 2
            continue
        out.append(c); i += 1
    return re.sub(r",(\s*[}\]])", r"\1", "".join(out))


def load_jsonc(text: str):
    try:
        return json.loads(strip_jsonc(text.lstrip("\ufeff")))
    except (ValueError, RecursionError):
        return None


def iter_strings(obj):
    if isinstance(obj, str):
        yield obj
    elif isinstance(obj, dict):
        for v in obj.values():
            yield from iter_strings(v)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            yield from iter_strings(v)


def shannon(data) -> float:
    if not data:
        return 0.0
    c = Counter(data)
    n = len(data)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def line_of(text: str, idx: int) -> int:
    return text.count("\n", 0, idx) + 1


def clip(s: str, n: int = 160) -> str:
    s = " ".join(s.split())
    return s if len(s) <= n else s[:n] + "…"


def host_matches(host: str, domains) -> bool:
    host = (host or "").lower().rstrip(".")
    return any(host == d or host.endswith("." + d) for d in domains)


def find_key_line(text: str, key: str) -> int:
    m = re.search(r'"%s"\s*:' % re.escape(key), text)
    return line_of(text, m.start()) if m else 1
