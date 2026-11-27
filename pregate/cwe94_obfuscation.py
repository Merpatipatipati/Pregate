"""CWE-94 Improper Control of Generation of Code: payload ter-encode yang mengalir ke eksekusi dinamis.

Alur: temukan literal ter-encode -> decode STATIS (tidak pernah dieksekusi) -> klasifikasi ->
      cek sink eksekusi di sekitarnya -> pindai ulang hasil decode (rekursif, maks 3 level).
"""
import ast
import base64
import binascii
import posixpath
import re
import zlib

from .models import Finding, lower
from .signals import analyze, URL_RE
from .util import clip, line_of, shannon

CODE_EXT = {".js", ".mjs", ".cjs", ".ts", ".jsx", ".tsx", ".py", ".sh", ".bash", ".zsh", ".ps1", ".bat",
            ".cmd", ".rb", ".php", ".pl", ".yml", ".yaml", ".json", ".html", ".htm", ".vue"}
SKIP_PATH = re.compile(r"(^|/)(node_modules|dist|build|vendor|third_party|\.git)/|\.min\.(js|css)$|\.map$|"
                       r"(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|Cargo\.lock|composer\.lock)$", re.I)
DOC_PATH = re.compile(r"(^|/)(docs?|tests?|__tests__|fixtures?|examples?|samples?|spec)/|\.(md|rst|txt)$", re.I)

B64 = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{40,}={0,2}(?![A-Za-z0-9+/=])")
HEX_ESC = re.compile(r"(?:\\x[0-9a-fA-F]{2}){8,}")
HEX_0X = re.compile(r"(?:0x[0-9a-fA-F]{2}\s*,\s*){12,}0x[0-9a-fA-F]{2}")
FROMCHAR = re.compile(r"String\.fromCharCode\s*\(\s*((?:\d+\s*,\s*){8,}\d+)")
DECODERS = re.compile(
    r"\batob\s*\(|Buffer\.from\s*\([^)]*['\"](?:base64|hex)['\"]|\bbase64\s+(?:-d|--decode|-D)|FromBase64String|"
    r"b64decode|bytes\.fromhex|unhexlify|codecs\.decode|zlib\.decompress|String\.fromCharCode", re.I)
SINKS = re.compile(
    r"\beval\s*\(|\bnew\s+Function\s*\(|(?<![\w.])Function\s*\(|\bexecSync?\s*\(|\bspawn(?:Sync)?\s*\(|child_process|"
    r"\bvm\.run\w+|\bos\.system\s*\(|\bsubprocess\.\w+\s*\(|(?<![\w.])exec\s*\(|\|\s*(?:ba|z)?sh\b|"
    r"\bsetTimeout\s*\(\s*['\"]|Invoke-Expression|\biex\b", re.I)
IPV4_SIMPLE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w]|\.\d)")
BIDI = re.compile("[\u202a-\u202e\u2066-\u2069]")
ZERO_W = re.compile("[\u200b-\u200d\u2060]")
MAGIC = [(b"\x89PNG", "binary"), (b"\xff\xd8\xff", "binary"), (b"GIF8", "binary"), (b"%PDF", "binary"),
         (b"PK\x03\x04", "binary"), (b"wOFF", "binary"), (b"\x00\x01\x00\x00", "binary"), (b"OTTO", "binary"),
         (b"RIFF", "binary"), (b"MZ", "exe"), (b"\x7fELF", "exe")]


def _b64(raw):
    try:
        pad = "=" * (-len(raw) % 4)
        return base64.b64decode(raw + pad, validate=False)
    except (binascii.Error, ValueError):
        return None


def _classify(dec: bytes):
    """-> (kind, text|None). kind: text | binary | exe | blob"""
    if not dec or len(dec) < 12:
        return "empty", None
    if dec[:2] == b"\x1f\x8b" or dec[:1] == b"\x78":
        try:
            inner = zlib.decompress(dec, 15 + 32)[:200000]
            k, t = _classify(inner)
            if k == "text":
                return k, t
        except zlib.error:
            pass
    for sig, k in MAGIC:
        if dec.startswith(sig):
            return k, None
    printable = sum(1 for b in dec if 32 <= b < 127 or b in (9, 10, 13))
    if printable / len(dec) >= 0.92:
        return "text", dec.decode("utf-8", errors="replace")
    return "blob", None


def _near(lines, ln, rx, n=3):
    lo, hi = max(0, ln - 1 - n), min(len(lines), ln + n)
    return any(rx.search(lines[i]) for i in range(lo, hi))


def _payload_signal(text):
    fl = analyze(text)
    sig = []
    if fl.pipe_shell: sig.append("download|shell")
    elif fl.download: sig.append("download")
    if fl.interp_url: sig.append("interpreter+url")
    if fl.ps_suspicious: sig.append("powershell-suspicious")
    if SINKS.search(text): sig.append("exec-sink")
    if URL_RE.search(text): sig.append("url")
    if IPV4_SIMPLE.search(text): sig.append("ip")
    return sig


def scan(files, cfg):
    findings, blobs = [], []
    for f in files:
        ext = posixpath.splitext(f.path)[1].lower()
        in_hook = re.match(r"^\.(husky|githooks)/", f.path) is not None
        if (ext not in CODE_EXT and not in_hook) or SKIP_PATH.search(f.path):
            continue
        low = bool(DOC_PATH.search(f.path))
        fs, bs = _scan_text(f.text, f.path, 0, low)
        findings += fs
        blobs += bs
        findings += _unicode(f, low)
        if ext == ".py":
            findings += _py_ast(f, low)
    return findings, blobs


def _candidates(text):
    c = []
    for m in B64.finditer(text):
        raw = m.group()
        if "data:" in text[max(0, m.start() - 40): m.start()].lower():
            continue
        if len(set(raw)) < 16:
            continue
        dec = _b64(raw)
        if dec is not None:
            c.append((line_of(text, m.start()), "base64", raw, dec, True))
    for m in HEX_ESC.finditer(text):
        dec = bytes(int(x, 16) for x in re.findall(r"\\x([0-9a-fA-F]{2})", m.group()))
        c.append((line_of(text, m.start()), "hex-escape", m.group(), dec, False))
    for m in HEX_0X.finditer(text):
        dec = bytes(int(x, 16) for x in re.findall(r"0x([0-9a-fA-F]{2})", m.group()))
        c.append((line_of(text, m.start()), "hex-array", m.group(), dec, False))
    for m in FROMCHAR.finditer(text):
        try:
            dec = "".join(chr(int(x)) for x in re.findall(r"\d+", m.group(1))).encode("utf-8", "ignore")
        except (ValueError, OverflowError):
            continue
        c.append((line_of(text, m.start()), "fromCharCode", m.group(), dec, False))
    return c


def _scan_text(text, path, depth, low):
    lines = text.split("\n")
    findings, blobs = [], []
    for ln, kind, raw, dec, needs_decoder in _candidates(text):
        cls, dtext = _classify(dec)
        if cls in ("empty", "binary"):
            continue
        sink = _near(lines, ln, SINKS)
        decoder = (not needs_decoder) or _near(lines, ln, DECODERS)
        sev = rid = reason = None
        sig = []
        if cls == "text":
            sig = _payload_signal(dtext)
            blobs.append((path, ln, dtext))
            if sig and sink and decoder:
                rid, sev, reason = "R94_DECODE_TO_EXEC", "HIGH", f"Payload {kind} ter-decode berisi [{', '.join(sig)}] dan mengalir ke eksekusi dinamis."
            elif sig and decoder and ("download" in sig or "download|shell" in sig or "interpreter+url" in sig
                                      or "powershell-suspicious" in sig):
                rid, sev, reason = "R94_ENCODED_PAYLOAD", "MEDIUM", f"Payload {kind} ter-decode berisi [{', '.join(sig)}] (belum terlihat sink di dekatnya)."
            elif sink and decoder and kind != "base64":
                rid, sev, reason = "R94_DECODE_NEAR_EXEC", "LOW", f"Literal {kind} dekat eksekusi dinamis; isi tidak berpola jahat."
            if depth < 3 and (sig or sink):
                sub, sub_blobs = _scan_text(dtext, path, depth + 1, low)
                for s in sub:
                    s.line = ln
                    s.reason += f" (di dalam payload ter-decode level {depth + 1})"
                findings += sub
                blobs += [(p, ln, t) for p, _, t in sub_blobs]
        elif cls == "exe" and decoder:
            rid, sev, reason = "R94_EMBEDDED_EXECUTABLE", "MEDIUM", f"Literal {kind} ter-decode berupa berkas executable (PE/ELF)."
        elif cls == "blob" and sink and decoder and len(dec) > 200 and shannon(dec) > 6.5:
            rid, sev, reason = "R94_ENCRYPTED_BLOB_EXEC", "MEDIUM", f"Blob {kind} entropi tinggi ({shannon(dec):.1f}) didecode di dekat eksekusi dinamis."
        if rid:
            if low:
                sev = lower(sev)
            findings.append(Finding(rid, "CWE-94", sev, "high" if sev in ("HIGH", "CRITICAL") else "medium",
                                    path, ln, clip(raw, 80) + (" -> " + clip(dtext, 100) if dtext else ""), reason,
                                    extra={"depth": depth, "encoding": kind}))
    return findings, blobs


# ---------------------------------------------------------------- Python AST
EXEC_FUNCS = {"exec", "eval", "os.system", "os.popen", "subprocess.run", "subprocess.Popen",
              "subprocess.call", "subprocess.check_output", "subprocess.check_call"}
DEC_FUNCS = {"b64decode", "decodebytes", "b32decode", "b16decode", "a2b_base64", "unhexlify", "fromhex", "decompress"}


def _call_name(fn):
    if isinstance(fn, ast.Name):
        return fn.id
    if isinstance(fn, ast.Attribute):
        base = _call_name(fn.value) if isinstance(fn.value, (ast.Name, ast.Attribute)) else ""
        return f"{base}.{fn.attr}" if base else fn.attr
    return ""


def _py_ast(f, low):
    try:
        tree = ast.parse(f.text)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return []
    out = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        name = _call_name(node.func)
        if name == "compile" or name not in EXEC_FUNCS:
            continue
        for sub in ast.walk(node):
            if sub is not node and isinstance(sub, ast.Call) and _call_name(sub.func).split(".")[-1] in DEC_FUNCS:
                sev = "MEDIUM" if low else "HIGH"
                out.append(Finding("R94_PY_DECODE_EXEC", "CWE-94", sev, "high", f.path, node.lineno,
                                   clip(ast.get_source_segment(f.text, node) or name, 140),
                                   f"{name}() menerima hasil {_call_name(sub.func)}(): decode lalu eksekusi dinamis."))
                break
    return out


def _unicode(f, low):
    out = []
    m = BIDI.search(f.text)
    if m and not low:
        out.append(Finding("R94_BIDI_CONTROL", "CWE-94", "MEDIUM", "medium", f.path, line_of(f.text, m.start()),
                           repr(f.text[max(0, m.start() - 20): m.start() + 20]),
                           "Karakter kontrol bidi di kode sumber (Trojan Source) dapat menyembunyikan logika."))
    zs = ZERO_W.findall(f.text.lstrip("\ufeff"))
    if len(zs) >= 3 and not low:
        m = ZERO_W.search(f.text)
        out.append(Finding("R94_ZERO_WIDTH", "CWE-94", "LOW", "low", f.path, line_of(f.text, m.start()),
                           f"{len(zs)} karakter zero-width", "Karakter zero-width di kode dapat menyamarkan identifier/string."))
    return out
