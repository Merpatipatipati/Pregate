"""Lapisan signature YARA. Aturan ada di rules/*.yar dan bisa ditambah tanpa mengubah kode."""
import os
from pathlib import Path

import re

from .models import Finding, lower
from .util import clip, line_of

try:
    import yara
except ImportError:  # opsional
    yara = None

DOC_PATH = re.compile(r"(^|/)(docs?|tests?|__tests__|fixtures?|examples?|samples?|spec)/|\.(md|rst|txt)$", re.I)
RULES_DIR = Path(__file__).resolve().parent.parent / "rules"


def available():
    return yara is not None


def compile_rules(rules_dir=RULES_DIR):
    files = {p.stem: str(p) for p in Path(rules_dir).glob("*.yar")}
    return yara.compile(filepaths=files)


def _offsets(match):
    offs = []
    for s in match.strings:
        if hasattr(s, "instances"):
            offs += [i.offset for i in s.instances]
        else:
            offs.append(s[0])
    return sorted(offs)


def scan(files, cfg, rules=None):
    if yara is None:
        return []
    rules = rules or compile_rules()
    out = []
    for f in files:
        data = f.text.encode("utf-8", "ignore")
        try:
            matches = rules.match(data=data, timeout=10)
        except yara.Error:
            continue
        for m in matches:
            offs = _offsets(m)
            first = offs[0] if offs else 0
            # offset byte -> baris (hitung pada bytes agar akurat untuk teks non-ASCII)
            ln = data.count(b"\n", 0, first) + 1
            line_txt = f.text.split("\n")[ln - 1] if ln - 1 < len(f.text.split("\n")) else ""
            sev = str(m.meta.get("severity", "medium")).upper()
            if DOC_PATH.search(f.path):
                sev = lower(sev)          # test/dokumentasi: signature tanpa konteks -> turunkan bobot
            out.append(Finding(
                "YARA_" + m.rule, m.meta.get("cwe", "?"), sev,
                "low", f.path, ln, clip(line_txt, 140), m.meta.get("description", m.rule), source="yara",
                extra={"namespace": m.namespace}))
    return out
