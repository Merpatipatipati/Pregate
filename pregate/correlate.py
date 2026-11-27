"""Korelasi: satu sinyal lemah = kandidat; beberapa sinyal berbeda = vonis keras."""
import fnmatch
from collections import defaultdict

from .models import Finding, SEV


def suppress(findings, rules):
    if not rules:
        return findings
    keep = []
    for f in findings:
        hit = any(fnmatch.fnmatch(f.rule_id, r.get("rule", "*")) and fnmatch.fnmatch(f.file, r.get("file", "*"))
                  for r in rules)
        if not hit:
            keep.append(f)
    return keep


def dedup(findings):
    seen, out = {}, []
    for f in findings:
        seen[(f.rule_id, f.file, f.line)] = f
    py = {(f.file, f.cwe, f.line): f for f in seen.values() if f.source == "python"}
    for f in seen.values():
        if f.source == "yara":
            p = py.get((f.file, f.cwe, f.line))
            if p and SEV[p.severity] >= SEV[f.severity]:
                continue   # YARA menduplikasi temuan Python yang sudah lebih semantik
        out.append(f)
    return out


def correlate(findings):
    findings = dedup(findings)
    alias = {f.file: f.extra["trigger_file"] for f in findings if f.extra.get("trigger_file")}
    groups = defaultdict(list)
    for f in findings:
        groups[alias.get(f.file, f.file)].append(f)
    extra = []
    for key, grp in groups.items():
        strong = [g for g in grp if SEV[g.severity] >= SEV["MEDIUM"]]
        cwes = sorted({g.cwe for g in strong})
        top = max((SEV[g.severity] for g in grp), default=0)
        if len(cwes) >= 2 and top >= SEV["HIGH"] and not any(g.severity == "CRITICAL" for g in grp):
            extra.append(Finding(
                "CORR_MULTI_CWE", "+".join(cwes), "CRITICAL", "high", key, strong[0].line,
                "; ".join(sorted({g.rule_id for g in strong}))[:160],
                "Beberapa kategori deteksi berbeda (" + ", ".join(cwes) + ") muncul pada berkas/rantai eksekusi yang sama.",
                source="correlation"))
    return sorted(findings + extra, key=lambda f: (-SEV[f.severity], f.file, f.line))


def verdict(findings, cfg):
    block, warn = SEV[cfg["verdict"]["block_at"]], SEV[cfg["verdict"]["warn_at"]]
    top = max((SEV[f.severity] for f in findings), default=0)
    if top >= block:
        return 2, "BLOCK"
    if top >= warn:
        return 1, "WARN"
    return 0, "PASS"
