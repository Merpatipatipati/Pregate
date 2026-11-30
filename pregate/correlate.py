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


_S_WEIGHT = {"INFO": 0, "LOW": 2, "MEDIUM": 5, "HIGH": 8, "CRITICAL": 10}
_C_WEIGHT = {"low": 0.4, "medium": 0.7, "high": 1.0}
_DETECTOR_CWES = {"CWE-494", "CWE-912", "CWE-94", "CWE-506"}


def finding_score(f: Finding) -> float:
    """Hitung skor temuan T = S * C sesuai skala Proposal (temuan korelasi tidak dihitung ulang)."""
    if f.source == "correlation":
        return 0.0
    s = _S_WEIGHT.get(f.severity.upper(), 0)
    c = _C_WEIGHT.get(str(f.confidence).lower(), 0.7)
    return round(s * c, 2)


def risk_score(findings, cfg=None) -> dict:
    """Hitung Sr = max(0, min(10, M + (J - 1))) dan rekomendasi Allow/Review/Block."""
    scores = [finding_score(f) for f in findings]
    active = [sc for sc in scores if sc > 0]
    cats = {f.cwe for f, sc in zip(findings, scores) if sc > 0 and f.cwe in _DETECTOR_CWES}
    m = max(active, default=0.0)
    j = len(cats)
    sr = round(max(0.0, min(10.0, m + (j - 1))), 2) if active and j > 0 else 0.0

    vcfg = (cfg or {}).get("verdict", {})
    allow_max = float(vcfg.get("allow_max", 3.9))
    review_max = float(vcfg.get("review_max", 6.9))
    if sr > review_max:
        rec = "Block"
    elif sr > allow_max:
        rec = "Review"
    else:
        rec = "Allow"
    return {"risk_score": sr, "max_finding_score": m, "active_categories": j, "recommendation": rec}


def verdict(findings, cfg):
    rec = risk_score(findings, cfg)["recommendation"]
    code = {"Allow": 0, "Review": 1, "Block": 2}[rec]
    return code, rec
