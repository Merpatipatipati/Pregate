import json

from .correlate import finding_score, risk_score
from .models import SEV

_CWE_CATEGORY = {
    "CWE-494": "installation_script",
    "CWE-912": "auto_execution",
    "CWE-94": "obfuscation",
    "CWE-506": "ioc",
}


def _score_summary(findings, meta=None):
    if meta and isinstance(meta.get("scoring"), dict):
        return meta["scoring"]
    return risk_score(findings)


def to_error_json(error_msg: str, target=None) -> str:
    return json.dumps({
        "status": "error",
        "verdict": "ERROR",
        "recommendation": "Error",
        "target": target,
        "error": error_msg,
        "risk_score": None,
        "findings": [],
    }, indent=2, ensure_ascii=False)


def to_json(findings, verdict_name, meta=None):
    summary = _score_summary(findings, meta)
    rec = verdict_name if verdict_name in ("Allow", "Review", "Block") else summary["recommendation"]
    items = []
    for f in findings:
        d = f.to_dict()
        d["category"] = _CWE_CATEGORY.get(f.cwe, f.source)
        d["finding_score"] = finding_score(f)
        items.append(d)
    return json.dumps({
        "verdict": verdict_name,
        "recommendation": rec,
        "risk_score": summary["risk_score"],
        "max_finding_score": summary["max_finding_score"],
        "active_categories": summary["active_categories"],
        "meta": meta or {},
        "findings": items,
    }, indent=2, ensure_ascii=False)


def to_sarif(findings):
    lvl = {"INFO": "note", "LOW": "note", "MEDIUM": "warning", "HIGH": "error", "CRITICAL": "error"}
    rules = {f.rule_id: {"id": f.rule_id, "shortDescription": {"text": f.reason[:200]},
                         "properties": {"cwe": f.cwe}} for f in findings}
    results = [{"ruleId": f.rule_id, "level": lvl[f.severity], "message": {"text": f.reason},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.file},
                                                    "region": {"startLine": max(f.line, 1)}}}],
                "properties": {"severity": f.severity, "confidence": f.confidence,
                               "cwe": f.cwe, "finding_score": finding_score(f)}}
               for f in findings]
    return json.dumps({"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
                       "runs": [{"tool": {"driver": {"name": "pregate", "rules": list(rules.values())}},
                                 "results": results}]}, indent=2)


def to_console(findings, verdict_name, meta=None):
    lines = []
    if meta and meta.get("sources"):
        lines.append("Sumber deteksi:")
        for src in meta["sources"]:
            mark = "-" if src["status"].startswith(("TIDAK", "DIMATIKAN")) else "+"
            lines.append(f"  [{mark}] {src['name']}: {src['status']} ({src['note']})")
        lines.append("")
    for f in findings:
        if SEV[f.severity] == 0:
            continue
        lines.append(f"[{f.severity:<8}] {f.cwe:<10} {f.rule_id}\n"
                     f"    {f.file}:{f.line}  (score={finding_score(f):.1f}, conf={f.confidence}, src={f.source})\n"
                     f"    {f.reason}\n    > {f.snippet}")
    counts = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    summary = _score_summary(findings, meta)
    rec = verdict_name if verdict_name in ("Allow", "Review", "Block") else summary["recommendation"]
    cnt_str = "  ".join(f"{k}={v}" for k, v in sorted(counts.items(), key=lambda kv: -SEV[kv[0]]))
    lines.append(
        f"\nVERDICT: {verdict_name}   RISK: {summary['risk_score']:.1f}/10 ({rec}, "
        f"M={summary['max_finding_score']:.1f}, J={summary['active_categories']})"
        + (f"   {cnt_str}" if cnt_str else "")
    )
    if meta:
        notes = []
        if meta.get("truncated"): notes.append("scan dibatasi (repo besar)")
        if meta.get("symlinks"): notes.append(f"{len(meta['symlinks'])} symlink dilewati")
        if meta.get("submodules"): notes.append(f"{len(meta['submodules'])} submodule tidak diikuti")
        notes += meta.get("notes", [])
        if notes:
            lines.append("Catatan: " + "; ".join(notes))
    return "\n".join(lines)
