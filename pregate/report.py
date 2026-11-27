import json

from .models import SEV


def to_json(findings, verdict_name, meta=None):
    return json.dumps({"verdict": verdict_name, "meta": meta or {},
                       "findings": [f.to_dict() for f in findings]}, indent=2, ensure_ascii=False)


def to_sarif(findings):
    lvl = {"INFO": "note", "LOW": "note", "MEDIUM": "warning", "HIGH": "error", "CRITICAL": "error"}
    rules = {f.rule_id: {"id": f.rule_id, "shortDescription": {"text": f.reason[:200]},
                         "properties": {"cwe": f.cwe}} for f in findings}
    results = [{"ruleId": f.rule_id, "level": lvl[f.severity], "message": {"text": f.reason},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.file},
                                                    "region": {"startLine": max(f.line, 1)}}}],
                "properties": {"severity": f.severity, "confidence": f.confidence, "cwe": f.cwe}}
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
        lines.append(f"[{f.severity:<8}] {f.cwe:<10} {f.rule_id}\n    {f.file}:{f.line}  (conf={f.confidence}, src={f.source})\n"
                     f"    {f.reason}\n    > {f.snippet}")
    counts = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    lines.append(f"\nVERDICT: {verdict_name}   " + "  ".join(f"{k}={v}" for k, v in sorted(counts.items(), key=lambda kv: -SEV[kv[0]])))
    if meta:
        notes = []
        if meta.get("truncated"): notes.append("scan dibatasi (repo besar)")
        if meta.get("symlinks"): notes.append(f"{len(meta['symlinks'])} symlink dilewati")
        if meta.get("submodules"): notes.append(f"{len(meta['submodules'])} submodule tidak diikuti")
        notes += meta.get("notes", [])
        if notes:
            lines.append("Catatan: " + "; ".join(notes))
    return "\n".join(lines)
