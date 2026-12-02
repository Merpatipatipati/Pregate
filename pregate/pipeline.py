from . import cwe494_install, cwe912_autoexec, cwe94_obfuscation, cwe506_ioc, yara_engine, correlate


def run(files, cfg, use_yara=True, feeds=None, vt=None, meta=None):
    findings = []
    findings += cwe494_install.scan(files, cfg)
    findings += cwe912_autoexec.scan(files, cfg)
    f94, blobs = cwe94_obfuscation.scan(files, cfg)
    findings += f94
    findings += cwe506_ioc.scan(files, cfg, blobs, feeds, vt)
    if use_yara and yara_engine.available():
        findings += yara_engine.scan(files, cfg)
    findings = correlate.suppress(findings, cfg.get("suppress"))
    findings = correlate.correlate(findings)
    if meta is not None:
        meta["scoring"] = correlate.risk_score(findings, cfg)
    return findings
