"""CWE-494 Download of Code Without Integrity Check: skrip siklus hidup instalasi."""
import json
import posixpath
import re

from .models import Finding, bump, lower
from .signals import analyze, url_hosts
from .util import clip, find_key_line, host_matches

LIFECYCLE = ("preinstall", "install", "postinstall", "prepare")
FILE_HOP = re.compile(r"\b(?:node|bash|sh|zsh|python3?|ruby|perl|pwsh|powershell)\s+(?:-\S+\s+)*"
                      r"([\w./@-]+\.(?:js|cjs|mjs|sh|py|ps1|rb|pl))", re.I)
NPM_RUN = re.compile(r"\b(?:npm|yarn|pnpm)\s+(?:run\s+)?([\w:.-]+)", re.I)
JS_NET = re.compile(r"https?\.(?:get|request)\s*\(|require\(\s*['\"](?:node:)?(?:https?|net)['\"]\s*\)|\bfetch\s*\(|\baxios\b|\brequest\s*\(|urllib|requests\.get|"
                    r"\bcurl\b|\bwget\b", re.I)
JS_EXEC = re.compile(r"child_process|\bexecSync?\s*\(|\bspawn(?:Sync)?\s*\(|\beval\s*\(|new\s+Function|"
                     r"os\.system|subprocess\.", re.I)
REMOTE_DEP = re.compile(r"^(?:https?://|git\+https?://|git://)", re.I)
INSTALL_SCRIPTS = {"install.sh", "setup.sh", "install.ps1", "setup.ps1"}


def _benign(cmd, cfg):
    c = cmd.strip()
    return any(re.match(p, c, re.I) for p in cfg["benign_install"])


def scan(files, cfg):
    idx = {f.path: f for f in files}
    out = []
    for f in files:
        base = posixpath.basename(f.path)
        if base == "package.json" and "node_modules/" not in f.path:
            out += _scan_pkg(f, idx, cfg)
        elif base == "setup.py":
            out += _scan_setup(f)
        elif base.lower() in INSTALL_SCRIPTS:
            out += _scan_install_script(f, cfg)
    return out


def _scan_pkg(f, idx, cfg):
    try:
        data = json.loads(f.text)
    except ValueError:
        return []
    if not isinstance(data, dict):
        return []
    out = []
    scripts = data.get("scripts") if isinstance(data.get("scripts"), dict) else {}
    for key in LIFECYCLE:
        cmd = scripts.get(key)
        if isinstance(cmd, str):
            out += _analyze_script(f, key, cmd, scripts, idx, cfg)
    for sect in ("dependencies", "devDependencies", "optionalDependencies"):
        deps = data.get(sect)
        if not isinstance(deps, dict):
            continue
        for name, spec in deps.items():
            if isinstance(spec, str) and REMOTE_DEP.match(spec):
                hosts = url_hosts([spec])
                if hosts and not host_matches(hosts[0], cfg["download_host_allowlist"] + cfg["allowlist_domains"]):
                    out.append(Finding("R494_REMOTE_DEPENDENCY", "CWE-494", "MEDIUM", "medium", f.path,
                                       find_key_line(f.text, name), clip(f'"{name}": "{spec}"'),
                                       "Dependensi diambil dari URL non-registry tanpa integrity hash."))
    return out


def _eval_command(origin, key, text, cfg, line, is_hop=False, trigger_file=None):
    flags = analyze(text, cfg["url_shorteners"])
    rid = sev = reason = None
    if flags.pipe_shell:
        rid, sev, reason = "R494_DOWNLOAD_PIPE_SHELL", "HIGH", "Unduhan langsung diteruskan ke shell tanpa verifikasi integritas."
    elif flags.interp_url:
        rid, sev, reason = "R494_INTERP_REMOTE_CODE", "HIGH", "Interpreter -e/-c memuat URL: kode jarak jauh dijalankan saat instalasi."
    elif is_hop and JS_NET.search(text) and JS_EXEC.search(text):
        rid, sev, reason = "R494_HOP_DOWNLOAD_EXEC", "HIGH", "Skrip yang dipanggil lifecycle mengunduh dan mengeksekusi sesuatu."
    elif flags.download and not flags.checksum:
        rid, sev, reason = "R494_DOWNLOAD_NO_INTEGRITY", "MEDIUM", "Mengunduh berkas saat instalasi tanpa checksum/signature."
    if not rid or (_benign(text, cfg) and not flags.pipe_shell):
        return None
    if flags.raw_ip or flags.shortener:
        sev = bump(sev)
    hosts = url_hosts(flags.urls)
    if hosts and all(host_matches(h, cfg["download_host_allowlist"]) for h in hosts) and not flags.raw_ip:
        sev = lower(sev)
    extra = {"lifecycle": key}
    if trigger_file:
        extra["trigger_file"] = trigger_file
    return Finding(rid, "CWE-494", sev, "high" if flags.pipe_shell else "medium",
                   origin, line, clip(text), reason, extra=extra)


def _hop_line(text: str) -> int:
    for i, ln in enumerate(text.splitlines(), 1):
        fl = analyze(ln)
        if fl.pipe_shell or fl.interp_url or fl.download or JS_EXEC.search(ln) or JS_NET.search(ln):
            return i
    return 1


def _analyze_script(f, key, cmd, scripts, idx, cfg):
    chain = [(f.path, cmd, False)]
    for m in NPM_RUN.finditer(cmd):
        name = m.group(1)
        if name in scripts and name != key and isinstance(scripts[name], str):
            chain.append((f.path, scripts[name], False))
    base_dir = posixpath.dirname(f.path)
    for text in [c[1] for c in chain]:
        for m in FILE_HOP.finditer(text):
            p = posixpath.normpath(posixpath.join(base_dir, m.group(1)))
            if p in idx and p != f.path:
                chain.append((p, idx[p].text, True))

    pkg_line = find_key_line(f.text, key)
    out = []
    for origin, text, is_hop in chain:
        ln = _hop_line(text) if is_hop else pkg_line
        finding = _eval_command(origin, key, text, cfg, ln, is_hop=is_hop, trigger_file=f.path if is_hop else None)
        if finding:
            out.append(finding)
    return out


def _scan_install_script(f, cfg):
    out = []
    file_has_checksum = analyze(f.text, cfg["url_shorteners"]).checksum
    for i, raw in enumerate(f.text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        flags = analyze(line, cfg["url_shorteners"])
        if file_has_checksum and not flags.pipe_shell and not flags.interp_url:
            continue
        finding = _eval_command(f.path, posixpath.basename(f.path), line, cfg, i)
        if finding:
            out.append(finding)
    return out


SETUP_RISK = re.compile(r"(?:os\.system|subprocess\.\w+)\s*\([^)]*(?:curl|wget)|urlopen\([^)]*\)\.read\(\)[^\n]*exec|"
                        r"exec\s*\(\s*(?:urllib|requests)", re.I)


def _scan_setup(f):
    m = SETUP_RISK.search(f.text)
    if not m:
        return []
    ln = f.text.count("\n", 0, m.start()) + 1
    return [Finding("R494_SETUP_PY_DOWNLOAD_EXEC", "CWE-494", "HIGH", "medium", f.path, ln,
                    clip(m.group()), "setup.py mengunduh/menjalankan kode saat install paket.")]
