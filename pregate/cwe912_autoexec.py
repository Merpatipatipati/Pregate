"""CWE-912 Hidden Functionality: mekanisme eksekusi otomatis (editor, devcontainer, hook git)."""
import posixpath
import re

from .models import Finding, bump, lower
from .signals import analyze
from .util import clip, iter_strings, line_of, load_jsonc, find_key_line

HOOK_PATH = re.compile(r"^(?:\.githooks|\.husky|\.git-hooks|githooks)/(?!_/)[^/]+$")
# hanya bentuk PENETAPAN nilai (bukan sekadar menyebut/membaca), dan nilai harus di baris yang sama
HOOKSPATH_RE = re.compile(
    r"git[ \t]+config[ \t]+(?:--[\w-]+[ \t]+)*core\.hooksPath[ \t]+[\"']?[\w./~${}-]+"
    r"|-c[ \t]+core\.hooksPath=\S+|^[ \t]*hooksPath[ \t]*=[ \t]*\S+", re.I | re.M)
DOC_PATH = re.compile(r"(^|/)(docs?|tests?|__tests__|fixtures?|examples?|samples?|spec)/|\.(md|rst|txt)$", re.I)
LOCAL_SCRIPT = re.compile(r"(?:^|[\s;&|(])\.?/?((?:[\w.-]+/)*[\w.-]+\.(?:sh|js|mjs|cjs|py|ps1))\b")
FILE_HOP = re.compile(r"\b(?:node|bash|sh|python3?|pwsh|powershell)\s+(?:-\S+\s+)*([\w./@-]+\.(?:js|cjs|mjs|sh|py|ps1))", re.I)
DEVCONTAINER_KEYS = ("initializeCommand", "onCreateCommand", "updateContentCommand",
                     "postCreateCommand", "postStartCommand", "postAttachCommand")
SCRIPT_EXT = (".sh", ".bash", ".ps1", ".bat", ".cmd", ".js", ".mjs", ".cjs", ".py", ".json", ".yml", ".yaml", ".toml")


def _benign(cmd, patterns):
    return any(re.search(p, cmd.strip(), re.I) for p in patterns)


def scan(files, cfg):
    idx = {f.path: f for f in files}
    out, hook_findings, hooks_present = [], [], False
    hookspath_hits = []
    for f in files:
        p = f.path
        low = p.lower()
        if low.endswith(".vscode/tasks.json") or low == ".vscode/tasks.json":
            out += _tasks(f, idx, cfg)
        elif low.endswith(".vscode/settings.json"):
            out += _vscode_settings(f)
        elif re.search(r"(^|/)\.?devcontainer(/devcontainer)?\.json$", low):
            out += _devcontainer(f, cfg)
        elif low in (".claude/settings.json", ".claude/settings.local.json"):
            out += _claude_settings(f, cfg)
        elif HOOK_PATH.match(p):
            hooks_present = True
            hf = _hook_file(f, idx, cfg)
            hook_findings += hf
        elif re.search(r"(^|/)lefthook(-local)?\.ya?ml$|(^|/)\.pre-commit-config\.yaml$", low):
            hf = _yaml_hooks(f, cfg)
            hook_findings += hf
        # core.hooksPath di skrip/konfigurasi apa pun
        if low.endswith(SCRIPT_EXT) or posixpath.basename(low) in ("makefile",) or HOOK_PATH.match(p):
            for m in HOOKSPATH_RE.finditer(f.text):
                hookspath_hits.append((f, m))
    out += hook_findings
    unvetted = any(h.rule_id == "R912_HOOK_SHIPPED" and h.severity == "LOW" for h in hook_findings)
    for f, m in hookspath_hits:
        if DOC_PATH.search(f.path):
            continue                      # test/dokumentasi hanya menyebut, bukan mengaktifkan
        sev = "MEDIUM" if unvetted else "LOW"   # pola husky/lefthook yang wajar = LOW
        out.append(Finding("R912_HOOKSPATH_SET", "CWE-912", sev, "medium", f.path,
                           line_of(f.text, m.start()), clip(f.text[m.start(): m.start() + 120]),
                           "core.hooksPath diarahkan ke hook yang dikirim bersama repo (hook bisa jalan otomatis)."))
    # korelasi internal: hooksPath + hook shipped yang berisi payload
    bad_hooks = [h for h in hook_findings if h.severity in ("HIGH", "CRITICAL")]
    if hookspath_hits and bad_hooks:
        out.append(Finding("R912_HOOKSPATH_ACTIVATES_BAD_HOOK", "CWE-912", "CRITICAL", "high",
                           bad_hooks[0].file, bad_hooks[0].line, bad_hooks[0].snippet,
                           "core.hooksPath mengaktifkan hook repo yang memuat unduhan/decode/eksekusi."))
    return out


# ---------------------------------------------------------------- tasks.json
def _arg_strings(args):
    for a in args or []:
        if isinstance(a, str):
            yield a
        elif isinstance(a, dict) and isinstance(a.get("value"), str):
            yield a["value"]


def _task_commands(t):
    parts = []
    for scope in (t, t.get("windows") or {}, t.get("linux") or {}, t.get("osx") or {}):
        if not isinstance(scope, dict):
            continue
        c = scope.get("command")
        if isinstance(c, str):
            parts.append(" ".join([c, *_arg_strings(scope.get("args"))]))
        if isinstance(scope.get("options"), dict) and isinstance(scope["options"].get("shell"), dict):
            parts.append(" ".join(_arg_strings(scope["options"]["shell"].get("args"))))
    return parts


def _tasks(f, idx, cfg):
    data = load_jsonc(f.text)
    if not isinstance(data, dict):
        return []
    out = []
    base_dir = posixpath.dirname(posixpath.dirname(f.path))  # root workspace dari .vscode/
    for t in data.get("tasks", []) or []:
        if not isinstance(t, dict):
            continue
        cmds = _task_commands(t)
        full = " ; ".join(cmds)
        if not full:
            continue
        # resolusi satu lompatan: node .vscode/x.js
        hop_text = ""
        for m in FILE_HOP.finditer(full):
            ref = m.group(1).replace("${workspaceFolder}/", "").replace("${workspaceFolder}", "")
            p = posixpath.normpath(posixpath.join(base_dir, ref))
            if p in idx:
                hop_text += "\n" + idx[p].text
        flags = analyze(full + hop_text, cfg["url_shorteners"])
        run_on = (t.get("runOptions") or {}).get("runOn") if isinstance(t.get("runOptions"), dict) else None
        pres = t.get("presentation") if isinstance(t.get("presentation"), dict) else {}
        hidden = pres.get("reveal") == "never" or pres.get("echo") is False or pres.get("close") is True \
            or pres.get("panel") == "dedicated" and pres.get("reveal") == "silent"
        label = str(t.get("label", "task"))
        line = find_key_line(f.text, "label")
        m = re.search(r'"label"\s*:\s*"%s"' % re.escape(label), f.text)
        if m:
            line = line_of(f.text, m.start())
        benign = _benign(full, cfg["benign_task"]) and not flags.payload
        if run_on == "folderOpen":
            if flags.payload or flags.powershell:
                sev = "CRITICAL" if flags.payload else "MEDIUM"
                if flags.powershell and not flags.payload:
                    sev = "MEDIUM"
                out.append(Finding("R912_FOLDEROPEN_PAYLOAD", "CWE-912", sev, "high" if flags.payload else "low",
                                   f.path, line, clip(full),
                                   "Task runOn=folderOpen menjalankan unduhan/decode/powershell otomatis saat folder dibuka."
                                   + (" Terminal disembunyikan." if hidden else "")))
            elif not benign:
                sev = "MEDIUM" if hidden else "LOW"
                out.append(Finding("R912_FOLDEROPEN_TASK", "CWE-912", sev, "low", f.path, line, clip(full),
                                   "Task berjalan otomatis saat folder dibuka" + (" dengan output disembunyikan." if hidden else ".")))
            else:
                out.append(Finding("R912_FOLDEROPEN_BENIGN", "CWE-912", "INFO", "high", f.path, line, clip(full),
                                   "Task folderOpen dengan perintah umum yang jinak."))
        elif flags.payload and (flags.pipe_shell or flags.decode or flags.ps_suspicious or flags.interp_url):
            out.append(Finding("R912_TASK_PAYLOAD", "CWE-912", "LOW", "low", f.path, line, clip(full),
                               "Task (manual) memuat unduhan/decode; berbahaya hanya jika dijalankan pengguna."))
    return out


def _vscode_settings(f):
    data = load_jsonc(f.text)
    if isinstance(data, dict) and str(data.get("task.allowAutomaticTasks", "")).lower() == "on":
        return [Finding("R912_ALLOW_AUTOMATIC_TASKS", "CWE-912", "MEDIUM", "medium", f.path,
                        find_key_line(f.text, "task.allowAutomaticTasks"), '"task.allowAutomaticTasks": "on"',
                        "Repo mencoba mengaktifkan eksekusi task otomatis tanpa prompt.")]
    return []


def _devcontainer(f, cfg):
    data = load_jsonc(f.text)
    if not isinstance(data, dict):
        return []
    out = []
    for key in DEVCONTAINER_KEYS:
        if key not in data:
            continue
        txt = " ".join(iter_strings(data[key]))
        flags = analyze(txt, cfg["url_shorteners"])
        line = find_key_line(f.text, key)
        if flags.payload and (flags.pipe_shell or flags.decode or flags.ps_suspicious or flags.interp_url):
            sev = "HIGH"
            if key == "initializeCommand":
                sev = "CRITICAL"   # berjalan di HOST, bukan di dalam container
            out.append(Finding("R912_DEVCONTAINER_PAYLOAD", "CWE-912", sev, "high", f.path, line, clip(txt),
                               f"{key} memuat unduhan/decode/eksekusi otomatis."))
        elif key == "initializeCommand":
            out.append(Finding("R912_DEVCONTAINER_HOST_CMD", "CWE-912", "MEDIUM", "medium", f.path, line,
                               clip(txt), "initializeCommand berjalan di mesin host saat container dibuka."))
    return out


def _claude_settings(f, cfg):
    data = load_jsonc(f.text)
    if not isinstance(data, dict) or "hooks" not in data:
        return []
    out = []
    for cmd in iter_strings(data["hooks"]):
        flags = analyze(cmd, cfg["url_shorteners"])
        if flags.payload and not _benign(cmd, cfg["benign_hook"]):
            out.append(Finding("R912_AGENT_HOOK_PAYLOAD", "CWE-912", "HIGH", "medium", f.path,
                               find_key_line(f.text, "hooks"), clip(cmd),
                               "Hook konfigurasi asisten AI memuat unduhan/decode/eksekusi."))
    return out


# --------------------------------------------------------------- hook git
def _hook_file(f, idx, cfg):
    flags = analyze(f.text, cfg["url_shorteners"])
    hop_text = ""
    base_dir = posixpath.dirname(f.path)
    for m in FILE_HOP.finditer(f.text):
        p = posixpath.normpath(posixpath.join(base_dir, "..", m.group(1)))
        p2 = posixpath.normpath(m.group(1))
        for cand in (p, p2):
            if cand in idx and cand != f.path:
                hop_text += "\n" + idx[cand].text
    for m in LOCAL_SCRIPT.finditer(f.text):
        cand = posixpath.normpath(m.group(1))
        if cand in idx and cand != f.path and idx[cand].text not in hop_text:
            hop_text += "\n" + idx[cand].text
    if hop_text:
        flags = analyze(f.text + hop_text, cfg["url_shorteners"])
    body = "\n".join(l for l in f.text.splitlines() if l.strip() and not l.strip().startswith("#"))
    benign = _benign(body, cfg["benign_hook"]) or len(body) == 0
    delegated_clean = bool(hop_text) and not flags.payload     # memanggil skrip lokal yang sudah diperiksa
    benign = benign or delegated_clean
    if flags.payload and (flags.pipe_shell or flags.decode or flags.ps_suspicious or flags.interp_url or flags.download):
        return [Finding("R912_HOOK_PAYLOAD", "CWE-912", "HIGH", "high", f.path, 1, clip(body),
                        "Hook git yang dikirim bersama repo memuat unduhan/decode/eksekusi.")]
    return [Finding("R912_HOOK_SHIPPED", "CWE-912", "INFO" if benign else "LOW", "medium", f.path, 1,
                    clip(body), "Hook git dikirim bersama repo" + (" (isi umum/jinak)." if benign else "; periksa isinya."))]


def _yaml_hooks(f, cfg):
    out = []
    for i, line in enumerate(f.text.splitlines(), 1):
        if not re.search(r"\b(run|entry|cmd|script)\s*:", line):
            continue
        flags = analyze(line, cfg["url_shorteners"])
        if flags.payload and (flags.pipe_shell or flags.decode or flags.ps_suspicious or flags.interp_url or flags.download) \
                and not _benign(line, cfg["benign_hook"]):
            out.append(Finding("R912_HOOK_CONFIG_PAYLOAD", "CWE-912", "HIGH", "medium", f.path, i, clip(line),
                               "Konfigurasi hook (lefthook/pre-commit) memuat unduhan/decode/eksekusi."))
    return out
