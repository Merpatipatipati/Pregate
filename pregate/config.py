import copy
import json
import os

DEFAULT = {
    "limits": {
        "max_files": 1500, "max_file_bytes": 524288, "max_total_bytes": 31457280,
        "max_repo_bytes": 62914560, "timeout": 15, "clone_timeout": 60,
        "safe_clone_timeout": 600, "workers": 8, "fail_on_limit": True,
    },
    "acquisition": {"default_mode": "bare"},
    "allowed_repo_hosts": ["github.com"],

    # domain yang dianggap jinak untuk detektor IoC (suffix match)
    "allowlist_domains": [
        "github.com", "githubusercontent.com", "gitlab.com", "npmjs.org", "npmjs.com",
        "yarnpkg.com", "pypi.org", "pythonhosted.org", "nodejs.org", "python.org",
        "microsoft.com", "visualstudio.com", "vscode.dev", "google.com", "googleapis.com",
        "mozilla.org", "apache.org", "w3.org", "schema.org", "creativecommons.org",
        "opensource.org", "gnu.org", "wikipedia.org", "stackoverflow.com", "docker.com",
        "shields.io", "readthedocs.io", "localhost",
    ],
    # host unduhan yang wajar untuk skrip instalasi
    "download_host_allowlist": [
        "github.com", "objects.githubusercontent.com", "registry.npmjs.org", "nodejs.org",
        "storage.googleapis.com", "cdn.playwright.dev", "playwright.azureedge.net",
        "download.pytorch.org", "binaries.prisma.sh", "sh.rustup.rs", "get.docker.com",
    ],
    "dns_allow_ips": ["8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9"],

    # perintah jinak (regex, di-match dari awal perintah)
    "benign_install": [
        r"husky(\s+install)?$", r"node-gyp(\s+rebuild)?", r"prebuild-install", r"node-pre-gyp",
        r"playwright\s+install", r"puppeteer", r"electron-builder\s+install-app-deps",
        r"patch-package", r"is-ci", r"tsc\b", r"(npm|yarn|pnpm)\s+(run\s+)?build\b",
        r"opencollective", r"node\s+-e\s+['\"]?process\.exit",
    ],
    "benign_hook": [
        r"npx\s+(--no-install\s+)?lint-staged", r"(npm|yarn|pnpm)\s+(run\s+)?(test|lint)\b",
        r"npx\s+(--no-install\s+)?commitlint", r"pre-commit\b", r"lint-staged",
    ],
    "benign_task": [
        r"npm\s+(run\s+)?(watch|start|dev|build)\b", r"tsc\s+(-w|--watch)", r"yarn\s+(watch|start|dev)",
        r"pnpm\s+(run\s+)?(watch|start|dev)",
    ],

    "suspicious_host_regex": (
        r"(?:ngrok(?:-free)?\.(?:io|app|dev)|trycloudflare\.com|serveo\.net|localtunnel\.me|"
        r"pastebin\.com|paste\.ee|hastebin\.com|ghostbin|rentry\.co|transfer\.sh|file\.io|"
        r"discord(?:app)?\.com/api/webhooks|api\.telegram\.org/bot|webhook\.site|requestbin|"
        r"pipedream\.net|duckdns\.org|no-ip\.(?:org|com)|ddns\.net|hopto\.org|"
        r"blogspot\.com|oast\.(?:fun|pro|live|site|online|me)|interact\.sh|burpcollaborator)"
    ),
    "suspicious_tlds": ["tk", "ml", "ga", "cf", "gq", "top", "xyz", "click", "zip", "mov",
                        "icu", "monster", "work", "rest", "cyou", "buzz"],
    "url_shorteners": ["bit.ly", "tinyurl.com", "t.co", "is.gd", "goo.gl", "cutt.ly", "rb.gy", "shorturl.at"],

    # URL feed: verifikasi ulang alamat & format sebelum dipakai (provider sering berubah)
    "feeds": {
        "dir": "~/.cache/pregate/feeds",
        "ttl_hours": 12,
        "sources": {
            "urlhaus": "https://urlhaus.abuse.ch/downloads/text_online/",
            "feodo": "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
            "spamhaus_drop": "https://www.spamhaus.org/drop/drop_v4.json",
        },
    },
    "vt": {"enabled": False, "max_lookups": 15, "min_interval": 15.5,
           "cache": "~/.cache/pregate/vt.sqlite", "ttl_hours": 24},

    # block_at/warn_at dipertahankan untuk kompatibilitas correlate.py sebelum migrasi ke allow_max/review_max
    "verdict": {"allow_max": 3.9, "review_max": 6.9, "block_at": "CRITICAL", "warn_at": "MEDIUM"},
    # supresi per-repo: [{"rule": "R494_*", "file": "scripts/*", "reason": "..."}]
    "suppress": [],
}


def _merge(a, b):
    for k, v in b.items():
        if isinstance(v, dict) and isinstance(a.get(k), dict):
            _merge(a[k], v)
        else:
            a[k] = v
    return a


def load_config(path=None):
    cfg = copy.deepcopy(DEFAULT)
    if not path:
        return cfg
    with open(path, encoding="utf-8") as fh:
        raw = fh.read()
    if path.endswith((".yml", ".yaml")):
        import yaml
        user = yaml.safe_load(raw) or {}
    else:
        user = json.loads(raw)
    if not isinstance(user, dict):
        raise ValueError("File konfigurasi harus berupa objek JSON/YAML")
    return _merge(cfg, user)


def vt_key():
    return os.environ.get("VT_API_KEY", "")
