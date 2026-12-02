"""Sinyal shell/perintah yang dipakai bersama oleh detektor CWE-494 dan CWE-912."""
import re
from dataclasses import dataclass, field
from urllib.parse import urlparse

DOWNLOAD_TOOLS = re.compile(
    r"\b(curl|wget|Invoke-WebRequest|Invoke-RestMethod|iwr|irm|certutil|bitsadmin|Start-BitsTransfer)\b"
    r"|DownloadString|DownloadFile", re.I)
PIPE_SHELL = re.compile(
    r"\b(?:curl|wget)\b[^\n|;&]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b"
    r"|\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|]*\|\s*(?:iex|Invoke-Expression)\b"
    r"|\b(?:iex|Invoke-Expression)\b[^\n]{0,60}(?:DownloadString|\biwr\b|\birm\b)", re.I)
DECODE = re.compile(r"\bbase64\b\s*(?:-d|--decode|-D)?|FromBase64String|\batob\s*\(|certutil[^\n]*-decode", re.I)
POWERSHELL = re.compile(r"\b(?:powershell|pwsh)(?:\.exe)?\b", re.I)
PS_SUSPICIOUS = re.compile(
    r"-(?:enc|encodedcommand|e)\s+[A-Za-z0-9+/=]{16,}|-w(?:indowstyle)?\s+hidden|-nop\b|"
    r"-ep\s+bypass|-executionpolicy\s+bypass|-noni\b", re.I)
INTERP_URL = re.compile(r"\b(?:node|python3?|ruby|perl|php)\s+-[ec]\b[^\n]*https?://", re.I)
CHECKSUM = re.compile(
    r"sha(?:256|512|1)sum|shasum|\bsha256\b[^\n]*\s-c\b|--checksum|gpg\s+--verify|"
    r"openssl\s+dgst|Get-FileHash|cosign\s+verify", re.I)
URL_RE = re.compile(r"https?://[^\s'\"`<>)\]},;\\]+", re.I)
IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w]|\.\d)")
FILE_HOP = re.compile(
    r"\b(?:node|bash|sh|zsh|python3?|ruby|perl|pwsh|powershell)\s+(?:-\S+\s+)*"
    r"([\w./@-]+\.(?:js|cjs|mjs|sh|py|ps1|rb|pl))",
    re.I,
)
RAW_IP_URL = re.compile(r"https?://(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:/|$|\s|['\"])", re.I)


@dataclass
class Flags:
    pipe_shell: bool = False
    download: bool = False
    decode: bool = False
    powershell: bool = False
    ps_suspicious: bool = False
    interp_url: bool = False
    checksum: bool = False
    raw_ip: bool = False
    shortener: bool = False
    urls: list = field(default_factory=list)

    @property
    def payload(self) -> bool:
        """Perintah memuat unduhan / decode / powershell berbahaya."""
        return (self.pipe_shell or self.interp_url or self.download
                or self.decode or self.ps_suspicious)


def analyze(cmd: str, shorteners=()) -> Flags:
    f = Flags()
    f.pipe_shell = bool(PIPE_SHELL.search(cmd))
    f.download = bool(DOWNLOAD_TOOLS.search(cmd))
    f.decode = bool(DECODE.search(cmd))
    f.powershell = bool(POWERSHELL.search(cmd))
    f.ps_suspicious = f.powershell and bool(PS_SUSPICIOUS.search(cmd))
    f.interp_url = bool(INTERP_URL.search(cmd))
    f.checksum = bool(CHECKSUM.search(cmd))
    f.urls = URL_RE.findall(cmd)
    f.raw_ip = bool(RAW_IP_URL.search(cmd + " "))
    f.shortener = any(urlparse(u).hostname in shorteners for u in f.urls)
    return f


def url_hosts(urls):
    out = []
    for u in urls:
        try:
            h = urlparse(u).hostname
        except ValueError:
            h = None
        if h:
            out.append(h.lower())
    return out
