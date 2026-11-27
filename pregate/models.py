from dataclasses import dataclass, field, asdict

SEV = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
SEV_NAME = {v: k for k, v in SEV.items()}


def bump(sev: str, n: int = 1) -> str:
    return SEV_NAME[max(0, min(4, SEV[sev] + n))]


def lower(sev: str, n: int = 1) -> str:
    return bump(sev, -n)


@dataclass
class RepoFile:
    path: str
    text: str
    mode: str = "100644"

    @property
    def executable(self) -> bool:
        return self.mode.endswith("755")


@dataclass
class Finding:
    rule_id: str
    cwe: str
    severity: str
    confidence: str          # low | medium | high
    file: str
    line: int
    snippet: str
    reason: str
    source: str = "python"   # python | yara | correlation
    extra: dict = field(default_factory=dict)

    def to_dict(self):
        return asdict(self)
