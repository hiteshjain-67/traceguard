from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any

@dataclass(frozen=True, slots=True)
class Finding:
    rule_id: str
    severity: str
    title: str
    message: str
    path: str
    line: int | None = None
    evidence: str | None = None
    fingerprint: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

@dataclass(frozen=True, slots=True)
class ScanSummary:
    root: str
    files_scanned: int
    bytes_scanned: int
    skipped_files: int
    duration_ms: int
    findings: tuple[Finding, ...]
