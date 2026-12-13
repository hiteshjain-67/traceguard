from __future__ import annotations
import hashlib, os, time
from pathlib import Path
from .models import Finding, ScanSummary
from .rules import inspect_line, file_findings

DEFAULT_IGNORES = {
    ".git", ".hg", ".svn", ".venv", "venv", "node_modules", "__pycache__",
    ".mypy_cache", ".pytest_cache", "dist", "build", ".tox"
}
TEXT_LIMIT = 2 * 1024 * 1024

def _fingerprint(rule_id: str, path: str, line: int | None, message: str) -> str:
    raw = f"{rule_id}\\0{path}\\0{line or 0}\\0{message}".encode()
    return hashlib.sha256(raw).hexdigest()[:20]

def scan(root: str | Path, *, max_file_bytes: int = TEXT_LIMIT,
         extra_ignores: set[str] | None = None) -> ScanSummary:
    base = Path(root).expanduser().resolve()
    if not base.exists() or not base.is_dir():
        raise ValueError(f"Scan root is not a directory: {base}")
    ignores = DEFAULT_IGNORES | (extra_ignores or set())
    started = time.perf_counter()
    findings: list[Finding] = []
    scanned = total_bytes = skipped = 0

    for current, dirs, names in os.walk(base, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in ignores and not (Path(current) / d).is_symlink())
        for name in sorted(names):
            path = Path(current) / name
            try:
                if path.is_symlink() or not path.is_file():
                    skipped += 1
                    continue
                size = path.stat().st_size
                if size > max_file_bytes:
                    skipped += 1
                    continue
                raw = path.read_bytes()
                if b"\\x00" in raw:
                    skipped += 1
                    continue
                content = raw.decode("utf-8", errors="replace")
            except (OSError, PermissionError):
                skipped += 1
                continue
            scanned += 1
            total_bytes += len(raw)
            rel = path.relative_to(base).as_posix()
            for rule_id, severity, title, message, line in file_findings(rel, content):
                fp = _fingerprint(rule_id, rel, line, message)
                findings.append(Finding(rule_id, severity, title, message, rel, line, None, fp))
            for number, text in enumerate(content.splitlines(), 1):
                for rule_id, severity, title, message in inspect_line(text):
                    fp = _fingerprint(rule_id, rel, number, message)
                    findings.append(Finding(rule_id, severity, title, message, rel, number, None, fp))

    findings.sort(key=lambda f: ({"high": 0, "medium": 1, "low": 2}.get(f.severity, 3), f.path, f.line or 0, f.rule_id))
    elapsed = round((time.perf_counter() - started) * 1000)
    return ScanSummary(str(base), scanned, total_bytes, skipped, elapsed, tuple(findings))
