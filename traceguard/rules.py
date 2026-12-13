"""Deterministic, explainable repository checks. No network access is performed."""
from __future__ import annotations
import re
from pathlib import PurePosixPath

SECRET_PATTERNS = (
    ("TG001", "high", "Private key material", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("TG002", "high", "Cloud access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("TG003", "high", "Generic credential assignment", re.compile(
        r"(?i)\b(?:password|passwd|secret|api[_-]?key|access[_-]?token)\s*[:=]\s*['\"]?([A-Za-z0-9_./+=-]{12,})"
    )),
    ("TG004", "medium", "Possible high-entropy token", None),
)
SENSITIVE_NAMES = {".env", ".env.local", "id_rsa", "id_ed25519", "credentials.json"}
DEPENDENCY_FILES = {
    "requirements.txt", "Pipfile", "pyproject.toml", "package-lock.json",
    "yarn.lock", "pnpm-lock.yaml", "Cargo.lock", "go.sum", "Gemfile.lock"
}

def entropy(value: str) -> float:
    """Shannon entropy in bits per character."""
    if not value:
        return 0.0
    from math import log2
    counts = {}
    for char in value:
        counts[char] = counts.get(char, 0) + 1
    n = len(value)
    return -sum((count / n) * log2(count / n) for count in counts.values())

def inspect_line(line: str) -> list[tuple[str, str, str, str]]:
    hits = []
    for rule_id, severity, title, pattern in SECRET_PATTERNS[:3]:
        if pattern.search(line):
            # Avoid echoing the full matched credential into reports.
            hits.append((rule_id, severity, title, "Potential credential-like material detected."))
    for candidate in re.findall(r"(?<![A-Za-z0-9])[A-Za-z0-9_+/=-]{24,}(?![A-Za-z0-9])", line):
        if entropy(candidate) >= 4.2 and not candidate.isdigit():
            hits.append(("TG004", "medium", "Possible high-entropy token", "A high-entropy string may be a token."))
            break
    return hits

def file_findings(relative: str, content: str) -> list[tuple[str, str, str, str, int | None]]:
    path = PurePosixPath(relative)
    result = []
    if path.name in SENSITIVE_NAMES and not any(part == ".git" for part in path.parts):
        result.append(("TG010", "high", "Sensitive file tracked", "A sensitive filename is present in the scanned tree.", None))
    if path.name == ".gitignore":
        patterns = {line.strip() for line in content.splitlines() if line.strip() and not line.lstrip().startswith("#")}
        for expected in (".env", "*.pem", "*.key"):
            if expected not in patterns:
                result.append(("TG011", "low", "Potential ignore gap", f".gitignore does not explicitly include {expected}.", None))
    if path.name in ("Dockerfile", "dockerfile") and re.search(r"(?im)^\s*USER\s+", content) is None:
        result.append(("TG020", "medium", "Container runs as default user", "No USER instruction was found; consider a non-root runtime user.", None))
    if path.name in (".github/workflows",) or ".github/workflows/" in relative:
        if re.search(r"(?im)^\s*permissions\s*:", content) is None:
            result.append(("TG021", "medium", "Workflow permissions not pinned", "Declare least-privilege workflow permissions explicitly.", None))
        if re.search(r"(?im)uses:\s*[^@\s]+@v\d+\b", content):
            result.append(("TG022", "low", "Mutable action tag", "A GitHub Action uses a major-version tag rather than an immutable commit SHA.", None))
    if path.name in DEPENDENCY_FILES and path.name == "requirements.txt":
        for index, line in enumerate(content.splitlines(), 1):
            stripped = line.strip()
            if stripped and not stripped.startswith(("#", "-")) and not re.search(r"(==|~=|>=|<=|>|<)", stripped):
                result.append(("TG030", "low", "Unpinned Python dependency", f"Dependency declaration '{stripped[:80]}' has no version constraint.", index))
    return result
