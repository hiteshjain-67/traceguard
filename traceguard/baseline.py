"""Baseline support for stable, fingerprint-based finding suppression."""
import json
from pathlib import Path

def load_baseline(path: str | Path) -> set[str]:
    file = Path(path)
    if not file.exists():
        return set()
    data = json.loads(file.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("schema") != 1 or not isinstance(data.get("fingerprints"), list):
        raise ValueError("Invalid baseline schema")
    values = data["fingerprints"]
    if any(not isinstance(v, str) or len(v) != 20 for v in values):
        raise ValueError("Baseline fingerprints must be 20-character strings")
    return set(values)

def write_baseline(path: str | Path, fingerprints: set[str]) -> None:
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = {"schema": 1, "fingerprints": sorted(fingerprints)}
    temp = target.with_suffix(target.suffix + ".tmp")
    temp.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    temp.replace(target)
