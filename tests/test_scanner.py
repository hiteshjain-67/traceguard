import json
from pathlib import Path
from traceguard.scanner import scan
from traceguard.rules import entropy, inspect_line
from traceguard.baseline import load_baseline, write_baseline
from traceguard.report import json_report, sarif_report, html_report

def test_entropy_and_secret_detection():
    assert entropy("aaaaaaaa") == 0
    assert any(hit[0] == "TG002" for hit in inspect_line("KEY=AKIA1234567890ABCDEF"))

def test_scan_skips_binary_and_large_files(tmp_path):
    (tmp_path / "safe.txt").write_text("hello", encoding="utf-8")
    (tmp_path / "binary.bin").write_bytes(b"a\\x00b")
    (tmp_path / "huge.txt").write_text("x" * 100)
    result = scan(tmp_path, max_file_bytes=50)
    assert result.files_scanned == 1
    assert result.skipped_files == 2

def test_findings_are_deterministic_and_redacted(tmp_path):
    (tmp_path / "app.py").write_text('api_key = "supersecretvalue12345"\\n', encoding="utf-8")
    first, second = scan(tmp_path), scan(tmp_path)
    assert first.findings[0].fingerprint == second.findings[0].fingerprint
    assert "supersecretvalue12345" not in json_report(first)

def test_baseline_roundtrip_and_schema_validation(tmp_path):
    path = tmp_path / "baseline.json"
    write_baseline(path, {"a" * 20})
    assert load_baseline(path) == {"a" * 20}
    path.write_text('{"schema":2,"fingerprints":[]}')
    import pytest
    with pytest.raises(ValueError):
        load_baseline(path)

def test_reports_are_valid(tmp_path):
    (tmp_path / "Dockerfile").write_text("FROM python:3.12\\n")
    result = scan(tmp_path)
    assert json.loads(json_report(result))["schema"] == "traceguard/v1"
    assert json.loads(sarif_report(result))["version"] == "2.1.0"
    assert "TraceGuard" in html_report(result)

def test_gitignore_gap_detection(tmp_path):
    (tmp_path / ".gitignore").write_text("*.pyc\\n")
    result = scan(tmp_path)
    assert {f.rule_id for f in result.findings} >= {"TG011"}


def test_fail_on_none_never_fails(tmp_path):
    from traceguard.cli import main
    (tmp_path / "Dockerfile").write_text("FROM python:3.12\\n", encoding="utf-8")
    assert main([str(tmp_path), "--fail-on", "none"]) == 0
