import html, json
from .models import ScanSummary

def json_report(summary: ScanSummary, ignored: set[str] | None = None) -> str:
    ignored = ignored or set()
    data = {
        "schema": "traceguard/v1",
        "summary": {"root": summary.root, "files_scanned": summary.files_scanned,
                    "bytes_scanned": summary.bytes_scanned, "skipped_files": summary.skipped_files,
                    "duration_ms": summary.duration_ms},
        "findings": [f.to_dict() for f in summary.findings if f.fingerprint not in ignored],
    }
    return json.dumps(data, indent=2) + "\n"

def sarif_report(summary: ScanSummary, ignored: set[str] | None = None) -> str:
    ignored = ignored or set()
    findings = [f for f in summary.findings if f.fingerprint not in ignored]
    rules = {}
    results = []
    level = {"high": "error", "medium": "warning", "low": "note"}
    for f in findings:
        rules[f.rule_id] = {"id": f.rule_id, "shortDescription": {"text": f.title}}
        result = {"ruleId": f.rule_id, "level": level[f.severity],
                  "message": {"text": f.message},
                  "locations": [{"physicalLocation": {"artifactLocation": {"uri": f.path},
                    **({"region": {"startLine": f.line}} if f.line else {})}}]}
        results.append(result)
    data = {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "runs": [{"tool": {"driver": {"name": "TraceGuard", "rules": list(rules.values())}},
                      "results": results}]}
    return json.dumps(data, indent=2) + "\n"

def html_report(summary: ScanSummary, ignored: set[str] | None = None) -> str:
    ignored = ignored or set()
    rows = []
    for f in summary.findings:
        if f.fingerprint in ignored:
            continue
        rows.append(f"<tr><td>{html.escape(f.severity)}</td><td>{html.escape(f.rule_id)}</td>"
                    f"<td>{html.escape(f.path)}{':' + str(f.line) if f.line else ''}</td>"
                    f"<td>{html.escape(f.title)}</td><td>{html.escape(f.message)}</td></tr>")
    return """<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>TraceGuard report</title><style>
:root{color-scheme:light dark;font:15px system-ui}body{max-width:1100px;margin:3rem auto;padding:0 1rem}
table{border-collapse:collapse;width:100%;font-size:.9rem}th,td{text-align:left;padding:.7rem;border-bottom:1px solid #8885}
th{position:sticky;top:0;background:Canvas}code{overflow-wrap:anywhere}
</style><h1>TraceGuard</h1><p>Local repository risk report</p><table><thead><tr>
<th>Severity</th><th>Rule</th><th>Location</th><th>Finding</th><th>Details</th></tr></thead><tbody>""" + "".join(rows) + "</tbody></table></html>"
