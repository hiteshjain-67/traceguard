import argparse, sys
from pathlib import Path
from . import __version__
from .scanner import scan
from .baseline import load_baseline, write_baseline
from .report import json_report, sarif_report, html_report

def build_parser():
    parser = argparse.ArgumentParser(prog="traceguard", description="Audit a repository locally for common risk signals.")
    parser.add_argument("path", nargs="?", default=".", help="Repository directory (default: current directory)")
    parser.add_argument("--format", choices=("text", "json", "sarif", "html"), default="text")
    parser.add_argument("--output", help="Write report to this path instead of stdout")
    parser.add_argument("--baseline", help="Suppress fingerprints present in a baseline file")
    parser.add_argument("--write-baseline", metavar="PATH", help="Write current findings as a baseline")
    parser.add_argument("--fail-on", choices=("none", "low", "medium", "high"), default="high",
                        help="Exit non-zero when findings at or above this severity exist")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser

def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        summary = scan(args.path)
        ignored = load_baseline(args.baseline) if args.baseline else set()
        if args.write_baseline:
            write_baseline(args.write_baseline, {f.fingerprint for f in summary.findings})
        if args.format == "json":
            output = json_report(summary, ignored)
        elif args.format == "sarif":
            output = sarif_report(summary, ignored)
        elif args.format == "html":
            output = html_report(summary, ignored)
        else:
            visible = [f for f in summary.findings if f.fingerprint not in ignored]
            lines = [f"TraceGuard scanned {summary.files_scanned} files ({summary.bytes_scanned} bytes) in {summary.duration_ms} ms."]
            lines.append(f"Findings: {len(visible)} | skipped: {summary.skipped_files}")
            for f in visible:
                location = f"{f.path}:{f.line}" if f.line else f.path
                lines.append(f"[{f.severity.upper():6}] {f.rule_id} {location} — {f.title}: {f.message}")
            output = "\n".join(lines) + "\n"
        if args.output:
            target = Path(args.output)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(output, encoding="utf-8")
        else:
            sys.stdout.write(output)
        threshold = {"none": -1, "low": 2, "medium": 1, "high": 0}[args.fail_on]
        levels = {"high": 0, "medium": 1, "low": 2}
        return 1 if any(levels[f.severity] <= threshold and f.fingerprint not in ignored for f in summary.findings) else 0
    except (ValueError, OSError) as exc:
        print(f"traceguard: error: {exc}", file=sys.stderr)
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
