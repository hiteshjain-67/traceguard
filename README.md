<div align="center">
  <img src="assets/logo.svg" width="88" alt="TraceGuard logo">
  <h1>TraceGuard</h1>
  <p><strong>Know what your repository is quietly telling the world.</strong></p>
  <p>Local-first repository risk auditing · deterministic findings · SARIF-ready</p>
</div>

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB)
![License](https://img.shields.io/badge/License-MIT-green)
![Network](https://img.shields.io/badge/Network-none-brightgreen)

TraceGuard is a zero-service-dependency repository auditor. It walks a project tree locally and flags common security and maintainability risks: credential-like strings, sensitive filenames, weak container defaults, workflow permission gaps, mutable GitHub Action tags, ignore-file omissions, and unpinned Python requirements.

It is designed for developer laptops and CI. It does not upload source code, call external APIs, or require a database.

## Why it exists

Small teams often have no dedicated AppSec tooling. TraceGuard provides an explainable first-pass review that can run before every commit or in continuous integration. Findings are stable and fingerprinted, so a baseline can distinguish existing debt from newly introduced issues.

> TraceGuard is a heuristic assistant, not a secret scanner certification or a replacement for code review. False positives and false negatives are possible.

## Features

- **Local-only scanning:** standard-library runtime; no network access.
- **Credential heuristics:** private-key headers, cloud access-key identifiers, credential assignments, and high-entropy strings. Evidence is deliberately redacted.
- **Repository posture checks:** sensitive filenames, `.gitignore` coverage, Docker non-root user, workflow permissions and action pinning, Python dependency constraints.
- **Stable baselines:** suppress known fingerprints without hiding newly introduced findings.
- **Machine-readable output:** JSON, SARIF 2.1.0, and self-contained HTML.
- **CI-friendly exit codes:** configurable severity threshold.
- **Defensive traversal:** ignores common generated directories, skips symlinks, binary files, and oversized files.

## Quick start

Requires Python 3.10+.

```bash
git clone https://github.com/hiteshjain-67/traceguard.git
cd traceguard
python -m venv .venv
# Linux/macOS
source .venv/bin/activate
# Windows PowerShell: .venv\\Scripts\\Activate.ps1
python -m pip install -e .
traceguard .
```

No install is required for an immediate source checkout run:

```bash
python -m traceguard.cli .
```

## Usage

```bash
# Human-readable report; fail on high severity by default
traceguard ./my-project

# SARIF for GitHub code scanning or compatible tools
traceguard ./my-project --format sarif --output traceguard.sarif

# JSON or portable HTML
traceguard . --format json --output report.json
traceguard . --format html --output report.html

# Save current findings as accepted debt
traceguard . --write-baseline .traceguard-baseline.json --fail-on none

# Suppress known findings on later scans
traceguard . --baseline .traceguard-baseline.json --fail-on medium

# Never fail the command based on findings
traceguard . --fail-on none
```

Exit codes: `0` means no findings at or above the configured threshold; `1` means the threshold was met; `2` means invalid input or an operational error.

## Rules

| Rule | Severity | Detects |
|---|---|---|
| TG001 | High | PEM private-key header |
| TG002 | High | AWS-style access key identifier |
| TG003 | High | Credential-like assignment with a sufficiently long value |
| TG004 | Medium | High-entropy string candidate |
| TG010 | High | Sensitive filename such as `.env` or `id_rsa` |
| TG011 | Low | Missing common `.gitignore` entries |
| TG020 | Medium | Dockerfile without a `USER` instruction |
| TG021 | Medium | Workflow without explicit permissions |
| TG022 | Low | GitHub Action referenced by a mutable major-version tag |
| TG030 | Low | Unconstrained requirement in `requirements.txt` |

## Architecture

```mermaid
flowchart TD
    A[CLI arguments] --> B[Scanner]
    B --> C[Safe filesystem traversal]
    C --> D[Rule engine]
    D --> E[Finding model + fingerprint]
    E --> F{Baseline filter}
    F --> G[Text / JSON / SARIF / HTML]
    G --> H[stdout or report file]
```

The scanner owns traversal and orchestration. `rules.py` contains deterministic checks. `models.py` defines immutable result objects. `baseline.py` validates and persists accepted finding fingerprints. `report.py` serializes results independently of scanning. `cli.py` handles arguments, output routing, and exit policy.

See [Architecture notes](docs/ARCHITECTURE.md) and [Security model](docs/SECURITY.md).

## Development and tests

```bash
python -m pip install -e ".[dev]"
python -m unittest discover -s tests -v
```

The project tests can also run with pytest if installed:

```bash
python -m pytest
```

## GitHub Actions

The included workflow runs unit tests on Python 3.10–3.13 and performs a self-scan. The workflow uses read-only repository permissions.

## Scope and limitations

- Static heuristics cannot prove that a string is or is not a secret.
- The initial rule set focuses on common Python, Docker, and GitHub workflow patterns.
- Ignore behavior is directory-name based; `.gitignore` is audited but not interpreted as a traversal policy.
- Scans are bounded by a 2 MiB per-file default. Large and binary files are skipped.
- No dependency vulnerability database, remote repository cloning, or automatic remediation is included.
- SARIF is emitted for interoperability; uploading it requires a separate configured GitHub workflow and repository permissions.

## Project

**Founder / Developer:** S. Hitesh Jain  
**GitHub:** [hiteshjain-67](https://github.com/hiteshjain-67)  
**License:** MIT
