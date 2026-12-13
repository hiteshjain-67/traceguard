# Architecture

## Design goals
TraceGuard is a local-first, deterministic scanner with no runtime dependencies. Core analysis is independent of presentation and CLI policy.

## Components
- `scanner.py`: bounded filesystem traversal, decoding, skip policy, orchestration, stable sorting.
- `rules.py`: pure line/file checks and Shannon entropy calculation.
- `models.py`: immutable `Finding` and `ScanSummary` records.
- `baseline.py`: schema-validated fingerprint persistence using atomic replacement.
- `report.py`: independent text-adjacent JSON, SARIF 2.1.0, and escaped HTML renderers.
- `cli.py`: command-line parsing, output routing, and severity-based exit status.

## Data flow
```mermaid
flowchart LR
  FS[Filesystem] --> WALK[Safe traversal]
  WALK --> RULES[Pure rule functions]
  RULES --> FIND[Immutable findings]
  FIND --> BASE[Baseline filter]
  BASE --> FORMAT[Report serializers]
  FORMAT --> OUT[File or stdout]
```

## Complexity
Traversal and line inspection are linear in the bytes of eligible files, plus sorting findings: approximately `O(B + F log F)` where `B` is scanned bytes and `F` is findings. Entropy is calculated only for candidate strings, not whole files. Memory usage is bounded by the largest eligible file plus the finding collection; individual files are capped at 2 MiB by default.

## Extension
Add pure checks to `rules.py`, assign a unique rule ID, define severity and a concise remediation-oriented message, then add regression tests. Avoid including raw secret material in finding messages or serialized evidence.
