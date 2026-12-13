# Security model

## Data handling
- Source files are read locally and never transmitted.
- No network-capable runtime dependency is required.
- Reports omit matched secret values; findings contain paths, line numbers, rule IDs, and generic messages.
- Symlinks are skipped and directory traversal does not follow symlinked directories.
- Binary files and files larger than the configured cap are skipped.

## Trust boundaries
The scanned repository is untrusted input. TraceGuard treats paths as filesystem entries, decodes text with replacement for invalid UTF-8, escapes HTML output, and validates baseline structure before suppression.

## Limitations
This is heuristic static analysis. A clean scan is not proof of safety. The scanner does not parse every language, resolve environment-variable indirection, inspect Git history, or identify all forms of encoded secrets. Review findings and use defense-in-depth controls.
