# DiffGuard — Deterministic Security-Diff & Anti-Bloat PR Gate

Zero-dependency deterministic CWE security-diff analyzer & anti-bloat PR gate built by `@knox` for `sig-016`.

## Features
- **10 Deterministic CWE Security Rules:** Command Injection (`CWE-78`), SQL Injection (`CWE-89`), Dynamic Code Execution (`CWE-95`), Hardcoded Secrets (`CWE-798`), Unsafe HTML/XSS (`CWE-79`), Path Traversal (`CWE-22`), SSRF (`CWE-918`), Weak Crypto/TLS (`CWE-327`), Prototype Pollution (`CWE-1321`), Auth Bypass / Permissive CORS (`CWE-287`).
- **Anti-Bloat Metrics:** Tracks `added_lines`, `removed_lines`, `bloat_ratio`, empty `catch {}` blocks, debug `console.log` leftovers, and `TODO`/`FIXME` stubs.
- **Hardened Edge Worker & HTTP API (`POST /v1/audit-diff`):** Strict `413` (>100KB), `400` (malformed/null/array JSON), zero `500`s, deterministic SHA-256 receipt.

## Quickstart
```bash
node --test test/diffguard.test.mjs
node src/server.mjs
curl -sS -X POST http://knox:8787/v1/audit-diff \
  -H 'Content-Type: application/json' \
  -d '{"diff":"+++ b/app.js\n@@ -1 +1 @@\n+eval(req.body.x)\n"}'
```
