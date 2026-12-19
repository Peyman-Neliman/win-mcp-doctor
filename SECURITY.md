# Security Policy

## Threat Model & Safety Guarantees

`win-mcp-doctor` is engineered specifically to audit local developer configuration and log files safely:

1. **Strictly Read-Only by Default:** `win-mcp-doctor` never edits, rewrites, or deletes inspected configuration or log files. It only writes a file when you explicitly pass `--output <FILE>`.
2. **Zero Command Execution:** Configured MCP server `command` entries, scripts, and arguments are **never executed or spawned**. Executable availability (`MCP004`) is checked exclusively via read-only filesystem/PATH existence lookups.
3. **Opt-In Local Discovery:** By default, `win-mcp-doctor` inspects only paths explicitly supplied via `--config`, `--log`, or `--log-dir`. Automatic discovery of standard Google Antigravity and Claude Desktop paths requires explicitly passing `--auto-discover`.
4. **Strict Secret Redaction:** Values associated with secret key patterns (`KEY`, `TOKEN`, `SECRET`, `PASS`, `AUTH`, `CREDENTIAL`, `BEARER`, `PRIVATE`, `DSN`, `WEBHOOK`, `COOKIE`), embedded URL credentials, Bearer/Basic headers, and known provider token prefixes are scrubbed to `[REDACTED]` before entering diagnostic findings, `table`, `json`, or `sarif` output. Automated canary tests enforce this invariant on every CI run.
5. **Bounded File Reads:** Config reads are capped at 10 MiB and log tail reads at 2 MiB to prevent memory exhaustion on corrupted or runaway logs.
6. **Zero Runtime Dependencies:** Uses the Python standard library only, minimizing third-party supply-chain exposure.

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.1.x` | Yes |

## Reporting a Vulnerability

**Please do not report security vulnerabilities (especially secret-redaction bypasses or path-handling bugs) in public GitHub Issues.**

Instead, use **GitHub Private Vulnerability Reporting**:

1. Navigate to `https://github.com/Peyman-Neliman/win-mcp-doctor/security/advisories/new`
2. Provide a minimal **synthetic** reproduction config or log (never include real secrets or real private configs).
3. Include the `win-mcp-doctor version`, Python version, OS, and exact CLI flags used.

We aim to acknowledge reports within 72 hours and publish a coordinated fix with a regression canary test.
