# Changelog

All notable changes to `win-mcp-doctor` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.0] - 2026-12-19

### Added
- Read-only, zero-dependency Windows MCP config & log auditor CLI (`win-mcp-doctor audit`, `rules`, `version`).
- Diagnostic rules `MCP001`–`MCP008`:
  - `MCP001`: UTF-8 BOM, JSON syntax errors, and malformed `mcpServers` schema checks.
  - `MCP002`: Unescaped Windows backslashes and silent JSON control-character path corruption (`\n`, `\t`, `\r`, `\b`, `\f`).
  - `MCP003`: Relative executable/script/cwd paths where absolute paths are required.
  - `MCP004`: Read-only executable resolution (`spawn ENOENT`), Windows `.cmd` shim diagnostics (`npx`/`npm`), and MCP log error correlation.
  - `MCP005`: Remote transport validation (deprecated `/sse` vs Streamable HTTP `/mcp`, cleartext remote `http://`, malformed URLs, dual stdio+remote ambiguity).
  - `MCP006`: Plaintext secret detection across `env`, `headers`, URLs, and CLI `args` with strict `[REDACTED]` output scrubbing.
  - `MCP007`: Malformed Windows quoting, unsplit `command`+`args`, direct `.ps1` invocation, and `cmd.exe` missing `/c`.
  - `MCP008`: Cross-client config drift detection across Google Antigravity and Claude Desktop configs.
- Output formatters: deterministic `table`, schema-versioned `json`, and GitHub Code Scanning `sarif` (SARIF 2.1.0).
- Opt-in `--auto-discover`, `--strict`, `--disable`, `--no-path-check`, `--platform`, `--base-dir`, and `--output` flags.
- Automated secret canary redaction test suite and cross-platform SHA-pinned CI/OIDC release workflows.
