# Changelog

All notable changes to `win-mcp-doctor` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0] - 2026-12-27

### Added
- Rule **`MCP009`** (`category=package-and-wsl`):
  - Detects non-existent official npm packages launched via `npx` / `pnpx` / `bunx` (directly or wrapped via `cmd /c` or `wsl.exe`, including `@version` tags and `-p`/`--package` flags) for official Python-only MCP servers (`@modelcontextprotocol/server-fetch`, `server-git`, `server-sqlite`, `server-time`, and `server-sentry`), reporting an `ERROR` with the exact `uvx mcp-server-*` replacement command (100% offline static lookup, zero network calls).
  - Detects cross-boundary Windows/WSL path traps (`WARNING`): raw `/mnt/<drive>/...` paths in native Windows `command`, `cwd`, or `args` (including `--flag=/mnt/<drive>/...`), and raw Windows drive paths (`C:\...`, `D:/...`) passed to Linux binaries inside `wsl.exe` after `wsl.exe`'s own options (without false-positiving on valid `wsl.exe --cd C:\...`).
  - Unwraps `bash`/`sh -c "npx ..."` (for example `wsl.exe bash -lc "npx -y ..."`), package-manager global flags before `dlx` / `x` / `exec`, and `npx --loglevel <level>`; Windows binaries started through `wsl.exe` interop (`powershell.exe`, `cmd.exe`) get no Windows-path warning.
- Synthetic example fixture `examples/npx_wsl_traps.json` and comprehensive regression suite `tests/test_v020_npx_and_wsl_traps.py`.

### Fixed
- `MCP004` never probes UNC or WSL network share executables (`\\wsl$\...`, `\\wsl.localhost\...`, `\\host\share\...`) via live OS filesystem checks, staying strictly offline and preventing SMB handshakes or Windows 11 `wsl.exe` installer popups when WSL is not installed.
- Hardened `redact_path` and `redact_text` to scrub usernames from `/mnt/<drive>/Users/<name>/...`, `\\wsl$\<distro>\home\<name>\...`, `\\wsl.localhost\<distro>\home\<name>\...`, and `repr()`/JSON double-escaped Windows paths (`C:\\Users\\<name>\\...`) across `table`, `json`, and `sarif` outputs.
- Bare-command executable lookup (`MCP004`) skips UNC and WSL network entries in `PATH` (quoted or not), so no PATH search ever touches an SMB share or `\\wsl$`.
- Redaction also covers admin shares (`\\host\C$\Users\<name>`) and user names with spaces; terminal control and Unicode bidi characters from configs are replaced by `?` in all outputs.
- A downstream reader that closes the pipe early (`| head`, `Select-Object -First 1`) ends the run quietly with exit code `2` instead of a traceback with exit code `1`.
- Default `tool_version` in `audit_targets()` now uses `win_mcp_doctor.__version__` instead of a stale hardcoded `"0.1.0"`.

## [0.1.2] - 2026-12-20

### Fixed
- `MCP006` no longer raises ERROR-level false positives for settings that merely *name* a secret (`KEYBOARD_LAYOUT`, `PASSWORD_FILE`, `TOKEN_LIMIT`, `*_PATH`, `*_DIR`, ...) or whose value is a number, boolean or filesystem path. Known credential formats are still always flagged.
- JSON and SARIF reports redact the Windows/POSIX user-home prefix from file paths (previously `C:\Users\<name>\...` from `--auto-discover` reached uploaded artifacts verbatim).
- `--output` pointing at a directory or an unwritable path now exits `2` with an error message instead of a traceback (which exited `1`, i.e. "findings").
- `MCP004` flags bare `npx` / `npm` (Windows script shims) even with `--no-path-check` or on non-Windows CI hosts.

## [0.1.1] - 2026-12-20

### Added
- `MCP004` detection for `pnpm`, `pnpx`, `bun`, and `bunx` Windows `.cmd`/`.bat`/`.ps1` shims plus extensionless absolute-path POSIX shims (e.g., NVM-for-Windows `C:\nvm4w\nodejs\npx` or `C:\Program Files\nodejs\npx` missing `.cmd`).
- `MCP007` validation for `wsl` / `wsl.exe` wrappers invoked without a target command (prevents hanging interactive WSL shells) and `MCP003` awareness of `wsl.exe --cd <dir>` working directories.
- Synthetic Windows fixtures and regression tests covering NVM-for-Windows shims, Scoop shims, Winget link paths, `pnpm`/`bun`/`bunx` shims, and `wsl.exe` wrappers.

### Fixed
- Eliminated false-positive `MCP003` relative-path warnings on bare PATH-resolved Windows executables (`wsl.exe`, `pnpm.cmd`, `pnpx.cmd`, `yarn.cmd`, `npm.cmd`, `bun.exe`, `bunx.cmd`, `docker.exe`, `git.exe`).
- Avoided false-positive `MCP007` unsplit-command errors on space-containing absolute shim paths such as `C:\Program Files\nodejs\npx`, routing them cleanly to `MCP004`.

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
