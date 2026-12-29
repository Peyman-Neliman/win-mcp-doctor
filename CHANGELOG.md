# Changelog

All notable changes to `win-mcp-doctor` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.4.0] - 2026-12-29

### Added
- Rule **`MCP011`** (`category=remote-trust`, default severity `ERROR`):
  - **`remote-wildcard` (`ERROR`):** Escalates wildcard `autoApprove`/`alwaysAllow` (`true`, `"*"`, `["*"]`) on remote non-loopback MCP servers (both direct remote URLs and stdio remote bridges such as `mcp-remote`, `mcp-proxy`, and `supergateway`, unwrapped through `cmd /c`, `wsl.exe`, and POSIX shells) to `ERROR`, superseding `MCP010` Check B on those servers while `MCP011` is enabled.
  - **`browser-harvest` (`ERROR`; bare `--from-browser` is `WARNING`):** Detects browser profile mounts (Chrome, Edge, Chromium, Brave, Vivaldi, Opera, Firefox, Safari) and cookie-extraction tools/flags/env vars (`browser_cookie3`, `rookiepy`, `pycookiecheat`, `--cookies-from-browser`, `COOKIES_FROM_BROWSER=chrome`) without leaking local usernames. Disjoint from `MCP006` so browser-selector cookie env vars do not double-fire.
  - **`config-link` (`ERROR` on network target, `WARNING` on local escape):** Inspects local config symlinks and Windows NTFS junctions component by component (`_paths.py`, Policy P1) **before** reading the file. Refuses to read links pointing to UNC/`\\wsl$`/`//host/share` or mapped Windows network drives (`GetDriveTypeW == 4`) with zero network OS calls (`config-link:network-target`). Local escapes outside the expected directory emit `WARNING` unless `--allow-config-links` is passed; ancestor workspace junctions above the immediate parent stay clean.
- **Remote endpoint parity & `MCP005` improvements:** Full `url`/`serverUrl`/`httpUrl` and `http`/`streamable-http`/`streamableHttp`/`sse`/`ws` normalization across Antigravity, Claude Desktop, VS Code, Cursor, Claude Code, and Gemini configs; `MCP005` warns when a server defines conflicting URL keys and now shares the `ipaddress`-aware loopback helper (`*.localhost`, `127.0.0.0/8`, `::1`, `0.0.0.0`).
- **Additive JSON/SARIF fields & CLI flag:** `--allow-config-links`, `summary.remote_servers`, `summary.skipped_network_paths`, and `properties.category` on `MCP011` SARIF results.
- Synthetic example (`examples/remote_trust.json`) and test suites (`tests/test_v040_remote_trust.py`, `tests/test_v040_config_links.py`).

### Fixed & Changed
- **Single-pass server line map (`server_line_map`):** Replaced quadratic per-server file rescans in `parser.py` (~35 s -> ~0.2 s on a 5,000-server config).
- **Bounded 5 MiB reads & UTF-16 guard:** Lowered config size cap from 10 MiB to 5 MiB with bounded reads and explicit UTF-16 BOM (`PowerShell '>'`) diagnostics for both configs and logs; auto-discovery skips network `APPDATA`/home roots with zero OS calls.
- Raised CI/release pytest coverage gate from `85%` to `90%`.
- **Upgrade notes:** Remote MCP servers with wildcard `autoApprove`/`alwaysAllow` now fail with `MCP011` `ERROR` (exit `1`) even without `--strict`; configs reached through network-targeted symlinks/junctions are no longer read. Browser CDP remote-debugging attach detection (`--browserUrl` / `--remote-debugging-port`) is intentionally deferred to `v0.5.0`.

### Fixed (pre-release audit)
- `_paths._get_drive_type()` now uses a cross-platform `if sys.platform == "win32": ... else: return 0` guard so `mypy --strict` passes on Windows, Linux, and macOS alike.
- `MCP004` now treats mixed-separator UNC spellings (`/\host\share` and `\/host/share`) as network paths and skips live `is_file()`/`is_dir()` probes.

## [0.3.0] - 2026-12-28

### Added
- Rule **`MCP010`** (`category=supply-chain`, default severity `WARNING`):
  - Detects unpinned floating package specs passed to npm runners (`npx`, `pnpx`, `bunx`, `pnpm dlx`, `bun x`, `npm exec`) and Python `uvx` (including `--from <pkg>`), directly or unwrapped through `cmd /c`, `wsl.exe`, and `bash`/`sh -c` wrappers. Deduplicates against `MCP009` so non-existent official npm packages emit only `MCP009` (`ERROR`).
  - Detects wildcard tool auto-approval (`"autoApprove": ["*"]`, `"alwaysAllow": ["*"]`, `"autoApprove": true`, `"alwaysAllow": true`) that bypasses human-in-the-loop approval for all tools.
  - Detects overly broad filesystem root mounts (`/`, `~`, `$HOME`, `%USERPROFILE%`, and bare Windows drive roots such as `C:\`, `C:/`, `D:\`, `D:/`) on filesystem MCP servers.
  - **Impact under `--strict`:** Existing configs with unpinned `npx`/`uvx` packages, wildcard tool auto-approval, or root filesystem mounts now produce `MCP010` `WARNING` findings and exit with code `1` when `--strict` is enabled (opt out with `--disable MCP010` or pin versions/allowlists/directories).
- Multi-client config recognition in `parser.py`:
  - **VS Code** (`.vscode/mcp.json`, or top-level `"servers"` with optional `"inputs"` list -> `client_kind="vscode"`), with safe `${input:...}` and `${env:...}` placeholder handling in `redactor.py` / `MCP006` so VS Code input prompts never false-positive as plaintext secrets.
  - **Cursor** (`.cursor/mcp.json` -> `client_kind="cursor"`).
  - **Claude Code** (`.mcp.json` -> `client_kind="claude-code"`).
  - Opt-in `--auto-discover` now also checks local `.vscode/mcp.json`, `~/.cursor/mcp.json`, `.cursor/mcp.json`, and `.mcp.json` alongside Antigravity and Claude Desktop.
- Backward-compatible `ServerSpec.auto_approve` and `ServerSpec.always_allow` fields.
- Synthetic VS Code supply-chain example `examples/supply_chain_and_vscode.json` and comprehensive regression test suite `tests/test_v030_supply_chain_and_clients.py`.

### Fixed (pre-release audit)
- `MCP010` reports open-ended ranges as floating (npm `@>=1.0.0`, Python `>=0.6.0` or `!=1.0` without an upper bound); `git+ssh://git@host/repo` without an `@ref` is no longer mistaken for a pin; `npm:` aliases and `uv tool run` are understood.
- `MCP010` root-mount check also covers `${userHome}`, `${env:HOME}`, `%HOMEDRIVE%%HOMEPATH%`, the all-users folders (`C:\Users`, `/home`, `/Users`) and `//`.
- `MCP006` accepts Claude Code `${VAR:-default}` placeholders (unless the default is itself a secret) and reports plaintext VS Code `inputs[].default` values.
- `MCP003` no longer reports variable-anchored paths such as `${workspaceFolder}/server.js` as relative.
- A JSON number longer than 4,300 digits is reported as an `MCP001` parse error instead of crashing.
- Invisible Unicode Tag, zero-width and filler characters are removed from all output and ignored by redaction.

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
