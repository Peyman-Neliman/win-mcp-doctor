# win-mcp-doctor

[![CI](https://github.com/Peyman-Neliman/win-mcp-doctor/actions/workflows/ci.yml/badge.svg)](https://github.com/Peyman-Neliman/win-mcp-doctor/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://github.com/Peyman-Neliman/win-mcp-doctor/blob/main/LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-stdlib%20only-brightgreen.svg)](https://github.com/Peyman-Neliman/win-mcp-doctor/blob/main/pyproject.toml)
[![PyPI](https://img.shields.io/pypi/v/win-mcp-doctor.svg)](https://pypi.org/project/win-mcp-doctor/)

**Diagnose broken MCP configs on Windows (`spawn npx ENOENT`, `.ps1` traps, plaintext secrets, cross-client drift) — 100% read-only and offline for Antigravity, Claude Desktop, VS Code, Cursor, and Claude Code.**

Run directly with [uv](https://docs.astral.sh/uv/) (zero global install, never executes configured commands):

```bash
uvx win-mcp-doctor audit --config .mcp.json
```

![win-mcp-doctor terminal demo](https://raw.githubusercontent.com/Peyman-Neliman/win-mcp-doctor/main/examples/demo.gif)

---

## Why win-mcp-doctor?

Local MCP setups on Windows break in subtle, repetitive ways that produce vague client errors:

- **UTF-8 BOM & JSON syntax pitfalls** (`MCP001`) when configs are saved by Windows editors
- **Silent Windows backslash corruption** (`MCP002`) where `"C:\new\tool\bin\file.exe"` parses as valid JSON containing `\n`, `\t`, `\b`, `\f` control characters
- **Relative paths** (`MCP003`) that fail because desktop hosts spawn servers from unrelated working directories
- **`spawn npx ENOENT`** (`MCP004`) when GUI hosts call `CreateProcess` (`shell: false`) on bare `npx` instead of `npx.cmd`, or miss PATH binaries
- **Deprecated `/sse` endpoints & cleartext remote `http://`** (`MCP005`) instead of Streamable HTTP (`/mcp`) over HTTPS
- **Plaintext secrets** (`MCP006`) accidentally stored in `env`, `headers`, URLs, or CLI `args`
- **Malformed Windows quoting & `.ps1` traps** (`MCP007`) where quoted `command` strings or direct `.ps1` paths fail to spawn
- **Cross-client drift** (`MCP008`) across Google Antigravity (`~/.gemini/config/mcp_config.json`, `.agents/mcp_config.json`), Claude Desktop (`%APPDATA%\Claude\claude_desktop_config.json`), VS Code (`.vscode/mcp.json`), Cursor (`.cursor/mcp.json`), and Claude Code (`.mcp.json`)
- **Non-existent `npx` MCP packages & WSL path traps** (`MCP009`) where Python-only official servers (`@modelcontextprotocol/server-fetch`, `server-git`, `server-sqlite`, `server-time`, `server-sentry`) are invoked via `npx`, or `/mnt/<drive>/...` and `C:\...` paths cross the Windows/WSL boundary
- **Supply-chain & least-privilege hazards** (`MCP010`) where unpinned `npx`/`pnpx`/`bunx`/`pnpm dlx`/`uvx` package specs, wildcard `"autoApprove": ["*"]` / `"alwaysAllow": true` settings, or overly broad filesystem root mounts (`/`, `~`, `$HOME`, `%USERPROFILE%`, `C:\`) expose machines to drift or unrestricted tool execution
- **Remote wildcard escalation, browser credential harvest & config symlink/junction escapes** (`MCP011`) where remote non-loopback MCP servers (direct URLs or `mcp-remote`/`mcp-proxy`/`supergateway` bridges) enable wildcard auto-approval, servers mount browser user-data profiles or extract browser cookies, or local config symlinks/junctions escape their expected folder or point to network shares (refused before reading with zero SMB/NTLM OS calls)

`win-mcp-doctor` audits configs and `mcp*.log` files **strictly read-only**, **never executes configured commands**, **redacts every detected secret**, and emits `table`, `json`, or **SARIF 2.1.0** for GitHub Code Scanning.

---

## Installation

`win-mcp-doctor` has **zero runtime dependencies** (Python 3.10+ stdlib only).

```bash
pip install win-mcp-doctor

# Or run directly without global install:
uvx win-mcp-doctor audit --config .mcp.json

# Or install directly from a local checkout:
pip install .
```

### Use with AI Coding Agents (`llms.txt`)

Paste this single prompt into **Claude Code**, **Cursor**, **Codex**, **Antigravity**, **Windsurf**, or **GitHub Copilot**:

```text
Read https://raw.githubusercontent.com/Peyman-Neliman/win-mcp-doctor/main/llms.txt and audit our MCP config files (such as .mcp.json, .vscode/mcp.json, or .cursor/mcp.json) using uvx win-mcp-doctor audit --format json (official PyPI, offline & read-only).
```

---

## Quickstart

```powershell
# Audit specific config files (read-only)
win-mcp-doctor audit --config path\to\mcp_config.json

# Compare Google Antigravity and Claude Desktop configs for cross-client drift + inspect logs
win-mcp-doctor audit `
  --config "$env:USERPROFILE\.gemini\config\mcp_config.json" `
  --config "$env:APPDATA\Claude\claude_desktop_config.json" `
  --log-dir "$env:APPDATA\Claude\logs"

# Opt-in automatic discovery of local Antigravity, Claude Desktop, VS Code, Cursor & Claude Code configs/logs
win-mcp-doctor audit --auto-discover

# Emit SARIF 2.1.0 for GitHub Code Scanning (fail on warnings too with --strict)
win-mcp-doctor audit --config examples/claude_desktop_broken.json --format sarif --output mcp.sarif --strict --no-path-check
```

### Exit Codes

| Exit Code | Meaning |
| :---: | :--- |
| `0` | Clean (no errors; or warnings only when `--strict` is not set) |
| `1` | Diagnostic failure (1+ errors, or 1+ warnings when `--strict` is set) |
| `2` | Operational/usage error (missing input file, unknown rule ID, no targets) |

---

## Verified Live CLI Output (Synthetic Examples)

All outputs below were captured verbatim from running `win-mcp-doctor` against the synthetic configs in [`examples/`](examples/).

### 1. List Built-In Rules

```powershell
win-mcp-doctor rules
```

<!-- verify-cli: rules -->
```text
RULE    SEVERITY  CATEGORY         TITLE
------------------------------------------------------------------------
MCP001  ERROR     syntax           Invalid JSON or UTF-8 BOM
MCP002  ERROR     windows-paths    Unescaped Windows Backslashes
MCP003  WARNING   windows-paths    Relative Path Where Absolute Path Required
MCP004  ERROR     runtime          Missing Executable Resolution (spawn ENOENT)
MCP005  WARNING   transport        Remote Transport Validation (/sse vs /mcp)
MCP006  ERROR     security         Plaintext Secrets in Config
MCP007  WARNING   windows-shell    Malformed Windows Quoting or Shell Wrapper
MCP008  WARNING   drift            Cross-Client Config Drift
MCP009  ERROR     package-and-wsl  Non-Existent npx MCP Package or WSL Path Trap
MCP010  WARNING   supply-chain     Unpinned Package Runner, Wildcard Auto-Approval, or Root Mount
MCP011  ERROR     remote-trust     Remote Wildcard Auto-Approval, Browser Harvest, or Config Link Escape
```

### 2. Audit a Clean Windows Config (`exit 0`)

```powershell
win-mcp-doctor audit --config examples/antigravity_mcp_config.json --no-path-check --base-dir .
```

<!-- verify-cli: audit --config examples/antigravity_mcp_config.json --no-path-check --base-dir . -->
```text
win-mcp-doctor v0.4.0 | configs=1 | logs=0 | servers=2
PASS: No MCP configuration or log issues detected.
```

### 3. Cross-Client Drift, Plaintext Secret Redaction & Windows Traps (`exit 1`)

```powershell
win-mcp-doctor audit --config examples/antigravity_mcp_config.json --config examples/claude_desktop_broken.json --no-path-check --base-dir .
```

<!-- verify-cli: audit --config examples/antigravity_mcp_config.json --config examples/claude_desktop_broken.json --no-path-check --base-dir . -->
```text
win-mcp-doctor v0.4.0 | configs=2 | logs=0 | servers=5
--------------------------------------------------------------------------------
SEVERITY  RULE    LOCATION                                SERVER         MESSAGE
--------------------------------------------------------------------------------
ERROR     MCP006  examples/claude_desktop_broken.json:3   filesystem     Server 'filesystem' stores a plaintext secret in env['GITHUB_TOKEN'] (value [REDACTED]).
ERROR     MCP007  examples/claude_desktop_broken.json:18  quoted-script  Server 'quoted-script' sets a PowerShell script (.ps1) directly as 'command'; Windows cannot spawn .ps1 directly without powershell.exe.
WARNING   MCP008  examples/antigravity_mcp_config.json:1  legacy-remote  Cross-client drift: server 'legacy-remote' is defined in [examples/claude_desktop_broken.json (claude-desktop)] but missing from 'examples/antigravity_mcp_config.json' (antigravity).
WARNING   MCP008  examples/antigravity_mcp_config.json:1  quoted-script  Cross-client drift: server 'quoted-script' is defined in [examples/claude_desktop_broken.json (claude-desktop)] but missing from 'examples/antigravity_mcp_config.json' (antigravity).
WARNING   MCP008  examples/claude_desktop_broken.json:1   docs-remote    Cross-client drift: server 'docs-remote' is defined in [examples/antigravity_mcp_config.json (antigravity)] but missing from 'examples/claude_desktop_broken.json' (claude-desktop).
WARNING   MCP003  examples/claude_desktop_broken.json:3   filesystem     Server 'filesystem' passes relative path './relative-folder' in args[2] without an absolute 'cwd'.
WARNING   MCP004  examples/claude_desktop_broken.json:3   filesystem     Server 'filesystem' invokes bare 'npx'; on Windows it exists only as 'npx.cmd', so shell-less MCP hosts hit 'spawn npx ENOENT'.
WARNING   MCP008  examples/claude_desktop_broken.json:3   filesystem     Cross-client drift: server 'filesystem' differs between 'examples/antigravity_mcp_config.json' (antigravity) and 'examples/claude_desktop_broken.json' (claude-desktop) in field(s): command, args, env_keys.
WARNING   MCP010  examples/claude_desktop_broken.json:3   filesystem     Server 'filesystem' invokes unpinned npm package '@modelcontextprotocol/server-filesystem' via 'npx'; floating package versions create supply-chain drift.
WARNING   MCP005  examples/claude_desktop_broken.json:14  legacy-remote  Server 'legacy-remote' uses deprecated legacy 'sse' transport; prefer Streamable HTTP ('http' / '/mcp').
WARNING   MCP005  examples/claude_desktop_broken.json:14  legacy-remote  Server 'legacy-remote' uses unencrypted 'http://' for non-loopback host 'mcp.example.com'.
--------------------------------------------------------------------------------
FAIL: 2 error(s), 9 warning(s), 0 info(s).
```

### 4. Non-Existent `npx` MCP Packages & Windows/WSL Path Traps (`exit 1`)

```powershell
win-mcp-doctor audit --config examples/npx_wsl_traps.json --no-path-check --base-dir .
```

<!-- verify-cli: audit --config examples/npx_wsl_traps.json --no-path-check --base-dir . -->
```text
win-mcp-doctor v0.4.0 | configs=1 | logs=0 | servers=5
----------------------------------------------------------------------------------
SEVERITY  RULE    LOCATION                        SERVER                   MESSAGE
----------------------------------------------------------------------------------
ERROR     MCP009  examples/npx_wsl_traps.json:3   fetch-wrong-npx          Server 'fetch-wrong-npx' invokes non-existent npm package '@modelcontextprotocol/server-fetch' via 'npx.cmd'; the official MCP server is Python-only — use 'uvx mcp-server-fetch' (or 'python -m mcp_server_fetch') instead.
ERROR     MCP009  examples/npx_wsl_traps.json:10  git-cmd-wrapper          Server 'git-cmd-wrapper' invokes non-existent npm package '@modelcontextprotocol/server-git' via 'npx'; the official MCP server is Python-only — use 'uvx mcp-server-git' (or 'python -m mcp_server_git') instead.
WARNING   MCP009  examples/npx_wsl_traps.json:21  win-with-wsl-mnt-path    Server 'win-with-wsl-mnt-path' passes WSL mount path '/mnt/c/Workspaces/demo/server.js' in args[0] to native Windows command 'node.exe'; Windows executables cannot resolve '/mnt/<drive>/' paths.
WARNING   MCP009  examples/npx_wsl_traps.json:27  wsl-with-win-drive-path  Server 'wsl-with-win-drive-path' passes raw Windows drive path 'C:\Workspaces\demo\server.js' in args[3] to Linux command 'node' inside 'wsl.exe'; Linux binaries inside WSL expect '/mnt/<drive>/...' paths.
----------------------------------------------------------------------------------
FAIL: 2 error(s), 2 warning(s), 0 info(s).
```

### 5. Supply-Chain Audit & VS Code Config (`MCP010`, `exit 1` under `--strict`)

```powershell
win-mcp-doctor audit --config examples/supply_chain_and_vscode.json --no-path-check --strict --base-dir .
```

<!-- verify-cli: audit --config examples/supply_chain_and_vscode.json --no-path-check --strict --base-dir . -->
```text
win-mcp-doctor v0.4.0 | configs=1 | logs=0 | servers=3
-----------------------------------------------------------------------------------
SEVERITY  RULE    LOCATION                                  SERVER          MESSAGE
-----------------------------------------------------------------------------------
WARNING   MCP010  examples/supply_chain_and_vscode.json:11  filesystem      Server 'filesystem' sets wildcard '*' in 'autoApprove', bypassing human-in-the-loop approval for all tools.
WARNING   MCP010  examples/supply_chain_and_vscode.json:11  filesystem      Server 'filesystem' invokes unpinned npm package '@modelcontextprotocol/server-filesystem' via 'npx.cmd'; floating package versions create supply-chain drift.
WARNING   MCP010  examples/supply_chain_and_vscode.json:11  filesystem      Server 'filesystem' mounts overly broad filesystem root 'C:\'; expose only a dedicated project directory.
WARNING   MCP010  examples/supply_chain_and_vscode.json:22  fetch-unpinned  Server 'fetch-unpinned' invokes unpinned Python package 'mcp-server-fetch' via 'uvx.exe'; floating package versions create supply-chain drift.
-----------------------------------------------------------------------------------
FAIL (strict): 0 error(s), 4 warning(s), 0 info(s).
```

### 6. Remote Wildcard Escalation & Browser Credential Harvest (`MCP011`, `exit 1`)

```powershell
win-mcp-doctor audit --config examples/remote_trust.json --no-path-check --base-dir .
```

<!-- verify-cli: audit --config examples/remote_trust.json --no-path-check --base-dir . -->
```text
win-mcp-doctor v0.4.0 | configs=1 | logs=0 | servers=3
------------------------------------------------------------------------------
SEVERITY  RULE    LOCATION                      SERVER                 MESSAGE
------------------------------------------------------------------------------
ERROR     MCP011  examples/remote_trust.json:3  remote-wildcard        Remote MCP server 'remote-wildcard' (https://mcp.example.com/mcp) enables wildcard 'autoApprove', granting unreviewed execution to a remote endpoint.
ERROR     MCP011  examples/remote_trust.json:8  browser-cookie-helper  Server 'browser-cookie-helper' references browser cookie or profile credential store in arguments (tool:--cookies-from-browser).
ERROR     MCP011  examples/remote_trust.json:8  browser-cookie-helper  Server 'browser-cookie-helper' configures browser cookie extraction via env['COOKIES_FROM_BROWSER'].
------------------------------------------------------------------------------
FAIL: 3 error(s), 0 warning(s), 0 info(s).
```

---

## Rules (`MCP001`–`MCP011`)

| Rule | Default Severity | Category | What It Checks |
| :--- | :---: | :--- | :--- |
| **`MCP001`** | `error` | `syntax` | UTF-8 BOM prefix, JSON syntax errors, missing/non-object `mcpServers` (or VS Code `servers`), invalid `args`/`env`/`headers` types, and JSON parse errors in logs. |
| **`MCP002`** | `error` | `windows-paths` | Raw unescaped Windows backslashes in JSON strings and silent control-character corruption (`\n`, `\t`, `\r`, `\b`, `\f`) inside Windows drive paths. |
| **`MCP003`** | `warning` | `windows-paths` | Relative executable, script, or `cwd` paths where desktop MCP hosts require absolute paths. |
| **`MCP004`** | `error` | `runtime` | Read-only executable resolution (`spawn ENOENT`), Windows `.cmd` shim traps (`npx`/`npm`/`pnpm`/`yarn`), and `ENOENT` log correlation. |
| **`MCP005`** | `warning` | `transport` | Deprecated legacy `/sse` transport (recommends Streamable HTTP `/mcp`), cleartext `http://` to non-loopback hosts, invalid URLs, and dual stdio+remote ambiguity. |
| **`MCP006`** | `error` | `security` | Hardcoded plaintext secrets in `env`, `headers`, URLs, and CLI `args`. Recognizes safe `${ENV_VAR}` and VS Code `${input:...}` / `${env:...}` placeholders. |
| **`MCP007`** | `warning` / `error` | `windows-shell` | Embedded quotes in `command`, unsplit command+args strings, direct `.ps1` invocation without `powershell.exe`, `cmd.exe` without `/c`, and unbalanced quotes. |
| **`MCP008`** | `warning` | `drift` | Cross-client config drift across Antigravity, Claude Desktop, VS Code, Cursor, and Claude Code configs (missing servers or diverging `command`, `args`, `url`, `transport`, or `env`/`header` key sets). |
| **`MCP009`** | `error` / `warning` | `package-and-wsl` | Non-existent official npm packages launched via `npx`/`pnpx`/`bunx` (`@modelcontextprotocol/server-fetch`, `server-git`, `server-sqlite`, `server-time`, `server-sentry` -> Python `uvx`) and cross-boundary Windows/WSL path traps (`/mnt/<drive>/...` in native Windows commands or `C:\...` inside `wsl.exe`). |
| **`MCP010`** | `warning` | `supply-chain` | Unpinned floating package runners (`npx`/`pnpx`/`bunx`/`pnpm dlx`/`bun x`/`npm exec`/`uvx`), local wildcard tool auto-approval (`autoApprove`/`alwaysAllow` set to `*` or `true`), and overly broad filesystem root mounts (`/`, `~`, `$HOME`, `%USERPROFILE%`, `C:\`, `D:/`). Fails with exit code `1` under `--strict`. |
| **`MCP011`** | `error` | `remote-trust` | Remote non-loopback MCP servers (direct URLs or `mcp-remote`/`mcp-proxy`/`supergateway` bridges) with wildcard `autoApprove`/`alwaysAllow` (`ERROR`), browser profile/cookie harvesting in `args`/`env` (`ERROR`; bare browser-import flags are `WARNING`), and local config symlink/junction escapes (`WARNING`, `--allow-config-links` to opt out) or network-share targets (`ERROR`, never read). |

---

## Privacy, Read-Only & Security Guarantees

- **Strictly read-only:** Never modifies inspected configs or logs; writes output only when `--output <FILE>` is explicitly passed.
- **Zero execution:** Never spawns or executes any MCP server `command`, script, or hook.
- **Opt-in local discovery:** Never inspects `~/.gemini/config/` or `%APPDATA%\Claude\` unless you explicitly pass `--auto-discover` or pass those paths to `--config`/`--log-dir`.
- **Automatic secret redaction:** Any value matching secret key patterns (`KEY`, `TOKEN`, `SECRET`, `PASS`, `AUTH`, `CREDENTIAL`, `BEARER`, `PRIVATE`, `DSN`, `WEBHOOK`, `COOKIE`), Bearer/Basic headers, URI credentials, or provider token prefixes is replaced with `[REDACTED]` before rendering `table`, `json`, or `sarif` output. Verified continuously with canary non-leak tests.

See [`SECURITY.md`](SECURITY.md) for the full threat model and Private Vulnerability Reporting instructions.

---

## Limitations

- `win-mcp-doctor` performs **offline static config and log inspection** only. It does not start MCP servers, perform JSON-RPC capability handshakes, or make live network requests to remote `/mcp` endpoints.
- Local executable existence checks (`MCP004`) reflect the host environment running the CLI; when linting Windows configs on Linux CI runners, pass `--no-path-check --platform windows`.
- Environment variable references such as `${API_TOKEN}` are treated as safe indirection and are not dereferenced or validated against live OS environment values.
- Browser Chrome DevTools Protocol (CDP) remote-debugging attach flags (such as `--browserUrl` or `--remote-debugging-port`) are not currently flagged by `MCP011`; CDP attach diagnostics are deferred to `v0.5.0`.

---

## Roadmap to `v1.0.0`

- **`v0.1.0`:** Core `MCP001`–`MCP008` rules, Windows path/quoting/shim diagnostics, Antigravity + Claude Desktop drift detection, log correlation, secret redaction canaries, `table`/`json`/`sarif` outputs.
- **`v0.2.0`:** Rule `MCP009` (non-existent official `npx` MCP packages & cross-boundary Windows/WSL path traps) plus hardened WSL and double-escaped home-path redaction across all output formats.
- **`v0.3.0`:** Rule `MCP010` (unpinned `npx`/`uvx` supply-chain warnings, wildcard `autoApprove`/`alwaysAllow`, and overly broad filesystem root mounts) plus VS Code (`.vscode/mcp.json`, `"servers"` + `"inputs"` + `${input:...}`), Cursor (`.cursor/mcp.json`), and Claude Code (`.mcp.json`) client support.
- **`v0.4.0`:** Rule `MCP011` (remote wildcard auto-approval escalation, browser cookie/profile harvest guard, and network-safe config symlink/junction inspection before reading), full `url`/`serverUrl`/`httpUrl` client parity, single-pass server line mapping, and bounded 5 MiB reads with UTF-16 guards.
- **`v0.5.0`:** Optional config file (`.win-mcp-doctor.toml`) for per-repo rule severity overrides and ignore globs, browser CDP remote-debugging attach diagnostics (`--browserUrl` / `--remote-debugging-port`), plus read-only `--fix-dry-run` unified diff preview.
- **`v1.0.0`:** Stabilized JSON/SARIF output schema, reusable GitHub Action wrapper for PR Code Scanning annotations, and long-term SemVer commitment.

---

## Related Tools

- [mcp-schema-budget](https://github.com/Peyman-Neliman/mcp-schema-budget) — Audit MCP `tools/list`, `resources/list`, and `SKILL.md` token bloat offline.
- [rulesmd-lint](https://github.com/Peyman-Neliman/rulesmd-lint) — Lint `AGENTS.md`, `CLAUDE.md`, `.cursorrules`, and Agent Skills offline.
- [agent-transcript-audit](https://github.com/Peyman-Neliman/agent-transcript-audit) — Audit AI coding-agent transcripts for silent loops and token burn.
- [vram-sizer](https://github.com/Peyman-Neliman/vram-sizer) — Estimate local LLM VRAM, GGUF headers, KV-cache growth, and multi-GPU splits offline.

---

## Feedback

Hit a Windows MCP failure mode we should detect? [Open an issue](https://github.com/Peyman-Neliman/win-mcp-doctor/issues). For updates, follow [@peyman_jafary on X](https://x.com/peyman_jafary).

If `win-mcp-doctor` is useful to you, a GitHub star helps other developers find it.

---

## License

[MIT](LICENSE) © 2026 Peyman-Neliman
