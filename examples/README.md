# Synthetic Examples

All files in this directory are **100% synthetic** test samples using placeholder hosts (`example.com`) and synthetic token strings (`FAKE_EXAMPLE_TOKEN_0000000000`). They contain no real user data, machine paths, or credentials.

- `antigravity_mcp_config.json`: Clean Windows MCP configuration using escaped absolute paths, pinned `npx.cmd` package versions, Streamable HTTP (`/mcp`), and `${DOCS_MCP_TOKEN}` environment indirection.
- `claude_desktop_broken.json`: Deliberately flawed Windows config illustrating `MCP003` (relative path), `MCP005` (deprecated `/sse` + cleartext HTTP), `MCP006` (plaintext token redacted in output), `MCP007` (direct `.ps1` command), `MCP008` (cross-client drift when compared against `antigravity_mcp_config.json`), and `MCP010` (unpinned `npx` package).
- `npx_wsl_traps.json`: Synthetic config demonstrating `MCP009` diagnostics for non-existent `@modelcontextprotocol/server-*` npm packages launched via `npx`/`cmd /c npx` (pointing to their official Python `uvx` equivalents), raw `/mnt/<drive>/...` paths in native Windows servers, raw `C:\...` paths passed to Linux binaries inside `wsl.exe`, and a clean `wsl.exe --cd C:\...` baseline.
- `supply_chain_and_vscode.json`: Synthetic VS Code (`"servers"` + `"inputs"` + `${input:api_key}`) config demonstrating `MCP010` supply-chain and least-privilege warnings: unpinned `npx.cmd` and `uvx.exe` packages, wildcard `"autoApprove": ["*"]`, overly broad `C:\` filesystem root mount, and a clean pinned server baseline.
- `demo.gif`: 10-second animated terminal demo rendered from verbatim `win-mcp-doctor` output on the synthetic configs above.
