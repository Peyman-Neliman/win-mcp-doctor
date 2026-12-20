# Synthetic Examples

All files in this directory are **100% synthetic** test samples using placeholder hosts (`example.com`) and synthetic token strings (`FAKE_EXAMPLE_TOKEN_0000000000`). They contain no real user data, machine paths, or credentials.

- `antigravity_mcp_config.json`: Clean Windows MCP configuration using escaped absolute paths, `npx.cmd`, Streamable HTTP (`/mcp`), and `${DOCS_MCP_TOKEN}` environment indirection.
- `claude_desktop_broken.json`: Deliberately flawed Windows config illustrating `MCP003` (relative path), `MCP005` (deprecated `/sse` + cleartext HTTP), `MCP006` (plaintext token redacted in output), `MCP007` (direct `.ps1` command), and `MCP008` (cross-client drift when compared against `antigravity_mcp_config.json`).
- `demo.gif`: 10-second animated terminal demo rendered from verbatim `win-mcp-doctor` output on the synthetic configs above.
