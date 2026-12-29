"""Authoritative registry of diagnostic rules MCP001 through MCP011."""

from __future__ import annotations

from win_mcp_doctor.models import RuleSpec, Severity

HELP_BASE_URI = "https://github.com/Peyman-Neliman/win-mcp-doctor#rules"

RULES: tuple[RuleSpec, ...] = (
    RuleSpec(
        rule_id="MCP001",
        title="Invalid JSON or UTF-8 BOM",
        default_severity=Severity.ERROR,
        category="syntax",
        summary=(
            "Detects UTF-8 byte order marks (BOM), JSON syntax errors, and malformed "
            "mcpServers root structures that prevent MCP clients from loading configs."
        ),
        remediation=(
            "Save the file as UTF-8 without BOM and validate strict JSON syntax "
            "(no trailing commas or comments, with a top-level 'mcpServers' object)."
        ),
        help_uri=f"{HELP_BASE_URI}-mcp001",
    ),
    RuleSpec(
        rule_id="MCP002",
        title="Unescaped Windows Backslashes",
        default_severity=Severity.ERROR,
        category="windows-paths",
        summary=(
            "Detects unescaped backslashes in Windows paths inside JSON configs, "
            "including invalid escape sequences and control-character corruption "
            "(such as \\n, \\t, \\r, \\b, or \\f silently mangling drive paths)."
        ),
        remediation=(
            "Escape backslashes as '\\\\' in JSON strings (e.g., "
            "'C:\\\\Users\\\\dev\\\\mcp\\\\server.js') or use forward slashes ('C:/...')."
        ),
        help_uri=f"{HELP_BASE_URI}-mcp002",
    ),
    RuleSpec(
        rule_id="MCP003",
        title="Relative Path Where Absolute Path Required",
        default_severity=Severity.WARNING,
        category="windows-paths",
        summary=(
            "Flags relative executable or script paths in command/args when no "
            "absolute working directory (cwd) is specified, which fail when desktop "
            "MCP hosts launch servers from a different working directory."
        ),
        remediation=(
            "Replace relative paths with full absolute paths (e.g., "
            "'C:\\\\tools\\\\my-mcp\\\\dist\\\\index.js') or set an explicit absolute 'cwd'."
        ),
        help_uri=f"{HELP_BASE_URI}-mcp003",
    ),
    RuleSpec(
        rule_id="MCP004",
        title="Missing Executable Resolution (spawn ENOENT)",
        default_severity=Severity.ERROR,
        category="runtime",
        summary=(
            "Verifies read-only that configured stdio commands resolve on Windows PATH "
            "or at the specified absolute path, flags Windows .cmd shim traps (npx/npm), "
            "and correlates ENOENT/startup errors from MCP client logs."
        ),
        remediation=(
            "Install the missing runtime or specify its full Windows executable path "
            "(e.g., 'C:\\\\Program Files\\\\nodejs\\\\npx.cmd' or full path to uv.exe/python.exe)."
        ),
        help_uri=f"{HELP_BASE_URI}-mcp004",
    ),
    RuleSpec(
        rule_id="MCP005",
        title="Remote Transport Validation (/sse vs /mcp)",
        default_severity=Severity.WARNING,
        category="transport",
        summary=(
            "Validates remote MCP server transports: flags deprecated legacy SSE "
            "endpoints (/sse), cleartext http:// URLs to non-loopback hosts, invalid "
            "URLs, and ambiguous dual stdio+remote server definitions."
        ),
        remediation=(
            "Migrate legacy '/sse' endpoints to Streamable HTTP ('/mcp'), use HTTPS "
            "for non-localhost endpoints, and configure either stdio ('command') or "
            "remote ('url') per server."
        ),
        help_uri=f"{HELP_BASE_URI}-mcp005",
    ),
    RuleSpec(
        rule_id="MCP006",
        title="Plaintext Secrets in Config",
        default_severity=Severity.ERROR,
        category="security",
        summary=(
            "Detects hardcoded plaintext secrets in server env variables, HTTP headers, "
            "CLI arguments, or remote URLs. All detected secret values are strictly "
            "redacted from output."
        ),
        remediation=(
            "Move secrets out of mcp_config.json into OS environment variables "
            "(referenced as '${VAR_NAME}'), Windows Credential Manager, or .mcpb "
            "encrypted secret storage."
        ),
        help_uri=f"{HELP_BASE_URI}-mcp006",
    ),
    RuleSpec(
        rule_id="MCP007",
        title="Malformed Windows Quoting or Shell Wrapper",
        default_severity=Severity.WARNING,
        category="windows-shell",
        summary=(
            "Detects embedded quotes in 'command', unsplit command-and-args strings, "
            "direct '.ps1' invocation without powershell.exe, and broken 'cmd /c' "
            "wrapper usage that breaks CreateProcess spawning on Windows."
        ),
        remediation=(
            "Put only the unquoted executable path in 'command' and pass each argument "
            "as a separate element in 'args' (use 'powershell.exe' with '-File' for .ps1)."
        ),
        help_uri=f"{HELP_BASE_URI}-mcp007",
    ),
    RuleSpec(
        rule_id="MCP008",
        title="Cross-Client Config Drift",
        default_severity=Severity.WARNING,
        category="drift",
        summary=(
            "Compares multiple MCP client configurations (such as Google Antigravity "
            "and Claude Desktop) to detect servers missing from one client or "
            "diverging in command, args, transport URL, or env key sets."
        ),
        remediation=(
            "Align server definitions across Google Antigravity and Claude Desktop "
            "configs or intentionally remove stale entries from the older config."
        ),
        help_uri=f"{HELP_BASE_URI}-mcp008",
    ),
    RuleSpec(
        rule_id="MCP009",
        title="Non-Existent npx MCP Package or WSL Path Trap",
        default_severity=Severity.ERROR,
        category="package-and-wsl",
        summary=(
            "Detects non-existent official npm packages launched via npx/pnpx/bunx "
            "(Python-only official MCP servers such as server-fetch, server-git, "
            "server-sqlite, server-time, and server-sentry) and cross-boundary "
            "Windows/WSL path traps (/mnt/<drive>/... in native Windows commands or "
            "C:\\... paths passed to Linux binaries inside wsl.exe)."
        ),
        remediation=(
            "Replace non-existent @modelcontextprotocol/server-* npm packages with "
            "their official Python 'uvx mcp-server-*' equivalents, and use native "
            "Windows paths for Windows binaries or '/mnt/<drive>/...' paths inside WSL."
        ),
        help_uri=f"{HELP_BASE_URI}-mcp009",
    ),
    RuleSpec(
        rule_id="MCP010",
        title="Unpinned Package Runner, Wildcard Auto-Approval, or Root Mount",
        default_severity=Severity.WARNING,
        category="supply-chain",
        summary=(
            "Detects supply-chain and over-permissioning hazards: unpinned floating "
            "package specs passed to npx/pnpx/bunx/pnpm dlx/bun x/npm exec or uvx, "
            "wildcard tool auto-approval ('autoApprove'/'alwaysAllow' set to '*' or "
            "true), and overly broad filesystem root mounts ('/', '~', '$HOME', "
            "'%USERPROFILE%', or bare Windows drive roots such as 'C:\\')."
        ),
        remediation=(
            "Pin explicit package versions (e.g. '@scope/pkg@1.2.3' or "
            "'mcp-server-fetch==0.6.2'), replace wildcard auto-approval with an "
            "explicit read-only tool allowlist, and scope filesystem servers to a "
            "dedicated project directory."
        ),
        help_uri=f"{HELP_BASE_URI}-mcp010",
    ),
    RuleSpec(
        rule_id="MCP011",
        title="Remote Wildcard Auto-Approval, Browser Harvest, or Config Link Escape",
        default_severity=Severity.ERROR,
        category="remote-trust",
        summary=(
            "Detects remote MCP servers (direct non-loopback URLs or stdio remote bridges "
            "such as mcp-remote/mcp-proxy/supergateway) configured with wildcard "
            "autoApprove/alwaysAllow, servers harvesting browser cookies or profile "
            "credentials, and local config symlinks or junctions escaping their expected "
            "directory or pointing to network shares."
        ),
        remediation=(
            "Remove wildcard auto-approval from remote MCP servers, never mount real "
            "browser user-data profiles or pass cookie-extraction flags to MCP servers, "
            "and keep local MCP config files inside their expected directory (or pass "
            "--allow-config-links for trusted local dotfile symlinks)."
        ),
        help_uri=f"{HELP_BASE_URI}-mcp011",
    ),
)

RULES_BY_ID: dict[str, RuleSpec] = {rule.rule_id: rule for rule in RULES}
