"""Deterministic rule evaluation engine for win-mcp-doctor (MCP001-MCP008)."""

from __future__ import annotations

import json
import os
import re
import sys
from collections.abc import Sequence
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from win_mcp_doctor.models import (
    AuditOptions,
    AuditReport,
    Finding,
    LogFindingSeed,
    ParsedConfig,
    ServerSpec,
    Severity,
)
from win_mcp_doctor.parser import parse_config_file, parse_log_file
from win_mcp_doctor.redactor import (
    REDACTED,
    is_env_reference,
    is_obviously_non_secret_value,
    is_secret_key,
    looks_like_secret_value,
    redact_args,
    redact_path,
    redact_text,
    redact_url,
)
from win_mcp_doctor.rules import RULES_BY_ID

_WIN_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")
_WIN_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")
_UNC_PATH_RE = re.compile(r"^\\\\[^\\]+\\[^\\]+")
_RAW_UNESCAPED_WIN_RE = re.compile(r'"[^"\r\n]*[A-Za-z]:\\(?!\\)[^"\r\n]*"')
_CONTROL_CHAR_RE = re.compile(r"[\x07\x08\x09\x0a\x0c\x0d]")
_RELATIVE_SCRIPT_EXTS = (
    ".py",
    ".js",
    ".mjs",
    ".cjs",
    ".ts",
    ".exe",
    ".cmd",
    ".bat",
    ".ps1",
    ".json",
    ".yaml",
    ".yml",
    ".toml",
    ".db",
    ".sqlite",
)
_WINDOWS_SHIM_LAUNCHERS = frozenset(
    {"npx", "npm", "pnpm", "pnpx", "yarn", "corepack", "bun", "bunx"}
)
# The Node.js Windows installer ships npm/npx only as script shims (npm.cmd, npx.cmd,
# npm.ps1, ...). libuv's PATH search for shell-less spawn appends only .com/.exe,
# so a bare "npx" fails on every Windows host regardless of what this host resolves.
_ALWAYS_SCRIPT_SHIMS_ON_WINDOWS = frozenset({"npx", "npm"})
_BARE_PATH_EXECUTABLES = frozenset(
    {
        "python.exe",
        "node.exe",
        "npx.cmd",
        "npm.cmd",
        "pnpm.cmd",
        "pnpx.cmd",
        "yarn.cmd",
        "corepack.cmd",
        "bun.exe",
        "bun.cmd",
        "bunx.exe",
        "bunx.cmd",
        "uv.exe",
        "uvx.exe",
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "wsl.exe",
        "docker.exe",
        "git.exe",
    }
)
_WSL_VALUE_FLAGS = frozenset({"-d", "--distribution", "-u", "--user", "--cd", "--shell-type"})
_WSL_BOOL_FLAGS = frozenset({"--system", "--no-launch"})
_VALID_TRANSPORTS = frozenset(
    {"stdio", "http", "streamable-http", "streamablehttp", "sse", "ws", "websocket"}
)
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_KNOWN_EXECUTABLES_EXT_RE = re.compile(r"\.(?:exe|cmd|bat|com|ps1|py|js|mjs|cjs)$", re.IGNORECASE)


def _display_path(path: Path, base_dir: Path | None) -> str:
    if base_dir is not None:
        try:
            return path.resolve().relative_to(base_dir.resolve()).as_posix()
        except ValueError:
            pass
    shown = path.as_posix() if "/" in str(path) and "\\" not in str(path) else str(path)
    # Never leak the local username into JSON/SARIF artifacts uploaded to CI.
    return redact_path(shown)


def _make_finding(
    rule_id: str,
    message: str,
    path: str,
    *,
    line: int = 1,
    server_name: str | None = None,
    severity: Severity | None = None,
    remediation: str | None = None,
    evidence: str | None = None,
) -> Finding:
    spec = RULES_BY_ID[rule_id]
    return Finding(
        rule_id=rule_id,
        severity=severity if severity is not None else spec.default_severity,
        message=redact_text(message),
        path=path,
        line=max(1, line),
        server_name=server_name,
        remediation=remediation if remediation is not None else spec.remediation,
        evidence=redact_text(evidence) if evidence else None,
    )


def _is_absolute_path(value: str) -> bool:
    if not value:
        return False
    if _WIN_DRIVE_RE.match(value) or _UNC_PATH_RE.match(value):
        return True
    return value.startswith("/")


def _is_windows_mode(options: AuditOptions) -> bool:
    if options.platform_mode == "windows":
        return True
    return sys.platform.startswith("win")


def _looks_like_relative_path(value: str) -> bool:
    v = value.strip()
    if not v or v.startswith(("-", "@", "http://", "https://", "ws://", "wss://")):
        return False
    if is_env_reference(v) or _is_absolute_path(v):
        return False
    if v.startswith(("./", ".\\", "../", "..\\")):
        return True
    if ("/" in v or "\\" in v) and not v.startswith("@"):
        # Avoid flagging npm scoped packages like @modelcontextprotocol/server-memory
        first = v.split("/", 1)[0]
        if first.startswith("@"):
            return False
        # Avoid flagging python module specs or docker images unless clearly a file path
        if v.lower().endswith(_RELATIVE_SCRIPT_EXTS) or "\\" in v:
            return True
        if v.count("/") >= 1 and "." in Path(v).name:
            return True
    return (
        v.lower().endswith(_RELATIVE_SCRIPT_EXTS)
        and not _WIN_DRIVE_PREFIX_RE.match(v)
        and v.lower() not in _BARE_PATH_EXECUTABLES
    )


def _wsl_wrapper_info(args: Sequence[str]) -> tuple[bool, str | None]:
    """Parse wsl.exe wrapper flags and return (has_target_command, cd_arg)."""
    idx = 0
    cd_arg: str | None = None
    while idx < len(args):
        tok = args[idx].strip()
        low = tok.lower()
        if low in {"--", "-e", "--exec"}:
            return (idx + 1 < len(args) and bool(args[idx + 1].strip())), cd_arg
        if low in _WSL_VALUE_FLAGS:
            if low == "--cd" and idx + 1 < len(args):
                cd_arg = args[idx + 1].strip()
            idx += 2
            continue
        if low.startswith("--cd="):
            cd_arg = tok.split("=", 1)[1].strip()
            idx += 1
            continue
        if low in _WSL_BOOL_FLAGS or low.startswith(
            ("--distribution=", "--user=", "--shell-type=")
        ):
            idx += 1
            continue
        if tok.startswith("-"):
            idx += 1
            continue
        return True, cd_arg
    return False, cd_arg


def _resolve_executable_readonly(command: str, options: AuditOptions) -> tuple[bool, str | None]:
    """Read-only executable lookup supporting injected test PATH/known sets."""
    cmd = command.strip()
    if not cmd:
        return False, None

    # 1. Explicit synthetic overrides for deterministic cross-platform tests
    if options.known_paths is not None and _is_absolute_path(cmd):
        norm_known = {p.replace("/", "\\").lower() for p in options.known_paths}
        return (cmd.replace("/", "\\").lower() in norm_known), cmd

    if options.known_executables is not None and not _is_absolute_path(cmd):
        known_low = {e.lower() for e in options.known_executables}
        cmd_low = cmd.lower()
        if cmd_low in known_low:
            return True, cmd
        if _is_windows_mode(options) and "." not in Path(cmd).name:
            pathext = options.pathext_env or ".COM;.EXE;.BAT;.CMD"
            for ext in (e.strip().lower() for e in pathext.split(";") if e.strip()):
                if f"{cmd_low}{ext}" in known_low:
                    return True, f"{cmd}{ext}"
        return False, None

    # 2. Absolute path filesystem check (read-only)
    if _is_absolute_path(cmd):
        # Read-only existence check for absolute executable path
        p = Path(cmd)
        return p.is_file(), str(p) if p.is_file() else None

    # 3. Bare command PATH lookup (read-only)
    win_mode = _is_windows_mode(options)
    path_str = options.path_env if options.path_env is not None else os.environ.get("PATH", "")
    sep = ";" if (win_mode and ";" in path_str) else os.pathsep
    dirs = [d for d in path_str.split(sep) if d]

    exts: list[str] = [""]
    if win_mode and not Path(cmd).suffix:
        pathext = (
            options.pathext_env
            if options.pathext_env is not None
            else os.environ.get("PATHEXT", ".COM;.EXE;.BAT;.CMD")
        )
        exts = [e.strip() for e in pathext.split(";") if e.strip()]
        if "" not in exts:
            exts.append("")

    for directory in dirs:
        base = Path(directory)
        if not base.is_dir():
            continue
        entries_lower: dict[str, Path] | None = None
        if win_mode:
            try:
                entries_lower = {p.name.lower(): p for p in base.iterdir() if p.is_file()}
            except OSError:
                entries_lower = None
        for ext in exts:
            target_name = f"{cmd}{ext}"
            candidate = base / target_name
            if candidate.is_file():
                return True, str(candidate)
            if entries_lower is not None:
                matched = entries_lower.get(target_name.lower())
                if matched is not None:
                    return True, str(matched)
    return False, None


def _check_mcp001(cfg: ParsedConfig, findings: list[Finding]) -> None:
    if cfg.has_bom:
        findings.append(
            _make_finding(
                "MCP001",
                (
                    "UTF-8 BOM (byte order mark) detected at start of JSON config; "
                    "several MCP loaders fail to parse BOM-prefixed files."
                ),
                cfg.path,
                line=1,
            )
        )
    if cfg.parse_error:
        findings.append(
            _make_finding(
                "MCP001",
                cfg.parse_error,
                cfg.path,
                line=cfg.parse_error_line,
            )
        )
        return

    # Also validate structural types of server entries from raw JSON
    try:
        raw_obj = json.loads(cfg.raw_text)
    except json.JSONDecodeError:
        return
    servers_obj = raw_obj.get("mcpServers", raw_obj.get("servers"))
    if not isinstance(servers_obj, dict):
        return

    for name, entry in servers_obj.items():
        if not isinstance(entry, dict):
            findings.append(
                _make_finding(
                    "MCP001",
                    f"Server entry '{name}' must be a JSON object.",
                    cfg.path,
                    server_name=str(name),
                )
            )
            continue
        if "args" in entry and not isinstance(entry["args"], list):
            findings.append(
                _make_finding(
                    "MCP001",
                    f"Server '{name}' field 'args' must be an array of strings.",
                    cfg.path,
                    server_name=str(name),
                )
            )
        for map_field in ("env", "headers"):
            if map_field in entry and not isinstance(entry[map_field], dict):
                findings.append(
                    _make_finding(
                        "MCP001",
                        f"Server '{name}' field '{map_field}' must be a JSON object.",
                        cfg.path,
                        server_name=str(name),
                    )
                )


def _check_mcp002(cfg: ParsedConfig, findings: list[Finding]) -> None:
    # 1. Raw-text check catches invalid backslash escapes even when JSON parsing failed
    reported_lines: set[int] = set()
    for line_no, raw_line in enumerate(cfg.raw_text.splitlines(), start=1):
        if _RAW_UNESCAPED_WIN_RE.search(raw_line):
            reported_lines.add(line_no)
            findings.append(
                _make_finding(
                    "MCP002",
                    (
                        "Unescaped Windows backslash detected in JSON string; "
                        "use '\\\\' or forward slashes '/'."
                    ),
                    cfg.path,
                    line=line_no,
                    evidence=raw_line.strip()[:120],
                )
            )

    # 2. Parsed-value check catches control-char corruption (C:\new\tool -> C:<LF>ew<TAB>ool)
    for srv in cfg.servers:
        candidates: list[tuple[str, str]] = []
        if srv.command:
            candidates.append(("command", srv.command))
        if srv.cwd:
            candidates.append(("cwd", srv.cwd))
        for idx, arg in enumerate(srv.args):
            candidates.append((f"args[{idx}]", arg))

        for field_name, val in candidates:
            if _WIN_DRIVE_PREFIX_RE.match(val) and _CONTROL_CHAR_RE.search(val):
                if srv.line in reported_lines:
                    continue
                escaped_repr = val.encode("unicode_escape").decode("ascii")
                findings.append(
                    _make_finding(
                        "MCP002",
                        (
                            f"Windows path in '{field_name}' contains control character(s) "
                            "caused by unescaped JSON backslash escape "
                            "(e.g., \\n, \\t, \\r, \\b, \\f)."
                        ),
                        cfg.path,
                        line=srv.line,
                        server_name=srv.name,
                        evidence=f"{field_name}={escaped_repr[:120]}",
                    )
                )


def _check_mcp003(cfg: ParsedConfig, findings: list[Finding]) -> None:
    for srv in cfg.servers:
        if srv.disabled:
            continue
        cmd_base = Path(srv.command.strip().replace("\\", "/")).name.lower() if srv.command else ""
        wsl_cd: str | None = None
        if cmd_base in {"wsl", "wsl.exe"}:
            _, wsl_cd = _wsl_wrapper_info(srv.args)
        has_abs_cwd = bool(
            (srv.cwd and _is_absolute_path(srv.cwd)) or (wsl_cd and _is_absolute_path(wsl_cd))
        )
        if srv.cwd and not _is_absolute_path(srv.cwd) and not is_env_reference(srv.cwd):
            findings.append(
                _make_finding(
                    "MCP003",
                    (
                        f"Server '{srv.name}' uses relative 'cwd' path '{srv.cwd}'; "
                        "desktop MCP hosts may start in an unrelated working directory."
                    ),
                    cfg.path,
                    line=srv.line,
                    server_name=srv.name,
                )
            )

        if wsl_cd and not _is_absolute_path(wsl_cd) and not is_env_reference(wsl_cd):
            findings.append(
                _make_finding(
                    "MCP003",
                    (
                        f"Server '{srv.name}' passes relative '--cd' path '{wsl_cd}' to "
                        f"'{cmd_base}'; use an absolute Linux or Windows path."
                    ),
                    cfg.path,
                    line=srv.line,
                    server_name=srv.name,
                )
            )

        if srv.command and _looks_like_relative_path(srv.command) and not has_abs_cwd:
            findings.append(
                _make_finding(
                    "MCP003",
                    (
                        f"Server '{srv.name}' uses relative executable path "
                        f"'{srv.command}' without an absolute 'cwd'."
                    ),
                    cfg.path,
                    line=srv.line,
                    server_name=srv.name,
                )
            )

        if not has_abs_cwd:
            for idx, arg in enumerate(srv.args):
                if wsl_cd is not None and arg.strip() == wsl_cd:
                    continue
                if _looks_like_relative_path(arg):
                    findings.append(
                        _make_finding(
                            "MCP003",
                            (
                                f"Server '{srv.name}' passes relative path "
                                f"'{redact_text(arg)}' in args[{idx}] without an absolute 'cwd'."
                            ),
                            cfg.path,
                            line=srv.line,
                            server_name=srv.name,
                        )
                    )


def _check_mcp004(cfg: ParsedConfig, options: AuditOptions, findings: list[Finding]) -> None:
    win_mode = _is_windows_mode(options)
    # Host resolution only says something about Windows when this host *is* Windows.
    host_can_verify = options.check_executables and sys.platform.startswith("win")
    for srv in cfg.servers:
        if srv.disabled or not srv.command:
            continue
        cmd = srv.command.strip()
        # Skip executable check if command is obviously malformed quotes/unsplit (handled by MCP007)
        if not cmd or cmd.startswith(('"', "'")):
            continue
        if not _is_absolute_path(cmd) and " " in cmd:
            continue

        if win_mode and not host_can_verify and cmd.lower() in _ALWAYS_SCRIPT_SHIMS_ON_WINDOWS:
            findings.append(
                _make_finding(
                    "MCP004",
                    (
                        f"Server '{srv.name}' invokes bare '{cmd}'; on Windows it exists only "
                        f"as '{cmd}.cmd', so shell-less MCP hosts hit 'spawn {cmd} ENOENT'."
                    ),
                    cfg.path,
                    line=srv.line,
                    server_name=srv.name,
                    severity=Severity.WARNING,
                    remediation=(
                        f"Use '{cmd}.cmd', its full path, or wrap with 'cmd' + "
                        f"['/c', '{cmd}', ...]."
                    ),
                )
            )
            continue

        if not options.check_executables:
            continue

        found, resolved = _resolve_executable_readonly(cmd, options)
        if not found:
            findings.append(
                _make_finding(
                    "MCP004",
                    (
                        f"Server '{srv.name}' command '{cmd}' could not be resolved "
                        f"(risk of 'spawn {cmd} ENOENT')."
                    ),
                    cfg.path,
                    line=srv.line,
                    server_name=srv.name,
                )
            )
            continue

        cmd_basename = Path(cmd.replace("\\", "/")).name.lower()
        if (
            win_mode
            and _is_absolute_path(cmd)
            and cmd_basename in _WINDOWS_SHIM_LAUNCHERS
            and not Path(cmd_basename).suffix
        ):
            findings.append(
                _make_finding(
                    "MCP004",
                    (
                        f"Server '{srv.name}' points directly to extensionless Windows shim "
                        f"'{cmd}'; CreateProcess cannot run POSIX shell shims without '.cmd'."
                    ),
                    cfg.path,
                    line=srv.line,
                    server_name=srv.name,
                    severity=Severity.WARNING,
                    remediation=(
                        f"Use '{cmd}.cmd' (or the native '.exe' binary) instead of '{cmd}'."
                    ),
                )
            )
            continue

        if (
            win_mode
            and not _is_absolute_path(cmd)
            and cmd.lower() in _WINDOWS_SHIM_LAUNCHERS
            and resolved
            and resolved.lower().endswith((".cmd", ".bat", ".ps1"))
        ):
            findings.append(
                _make_finding(
                    "MCP004",
                    (
                        f"Server '{srv.name}' invokes bare '{cmd}' on Windows "
                        f"(resolves to shim '{Path(resolved).name}'); GUI hosts spawning "
                        f"with shell=false frequently hit 'spawn {cmd} ENOENT'."
                    ),
                    cfg.path,
                    line=srv.line,
                    server_name=srv.name,
                    severity=Severity.WARNING,
                    remediation=(
                        f"Use '{cmd}.cmd' explicitly or specify the full path to "
                        f"'{cmd}.cmd' (or wrap with 'cmd.exe' + ['/c', '{cmd}', ...])."
                    ),
                )
            )


def _check_mcp005(cfg: ParsedConfig, findings: list[Finding]) -> None:
    for srv in cfg.servers:
        if srv.disabled:
            continue

        if srv.command and srv.url:
            findings.append(
                _make_finding(
                    "MCP005",
                    (
                        f"Server '{srv.name}' defines both stdio 'command' and remote 'url'; "
                        "behavior is ambiguous across MCP clients."
                    ),
                    cfg.path,
                    line=srv.line,
                    server_name=srv.name,
                    severity=Severity.WARNING,
                )
            )

        if not srv.command and not srv.url:
            findings.append(
                _make_finding(
                    "MCP005",
                    (
                        f"Server '{srv.name}' defines neither 'command' (stdio) "
                        "nor 'url' (remote HTTP/SSE)."
                    ),
                    cfg.path,
                    line=srv.line,
                    server_name=srv.name,
                    severity=Severity.ERROR,
                )
            )
            continue

        if srv.transport:
            tr_low = srv.transport.strip().lower()
            if tr_low not in _VALID_TRANSPORTS:
                findings.append(
                    _make_finding(
                        "MCP005",
                        f"Server '{srv.name}' specifies unrecognized transport '{srv.transport}'.",
                        cfg.path,
                        line=srv.line,
                        server_name=srv.name,
                        severity=Severity.WARNING,
                    )
                )
            elif tr_low == "sse":
                findings.append(
                    _make_finding(
                        "MCP005",
                        (
                            f"Server '{srv.name}' uses deprecated legacy 'sse' transport; "
                            "prefer Streamable HTTP ('http' / '/mcp')."
                        ),
                        cfg.path,
                        line=srv.line,
                        server_name=srv.name,
                        severity=Severity.WARNING,
                    )
                )

        if srv.url:
            safe_url = redact_url(srv.url)
            try:
                parsed = urlsplit(srv.url.strip())
            except ValueError:
                findings.append(
                    _make_finding(
                        "MCP005",
                        f"Server '{srv.name}' has a malformed remote URL.",
                        cfg.path,
                        line=srv.line,
                        server_name=srv.name,
                        severity=Severity.ERROR,
                    )
                )
                continue

            scheme = parsed.scheme.lower()
            host = (parsed.hostname or "").lower()
            if scheme not in {"http", "https", "ws", "wss"} or not host:
                findings.append(
                    _make_finding(
                        "MCP005",
                        (
                            f"Server '{srv.name}' remote URL '{safe_url}' must use "
                            "http(s):// or ws(s):// with a valid host."
                        ),
                        cfg.path,
                        line=srv.line,
                        server_name=srv.name,
                        severity=Severity.ERROR,
                    )
                )
                continue

            if (
                parsed.path.rstrip("/").lower().endswith("/sse")
                and (srv.transport or "").lower() != "sse"
            ):
                findings.append(
                    _make_finding(
                        "MCP005",
                        (
                            f"Server '{srv.name}' points to legacy '/sse' endpoint '{safe_url}'; "
                            "migrate to Streamable HTTP '/mcp' where supported."
                        ),
                        cfg.path,
                        line=srv.line,
                        server_name=srv.name,
                        severity=Severity.WARNING,
                    )
                )

            if scheme in {"http", "ws"} and host not in _LOOPBACK_HOSTS:
                findings.append(
                    _make_finding(
                        "MCP005",
                        (
                            f"Server '{srv.name}' uses unencrypted '{scheme}://' "
                            f"for non-loopback host '{host}'."
                        ),
                        cfg.path,
                        line=srv.line,
                        server_name=srv.name,
                        severity=Severity.WARNING,
                        remediation=(
                            "Use HTTPS ('https://') or WSS ('wss://') "
                            "for non-localhost MCP endpoints."
                        ),
                    )
                )


def _check_mcp006(cfg: ParsedConfig, findings: list[Finding]) -> None:
    for srv in cfg.servers:
        for env_key, env_val in sorted(srv.raw_env.items()):
            if is_env_reference(env_val):
                continue
            if looks_like_secret_value(env_val) or (
                is_secret_key(env_key) and not is_obviously_non_secret_value(env_val)
            ):
                findings.append(
                    _make_finding(
                        "MCP006",
                        (
                            f"Server '{srv.name}' stores a plaintext secret in "
                            f"env['{env_key}'] (value {REDACTED})."
                        ),
                        cfg.path,
                        line=srv.line,
                        server_name=srv.name,
                        evidence=f"env.{env_key}={REDACTED}",
                    )
                )

        for hdr_key, hdr_val in sorted(srv.raw_headers.items()):
            if is_env_reference(hdr_val):
                continue
            if is_secret_key(hdr_key) or looks_like_secret_value(hdr_val):
                findings.append(
                    _make_finding(
                        "MCP006",
                        (
                            f"Server '{srv.name}' stores a plaintext secret in "
                            f"headers['{hdr_key}'] (value {REDACTED})."
                        ),
                        cfg.path,
                        line=srv.line,
                        server_name=srv.name,
                        evidence=f"headers.{hdr_key}={REDACTED}",
                    )
                )

        if srv.url:
            parsed = urlsplit(srv.url)
            if parsed.password and not is_env_reference(parsed.password):
                findings.append(
                    _make_finding(
                        "MCP006",
                        (
                            f"Server '{srv.name}' embeds plaintext credentials in "
                            f"remote URL ({redact_url(srv.url)})."
                        ),
                        cfg.path,
                        line=srv.line,
                        server_name=srv.name,
                    )
                )
            for qk, qv in parse_qsl(parsed.query, keep_blank_values=True):
                if not is_env_reference(qv) and (is_secret_key(qk) or looks_like_secret_value(qv)):
                    findings.append(
                        _make_finding(
                            "MCP006",
                            (
                                f"Server '{srv.name}' passes plaintext secret in URL "
                                f"query parameter '{qk}' (value {REDACTED})."
                            ),
                            cfg.path,
                            line=srv.line,
                            server_name=srv.name,
                        )
                    )

        skip_next = False
        for idx, arg in enumerate(srv.args):
            if skip_next:
                skip_next = False
                if not is_env_reference(arg):
                    findings.append(
                        _make_finding(
                            "MCP006",
                            (
                                f"Server '{srv.name}' passes plaintext secret via "
                                f"CLI flag in args[{idx}] (value {REDACTED})."
                            ),
                            cfg.path,
                            line=srv.line,
                            server_name=srv.name,
                        )
                    )
                continue
            if arg.startswith("-") and "=" in arg:
                flag, val = arg.split("=", 1)
                if not is_env_reference(val) and (
                    is_secret_key(flag.lstrip("-")) or looks_like_secret_value(val)
                ):
                    findings.append(
                        _make_finding(
                            "MCP006",
                            (
                                f"Server '{srv.name}' passes plaintext secret via "
                                f"'{flag}={REDACTED}' in args[{idx}]."
                            ),
                            cfg.path,
                            line=srv.line,
                            server_name=srv.name,
                        )
                    )
            elif arg.startswith("-") and is_secret_key(arg.lstrip("-")) and idx + 1 < len(srv.args):
                skip_next = True
            elif looks_like_secret_value(arg):
                findings.append(
                    _make_finding(
                        "MCP006",
                        (
                            f"Server '{srv.name}' contains a plaintext credential "
                            f"in args[{idx}] (value {REDACTED})."
                        ),
                        cfg.path,
                        line=srv.line,
                        server_name=srv.name,
                    )
                )


def _check_mcp007(cfg: ParsedConfig, findings: list[Finding]) -> None:
    for srv in cfg.servers:
        if srv.disabled or not srv.command:
            continue
        cmd = srv.command

        # 1. Embedded quotes around or inside command path
        if '"' in cmd or "'" in cmd:
            findings.append(
                _make_finding(
                    "MCP007",
                    (
                        f"Server '{srv.name}' embeds literal quotes in 'command'; "
                        "MCP hosts pass 'command' directly to CreateProcess without unquoting."
                    ),
                    cfg.path,
                    line=srv.line,
                    server_name=srv.name,
                    severity=Severity.ERROR,
                )
            )
            continue

        # 2. Direct .ps1 script as command
        if cmd.strip().lower().endswith(".ps1"):
            findings.append(
                _make_finding(
                    "MCP007",
                    (
                        f"Server '{srv.name}' sets a PowerShell script (.ps1) directly as "
                        "'command'; Windows cannot spawn .ps1 directly without powershell.exe."
                    ),
                    cfg.path,
                    line=srv.line,
                    server_name=srv.name,
                    severity=Severity.ERROR,
                    remediation=(
                        "Set 'command' to 'powershell.exe' (or 'pwsh.exe') and pass "
                        "['-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', '<script.ps1>'] "
                        "in 'args'."
                    ),
                )
            )

        # 3. Unsplit command + args stuffed into 'command'
        stripped = cmd.strip()
        if " " in stripped:
            last_segment = stripped.replace("/", "\\").rsplit("\\", 1)[-1]
            looks_like_path_with_spaces = _is_absolute_path(stripped) and (
                bool(_KNOWN_EXECUTABLES_EXT_RE.search(stripped))
                or (" " not in last_segment and last_segment.lower() in _WINDOWS_SHIM_LAUNCHERS)
            )
            # Catch "C:\Program Files\nodejs\node.exe server.js" (extra token after .exe)
            has_trailing_args_after_ext = bool(
                re.search(r"\.(?:exe|cmd|bat|com)\s+\S+", stripped, re.IGNORECASE)
            )
            if not looks_like_path_with_spaces or has_trailing_args_after_ext:
                findings.append(
                    _make_finding(
                        "MCP007",
                        (
                            f"Server '{srv.name}' combines executable and arguments inside "
                            "'command'; split executable into 'command' and args into 'args'."
                        ),
                        cfg.path,
                        line=srv.line,
                        server_name=srv.name,
                        severity=Severity.ERROR,
                    )
                )

        # 4. cmd / cmd.exe without /c or /k, and wsl / wsl.exe without target command
        cmd_base = Path(stripped.replace("\\", "/")).name.lower()
        if cmd_base in {"cmd", "cmd.exe"}:
            first_arg = srv.args[0].lower() if srv.args else ""
            if first_arg not in {"/c", "/k"}:
                findings.append(
                    _make_finding(
                        "MCP007",
                        (
                            f"Server '{srv.name}' invokes '{cmd_base}' without '/c' as the first "
                            "argument; cmd.exe will hang waiting for interactive input."
                        ),
                        cfg.path,
                        line=srv.line,
                        server_name=srv.name,
                        severity=Severity.WARNING,
                    )
                )
        elif cmd_base in {"wsl", "wsl.exe"}:
            has_target_cmd, _ = _wsl_wrapper_info(srv.args)
            if not has_target_cmd:
                findings.append(
                    _make_finding(
                        "MCP007",
                        (
                            f"Server '{srv.name}' invokes '{cmd_base}' without a target command; "
                            "WSL will start an interactive shell and hang stdio MCP hosts."
                        ),
                        cfg.path,
                        line=srv.line,
                        server_name=srv.name,
                        severity=Severity.WARNING,
                        remediation=(
                            "Pass a target command after '--' or '-e', e.g. "
                            "['-d', 'Ubuntu', '--', 'npx', '-y', '@example/mcp-server']."
                        ),
                    )
                )

        # 5. Unbalanced quotes in args
        for idx, arg in enumerate(srv.args):
            if arg.count('"') % 2 != 0:
                findings.append(
                    _make_finding(
                        "MCP007",
                        f"Server '{srv.name}' has unbalanced double quotes in args[{idx}].",
                        cfg.path,
                        line=srv.line,
                        server_name=srv.name,
                        severity=Severity.WARNING,
                    )
                )


def _server_signature(srv: ServerSpec) -> dict[str, object]:
    """Build a secret-free structural fingerprint for cross-client drift detection."""
    return {
        "command": srv.command.replace("\\", "/").lower() if srv.command else None,
        "args": tuple(a.replace("\\", "/") for a in redact_args(srv.args)),
        "url": redact_url(srv.url) if srv.url else None,
        "transport": srv.transport.lower() if srv.transport else None,
        "env_keys": srv.env_keys,
        "header_keys": srv.header_keys,
        "disabled": srv.disabled,
    }


def _check_mcp008(configs: Sequence[ParsedConfig], findings: list[Finding]) -> None:
    valid_configs = [c for c in configs if not c.parse_error]
    if len(valid_configs) < 2:
        return

    all_server_names = sorted({srv.name for cfg in valid_configs for srv in cfg.servers})
    by_cfg: list[tuple[ParsedConfig, dict[str, ServerSpec]]] = [
        (cfg, {srv.name: srv for srv in cfg.servers}) for cfg in valid_configs
    ]

    for name in all_server_names:
        present = [(cfg, mapping[name]) for cfg, mapping in by_cfg if name in mapping]
        missing = [cfg for cfg, mapping in by_cfg if name not in mapping]

        if missing:
            present_labels = ", ".join(f"{c.path} ({c.client_kind})" for c, _ in present)
            for m_cfg in missing:
                findings.append(
                    _make_finding(
                        "MCP008",
                        (
                            f"Cross-client drift: server '{name}' is defined in "
                            f"[{present_labels}] but missing from '{m_cfg.path}' "
                            f"({m_cfg.client_kind})."
                        ),
                        m_cfg.path,
                        line=1,
                        server_name=name,
                        severity=Severity.WARNING,
                    )
                )

        if len(present) >= 2:
            baseline_cfg, baseline_srv = present[0]
            base_sig = _server_signature(baseline_srv)
            for other_cfg, other_srv in present[1:]:
                other_sig = _server_signature(other_srv)
                diffs = [k for k in base_sig if base_sig[k] != other_sig[k]]
                if diffs:
                    findings.append(
                        _make_finding(
                            "MCP008",
                            (
                                f"Cross-client drift: server '{name}' differs between "
                                f"'{baseline_cfg.path}' ({baseline_cfg.client_kind}) and "
                                f"'{other_cfg.path}' ({other_cfg.client_kind}) in field(s): "
                                f"{', '.join(diffs)}."
                            ),
                            other_cfg.path,
                            line=other_srv.line,
                            server_name=name,
                            severity=Severity.WARNING,
                        )
                    )


def _apply_log_seeds(seeds: Sequence[LogFindingSeed], findings: list[Finding]) -> None:
    for seed in seeds:
        if seed.kind == "spawn_enoent":
            exe_part = f" '{seed.executable}'" if seed.executable else ""
            findings.append(
                _make_finding(
                    "MCP004",
                    f"Log reports missing executable spawn failure{exe_part} (ENOENT).",
                    seed.path,
                    line=seed.line,
                    server_name=seed.server_name,
                    severity=Severity.ERROR,
                    evidence=seed.redacted_snippet,
                )
            )
        elif seed.kind == "json_error":
            findings.append(
                _make_finding(
                    "MCP001",
                    "Log reports JSON syntax or protocol parse error.",
                    seed.path,
                    line=seed.line,
                    server_name=seed.server_name,
                    severity=Severity.ERROR,
                    evidence=seed.redacted_snippet,
                )
            )
        elif seed.kind == "transport_error":
            findings.append(
                _make_finding(
                    "MCP005",
                    "Log reports remote transport connection or authentication error.",
                    seed.path,
                    line=seed.line,
                    server_name=seed.server_name,
                    severity=Severity.WARNING,
                    evidence=seed.redacted_snippet,
                )
            )


def audit_targets(
    config_paths: Sequence[Path],
    log_paths: Sequence[Path] = (),
    *,
    options: AuditOptions | None = None,
    tool_version: str = "0.1.0",
) -> AuditReport:
    """Audit one or more MCP config files and optional log files read-only."""
    opts = options if options is not None else AuditOptions()
    disabled = {r.upper() for r in opts.disabled_rules}
    base_dir = Path(opts.base_dir) if opts.base_dir else None

    parsed_configs: list[ParsedConfig] = []
    shown_configs: list[str] = []
    for path in config_paths:
        shown = _display_path(path, base_dir)
        shown_configs.append(shown)
        parsed_configs.append(parse_config_file(path, display_path=shown))

    log_seeds: list[LogFindingSeed] = []
    shown_logs: list[str] = []
    for path in log_paths:
        shown = _display_path(path, base_dir)
        shown_logs.append(shown)
        log_seeds.extend(parse_log_file(path, display_path=shown))

    raw_findings: list[Finding] = []
    for cfg in parsed_configs:
        if "MCP001" not in disabled:
            _check_mcp001(cfg, raw_findings)
        if "MCP002" not in disabled:
            _check_mcp002(cfg, raw_findings)
        if not cfg.parse_error:
            if "MCP003" not in disabled:
                _check_mcp003(cfg, raw_findings)
            if "MCP004" not in disabled:
                _check_mcp004(cfg, opts, raw_findings)
            if "MCP005" not in disabled:
                _check_mcp005(cfg, raw_findings)
            if "MCP006" not in disabled:
                _check_mcp006(cfg, raw_findings)
            if "MCP007" not in disabled:
                _check_mcp007(cfg, raw_findings)

    if "MCP008" not in disabled:
        _check_mcp008(parsed_configs, raw_findings)

    log_findings: list[Finding] = []
    _apply_log_seeds(log_seeds, log_findings)
    raw_findings.extend(f for f in log_findings if f.rule_id not in disabled)

    ordered = tuple(sorted(raw_findings, key=lambda item: item.sort_key()))
    total_servers = sum(len(c.servers) for c in parsed_configs)

    return AuditReport(
        tool_version=tool_version,
        config_targets=tuple(shown_configs),
        log_targets=tuple(shown_logs),
        servers_audited=total_servers,
        findings=ordered,
        strict=opts.strict,
    )
