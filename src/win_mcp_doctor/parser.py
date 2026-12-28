"""Read-only parsers for MCP configuration JSON files and client log files."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

from win_mcp_doctor.models import LogFindingSeed, ParsedConfig, ServerSpec
from win_mcp_doctor.redactor import redact_text

MAX_CONFIG_BYTES = 10 * 1024 * 1024  # 10 MiB safety cap
MAX_LOG_BYTES = 2 * 1024 * 1024  # 2 MiB tail safety cap

_LOG_SERVER_FILE_RE = re.compile(r"^mcp-server-(.+)\.log$", re.IGNORECASE)
_LOG_BRACKET_SERVER_RE = re.compile(r"\[([A-Za-z0-9_.-]+)\]")
_SPAWN_ENOENT_RE = re.compile(r"spawn\s+([^\s'\"`]+)\s+ENOENT", re.IGNORECASE)
_NOT_RECOGNIZED_RE = re.compile(
    r"'([^']+)'\s+is not recognized as an internal or external command", re.IGNORECASE
)


def detect_client_kind(path: Path) -> str:
    """Infer MCP client flavor from file name and parent directory conventions."""
    norm = str(path).replace("\\", "/").lower()
    padded = f"/{norm.lstrip('/')}"
    name = path.name.lower()
    if "claude_desktop" in name or "/claude/" in padded:
        return "claude-desktop"
    if "/.agents/" in padded and name == "mcp_config.json":
        return "antigravity-workspace"
    if "/.gemini/" in padded and name == "mcp_config.json":
        return "antigravity-global"
    if "antigravity" in norm:
        return "antigravity"
    if "/.vscode/" in padded and name == "mcp.json":
        return "vscode"
    if "/.cursor/" in padded and name == "mcp.json":
        return "cursor"
    if name == ".mcp.json":
        return "claude-code"
    return "generic"


def discover_default_paths(
    *,
    home_dir: Path | None = None,
    appdata_dir: Path | None = None,
    cwd: Path | None = None,
) -> tuple[list[Path], list[Path]]:
    """Discover existing local Windows MCP config and log paths (opt-in only).

    This function is NEVER called unless the user explicitly passes `--auto-discover`.
    """
    home = home_dir if home_dir is not None else Path.home()
    appdata_env = os.environ.get("APPDATA")
    appdata = (
        appdata_dir
        if appdata_dir is not None
        else (Path(appdata_env) if appdata_env else home / "AppData" / "Roaming")
    )
    work_dir = cwd if cwd is not None else Path.cwd()

    candidate_configs = [
        home / ".gemini" / "config" / "mcp_config.json",
        work_dir / ".agents" / "mcp_config.json",
        appdata / "Claude" / "claude_desktop_config.json",
        work_dir / ".vscode" / "mcp.json",
        home / ".cursor" / "mcp.json",
        work_dir / ".cursor" / "mcp.json",
        work_dir / ".mcp.json",
    ]
    configs = [p for p in candidate_configs if p.is_file()]

    logs: list[Path] = []
    claude_logs = appdata / "Claude" / "logs"
    if claude_logs.is_dir():
        logs.extend(sorted(p for p in claude_logs.glob("mcp*.log") if p.is_file()))

    return configs, logs


def _find_server_line(raw_text: str, server_name: str) -> int:
    pattern = re.compile(rf'"{re.escape(server_name)}"\s*:\s*\{{')
    for idx, line in enumerate(raw_text.splitlines(), start=1):
        if pattern.search(line):
            return idx
    return 1


def _coerce_str_mapping(value: Any) -> dict[str, str]:
    if not isinstance(value, dict):
        return {}
    out: dict[str, str] = {}
    for k, v in value.items():
        if isinstance(k, str):
            out[k] = "" if v is None else str(v)
    return out


def _coerce_approval_setting(value: Any) -> tuple[str, ...] | bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        stripped = value.strip()
        return (stripped,) if stripped else ()
    if isinstance(value, list):
        return tuple(item.strip() for item in value if isinstance(item, str) and item.strip())
    return ()


def parse_config_file(path: Path, *, display_path: str | None = None) -> ParsedConfig:
    """Safely read and parse an MCP JSON configuration file without executing anything."""
    shown_path = display_path if display_path is not None else str(path)
    client_kind = detect_client_kind(path)

    raw_bytes = path.read_bytes()
    if len(raw_bytes) > MAX_CONFIG_BYTES:
        return ParsedConfig(
            path=shown_path,
            client_kind=client_kind,
            parse_error=f"Configuration file exceeds {MAX_CONFIG_BYTES} byte safety limit.",
            parse_error_line=1,
        )

    has_bom = raw_bytes.startswith(b"\xef\xbb\xbf")
    payload_bytes = raw_bytes[3:] if has_bom else raw_bytes
    try:
        raw_text = payload_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        return ParsedConfig(
            path=shown_path,
            client_kind=client_kind,
            has_bom=has_bom,
            parse_error=f"Invalid UTF-8 encoding at byte {exc.start}: {exc.reason}",
            parse_error_line=1,
            raw_text=payload_bytes.decode("utf-8", errors="replace"),
        )

    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        return ParsedConfig(
            path=shown_path,
            client_kind=client_kind,
            has_bom=has_bom,
            parse_error=redact_text(f"JSON syntax error: {exc.msg} (column {exc.colno})"),
            parse_error_line=max(1, exc.lineno),
            raw_text=raw_text,
        )
    except ValueError:
        # e.g. an integer longer than sys.get_int_max_str_digits() (4,300 digits)
        return ParsedConfig(
            path=shown_path,
            client_kind=client_kind,
            has_bom=has_bom,
            parse_error="JSON value out of range (number too long to convert).",
            parse_error_line=1,
            raw_text=raw_text,
        )

    if not isinstance(data, dict):
        return ParsedConfig(
            path=shown_path,
            client_kind=client_kind,
            has_bom=has_bom,
            parse_error="Top-level JSON value must be an object containing 'mcpServers'.",
            parse_error_line=1,
            raw_text=raw_text,
        )

    servers_obj = data.get("mcpServers")
    root_key = "mcpServers"
    if servers_obj is None and "servers" in data:
        servers_obj = data.get("servers")
        root_key = "servers"
        if client_kind == "generic":
            client_kind = "vscode"

    if servers_obj is None:
        return ParsedConfig(
            path=shown_path,
            client_kind=client_kind,
            has_bom=has_bom,
            parse_error="Missing top-level 'mcpServers' (or VS Code 'servers') object.",
            parse_error_line=1,
            raw_text=raw_text,
        )

    if not isinstance(servers_obj, dict):
        return ParsedConfig(
            path=shown_path,
            client_kind=client_kind,
            has_bom=has_bom,
            parse_error=f"'{root_key}' must be a JSON object mapping server names to configs.",
            parse_error_line=1,
            raw_text=raw_text,
        )

    parsed_servers: list[ServerSpec] = []
    for name, cfg in servers_obj.items():
        if not isinstance(name, str) or not isinstance(cfg, dict):
            continue
        line_no = _find_server_line(raw_text, name)

        raw_cmd = cfg.get("command")
        command = raw_cmd if isinstance(raw_cmd, str) else None

        raw_args = cfg.get("args")
        args_tuple: tuple[str, ...] = ()
        if isinstance(raw_args, list):
            args_tuple = tuple(str(item) for item in raw_args)

        raw_cwd = cfg.get("cwd")
        cwd_val = raw_cwd if isinstance(raw_cwd, str) else None

        url_val: str | None = None
        for url_key in ("url", "serverUrl", "httpUrl"):
            candidate = cfg.get(url_key)
            if isinstance(candidate, str) and candidate.strip():
                url_val = candidate
                break

        transport_val: str | None = None
        for tr_key in ("transport", "type"):
            candidate = cfg.get(tr_key)
            if isinstance(candidate, str) and candidate.strip():
                transport_val = candidate
                break

        disabled_val = bool(cfg.get("disabled", False))
        env_map = _coerce_str_mapping(cfg.get("env"))
        headers_map = _coerce_str_mapping(cfg.get("headers"))
        raw_auto_approve = (
            cfg.get("autoApprove") if "autoApprove" in cfg else cfg.get("auto_approve")
        )
        raw_always_allow = (
            cfg.get("alwaysAllow") if "alwaysAllow" in cfg else cfg.get("always_allow")
        )

        parsed_servers.append(
            ServerSpec(
                name=name,
                client_kind=client_kind,
                source_path=shown_path,
                line=line_no,
                command=command,
                args=args_tuple,
                cwd=cwd_val,
                url=url_val,
                transport=transport_val,
                disabled=disabled_val,
                raw_env=env_map,
                raw_headers=headers_map,
                extra_keys=tuple(sorted(str(k) for k in cfg)),
                auto_approve=_coerce_approval_setting(raw_auto_approve),
                always_allow=_coerce_approval_setting(raw_always_allow),
            )
        )

    input_defaults: list[tuple[str, str, bool]] = []
    raw_inputs = data.get("inputs")
    if isinstance(raw_inputs, list):
        for item in raw_inputs:
            if not isinstance(item, dict):
                continue
            default = item.get("default")
            input_id = item.get("id")
            if isinstance(default, str) and default.strip():
                input_defaults.append(
                    (
                        input_id if isinstance(input_id, str) else "?",
                        default,
                        item.get("password") is True,
                    )
                )
    inputs_at = raw_text.find('"inputs"')
    return ParsedConfig(
        path=shown_path,
        client_kind=client_kind,
        has_bom=has_bom,
        servers=tuple(parsed_servers),
        raw_text=raw_text,
        input_defaults=tuple(input_defaults),
        inputs_line=raw_text.count("\n", 0, inputs_at) + 1 if inputs_at >= 0 else 1,
    )


def parse_log_file(path: Path, *, display_path: str | None = None) -> list[LogFindingSeed]:
    """Read-only parser for Claude Desktop / MCP log files.

    Immediately redacts every extracted snippet so secrets from logs cannot leak.
    """
    shown_path = display_path if display_path is not None else str(path)
    file_server: str | None = None
    m_file = _LOG_SERVER_FILE_RE.match(path.name)
    if m_file:
        file_server = m_file.group(1)

    raw_bytes = path.read_bytes()
    if len(raw_bytes) > MAX_LOG_BYTES:
        raw_bytes = raw_bytes[-MAX_LOG_BYTES:]
    text = raw_bytes.decode("utf-8", errors="replace")

    seeds: list[LogFindingSeed] = []
    seen_keys: set[tuple[str | None, str, str | None]] = set()

    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line:
            continue

        server_name = file_server
        if server_name is None:
            m_srv = _LOG_BRACKET_SERVER_RE.search(line)
            if m_srv and m_srv.group(1).lower() not in {
                "info",
                "warn",
                "warning",
                "error",
                "debug",
            }:
                server_name = m_srv.group(1)

        redacted = redact_text(line)[:200]

        m_spawn = _SPAWN_ENOENT_RE.search(line)
        if m_spawn:
            exe = m_spawn.group(1)
            dedup = (server_name, "spawn_enoent", exe)
            if dedup not in seen_keys:
                seen_keys.add(dedup)
                seeds.append(
                    LogFindingSeed(
                        path=shown_path,
                        line=line_no,
                        server_name=server_name,
                        kind="spawn_enoent",
                        executable=exe,
                        redacted_snippet=redacted,
                    )
                )
            continue

        m_not_rec = _NOT_RECOGNIZED_RE.search(line)
        if m_not_rec:
            exe = m_not_rec.group(1)
            dedup = (server_name, "spawn_enoent", exe)
            if dedup not in seen_keys:
                seen_keys.add(dedup)
                seeds.append(
                    LogFindingSeed(
                        path=shown_path,
                        line=line_no,
                        server_name=server_name,
                        kind="spawn_enoent",
                        executable=exe,
                        redacted_snippet=redacted,
                    )
                )
            continue

        low = line.lower()
        if "syntaxerror" in low or "unexpected token" in low or "invalid json" in low:
            dedup = (server_name, "json_error", None)
            if dedup not in seen_keys:
                seen_keys.add(dedup)
                seeds.append(
                    LogFindingSeed(
                        path=shown_path,
                        line=line_no,
                        server_name=server_name,
                        kind="json_error",
                        executable=None,
                        redacted_snippet=redacted,
                    )
                )
            continue

        if (
            "econnrefused" in low
            or "401 unauthorized" in low
            or "403 forbidden" in low
            or "sse error" in low
        ):
            dedup = (server_name, "transport_error", None)
            if dedup not in seen_keys:
                seen_keys.add(dedup)
                seeds.append(
                    LogFindingSeed(
                        path=shown_path,
                        line=line_no,
                        server_name=server_name,
                        kind="transport_error",
                        executable=None,
                        redacted_snippet=redacted,
                    )
                )

    return seeds
