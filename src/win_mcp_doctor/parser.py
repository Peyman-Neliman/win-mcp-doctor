"""Read-only parsers for MCP configuration JSON files and client log files."""

from __future__ import annotations

import json
import ntpath
import os
import posixpath
import re
import stat
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from win_mcp_doctor._paths import is_network_path, is_remote_drive, safe_resolve
from win_mcp_doctor.models import LogFindingSeed, ParsedConfig, ServerSpec
from win_mcp_doctor.redactor import redact_text

MAX_CONFIG_BYTES = 5 * 1024 * 1024  # 5 MiB safety cap
MAX_LOG_BYTES = 2 * 1024 * 1024  # 2 MiB tail safety cap

_LOG_SERVER_FILE_RE = re.compile(r"^mcp-server-(.+)\.log$", re.IGNORECASE)
_LOG_BRACKET_SERVER_RE = re.compile(r"\[([A-Za-z0-9_.-]+)\]")
_SPAWN_ENOENT_RE = re.compile(r"spawn\s+([^\s'\"`]+)\s+ENOENT", re.IGNORECASE)
_NOT_RECOGNIZED_RE = re.compile(
    r"'([^']+)'\s+is not recognized as an internal or external command", re.IGNORECASE
)
# `"<raw key text>" : {` on one line; single-pass O(N) map replacing per-server rescans.
_KEY_OBJECT_RE = re.compile(r'"((?:[^"\\\n]|\\.)*)"\s*:\s*\{')
_URL_KEYS: tuple[str, ...] = ("url", "serverUrl", "httpUrl")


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


def _is_regular_file_lstat(path: str | Path) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode)


def _is_dir_lstat(path: str | Path) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISDIR(st.st_mode)


def _is_skipped_network_base(base: Path) -> bool:
    raw = str(base)
    return is_network_path(raw) or is_remote_drive(raw)


def discover_default_paths_with_stats(
    *,
    home_dir: Path | None = None,
    appdata_dir: Path | None = None,
    cwd: Path | None = None,
) -> tuple[list[Path], list[Path], int]:
    """Discover existing local Windows MCP config and log paths (opt-in only, Policy P1).

    Candidates under lexically network roots or mapped network drives are skipped with
    zero OS calls and counted in ``skipped_network_paths``. Remaining candidates are
    checked via ``safe_resolve`` rather than ``Path.is_file()``.
    """
    home = home_dir if home_dir is not None else Path.home()
    appdata_env = os.environ.get("APPDATA")
    appdata = (
        appdata_dir
        if appdata_dir is not None
        else (Path(appdata_env) if appdata_env else home / "AppData" / "Roaming")
    )
    work_dir = cwd if cwd is not None else Path.cwd()

    skipped_network_paths = 0
    candidate_entries: list[tuple[Path, Path]] = [
        (home, home / ".gemini" / "config" / "mcp_config.json"),
        (work_dir, work_dir / ".agents" / "mcp_config.json"),
        (appdata, appdata / "Claude" / "claude_desktop_config.json"),
        (work_dir, work_dir / ".vscode" / "mcp.json"),
        (home, home / ".cursor" / "mcp.json"),
        (work_dir, work_dir / ".cursor" / "mcp.json"),
        (work_dir, work_dir / ".mcp.json"),
    ]

    configs: list[Path] = []
    for base, candidate in candidate_entries:
        if _is_skipped_network_base(base) or _is_skipped_network_base(candidate):
            skipped_network_paths += 1
            continue
        res = safe_resolve(str(candidate))
        if res.stopped == "network-target":
            skipped_network_paths += 1
            continue
        if not res.stopped and res.path is not None and _is_regular_file_lstat(res.path):
            configs.append(candidate)

    logs: list[Path] = []
    claude_logs = appdata / "Claude" / "logs"
    if _is_skipped_network_base(appdata) or _is_skipped_network_base(claude_logs):
        skipped_network_paths += 1
    else:
        log_dir_res = safe_resolve(str(claude_logs))
        if log_dir_res.stopped == "network-target":
            skipped_network_paths += 1
        elif (
            not log_dir_res.stopped
            and log_dir_res.path is not None
            and _is_dir_lstat(log_dir_res.path)
        ):
            try:
                with os.scandir(log_dir_res.path) as it:
                    entries = sorted(it, key=lambda e: (e.name.casefold(), e.name))
            except OSError:
                entries = []
            for entry in entries:
                low = entry.name.lower()
                if not (low.startswith("mcp") and low.endswith(".log")):
                    continue
                ent_path = claude_logs / entry.name
                ent_res = safe_resolve(str(ent_path))
                if ent_res.stopped == "network-target":
                    skipped_network_paths += 1
                    continue
                if (
                    not ent_res.stopped
                    and ent_res.path is not None
                    and _is_regular_file_lstat(ent_res.path)
                ):
                    logs.append(ent_path)

    return configs, logs, skipped_network_paths


def discover_default_paths(
    *,
    home_dir: Path | None = None,
    appdata_dir: Path | None = None,
    cwd: Path | None = None,
) -> tuple[list[Path], list[Path]]:
    """Backward-compatible wrapper returning ``(configs, logs)``."""
    configs, logs, _ = discover_default_paths_with_stats(
        home_dir=home_dir,
        appdata_dir=appdata_dir,
        cwd=cwd,
    )
    return configs, logs


def server_line_map(raw_text: str) -> dict[str, int]:
    """Map each raw JSON key opening an object to its first 1-based line number in O(N)."""
    lines: dict[str, int] = {}
    for idx, line in enumerate(raw_text.splitlines(), start=1):
        for m in _KEY_OBJECT_RE.finditer(line):
            lines.setdefault(m.group(1), idx)
    return lines


def _find_server_line(raw_text: str, server_name: str) -> int:
    return server_line_map(raw_text).get(server_name, 1)


def _normalize_transport_kind(
    transport_val: str | None,
    url_val: str | None,
    url_key: str | None,
) -> str | None:
    """Normalize client-specific transport/URL fields into canonical transport_kind."""
    if transport_val:
        low = transport_val.strip().lower()
        if low in {"http", "streamable-http", "streamablehttp"}:
            return "http"
        if low == "sse":
            return "sse"
        if low in {"ws", "websocket"}:
            return "ws"
        if low == "stdio":
            return "stdio"
        return low
    if url_key == "httpUrl":
        return "http"
    if url_val:
        try:
            parsed = urlsplit(url_val.strip())
        except ValueError:
            return "http"
        if parsed.path.rstrip("/").lower().endswith("/sse"):
            return "sse"
        return "http"
    return None


def _compute_expected_dir(path: Path) -> str:
    """Compute the expected parent directory of ``path``, normalizing ancestor links only.

    Resolving ``path.parent.parent`` safely ensures that an ancestor junction/symlink
    (such as a workspace junction or macOS ``/var -> /private/var``) is never misreported
    as an immediate-parent or config-file escape.
    """
    win = os.name == "nt"
    mod = ntpath if win else posixpath
    abs_path = mod.abspath(str(path))
    parent = mod.dirname(abs_path)
    grandparent = mod.dirname(parent)
    parent_name = mod.basename(parent)
    if grandparent and grandparent != parent and parent_name and not is_network_path(grandparent):
        gp_res = safe_resolve(grandparent, windows=win)
        if not gp_res.stopped and gp_res.path is not None:
            return str(mod.normpath(mod.join(gp_res.path, parent_name)))
    return str(mod.normpath(parent))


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
    expected_dir = _compute_expected_dir(path)

    link_hops: tuple[tuple[str, str, str], ...] = ()
    resolved_str: str | None = None
    read_target = path

    if not is_network_path(str(path)):
        res = safe_resolve(str(path))
        link_hops = tuple((h.link, h.target, h.kind) for h in res.hops)
        if res.stopped == "network-target":
            return ParsedConfig(
                path=shown_path,
                client_kind=client_kind,
                link_hops=link_hops,
                resolved_path=None,
                expected_dir=expected_dir,
                skip_reason="network-link",
            )
        if res.stopped == "too-many-links":
            return ParsedConfig(
                path=shown_path,
                client_kind=client_kind,
                parse_error="Too many symbolic links while resolving configuration file.",
                parse_error_line=1,
                link_hops=link_hops,
                expected_dir=expected_dir,
            )
        if res.stopped == "missing":
            raise FileNotFoundError(str(path))
        if res.stopped or res.path is None:
            return ParsedConfig(
                path=shown_path,
                client_kind=client_kind,
                parse_error=f"Cannot resolve configuration file path ({res.stopped or 'error'}).",
                parse_error_line=1,
                link_hops=link_hops,
                expected_dir=expected_dir,
            )
        resolved_str = res.path
        read_target = Path(res.path)

    with read_target.open("rb") as fh:
        raw_bytes = fh.read(MAX_CONFIG_BYTES + 1)

    if len(raw_bytes) > MAX_CONFIG_BYTES:
        return ParsedConfig(
            path=shown_path,
            client_kind=client_kind,
            parse_error=f"Configuration file exceeds {MAX_CONFIG_BYTES} byte safety limit.",
            parse_error_line=1,
            link_hops=link_hops,
            resolved_path=resolved_str,
            expected_dir=expected_dir,
        )

    if raw_bytes.startswith((b"\xff\xfe", b"\xfe\xff")):
        return ParsedConfig(
            path=shown_path,
            client_kind=client_kind,
            parse_error="UTF-16 encoded (PowerShell '>' redirect); re-save as UTF-8",
            parse_error_line=1,
            link_hops=link_hops,
            resolved_path=resolved_str,
            expected_dir=expected_dir,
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
            link_hops=link_hops,
            resolved_path=resolved_str,
            expected_dir=expected_dir,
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
            link_hops=link_hops,
            resolved_path=resolved_str,
            expected_dir=expected_dir,
        )
    except ValueError:
        return ParsedConfig(
            path=shown_path,
            client_kind=client_kind,
            has_bom=has_bom,
            parse_error="JSON value out of range (number too long to convert).",
            parse_error_line=1,
            raw_text=raw_text,
            link_hops=link_hops,
            resolved_path=resolved_str,
            expected_dir=expected_dir,
        )

    if not isinstance(data, dict):
        return ParsedConfig(
            path=shown_path,
            client_kind=client_kind,
            has_bom=has_bom,
            parse_error="Top-level JSON value must be an object containing 'mcpServers'.",
            parse_error_line=1,
            raw_text=raw_text,
            link_hops=link_hops,
            resolved_path=resolved_str,
            expected_dir=expected_dir,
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
            link_hops=link_hops,
            resolved_path=resolved_str,
            expected_dir=expected_dir,
        )

    if not isinstance(servers_obj, dict):
        return ParsedConfig(
            path=shown_path,
            client_kind=client_kind,
            has_bom=has_bom,
            parse_error=f"'{root_key}' must be a JSON object mapping server names to configs.",
            parse_error_line=1,
            raw_text=raw_text,
            link_hops=link_hops,
            resolved_path=resolved_str,
            expected_dir=expected_dir,
        )

    line_map = server_line_map(raw_text)
    parsed_servers: list[ServerSpec] = []
    for name, cfg in servers_obj.items():
        if not isinstance(name, str) or not isinstance(cfg, dict):
            continue
        line_no = line_map.get(name, 1)

        raw_cmd = cfg.get("command")
        command = raw_cmd if isinstance(raw_cmd, str) else None

        raw_args = cfg.get("args")
        args_tuple: tuple[str, ...] = ()
        if isinstance(raw_args, list):
            args_tuple = tuple(str(item) for item in raw_args)

        raw_cwd = cfg.get("cwd")
        cwd_val = raw_cwd if isinstance(raw_cwd, str) else None

        present_urls: list[tuple[str, str]] = []
        for ukey in _URL_KEYS:
            candidate = cfg.get(ukey)
            if isinstance(candidate, str) and candidate.strip():
                present_urls.append((ukey, candidate))
        url_key: str | None = present_urls[0][0] if present_urls else None
        url_val: str | None = present_urls[0][1] if present_urls else None
        distinct_urls = {val.strip() for _, val in present_urls}
        conflicting_url_keys = tuple(k for k, _ in present_urls) if len(distinct_urls) > 1 else ()

        transport_val: str | None = None
        for tr_key in ("transport", "type"):
            candidate = cfg.get(tr_key)
            if isinstance(candidate, str) and candidate.strip():
                transport_val = candidate
                break
        transport_kind = _normalize_transport_kind(transport_val, url_val, url_key)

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
                url_key=url_key,
                conflicting_url_keys=conflicting_url_keys,
                transport=transport_val,
                transport_kind=transport_kind,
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
        link_hops=link_hops,
        resolved_path=resolved_str,
        expected_dir=expected_dir,
    )


def parse_log_file(path: Path, *, display_path: str | None = None) -> list[LogFindingSeed]:
    """Read-only parser for Claude Desktop / MCP log files.

    Immediately redacts every extracted snippet so secrets from logs cannot leak.
    Enforces Policy P1, bounded 5 MiB reads, and UTF-16 BOM detection.
    """
    shown_path = display_path if display_path is not None else str(path)
    file_server: str | None = None
    m_file = _LOG_SERVER_FILE_RE.match(path.name)
    if m_file:
        file_server = m_file.group(1)

    read_target = path
    if not is_network_path(str(path)):
        res = safe_resolve(str(path))
        if res.stopped == "network-target":
            return []
        if res.stopped == "missing":
            raise FileNotFoundError(str(path))
        if res.stopped or res.path is None:
            return []
        read_target = Path(res.path)

    with read_target.open("rb") as fh:
        raw_bytes = fh.read(MAX_CONFIG_BYTES + 1)

    if len(raw_bytes) > MAX_CONFIG_BYTES:
        return [
            LogFindingSeed(
                path=shown_path,
                line=1,
                server_name=file_server,
                kind="size_limit",
                executable=None,
                redacted_snippet=f"Log file exceeds {MAX_CONFIG_BYTES} byte safety limit.",
            )
        ]

    if raw_bytes.startswith((b"\xff\xfe", b"\xfe\xff")):
        return [
            LogFindingSeed(
                path=shown_path,
                line=1,
                server_name=file_server,
                kind="utf16_error",
                executable=None,
                redacted_snippet="UTF-16 encoded (PowerShell '>' redirect); re-save as UTF-8",
            )
        ]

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
