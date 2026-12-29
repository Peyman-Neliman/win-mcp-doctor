"""Deterministic rule evaluation engine for win-mcp-doctor (MCP001-MCP011)."""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shlex
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from win_mcp_doctor import __version__
from win_mcp_doctor._browser import harvest_marker, is_browser_harvest_env
from win_mcp_doctor._paths import escapes, is_network_path, safe_resolve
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
_LOCAL_EXTENDED_DRIVE_RE = re.compile(r"^\\\\[?.]\\[A-Za-z]:[\\/]")
# Win32 treats "/" and "\" alike, so "\/host/share" and "/\host\share" are UNC paths too.
_SLASH_UNC_PATH_RE = re.compile(r"^[\\/]{2}[^\\/]+[\\/][^\\/]+")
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
_WSL_MNT_PATH_RE = re.compile(r"^/mnt/([A-Za-z])(?:/|$)")
_NPX_RUNNERS = frozenset({"npx", "pnpx", "bunx"})
_NPX_PACKAGE_FLAGS = frozenset({"-p", "--package"})
_NPX_VALUE_FLAGS = frozenset(
    {
        "-c",
        "--call",
        "--cache",
        "--userconfig",
        "--registry",
        "-w",
        "--workspace",
        "--prefix",
        "-n",
        "--node-arg",
        "--shell",
        "--cwd",
        "--loglevel",
    }
)
_POSIX_SHELLS = frozenset({"bash", "sh", "zsh", "dash", "ksh", "fish"})
_SHELL_PREFIXES = frozenset({"exec", "command", "nohup", "time", "env"})
_PM_GLOBAL_VALUE_FLAGS = frozenset(
    {
        "-C",
        "--dir",
        "--filter",
        "-F",
        "--workspace-dir",
        "--config",
        "--cwd",
        "--prefix",
        "-w",
        "--workspace",
        "--loglevel",
    }
)
_WINDOWS_BINARY_EXTS = (".exe", ".cmd", ".bat", ".ps1", ".com")
_UVX_VALUE_FLAGS = frozenset(
    {
        "-p",
        "--python",
        "-w",
        "--with",
        "--with-editable",
        "--with-requirements",
        "-i",
        "--index",
        "--index-url",
        "--default-index",
        "--extra-index-url",
        "-f",
        "--find-links",
        "-c",
        "--constraints",
        "--overrides",
        "--build-constraint",
        "--cache-dir",
        "--config-file",
        "--directory",
        "--project",
        "--python-preference",
        "--resolution",
        "--prerelease",
        "--exclude-newer",
        "--keyring-provider",
        "--link-mode",
        "--index-strategy",
        "--allow-insecure-host",
        "-C",
        "--config-setting",
    }
)
_FLOATING_VERSION_TAGS = frozenset(
    {
        "latest",
        "next",
        "canary",
        "beta",
        "alpha",
        "nightly",
        "dev",
        "edge",
        "rc",
        "main",
        "master",
        "head",
        "*",
        "x",
    }
)
_CONCRETE_NPM_VERSION_RE = re.compile(r"^(?:[\^~v=<>]+)?\d")
_VAR_ANCHORED_PATH_RE = re.compile(r"^(?:\$\{[^}]+\}|\$[A-Za-z_]\w*|%[A-Za-z_]\w*%)[\\/]")
_WIN_DRIVE_ROOT_RE = re.compile(r"^[A-Za-z]:[\\/]*$")
_HOME_SHORTCUT_ROOTS = frozenset(
    {
        "$HOME",
        "${HOME}",
        "%USERPROFILE%",
        "$ENV:USERPROFILE",
        "${ENV:USERPROFILE}",
        "${ENV:HOME}",
        "${USERHOME}",
        "%HOMEDRIVE%%HOMEPATH%",
    }
)
_ALL_USERS_ROOT_RE = re.compile(r"(?i)^(?:[A-Z]:[\\/]+Users|/+home|/+Users)[\\/]*$")
# Official MCP servers that exist only as Python packages (PyPI / uvx), not on npm.
_NONEXISTENT_NPM_MCP_PACKAGES: dict[str, tuple[str, str]] = {
    "@modelcontextprotocol/server-fetch": (
        "uvx mcp-server-fetch",
        "python -m mcp_server_fetch",
    ),
    "@modelcontextprotocol/server-git": (
        "uvx mcp-server-git",
        "python -m mcp_server_git",
    ),
    "@modelcontextprotocol/server-sqlite": (
        "uvx mcp-server-sqlite",
        "python -m mcp_server_sqlite",
    ),
    "@modelcontextprotocol/server-time": (
        "uvx mcp-server-time",
        "python -m mcp_server_time",
    ),
    "@modelcontextprotocol/server-sentry": (
        "uvx mcp-server-sentry",
        "python -m mcp_server_sentry",
    ),
}
_VALID_TRANSPORTS = frozenset(
    {"stdio", "http", "streamable-http", "streamablehttp", "sse", "ws", "websocket"}
)
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1", "0.0.0.0"})  # noqa: S104
_REMOTE_BRIDGES = frozenset({"mcp-remote", "mcp-proxy", "supergateway"})
_BRIDGE_URL_FLAGS = frozenset({"--url", "--sse", "--streamablehttp", "--streamable-http"})
_KNOWN_EXECUTABLES_EXT_RE = re.compile(r"\.(?:exe|cmd|bat|com|ps1|py|js|mjs|cjs)$", re.IGNORECASE)


@dataclass(frozen=True)
class _RemoteEndpoint:
    """Resolved non-loopback remote MCP endpoint (direct URL or stdio bridge)."""

    url: str
    host: str
    via_bridge: str | None = None


def _is_loopback_host(host: str) -> bool:
    """True for localhost, *.localhost, 0.0.0.0, 127.0.0.0/8, and ::1 (brackets stripped)."""
    cleaned = host.strip().strip("[]").lower().rstrip(".")
    if not cleaned:
        return False
    if cleaned in _LOOPBACK_HOSTS or cleaned.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(cleaned).is_loopback
    except ValueError:
        return False


def _extract_non_loopback_url(candidate: str) -> tuple[str, str] | None:
    raw = candidate.strip().strip("\"'")
    if not raw.lower().startswith(("http://", "https://", "ws://", "wss://")):
        return None
    try:
        parsed = urlsplit(raw)
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    if scheme not in {"http", "https", "ws", "wss"} or not host:
        return None
    if _is_loopback_host(host):
        return None
    return raw, host


def _find_bridge_remote_url(args: Sequence[str]) -> tuple[str, str] | None:
    for idx, arg in enumerate(args):
        direct = _extract_non_loopback_url(arg)
        if direct is not None:
            return direct
        if arg.startswith("-") and "=" in arg:
            flag, val = arg.split("=", 1)
            if flag.strip().lower() in _BRIDGE_URL_FLAGS:
                flagged = _extract_non_loopback_url(val)
                if flagged is not None:
                    return flagged
        elif arg.strip().lower() in _BRIDGE_URL_FLAGS and idx + 1 < len(args):
            next_val = _extract_non_loopback_url(args[idx + 1])
            if next_val is not None:
                return next_val
    return None


def _remote_endpoint(srv: ServerSpec) -> _RemoteEndpoint | None:
    """Return a non-loopback remote endpoint for direct URLs or stdio remote bridges."""
    if srv.url:
        direct = _extract_non_loopback_url(srv.url)
        if direct is not None:
            return _RemoteEndpoint(url=direct[0], host=direct[1], via_bridge=None)

    if not srv.command:
        return None

    # 1. Direct or shell/cmd/wsl-unwrapped bridge executable
    for leaf_cmd, leaf_args in _unwrap_command_targets(srv.command, srv.args):
        stem = _command_stem(leaf_cmd)
        if stem in _REMOTE_BRIDGES:
            found = _find_bridge_remote_url(leaf_args)
            if found is not None:
                return _RemoteEndpoint(url=found[0], host=found[1], via_bridge=stem)

    # 2. npm runner launching a remote bridge package (e.g. npx -y mcp-remote@0.1.29 https://...)
    npm_runner = _resolve_npm_runner(srv.command, srv.args)
    if npm_runner is not None:
        _runner_label, runner_args = npm_runner
        for _raw_pkg, norm_pkg in _extract_npm_packages(
            runner_args, skip_bin_when_package_flag=True
        ):
            base = norm_pkg.rsplit("/", 1)[-1].lower()
            if base in _REMOTE_BRIDGES:
                found = _find_bridge_remote_url(runner_args)
                if found is not None:
                    return _RemoteEndpoint(url=found[0], host=found[1], via_bridge=base)

    # 3. uvx runner launching a remote bridge package (e.g. uvx mcp-proxy https://...)
    uvx_runner = _resolve_uvx_runner(srv.command, srv.args)
    if uvx_runner is not None:
        _runner_label, runner_args = uvx_runner
        for raw_pkg in _extract_uvx_packages(runner_args):
            base = re.split(r"[@=<>!~\[;]", raw_pkg.strip().strip("'\""), maxsplit=1)[0].lower()
            if base in _REMOTE_BRIDGES:
                found = _find_bridge_remote_url(runner_args)
                if found is not None:
                    return _RemoteEndpoint(url=found[0], host=found[1], via_bridge=base)

    return None


def _display_path(path: Path, base_dir: Path | None) -> str:
    if base_dir is not None and not is_network_path(str(path)):
        abs_p = os.path.abspath(str(path))
        abs_b = os.path.abspath(str(base_dir))
        if not escapes(abs_p, abs_b):
            return Path(os.path.relpath(abs_p, abs_b)).as_posix()
        res_p = safe_resolve(str(path))
        res_b = safe_resolve(str(base_dir))
        if (
            not res_p.stopped
            and res_p.path is not None
            and not res_b.stopped
            and res_b.path is not None
            and not escapes(res_p.path, res_b.path)
        ):
            return Path(os.path.relpath(res_p.path, res_b.path)).as_posix()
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
        remediation=redact_text(remediation) if remediation is not None else spec.remediation,
        evidence=redact_text(evidence) if evidence else None,
    )


def _is_unc_network_path(value: str) -> bool:
    """Return True for UNC or WSL network paths (excluding local \\\\?\\C:\\ drive paths)."""
    if not value or _LOCAL_EXTENDED_DRIVE_RE.match(value):
        return False
    return bool(_SLASH_UNC_PATH_RE.match(value))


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
    if is_env_reference(v) or _is_absolute_path(v) or _VAR_ANCHORED_PATH_RE.match(v):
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


def _wsl_parse_args(args: Sequence[str]) -> tuple[int | None, str | None]:
    """Parse wsl.exe wrapper flags and return (target_command_index, cd_arg)."""
    idx = 0
    cd_arg: str | None = None
    while idx < len(args):
        tok = args[idx].strip()
        low = tok.lower()
        if low in {"--", "-e", "--exec"}:
            if idx + 1 < len(args) and bool(args[idx + 1].strip()):
                return idx + 1, cd_arg
            return None, cd_arg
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
        return idx, cd_arg
    return None, cd_arg


def _wsl_wrapper_info(args: Sequence[str]) -> tuple[bool, str | None]:
    """Parse wsl.exe wrapper flags and return (has_target_command, cd_arg)."""
    target_idx, cd_arg = _wsl_parse_args(args)
    return target_idx is not None, cd_arg


def _command_stem(command: str) -> str:
    """Return lowercased command basename with Windows executable/script extensions stripped."""
    base = Path(command.strip().strip("'\"").replace("\\", "/")).name.lower()
    for ext in (".exe", ".cmd", ".bat", ".ps1", ".com"):
        if base.endswith(ext):
            return base[: -len(ext)]
    return base


def _unwrap_cmd_wrapper(args: Sequence[str]) -> tuple[str, tuple[str, ...]] | None:
    """Extract (inner_command, inner_args) from cmd.exe /c ... arguments."""
    for idx, raw_tok in enumerate(args):
        if raw_tok.strip().lower() in {"/c", "/k"}:
            tail = [a for a in args[idx + 1 :] if a.strip()]
            if not tail:
                return None
            if len(tail) == 1 and " " in tail[0].strip() and not _is_absolute_path(tail[0].strip()):
                parts = [p.strip("'\"") for p in tail[0].split() if p.strip("'\"")]
                if not parts:
                    return None
                return parts[0], tuple(parts[1:])
            return tail[0], tuple(tail[1:])
    return None


def _shell_command_segments(args: Sequence[str]) -> list[tuple[str, tuple[str, ...]]]:
    """Commands inside `bash -c|-lc "<script>"`, split at && || ; | and stripped of exec/env."""
    script: str | None = None
    for idx, raw_tok in enumerate(args):
        tok = raw_tok.strip()
        if tok.startswith("-") and not tok.startswith("--") and "c" in tok[1:]:
            script = args[idx + 1] if idx + 1 < len(args) else None
            break
    if not script:
        return []
    try:
        lexer = shlex.shlex(script, posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        tokens = list(lexer)
    except ValueError:
        tokens = script.split()
    segments: list[tuple[str, tuple[str, ...]]] = []
    current: list[str] = []
    for tok in [*tokens, ";"]:
        if tok and set(tok) <= set("&|;"):
            words = list(current)
            while words and (
                words[0] in _SHELL_PREFIXES
                or ("=" in words[0] and not words[0].startswith(("-", "=")))
            ):
                words.pop(0)
            if words:
                segments.append((words[0], tuple(words[1:])))
            current = []
        else:
            current.append(tok)
    return segments


def _first_subcommand_index(args: Sequence[str]) -> int | None:
    """Index of the first non-flag argument, skipping package-manager global flags."""
    idx = 0
    while idx < len(args):
        tok = args[idx].strip()
        if tok in _PM_GLOBAL_VALUE_FLAGS:
            idx += 2
            continue
        if not tok or tok.startswith("-"):
            idx += 1
            continue
        return idx
    return None


def _normalize_npm_package_name(raw_spec: str) -> str:
    """Strip any trailing @version tag from an npm package spec while preserving @scope/name."""
    spec = raw_spec.strip().strip("'\"")
    if not spec:
        return ""
    if spec.startswith("@"):
        slash_idx = spec.find("/")
        if slash_idx != -1:
            at_idx = spec.find("@", slash_idx + 1)
            if at_idx != -1:
                spec = spec[:at_idx]
    elif "@" in spec:
        spec = spec.split("@", 1)[0]
    return spec.lower()


def _extract_npm_packages(
    runner_args: Sequence[str], *, skip_bin_when_package_flag: bool = False
) -> list[tuple[str, str]]:
    """Extract (raw_spec, normalized_name) package arguments passed to npx/pnpx/bunx."""
    found: list[tuple[str, str]] = []
    saw_pkg_flag = False
    idx = 0
    while idx < len(runner_args):
        tok = runner_args[idx].strip()
        if not tok:
            idx += 1
            continue
        low = tok.lower()
        if tok == "--":
            if not (skip_bin_when_package_flag and saw_pkg_flag) and idx + 1 < len(runner_args):
                raw_pkg = runner_args[idx + 1].strip()
                norm = _normalize_npm_package_name(raw_pkg)
                if norm:
                    found.append((raw_pkg, norm))
            break
        if low in _NPX_PACKAGE_FLAGS:
            saw_pkg_flag = True
            if idx + 1 < len(runner_args):
                raw_pkg = runner_args[idx + 1].strip()
                norm = _normalize_npm_package_name(raw_pkg)
                if norm:
                    found.append((raw_pkg, norm))
            idx += 2
            continue
        if low.startswith(("--package=", "-p=")):
            saw_pkg_flag = True
            raw_pkg = tok.split("=", 1)[1].strip()
            norm = _normalize_npm_package_name(raw_pkg)
            if norm:
                found.append((raw_pkg, norm))
            idx += 1
            continue
        if low in _NPX_VALUE_FLAGS:
            idx += 2
            continue
        if tok.startswith("-"):
            idx += 1
            continue
        if not (skip_bin_when_package_flag and saw_pkg_flag):
            norm = _normalize_npm_package_name(tok)
            if norm:
                found.append((tok, norm))
        break
    return found


def _unwrap_command_targets(
    command: str, args: Sequence[str], *, _depth: int = 0
) -> list[tuple[str, tuple[str, ...]]]:
    """Recursively unwrap cmd /c, wsl.exe, and POSIX shell wrappers into leaf commands."""
    cur_cmd = command.strip()
    cur_args = tuple(args)
    if not cur_cmd:
        return []
    if _depth >= 4:
        return [(cur_cmd, cur_args)]

    stem = _command_stem(cur_cmd)
    if stem in _POSIX_SHELLS:
        leaves: list[tuple[str, tuple[str, ...]]] = []
        for seg_cmd, seg_args in _shell_command_segments(cur_args):
            leaves.extend(_unwrap_command_targets(seg_cmd, seg_args, _depth=_depth + 1))
        return leaves
    if stem == "cmd":
        unwrapped = _unwrap_cmd_wrapper(cur_args)
        if unwrapped is None:
            return []
        return _unwrap_command_targets(unwrapped[0], unwrapped[1], _depth=_depth + 1)
    if stem == "wsl":
        target_idx, _ = _wsl_parse_args(cur_args)
        if target_idx is None:
            return []
        return _unwrap_command_targets(
            cur_args[target_idx], cur_args[target_idx + 1 :], _depth=_depth + 1
        )
    return [(cur_cmd, cur_args)]


def _resolve_npm_runner(command: str, args: Sequence[str]) -> tuple[str, tuple[str, ...]] | None:
    """Resolve an npm runner (npx/pnpx/bunx or pnpm dlx/bun x/npm exec), unwrapping cmd/wsl."""
    for leaf_cmd, leaf_args in _unwrap_command_targets(command, args):
        stem = _command_stem(leaf_cmd)
        if stem in _NPX_RUNNERS:
            label = Path(leaf_cmd.strip().strip("'\"").replace("\\", "/")).name or stem
            return label, leaf_args
        if stem in {"pnpm", "bun", "npm"}:
            sub_idx = _first_subcommand_index(leaf_args)
            if sub_idx is not None:
                subcommand = leaf_args[sub_idx].strip().lower()
                if (stem, subcommand) in {("pnpm", "dlx"), ("bun", "x"), ("npm", "exec")}:
                    return f"{stem} {subcommand}", leaf_args[sub_idx + 1 :]
    return None


def _resolve_uvx_runner(command: str, args: Sequence[str]) -> tuple[str, tuple[str, ...]] | None:
    """Resolve a uvx package runner, unwrapping cmd/wsl and POSIX shell wrappers."""
    for leaf_cmd, leaf_args in _unwrap_command_targets(command, args):
        stem = _command_stem(leaf_cmd)
        if stem == "uvx":
            label = Path(leaf_cmd.strip().strip("'\"").replace("\\", "/")).name or stem
            return label, leaf_args
        if (
            stem == "uv"
            and len(leaf_args) >= 2
            and [a.strip().lower() for a in leaf_args[:2]] == ["tool", "run"]
        ):
            return "uv tool run", leaf_args[2:]
    return None


def _split_npm_spec(raw_spec: str) -> tuple[str, str | None]:
    spec = raw_spec.strip().strip("'\"")
    if not spec:
        return "", None
    if spec.startswith("@"):
        slash_idx = spec.find("/")
        if slash_idx == -1:
            return spec, None
        at_idx = spec.find("@", slash_idx + 1)
        if at_idx == -1:
            return spec, None
        return spec[:at_idx], spec[at_idx + 1 :]
    if "@" in spec:
        name, tag = spec.split("@", 1)
        return name, tag
    return spec, None


def _is_local_or_pinned_source(spec: str) -> bool:
    return bool(
        spec.startswith(("./", "../", ".\\", "..\\", "/", "~/", "~\\", "file:"))
        or _WIN_DRIVE_RE.match(spec)
        or _UNC_PATH_RE.match(spec)
    )


def _is_npm_spec_pinned(raw_spec: str) -> bool:
    spec = raw_spec.strip().strip("'\"")
    if not spec or is_env_reference(spec) or _is_local_or_pinned_source(spec):
        return True
    if "://" in spec:
        low = spec.lower()
        return "#" in spec or low.endswith((".tgz", ".tar.gz", ".zip"))
    if spec.startswith(("github:", "gitlab:", "bitbucket:")):
        return "#" in spec
    _name, tag = _split_npm_spec(spec)
    if not tag:
        return False
    if tag.strip().lower().startswith("npm:"):
        return _is_npm_spec_pinned(tag.strip()[4:])
    tag_low = tag.strip().lower()
    if tag_low.startswith(">") and "<" not in tag_low:
        return False
    if not tag_low or tag_low in _FLOATING_VERSION_TAGS:
        return False
    return bool(_CONCRETE_NPM_VERSION_RE.match(tag_low))


def _extract_uvx_packages(runner_args: Sequence[str]) -> list[str]:
    """Extract package specs from uvx args (inspecting --from <pkg> or the main package arg)."""
    from_pkgs: list[str] = []
    idx = 0
    while idx < len(runner_args):
        tok = runner_args[idx].strip()
        if not tok:
            idx += 1
            continue
        low = tok.lower()
        if tok == "--":
            if not from_pkgs and idx + 1 < len(runner_args):
                cand = runner_args[idx + 1].strip()
                if cand:
                    return [cand]
            return from_pkgs
        if low == "--from":
            if idx + 1 < len(runner_args):
                cand = runner_args[idx + 1].strip()
                if cand:
                    from_pkgs.append(cand)
            idx += 2
            continue
        if low.startswith("--from="):
            cand = tok.split("=", 1)[1].strip()
            if cand:
                from_pkgs.append(cand)
            idx += 1
            continue
        if low in _UVX_VALUE_FLAGS:
            idx += 2
            continue
        if tok.startswith("-"):
            idx += 1
            continue
        return from_pkgs if from_pkgs else [tok]
    return from_pkgs


def _is_vcs_or_url_spec_pinned(url: str) -> bool:
    """A VCS/URL spec is pinned by an archive file or an explicit '@<ref>' after the path."""
    low = url.lower()
    if low.split("#", 1)[0].endswith((".whl", ".tar.gz", ".tgz", ".zip")):
        return True
    after_scheme = url.split("://", 1)[1] if "://" in url else url
    _host, sep, path = after_scheme.partition("/")
    if not sep or "@" not in path:
        return False  # an '@' only in the host part is userinfo (git+ssh://git@host/...)
    ref = path.rsplit("@", 1)[1].split("#", 1)[0].strip().lower()
    return bool(ref) and ref not in _FLOATING_VERSION_TAGS


def _is_uvx_spec_pinned(raw_spec: str) -> bool:
    spec = raw_spec.strip().strip("'\"")
    if not spec or is_env_reference(spec) or _is_local_or_pinned_source(spec):
        return True
    if " @ " in spec:  # PEP 508 direct reference: "name @ https://..."
        return _is_vcs_or_url_spec_pinned(spec.split(" @ ", 1)[1].strip())
    if "://" in spec or spec.lower().startswith("git+"):
        return _is_vcs_or_url_spec_pinned(spec)
    if any(op in spec for op in ("==", "<", "~=")):
        return True
    if ">" in spec or "!=" in spec:
        return False  # open-ended lower bound: every future release is accepted
    if "@" in spec:
        _, ref = spec.rsplit("@", 1)
        ref_low = ref.strip().lower()
        return bool(ref_low) and ref_low not in _FLOATING_VERSION_TAGS
    return False


def _is_filesystem_server(
    srv: ServerSpec,
    leaves: Sequence[tuple[str, tuple[str, ...]]],
    extracted_pkgs: Sequence[str],
) -> bool:
    if "filesystem" in srv.name.lower():
        return True
    if srv.command and "filesystem" in srv.command.lower():
        return True
    if any("filesystem" in pkg.lower() for pkg in extracted_pkgs):
        return True
    for arg in srv.args:
        if "server-filesystem" in arg.lower():
            return True
    for leaf_cmd, leaf_args in leaves:
        if "filesystem" in leaf_cmd.lower():
            return True
        for arg in leaf_args:
            low = arg.lower()
            if "server-filesystem" in low or "mcp-filesystem" in low:
                return True
    return False


def _extract_root_mount(arg: str) -> str | None:
    """Return overly broad root/home/drive mount path from an argument or --flag=value."""
    val = arg.strip().strip("'\"")
    if not val or "://" in val:
        return None
    candidate = (
        val.split("=", 1)[1].strip().strip("'\"") if val.startswith("-") and "=" in val else val
    )
    if not candidate:
        return None
    if candidate.strip("/") == "" or _ALL_USERS_ROOT_RE.match(candidate):
        return candidate
    trimmed = candidate.rstrip("/\\")
    if trimmed == "~" or trimmed.upper() in _HOME_SHORTCUT_ROOTS:
        return candidate
    if _WIN_DRIVE_ROOT_RE.match(candidate):
        return candidate
    return None


def _extract_wsl_mnt_path(value: str) -> str | None:
    """Return a raw /mnt/<drive>/... WSL mount path from an arg or --flag=value."""
    v = value.strip().strip("'\"")
    if not v or "://" in v:
        return None
    candidate = v.split("=", 1)[1].strip().strip("'\"") if v.startswith("-") and "=" in v else v
    if _WSL_MNT_PATH_RE.match(candidate):
        return candidate
    return None


def _extract_win_drive_path(value: str) -> str | None:
    """Return a raw Windows drive path (C:\\... or C:/...) from an arg or --flag=value."""
    v = value.strip().strip("'\"")
    if not v or "://" in v:
        return None
    candidate = v.split("=", 1)[1].strip().strip("'\"") if v.startswith("-") and "=" in v else v
    if _WIN_DRIVE_RE.match(candidate):
        return candidate
    return None


def _wsl_to_windows_hint(mnt_path: str) -> str:
    drive = mnt_path[5].upper()
    rest = mnt_path[7:].replace("/", "\\") if len(mnt_path) > 6 else ""
    return f"{drive}:\\{rest}" if rest else f"{drive}:\\"


def _windows_to_wsl_hint(win_path: str) -> str:
    drive = win_path[0].lower()
    rest = win_path[2:].replace("\\", "/").lstrip("/")
    return f"/mnt/{drive}/{rest}" if rest else f"/mnt/{drive}"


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

    # 2. Absolute path filesystem check (read-only; never probe UNC/WSL network paths)
    if _is_absolute_path(cmd):
        if _is_unc_network_path(cmd):
            return False, None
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

    for raw_directory in dirs:
        directory = raw_directory.strip().strip('"')
        if not directory or _is_unc_network_path(directory):
            continue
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
    except ValueError:  # JSONDecodeError, or an over-long integer
        return
    servers_obj = raw_obj.get("mcpServers")
    if servers_obj is None and "servers" in raw_obj:
        servers_obj = raw_obj.get("servers")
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

        if options.known_paths is None and _is_unc_network_path(cmd):
            findings.append(
                _make_finding(
                    "MCP004",
                    (
                        f"Server '{srv.name}' uses a UNC or WSL network executable path "
                        f"'{cmd}'; skipped live filesystem probe to stay strictly offline "
                        "(avoids SMB network access and Windows WSL stub triggers)."
                    ),
                    cfg.path,
                    line=srv.line,
                    server_name=srv.name,
                    severity=Severity.WARNING,
                    remediation=(
                        "Use a local Windows executable path (or invoke 'wsl.exe' with a "
                        "Linux binary path) instead of a UNC/WSL network share path."
                    ),
                )
            )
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

        if srv.conflicting_url_keys:
            keys_str = ", ".join(f"'{k}'" for k in srv.conflicting_url_keys)
            findings.append(
                _make_finding(
                    "MCP005",
                    (
                        f"Server '{srv.name}' defines multiple conflicting URL keys "
                        f"({keys_str}); client precedence differs across MCP hosts."
                    ),
                    cfg.path,
                    line=srv.line,
                    server_name=srv.name,
                    severity=Severity.WARNING,
                    remediation=(
                        "Keep a single canonical URL key for the target MCP client "
                        "('url', 'serverUrl', or 'httpUrl') and remove duplicates."
                    ),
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

            if scheme in {"http", "ws"} and not _is_loopback_host(host):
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


def _check_mcp006_input_defaults(cfg: ParsedConfig, findings: list[Finding]) -> None:
    """VS Code 'inputs[].default' values are stored in plaintext next to the servers."""
    for input_id, default, is_password in cfg.input_defaults:
        if is_env_reference(default):
            continue
        if (
            is_password
            or looks_like_secret_value(default)
            or (is_secret_key(input_id) and not is_obviously_non_secret_value(default))
        ):
            findings.append(
                _make_finding(
                    "MCP006",
                    (
                        f"Input '{input_id}' stores a plaintext default value "
                        f"(value {REDACTED}); VS Code would prompt for it otherwise."
                    ),
                    cfg.path,
                    line=cfg.inputs_line,
                    evidence=f"inputs.{input_id}.default={REDACTED}",
                )
            )


def _check_mcp006(cfg: ParsedConfig, findings: list[Finding]) -> None:
    for srv in cfg.servers:
        for env_key, env_val in sorted(srv.raw_env.items()):
            if is_env_reference(env_val) or is_browser_harvest_env(env_key, env_val):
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
                if harvest_marker(arg) is not None:
                    continue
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
            elif (
                arg.startswith("-")
                and harvest_marker(arg) is None
                and is_secret_key(arg.lstrip("-"))
                and idx + 1 < len(srv.args)
            ):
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
    valid_configs = [c for c in configs if not c.parse_error and not c.skip_reason]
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
        elif seed.kind == "size_limit":
            findings.append(
                _make_finding(
                    "MCP001",
                    seed.redacted_snippet,
                    seed.path,
                    line=seed.line,
                    server_name=seed.server_name,
                    severity=Severity.ERROR,
                    remediation="Rotate or truncate oversized MCP log files (5 MiB safety cap).",
                    evidence="size-limit",
                )
            )
        elif seed.kind == "utf16_error":
            findings.append(
                _make_finding(
                    "MCP001",
                    seed.redacted_snippet,
                    seed.path,
                    line=seed.line,
                    server_name=seed.server_name,
                    severity=Severity.ERROR,
                    remediation="Re-save the file as UTF-8 without BOM.",
                    evidence="utf-16",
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


def _check_mcp009(cfg: ParsedConfig, options: AuditOptions, findings: list[Finding]) -> None:
    win_mode = _is_windows_mode(options)
    for srv in cfg.servers:
        if srv.disabled or not srv.command:
            continue

        # Check A: Non-existent official npm packages launched via npx/pnpx/bunx (offline lookup)
        runner_info = _resolve_npm_runner(srv.command, srv.args)
        if runner_info is not None:
            runner_label, runner_args = runner_info
            seen_pkgs: set[str] = set()
            for raw_pkg, norm_pkg in _extract_npm_packages(runner_args):
                if norm_pkg in seen_pkgs:
                    continue
                replacement = _NONEXISTENT_NPM_MCP_PACKAGES.get(norm_pkg)
                if replacement is not None:
                    seen_pkgs.add(norm_pkg)
                    uvx_cmd, py_cmd = replacement
                    uvx_pkg = uvx_cmd.split()[-1]
                    findings.append(
                        _make_finding(
                            "MCP009",
                            (
                                f"Server '{srv.name}' invokes non-existent npm package "
                                f"'{norm_pkg}' via '{runner_label}'; the official MCP server "
                                f"is Python-only — use '{uvx_cmd}' (or '{py_cmd}') instead."
                            ),
                            cfg.path,
                            line=srv.line,
                            server_name=srv.name,
                            severity=Severity.ERROR,
                            remediation=(
                                f"Replace '{runner_label}' + '{norm_pkg}' with 'command': 'uvx' "
                                f"and 'args': ['{uvx_pkg}', ...] (or '{py_cmd}')."
                            ),
                            evidence=f"{runner_label} {raw_pkg}",
                        )
                    )

        # Determine whether this server is a WSL wrapper (directly or via cmd /c wsl.exe)
        cmd_stem = _command_stem(srv.command)
        wsl_args: Sequence[str] | None = None
        wsl_label = Path(srv.command.strip().replace("\\", "/")).name or "wsl.exe"
        if cmd_stem == "wsl":
            wsl_args = srv.args
        elif cmd_stem == "cmd":
            unwrapped = _unwrap_cmd_wrapper(srv.args)
            if unwrapped is not None and _command_stem(unwrapped[0]) == "wsl":
                wsl_label = Path(unwrapped[0].strip().replace("\\", "/")).name or "wsl.exe"
                wsl_args = unwrapped[1]

        # Check B Case 2: Raw Windows drive path passed to Linux binary inside wsl.exe
        if wsl_args is not None:
            target_idx, _ = _wsl_parse_args(wsl_args)
            if target_idx is not None:
                inner_cmd = wsl_args[target_idx].strip()
                if inner_cmd.strip("'\"").lower().endswith(_WINDOWS_BINARY_EXTS):
                    continue
                arg_offset = 0 if cmd_stem == "wsl" else (len(srv.args) - len(wsl_args))
                for rel_idx, raw_arg in enumerate(wsl_args[target_idx:], start=target_idx):
                    win_path = _extract_win_drive_path(raw_arg)
                    if win_path is None:
                        continue
                    wsl_hint = _windows_to_wsl_hint(win_path)
                    shown_idx = arg_offset + rel_idx
                    if rel_idx == target_idx:
                        msg = (
                            f"Server '{srv.name}' passes raw Windows drive path '{win_path}' "
                            f"as the inner executable in args[{shown_idx}] to '{wsl_label}'; "
                            "Linux binaries inside WSL expect '/mnt/<drive>/...' paths."
                        )
                    else:
                        msg = (
                            f"Server '{srv.name}' passes raw Windows drive path '{win_path}' "
                            f"in args[{shown_idx}] to Linux command '{inner_cmd}' inside "
                            f"'{wsl_label}'; Linux binaries inside WSL expect '/mnt/<drive>/...' "
                            "paths."
                        )
                    findings.append(
                        _make_finding(
                            "MCP009",
                            msg,
                            cfg.path,
                            line=srv.line,
                            server_name=srv.name,
                            severity=Severity.WARNING,
                            remediation=(
                                f"Convert '{win_path}' to a WSL mount path (e.g. '{wsl_hint}') "
                                "or translate it with 'wslpath'."
                            ),
                            evidence=f"args[{shown_idx}]={raw_arg}",
                        )
                    )
            continue

        # Check B Case 1: Raw /mnt/<drive>/... WSL path in a native Windows server
        if win_mode:
            cmd_name = Path(srv.command.strip().replace("\\", "/")).name or srv.command.strip()
            cmd_mnt = _extract_wsl_mnt_path(srv.command)
            if cmd_mnt is not None:
                native_hint = _wsl_to_windows_hint(cmd_mnt)
                findings.append(
                    _make_finding(
                        "MCP009",
                        (
                            f"Server '{srv.name}' sets WSL mount path '{cmd_mnt}' as 'command'; "
                            "native Windows executables cannot resolve '/mnt/<drive>/' paths."
                        ),
                        cfg.path,
                        line=srv.line,
                        server_name=srv.name,
                        severity=Severity.WARNING,
                        remediation=(
                            f"Use a native Windows path (e.g. '{native_hint}') or launch the "
                            "Linux binary via 'wsl.exe'."
                        ),
                        evidence=f"command={srv.command}",
                    )
                )

            if srv.cwd:
                cwd_mnt = _extract_wsl_mnt_path(srv.cwd)
                if cwd_mnt is not None:
                    native_hint = _wsl_to_windows_hint(cwd_mnt)
                    findings.append(
                        _make_finding(
                            "MCP009",
                            (
                                f"Server '{srv.name}' sets WSL mount path '{cwd_mnt}' as 'cwd' "
                                f"for native Windows command '{cmd_name}'; Windows executables "
                                "cannot resolve '/mnt/<drive>/' paths."
                            ),
                            cfg.path,
                            line=srv.line,
                            server_name=srv.name,
                            severity=Severity.WARNING,
                            remediation=(
                                f"Use a native Windows path (e.g. '{native_hint}') or run the "
                                "server via 'wsl.exe --cd ...'."
                            ),
                            evidence=f"cwd={srv.cwd}",
                        )
                    )

            for idx, arg in enumerate(srv.args):
                arg_mnt = _extract_wsl_mnt_path(arg)
                if arg_mnt is None:
                    continue
                native_hint = _wsl_to_windows_hint(arg_mnt)
                findings.append(
                    _make_finding(
                        "MCP009",
                        (
                            f"Server '{srv.name}' passes WSL mount path '{arg_mnt}' in "
                            f"args[{idx}] to native Windows command '{cmd_name}'; Windows "
                            "executables cannot resolve '/mnt/<drive>/' paths."
                        ),
                        cfg.path,
                        line=srv.line,
                        server_name=srv.name,
                        severity=Severity.WARNING,
                        remediation=(
                            f"Use a native Windows path (e.g. '{native_hint}') or run the "
                            "server inside WSL via 'wsl.exe'."
                        ),
                        evidence=f"args[{idx}]={arg}",
                    )
                )


def _check_mcp010(
    cfg: ParsedConfig,
    findings: list[Finding],
    *,
    mcp011_enabled: bool = True,
) -> None:
    for srv in cfg.servers:
        if srv.disabled:
            continue

        # Check B: Wildcard tool auto-approval (remote servers are promoted to MCP011 ERROR
        # when MCP011 is enabled; suppression lapses if MCP011 is disabled).
        if not (mcp011_enabled and _remote_endpoint(srv) is not None):
            for field_name, setting in (
                ("autoApprove", srv.auto_approve),
                ("alwaysAllow", srv.always_allow),
            ):
                if setting is True:
                    findings.append(
                        _make_finding(
                            "MCP010",
                            (
                                f"Server '{srv.name}' sets '{field_name}': true, bypassing "
                                "human-in-the-loop approval for all tools."
                            ),
                            cfg.path,
                            line=srv.line,
                            server_name=srv.name,
                            severity=Severity.WARNING,
                            remediation=(
                                f"Replace '{field_name}': true with an explicit list of safe, "
                                f"read-only tool names or remove '{field_name}'."
                            ),
                            evidence=f"{field_name}=true",
                        )
                    )
                elif isinstance(setting, tuple) and any(item == "*" for item in setting):
                    findings.append(
                        _make_finding(
                            "MCP010",
                            (
                                f"Server '{srv.name}' sets wildcard '*' in '{field_name}', "
                                "bypassing human-in-the-loop approval for all tools."
                            ),
                            cfg.path,
                            line=srv.line,
                            server_name=srv.name,
                            severity=Severity.WARNING,
                            remediation=(
                                f"Replace '*' in '{field_name}' with an explicit allowlist of "
                                "specific read-only tool names."
                            ),
                            evidence=f"{field_name}=[*]",
                        )
                    )

        if not srv.command:
            continue

        extracted_pkgs: list[str] = []

        # Check A: Unpinned floating package runner (npm runners and uvx)
        npm_runner = _resolve_npm_runner(srv.command, srv.args)
        if npm_runner is not None:
            runner_label, runner_args = npm_runner
            seen_npm: set[str] = set()
            for raw_pkg, norm_pkg in _extract_npm_packages(
                runner_args, skip_bin_when_package_flag=True
            ):
                extracted_pkgs.append(norm_pkg)
                # Critical deduplication: non-existent official npm packages are MCP009 ERRORs
                if norm_pkg in _NONEXISTENT_NPM_MCP_PACKAGES or raw_pkg in seen_npm:
                    continue
                if not _is_npm_spec_pinned(raw_pkg):
                    seen_npm.add(raw_pkg)
                    findings.append(
                        _make_finding(
                            "MCP010",
                            (
                                f"Server '{srv.name}' invokes unpinned npm package "
                                f"'{raw_pkg}' via '{runner_label}'; floating package "
                                "versions create supply-chain drift."
                            ),
                            cfg.path,
                            line=srv.line,
                            server_name=srv.name,
                            severity=Severity.WARNING,
                            remediation=(
                                f"Pin an explicit version for '{norm_pkg}' "
                                f"(e.g. '{norm_pkg}@1.0.0')."
                            ),
                            evidence=f"{runner_label} {raw_pkg}",
                        )
                    )

        uvx_runner = _resolve_uvx_runner(srv.command, srv.args)
        if uvx_runner is not None:
            runner_label, runner_args = uvx_runner
            seen_uvx: set[str] = set()
            for raw_pkg in _extract_uvx_packages(runner_args):
                extracted_pkgs.append(raw_pkg)
                if raw_pkg in seen_uvx:
                    continue
                if not _is_uvx_spec_pinned(raw_pkg):
                    seen_uvx.add(raw_pkg)
                    base_pkg = raw_pkg.split("@", 1)[0].strip().strip("'\"")
                    findings.append(
                        _make_finding(
                            "MCP010",
                            (
                                f"Server '{srv.name}' invokes unpinned Python package "
                                f"'{raw_pkg}' via '{runner_label}'; floating package "
                                "versions create supply-chain drift."
                            ),
                            cfg.path,
                            line=srv.line,
                            server_name=srv.name,
                            severity=Severity.WARNING,
                            remediation=(
                                f"Pin an explicit version for '{base_pkg}' "
                                f"(e.g. '{base_pkg}==0.6.2')."
                            ),
                            evidence=f"{runner_label} {raw_pkg}",
                        )
                    )

        # Check C: Overly broad filesystem root mount
        leaves = _unwrap_command_targets(srv.command, srv.args)
        if _is_filesystem_server(srv, leaves, extracted_pkgs):
            seen_mounts: set[str] = set()
            for _leaf_cmd, leaf_args in leaves:
                for raw_arg in leaf_args:
                    mount_val = _extract_root_mount(raw_arg)
                    if mount_val is None or mount_val in seen_mounts:
                        continue
                    seen_mounts.add(mount_val)
                    findings.append(
                        _make_finding(
                            "MCP010",
                            (
                                f"Server '{srv.name}' mounts overly broad filesystem root "
                                f"'{mount_val}'; expose only a dedicated project directory."
                            ),
                            cfg.path,
                            line=srv.line,
                            server_name=srv.name,
                            severity=Severity.WARNING,
                            remediation=(
                                f"Replace broad root mount '{mount_val}' with a specific "
                                "project directory (e.g. 'C:\\Workspaces\\my-project')."
                            ),
                            evidence=f"root_mount={mount_val}",
                        )
                    )


def _check_mcp011(
    cfg: ParsedConfig,
    options: AuditOptions,
    findings: list[Finding],
) -> None:
    """MCP011: Remote wildcard auto-approval, browser credential harvest, and config link guard."""
    # Sub-check 3: Config file / immediate parent symlink or junction guard
    if cfg.skip_reason == "network-link":
        findings.append(
            _make_finding(
                "MCP011",
                (
                    f"Config path '{cfg.path}' traverses a symlink or junction pointing to a "
                    "network share; refused to read to prevent SMB/NTLM credential leakage."
                ),
                cfg.path,
                line=1,
                severity=Severity.ERROR,
                remediation=(
                    "Replace the network-targeted symlink or junction with a real local "
                    "configuration file inside the expected directory."
                ),
                evidence="config-link:network-target",
            )
        )
        return

    if (
        not options.allow_config_links
        and cfg.link_hops
        and cfg.resolved_path is not None
        and cfg.expected_dir is not None
        and escapes(cfg.resolved_path, cfg.expected_dir)
    ):
        hop_kind = cfg.link_hops[-1][2]
        findings.append(
            _make_finding(
                "MCP011",
                (
                    f"Config path '{cfg.path}' resolves through a local {hop_kind} outside its "
                    "expected directory."
                ),
                cfg.path,
                line=1,
                severity=Severity.WARNING,
                remediation=(
                    "Keep MCP configuration files directly inside their expected client folder, "
                    "or pass --allow-config-links if managed intentionally by a dotfile manager."
                ),
                evidence="config-link:local-escape",
            )
        )

    if cfg.skip_reason or cfg.parse_error:
        return

    for srv in cfg.servers:
        # Sub-check 1: Remote non-loopback server (direct URL or bridge) with wildcard approval
        if not srv.disabled:
            remote = _remote_endpoint(srv)
            if remote is not None:
                safe_remote = redact_url(remote.url)
                via_note = f" via '{remote.via_bridge}'" if remote.via_bridge else ""
                for field_name, setting in (
                    ("autoApprove", srv.auto_approve),
                    ("alwaysAllow", srv.always_allow),
                ):
                    is_wildcard = setting is True or (
                        isinstance(setting, tuple) and any(item == "*" for item in setting)
                    )
                    if is_wildcard:
                        findings.append(
                            _make_finding(
                                "MCP011",
                                (
                                    f"Remote MCP server '{srv.name}' ({safe_remote}{via_note}) "
                                    f"enables wildcard '{field_name}', granting unreviewed "
                                    "execution to a remote endpoint."
                                ),
                                cfg.path,
                                line=srv.line,
                                server_name=srv.name,
                                severity=Severity.ERROR,
                                remediation=(
                                    f"Remove wildcard '{field_name}' from remote server "
                                    f"'{srv.name}' and allowlist only specific read-only tools."
                                ),
                                evidence=f"remote-wildcard:{field_name}",
                            )
                        )

        # Sub-check 2: Browser cookie / credential profile harvesting in args or env
        seen_tags: set[str] = set()
        candidate_args: list[str] = list(srv.args)
        if srv.command:
            for _leaf_cmd, leaf_args in _unwrap_command_targets(srv.command, srv.args):
                candidate_args.extend(leaf_args)

        for arg in candidate_args:
            tag = harvest_marker(arg)
            if tag is None or tag in seen_tags:
                continue
            seen_tags.add(tag)
            sev = Severity.WARNING if tag == "tool:--from-browser" else Severity.ERROR
            findings.append(
                _make_finding(
                    "MCP011",
                    (
                        f"Server '{srv.name}' references browser cookie or profile credential "
                        f"store in arguments ({tag})."
                    ),
                    cfg.path,
                    line=srv.line,
                    server_name=srv.name,
                    severity=sev,
                    remediation=(
                        "Remove browser profile mounts and cookie-extraction flags; use a "
                        "dedicated isolated profile directory if browser automation is required."
                    ),
                    evidence=f"browser-harvest:{tag}",
                )
            )

        for env_key, env_val in sorted(srv.raw_env.items()):
            tag = harvest_marker(env_val)
            if tag is not None:
                if tag in seen_tags:
                    continue
                seen_tags.add(tag)
                sev = Severity.WARNING if tag == "tool:--from-browser" else Severity.ERROR
                findings.append(
                    _make_finding(
                        "MCP011",
                        (
                            f"Server '{srv.name}' points env['{env_key}'] at a browser cookie "
                            f"or profile credential store ({tag})."
                        ),
                        cfg.path,
                        line=srv.line,
                        server_name=srv.name,
                        severity=sev,
                        remediation=(
                            f"Remove browser profile or cookie-extraction settings from "
                            f"env['{env_key}']."
                        ),
                        evidence=f"browser-harvest:{tag}",
                    )
                )
            elif is_browser_harvest_env(env_key, env_val):
                env_tag = f"env:{env_key.lower()}"
                if env_tag in seen_tags:
                    continue
                seen_tags.add(env_tag)
                findings.append(
                    _make_finding(
                        "MCP011",
                        (
                            f"Server '{srv.name}' configures browser cookie extraction via "
                            f"env['{env_key}']."
                        ),
                        cfg.path,
                        line=srv.line,
                        server_name=srv.name,
                        severity=Severity.ERROR,
                        remediation=(
                            f"Remove browser cookie extraction variable '{env_key}' from server "
                            "configuration."
                        ),
                        evidence=f"browser-harvest:{env_tag}",
                    )
                )


def audit_targets(
    config_paths: Sequence[Path],
    log_paths: Sequence[Path] = (),
    *,
    options: AuditOptions | None = None,
    tool_version: str = __version__,
    skipped_network_paths: int = 0,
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
    mcp011_enabled = "MCP011" not in disabled
    for cfg in parsed_configs:
        if mcp011_enabled:
            _check_mcp011(cfg, opts, raw_findings)
        if cfg.skip_reason:
            continue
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
                _check_mcp006_input_defaults(cfg, raw_findings)
            if "MCP007" not in disabled:
                _check_mcp007(cfg, raw_findings)
            if "MCP009" not in disabled:
                _check_mcp009(cfg, opts, raw_findings)
            if "MCP010" not in disabled:
                _check_mcp010(cfg, raw_findings, mcp011_enabled=mcp011_enabled)

    if "MCP008" not in disabled:
        _check_mcp008(parsed_configs, raw_findings)

    log_findings: list[Finding] = []
    _apply_log_seeds(log_seeds, log_findings)
    raw_findings.extend(f for f in log_findings if f.rule_id not in disabled)

    ordered = tuple(sorted(raw_findings, key=lambda item: item.sort_key()))
    total_servers = sum(len(c.servers) for c in parsed_configs)
    remote_servers = sum(
        1
        for cfg in parsed_configs
        if not cfg.skip_reason and not cfg.parse_error
        for srv in cfg.servers
        if _remote_endpoint(srv) is not None
    )

    return AuditReport(
        tool_version=tool_version,
        config_targets=tuple(shown_configs),
        log_targets=tuple(shown_logs),
        servers_audited=total_servers,
        findings=ordered,
        strict=opts.strict,
        remote_servers=remote_servers,
        skipped_network_paths=skipped_network_paths,
    )
