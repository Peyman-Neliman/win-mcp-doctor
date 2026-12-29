"""Command-line interface for win-mcp-doctor."""

from __future__ import annotations

import argparse
import contextlib
import os
import stat
import sys
from collections.abc import Sequence
from pathlib import Path

from win_mcp_doctor import __version__
from win_mcp_doctor._paths import is_network_path, safe_resolve
from win_mcp_doctor.engine import audit_targets
from win_mcp_doctor.formatters import (
    render_json,
    render_rules_json,
    render_rules_table,
    render_sarif,
    render_table,
)
from win_mcp_doctor.models import AuditOptions, ExitCode
from win_mcp_doctor.parser import discover_default_paths, discover_default_paths_with_stats
from win_mcp_doctor.redactor import redact_text, sanitize_output
from win_mcp_doctor.rules import RULES, RULES_BY_ID

_ORIG_DISCOVER_DEFAULT_PATHS = discover_default_paths


def _configure_utf8_streams() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            with contextlib.suppress(OSError):
                reconfigure(encoding="utf-8", errors="replace")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="win-mcp-doctor",
        description=(
            "Read-only Windows diagnostics & SARIF linter for Model Context Protocol "
            "(MCP) configs and logs (Google Antigravity, Claude Desktop, VS Code, "
            "Cursor & Claude Code)."
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"win-mcp-doctor {__version__}",
    )

    subparsers = parser.add_subparsers(dest="subcommand")

    # audit subcommand
    audit_p = subparsers.add_parser(
        "audit",
        help="Audit one or more MCP configuration JSON files and optional MCP logs (read-only).",
    )
    audit_p.add_argument(
        "--config",
        action="append",
        default=[],
        metavar="PATH",
        help="Path to an MCP JSON config file (may be repeated to detect cross-client drift).",
    )
    audit_p.add_argument(
        "--log",
        action="append",
        default=[],
        metavar="PATH",
        help="Path to an MCP client log file (may be repeated).",
    )
    audit_p.add_argument(
        "--log-dir",
        default=None,
        metavar="DIR",
        help="Directory to scan read-only for mcp*.log files.",
    )
    audit_p.add_argument(
        "--auto-discover",
        action="store_true",
        help=(
            "Opt-in read-only discovery of local Google Antigravity, Claude Desktop, "
            "VS Code, Cursor, and Claude Code MCP configs and logs on this machine."
        ),
    )
    audit_p.add_argument(
        "--format",
        choices=("table", "json", "sarif"),
        default="table",
        help="Output format (default: table).",
    )
    audit_p.add_argument(
        "--output",
        default=None,
        metavar="FILE",
        help="Write rendered output to FILE instead of stdout.",
    )
    audit_p.add_argument(
        "--strict",
        action="store_true",
        help="Treat warnings as failures (exit code 1).",
    )
    audit_p.add_argument(
        "--disable",
        action="append",
        default=[],
        metavar="RULE_ID",
        help="Disable a specific rule ID such as MCP003 (may be repeated).",
    )
    audit_p.add_argument(
        "--no-path-check",
        action="store_true",
        help=(
            "Skip local executable PATH existence checks "
            "(useful when linting Windows configs on Linux CI)."
        ),
    )
    audit_p.add_argument(
        "--platform",
        choices=("windows", "auto"),
        default="windows",
        help="Target path/shell semantics (default: windows).",
    )
    audit_p.add_argument(
        "--base-dir",
        default=None,
        metavar="DIR",
        help="Display file paths relative to DIR for reproducible CI/SARIF output.",
    )
    audit_p.add_argument(
        "--allow-config-links",
        action="store_true",
        help=(
            "Suppress MCP011 warnings for local config symlinks/junctions escaping their "
            "expected directory (dotfile managers). Network link targets are always blocked."
        ),
    )

    # rules subcommand
    rules_p = subparsers.add_parser(
        "rules", help="List all built-in diagnostic rules (MCP001-MCP011)."
    )
    rules_p.add_argument(
        "--format",
        choices=("table", "json"),
        default="table",
        help="Output format (default: table).",
    )

    # version subcommand
    subparsers.add_parser("version", help="Print the installed win-mcp-doctor version.")

    return parser


def _is_regular_file_lstat(path: str) -> bool:
    try:
        return stat.S_ISREG(os.lstat(path).st_mode)
    except OSError:
        return False


def _is_dir_lstat(path: str) -> bool:
    try:
        return stat.S_ISDIR(os.lstat(path).st_mode)
    except OSError:
        return False


def _run_audit(args: argparse.Namespace) -> int:
    config_paths: list[Path] = []
    log_paths: list[Path] = []
    skipped_network_paths = 0

    if args.auto_discover:
        if discover_default_paths is _ORIG_DISCOVER_DEFAULT_PATHS:
            disc_configs, disc_logs, skipped_network_paths = discover_default_paths_with_stats()
        else:
            disc_configs, disc_logs = discover_default_paths()
        config_paths.extend(disc_configs)
        log_paths.extend(disc_logs)

    for raw_cfg in args.config:
        p = Path(raw_cfg)
        if is_network_path(str(p)):
            if not p.is_file():
                print(f"ERROR: Config file not found: {redact_text(str(p))}", file=sys.stderr)
                return int(ExitCode.OPERATIONAL_ERROR)
        else:
            res = safe_resolve(str(p))
            if res.stopped == "network-target":
                # Keep config target so parse_config_file skips reading it and MCP011
                # reports config-link:network-target with zero network OS calls.
                pass
            elif res.stopped or res.path is None or not _is_regular_file_lstat(res.path):
                print(f"ERROR: Config file not found: {redact_text(str(p))}", file=sys.stderr)
                return int(ExitCode.OPERATIONAL_ERROR)
        config_paths.append(p)

    for raw_log in args.log:
        p = Path(raw_log)
        if is_network_path(str(p)):
            if not p.is_file():
                print(f"ERROR: Log file not found: {redact_text(str(p))}", file=sys.stderr)
                return int(ExitCode.OPERATIONAL_ERROR)
        else:
            res = safe_resolve(str(p))
            if res.stopped == "network-target":
                skipped_network_paths += 1
                continue
            if res.stopped or res.path is None or not _is_regular_file_lstat(res.path):
                print(f"ERROR: Log file not found: {redact_text(str(p))}", file=sys.stderr)
                return int(ExitCode.OPERATIONAL_ERROR)
        log_paths.append(p)

    if args.log_dir:
        ldir = Path(args.log_dir)
        if is_network_path(str(ldir)):
            if not ldir.is_dir():
                print(f"ERROR: Log directory not found: {redact_text(str(ldir))}", file=sys.stderr)
                return int(ExitCode.OPERATIONAL_ERROR)
            log_paths.extend(sorted(p for p in ldir.glob("mcp*.log") if p.is_file()))
        else:
            res = safe_resolve(str(ldir))
            if res.stopped or res.path is None or not _is_dir_lstat(res.path):
                print(f"ERROR: Log directory not found: {redact_text(str(ldir))}", file=sys.stderr)
                return int(ExitCode.OPERATIONAL_ERROR)
            try:
                with os.scandir(res.path) as it:
                    entries = sorted(it, key=lambda e: (e.name.casefold(), e.name))
            except OSError:
                entries = []
            for entry in entries:
                low = entry.name.lower()
                if not (low.startswith("mcp") and low.endswith(".log")):
                    continue
                cand = ldir / entry.name
                ent_res = safe_resolve(str(cand))
                if ent_res.stopped == "network-target":
                    skipped_network_paths += 1
                    continue
                if (
                    not ent_res.stopped
                    and ent_res.path is not None
                    and _is_regular_file_lstat(ent_res.path)
                ):
                    log_paths.append(cand)

    if not config_paths and not log_paths:
        print(
            "ERROR: No config or log targets provided. Pass --config PATH, --log PATH, "
            "--log-dir DIR, or --auto-discover.",
            file=sys.stderr,
        )
        return int(ExitCode.OPERATIONAL_ERROR)

    disabled_rules: set[str] = set()
    for raw_rule in args.disable:
        rid = raw_rule.strip().upper()
        if rid not in RULES_BY_ID:
            print(
                f"ERROR: Unknown rule ID '{rid}'. Run 'win-mcp-doctor rules' to list valid rules.",
                file=sys.stderr,
            )
            return int(ExitCode.OPERATIONAL_ERROR)
        disabled_rules.add(rid)

    options = AuditOptions(
        platform_mode=args.platform,
        check_executables=not args.no_path_check,
        strict=args.strict,
        disabled_rules=frozenset(disabled_rules),
        base_dir=args.base_dir,
        allow_config_links=args.allow_config_links,
    )

    report = audit_targets(
        config_paths,
        log_paths,
        options=options,
        tool_version=__version__,
        skipped_network_paths=skipped_network_paths,
    )

    if args.format == "json":
        rendered = render_json(report)
    elif args.format == "sarif":
        rendered = render_sarif(report)
    else:
        rendered = render_table(report)
    rendered = sanitize_output(rendered)

    if args.output:
        out_path = Path(args.output)
        try:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(rendered + "\n", encoding="utf-8")
        except OSError as exc:
            print(
                f"ERROR: Cannot write output file {redact_text(str(out_path))}: "
                f"{exc.strerror or exc.__class__.__name__}",
                file=sys.stderr,
            )
            return int(ExitCode.OPERATIONAL_ERROR)
    else:
        print(rendered)

    return int(report.exit_code)


def _discard_stdout() -> None:
    """Point stdout at os.devnull so the interpreter's final flush cannot fail again."""
    with contextlib.suppress(OSError, ValueError):
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, sys.stdout.fileno())


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entry point returning POSIX/Windows exit status."""
    try:
        code = _main(argv)
        sys.stdout.flush()
        return code
    except BrokenPipeError:
        # The reader closed the pipe early (`| head`, `Select-Object -First 1`): stop quietly
        # instead of a traceback with exit 1, which CI would read as findings.
        _discard_stdout()
        return int(ExitCode.OPERATIONAL_ERROR)


def _main(argv: Sequence[str] | None = None) -> int:
    _configure_utf8_streams()
    parser = build_parser()
    try:
        args = parser.parse_args(list(argv) if argv is not None else None)
    except SystemExit as exc:
        code = exc.code
        return int(code) if isinstance(code, int) else int(ExitCode.OPERATIONAL_ERROR)

    if args.subcommand == "version":
        print(f"win-mcp-doctor {__version__}")
        return int(ExitCode.CLEAN)

    if args.subcommand == "rules":
        if args.format == "json":
            print(sanitize_output(render_rules_json(RULES)))
        else:
            print(sanitize_output(render_rules_table(RULES)))
        return int(ExitCode.CLEAN)

    if args.subcommand == "audit":
        return _run_audit(args)

    parser.print_help()
    return int(ExitCode.CLEAN)


if __name__ == "__main__":
    raise SystemExit(main())
