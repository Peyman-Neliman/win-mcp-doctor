"""Command-line interface for win-mcp-doctor."""

from __future__ import annotations

import argparse
import contextlib
import os
import sys
from collections.abc import Sequence
from pathlib import Path

from win_mcp_doctor import __version__
from win_mcp_doctor.engine import audit_targets
from win_mcp_doctor.formatters import (
    render_json,
    render_rules_json,
    render_rules_table,
    render_sarif,
    render_table,
)
from win_mcp_doctor.models import AuditOptions, ExitCode
from win_mcp_doctor.parser import discover_default_paths
from win_mcp_doctor.redactor import redact_text, sanitize_output
from win_mcp_doctor.rules import RULES, RULES_BY_ID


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

    # rules subcommand
    rules_p = subparsers.add_parser(
        "rules", help="List all built-in diagnostic rules (MCP001-MCP010)."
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


def _run_audit(args: argparse.Namespace) -> int:
    config_paths: list[Path] = []
    log_paths: list[Path] = []

    if args.auto_discover:
        disc_configs, disc_logs = discover_default_paths()
        config_paths.extend(disc_configs)
        log_paths.extend(disc_logs)

    for raw_cfg in args.config:
        p = Path(raw_cfg)
        if not p.is_file():
            print(f"ERROR: Config file not found: {redact_text(str(p))}", file=sys.stderr)
            return int(ExitCode.OPERATIONAL_ERROR)
        config_paths.append(p)

    for raw_log in args.log:
        p = Path(raw_log)
        if not p.is_file():
            print(f"ERROR: Log file not found: {redact_text(str(p))}", file=sys.stderr)
            return int(ExitCode.OPERATIONAL_ERROR)
        log_paths.append(p)

    if args.log_dir:
        ldir = Path(args.log_dir)
        if not ldir.is_dir():
            print(f"ERROR: Log directory not found: {redact_text(str(ldir))}", file=sys.stderr)
            return int(ExitCode.OPERATIONAL_ERROR)
        log_paths.extend(sorted(p for p in ldir.glob("mcp*.log") if p.is_file()))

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
    )

    report = audit_targets(
        config_paths,
        log_paths,
        options=options,
        tool_version=__version__,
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
