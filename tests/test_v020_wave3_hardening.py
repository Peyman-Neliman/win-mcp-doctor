"""Wave 3 pre-release hardening: no UNC PATH probes, MCP009 launchers, redaction, output safety."""

from __future__ import annotations

import io
import json
import pathlib
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from win_mcp_doctor.cli import main
from win_mcp_doctor.engine import audit_targets
from win_mcp_doctor.models import AuditOptions, ExitCode
from win_mcp_doctor.redactor import redact_text, sanitize_output

FETCH = "@modelcontextprotocol/server-fetch"


def _write_config(tmp_path: Path, servers: dict[str, dict[str, object]]) -> Path:
    cfg = tmp_path / "mcp.json"
    cfg.write_text(json.dumps({"mcpServers": servers}), encoding="utf-8")
    return cfg


def _rule_ids(cfg: Path, **options: Any) -> list[str]:
    opts = AuditOptions(platform_mode="windows", **options)
    return [f.rule_id for f in audit_targets([cfg], options=opts).findings]


def test_path_lookup_never_probes_unc_or_wsl_entries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    probes: list[str] = []

    def spy(name: str) -> Callable[..., Any]:
        real = getattr(pathlib.Path, name)

        def wrapper(self: Path, *args: Any, **kwargs: Any) -> Any:
            if str(self).startswith(("\\\\", "//")):
                probes.append(f"{name}({self})")
                return iter(()) if name == "iterdir" else False
            return real(self, *args, **kwargs)

        return wrapper

    for name in ("is_dir", "is_file", "exists", "iterdir"):
        monkeypatch.setattr(pathlib.Path, name, spy(name))
    cfg = _write_config(
        tmp_path,
        {"node": {"command": "node", "args": ["s.js"]}, "uvx": {"command": "uvx", "args": []}},
    )
    path_env = (
        '\\\\fileserver\\tools\\bin;"\\\\quoted\\share\\bin";\\\\wsl$\\Ubuntu\\usr\\bin;'
        "//nas/share/bin;\\\\?\\UNC\\host\\share;C:\\Windows\\System32"
    )
    audit_targets([cfg], options=AuditOptions(platform_mode="windows", path_env=path_env))
    assert probes == []


@pytest.mark.parametrize(
    ("command", "args"),
    [
        ("wsl.exe", ["bash", "-lc", f"npx -y {FETCH}"]),
        ("wsl.exe", ["-d", "Ubuntu", "--", "sh", "-c", f"exec npx --yes {FETCH}@latest"]),
        ("wsl.exe", ["bash", "-lc", f"source ~/.nvm/nvm.sh && NODE_ENV=prod npx -y {FETCH}"]),
        ("cmd", ["/c", "wsl", "bash", "-lc", f"npx -y {FETCH}"]),
        ("pnpm", ["--silent", "dlx", FETCH]),
        ("pnpm", ["--dir", "C:\\work", "dlx", FETCH]),
        ("bun", ["--bun", "x", FETCH]),
        ("npx", ["--loglevel", "warn", FETCH]),
        ("npm", ["--prefix", "C:\\work", "exec", "--", FETCH]),
    ],
)
def test_mcp009_unwraps_shells_and_package_manager_global_flags(
    tmp_path: Path, command: str, args: list[str]
) -> None:
    cfg = _write_config(tmp_path, {"s": {"command": command, "args": args}})
    assert "MCP009" in _rule_ids(cfg, check_executables=False)


def test_mcp009_shell_scripts_with_real_packages_stay_clean(tmp_path: Path) -> None:
    cfg = _write_config(
        tmp_path,
        {
            "fs": {
                "command": "wsl.exe",
                "args": ["bash", "-lc", "cd ~/p && npx -y @modelcontextprotocol/server-memory"],
            },
            "broken quotes": {"command": "bash", "args": ["-c", "npx -y 'unterminated"]},
        },
    )
    assert "MCP009" not in _rule_ids(cfg, check_executables=False)


def test_mcp009_skips_windows_binaries_started_through_wsl_interop(tmp_path: Path) -> None:
    cfg = _write_config(
        tmp_path,
        {
            "ps": {"command": "wsl.exe", "args": ["powershell.exe", "-File", "C:\\x.ps1"]},
            "cmd": {"command": "wsl.exe", "args": ["cmd.exe", "/c", "C:\\tools\\run.bat"]},
        },
    )
    assert "MCP009" not in _rule_ids(cfg, check_executables=False)
    trap = _write_config(
        tmp_path, {"t": {"command": "wsl.exe", "args": ["node", "C:\\proj\\server.js"]}}
    )
    assert "MCP009" in _rule_ids(trap, check_executables=False)


def test_admin_shares_and_spaced_user_names_are_redacted() -> None:
    for raw in (
        "\\\\PC01\\C$\\Users\\erin\\proj",
        "//PC01/D$/Users/erin/proj",
        "C:\\Users\\Hank Smith\\proj",
        "C:\\\\Users\\\\Hank Smith\\\\proj",
        "/mnt/c/Users/Hank Smith/proj",
        "\\\\wsl$\\Ubuntu\\home\\Hank Smith\\proj",
    ):
        cleaned = redact_text(raw)
        assert "erin" not in cleaned
        assert "Hank" not in cleaned
        assert "Smith" not in cleaned
    assert redact_text("C:\\Users\\bob is missing").endswith(" is missing")


def test_terminal_and_bidi_controls_never_reach_any_output(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    cfg = _write_config(
        tmp_path, {"srv \u001b[2J\u202e": {"command": "npx", "args": ["-y", FETCH]}}
    )
    for fmt in ("table", "json", "sarif"):
        main(["audit", "--config", str(cfg), "--format", fmt, "--no-path-check"])
        captured = capsys.readouterr()
        for stream in (captured.out, captured.err):
            assert "\u001b" not in stream
            assert "\u202e" not in stream
    out_file = tmp_path / "report.sarif"
    main(["audit", "--config", str(cfg), "--format", "sarif", "--output", str(out_file)])
    written = out_file.read_text(encoding="utf-8")
    assert "\u202e" not in written
    json.loads(written)
    assert sanitize_output("a\tb\nc\u0007\u2066") == "a\tb\nc??"


class _ClosedPipe(io.StringIO):
    def write(self, s: str) -> int:
        raise BrokenPipeError(32, "Broken pipe")

    def fileno(self) -> int:
        raise io.UnsupportedOperation("fileno")


def test_closed_downstream_pipe_exits_quietly(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys, "stdout", _ClosedPipe())
    assert main(["rules"]) == int(ExitCode.OPERATIONAL_ERROR)
