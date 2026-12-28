"""Wave 4 pre-release hardening for MCP010, multi-client placeholders and output safety."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from win_mcp_doctor.cli import main
from win_mcp_doctor.engine import audit_targets
from win_mcp_doctor.models import AuditOptions
from win_mcp_doctor.redactor import redact_text, sanitize_output


def _write(path: Path, data: Any) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")
    return path


def _rules(path: Path) -> list[tuple[str, str]]:
    report = audit_targets([path], options=AuditOptions(check_executables=False))
    return sorted((f.rule_id, f.evidence or "") for f in report.findings)


def _server(command: str, args: list[str], **extra: Any) -> dict[str, Any]:
    return {"mcpServers": {"s": {"command": command, "args": args, **extra}}}


@pytest.mark.parametrize(
    ("command", "args"),
    [
        ("npx.cmd", ["-y", "some-mcp-pkg@>=1.0.0"]),
        ("uvx.exe", ["mcp-server-fetch>=0.6.0"]),
        ("uvx.exe", ["mcp-server-fetch!=0.5.0"]),
        ("uvx.exe", ["--from", "git+ssh://git@github.com/org/repo", "tool"]),
        ("uv", ["tool", "run", "mcp-server-fetch"]),
    ],
)
def test_open_ended_and_unpinned_specs_are_floating(
    tmp_path: Path, command: str, args: list[str]
) -> None:
    rules = _rules(_write(tmp_path / "c.json", _server(command, args)))
    assert any(rule == "MCP010" for rule, _ in rules)


@pytest.mark.parametrize(
    ("command", "args"),
    [
        ("npx.cmd", ["-y", "mcp@npm:some-mcp-pkg@1.2.3"]),
        ("uvx.exe", ["--from", "git+ssh://git@github.com/org/repo@v1.2.3", "tool"]),
        ("uvx.exe", ["tool @ https://example.com/tool-1.0-py3-none-any.whl"]),
        ("uv", ["tool", "run", "mcp-server-fetch==0.6.2"]),
        ("uvx.exe", ["mcp-server-fetch>=0.6,<0.7"]),
    ],
)
def test_pinned_and_bounded_specs_stay_clean(tmp_path: Path, command: str, args: list[str]) -> None:
    rules = _rules(_write(tmp_path / "c.json", _server(command, args)))
    assert not any(rule == "MCP010" for rule, _ in rules)


@pytest.mark.parametrize("mount", ["${userHome}", "${env:HOME}", "C:/Users", "/home", "//"])
def test_more_broad_filesystem_mounts(tmp_path: Path, mount: str) -> None:
    args = ["-y", "@modelcontextprotocol/server-filesystem@0.6.2", mount]
    rules = _rules(_write(tmp_path / "c.json", _server("npx.cmd", args)))
    assert ("MCP010", f"root_mount={mount}") in rules


@pytest.mark.parametrize("value", ["${API_KEY:-}", "${API_KEY:-dummy}"])
def test_claude_code_default_placeholders_are_not_secrets(tmp_path: Path, value: str) -> None:
    cfg = _server("npx.cmd", ["-y", "some-mcp-pkg@1.0.0"], env={"API_KEY": value})
    assert not any(r == "MCP006" for r, _ in _rules(_write(tmp_path / ".mcp.json", cfg)))


def test_secret_default_inside_placeholder_is_still_reported(tmp_path: Path) -> None:
    cfg = _server(
        "npx.cmd",
        ["-y", "some-mcp-pkg@1.0.0"],
        env={"TOKEN": "${TOKEN:-ghp_CanarySecret000000000000000}"},
    )
    assert any(r == "MCP006" for r, _ in _rules(_write(tmp_path / ".mcp.json", cfg)))


def test_vscode_input_defaults_are_checked(tmp_path: Path) -> None:
    cfg = {
        "inputs": [
            {"id": "api_key", "type": "promptString", "default": "sk-live-CANARY1234567890abcdef"},
            {"id": "region", "type": "promptString", "default": "eu-west-1"},
            {"id": "token", "type": "promptString", "password": True},
        ],
        "servers": {
            "s": {
                "command": "npx.cmd",
                "args": ["-y", "some-mcp-pkg@1.0.0", "${workspaceFolder}/data"],
                "env": {"API_KEY": "${input:api_key}"},
            }
        },
    }
    rules = _rules(_write(tmp_path / ".vscode" / "mcp.json", cfg))
    assert ("MCP006", "inputs.api_key.default=[REDACTED]") in rules
    assert not any("region" in ev for _, ev in rules)
    assert not any(r == "MCP003" for r, _ in rules)


def test_oversized_json_integer_is_a_parse_error_not_a_crash(tmp_path: Path) -> None:
    cfg = tmp_path / "big.json"
    cfg.write_text('{"mcpServers": {}, "n": ' + "9" * 5000 + "}", encoding="utf-8")
    report = audit_targets([cfg], options=AuditOptions(check_executables=False))
    assert [f.rule_id for f in report.findings] == ["MCP001"]


def test_invisible_characters_never_reach_output(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    tags = "".join(chr(0xE0000 + ord(c)) for c in "ignore")
    cfg = {
        "servers": {
            f"srv{tags}\u200b\u2062": {
                "command": "npx.cmd",
                "args": ["-y", "pkg@latest"],
                "autoApprove": ["*"],
            }
        }
    }
    path = _write(tmp_path / ".vscode" / "mcp.json", cfg)
    for fmt in ("table", "json", "sarif"):
        main(["audit", "--config", str(path), "--format", fmt, "--no-path-check"])
        out = capsys.readouterr()
        text = out.out + out.err
        assert not any(0xE0000 <= ord(ch) <= 0xE01EF for ch in text)
        assert "\u200b" not in text
        assert "\u2062" not in text
    assert "CANARY" not in sanitize_output(
        redact_text("ghp_\u200bCANARYabcdefghijklmnopqrstuvwxyz0123")
    )
