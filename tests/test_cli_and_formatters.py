"""End-to-end CLI, formatter, exit code, and packaging metadata tests."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from win_mcp_doctor import __version__
from win_mcp_doctor.cli import main
from win_mcp_doctor.models import ExitCode
from win_mcp_doctor.rules import RULES

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURES = Path(__file__).parent / "fixtures"


def test_version_matches_pyproject_toml() -> None:
    pyproject = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    m = re.search(r'^version\s*=\s*"([^"]+)"', pyproject, re.MULTILINE)
    assert m is not None
    assert m.group(1) == __version__


def test_cli_version_and_rules_subcommands(capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["version"]) == int(ExitCode.CLEAN)
    assert __version__ in capsys.readouterr().out

    assert main(["--version"]) == int(ExitCode.CLEAN)
    assert __version__ in capsys.readouterr().out

    assert main(["rules"]) == int(ExitCode.CLEAN)
    rules_table = capsys.readouterr().out
    for rule in RULES:
        assert rule.rule_id in rules_table

    assert main(["rules", "--format", "json"]) == int(ExitCode.CLEAN)
    rules_data = json.loads(capsys.readouterr().out)
    assert len(rules_data) == 10
    assert [r["rule_id"] for r in rules_data] == [f"MCP{i:03d}" for i in range(1, 11)]


def test_cli_exit_codes_strict_disable_and_output_file(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    # Clean config -> exit 0
    code = main(
        [
            "audit",
            "--config",
            str(FIXTURES / "clean_antigravity_mcp_config.json"),
            "--no-path-check",
            "--base-dir",
            str(REPO_ROOT),
        ]
    )
    assert code == int(ExitCode.CLEAN)
    assert "PASS:" in capsys.readouterr().out

    # Drift-only warnings -> exit 0 normally, exit 1 under --strict
    base_args = [
        "audit",
        "--config",
        str(FIXTURES / "clean_antigravity_mcp_config.json"),
        "--config",
        str(FIXTURES / "drift_claude_desktop_config.json"),
        "--no-path-check",
        "--base-dir",
        str(REPO_ROOT),
    ]
    assert main(base_args) == int(ExitCode.CLEAN)
    out_normal = capsys.readouterr().out
    assert "MCP008" in out_normal
    # Bare 'npx' in the Claude Desktop fixture is a Windows shim trap even without PATH checks
    assert "MCP004" in out_normal

    assert main([*base_args, "--strict"]) == int(ExitCode.FINDINGS)
    assert "FAIL (strict):" in capsys.readouterr().out

    # Disabling MCP008 and the static MCP004 shim warning makes strict pass cleanly
    assert main([*base_args, "--strict", "--disable", "MCP008", "--disable", "MCP004"]) == int(
        ExitCode.CLEAN
    )
    assert "PASS:" in capsys.readouterr().out

    # Write SARIF to file via --output and validate SARIF 2.1.0 structure
    sarif_file = tmp_path / "results.sarif"
    assert main(
        [
            "audit",
            "--config",
            str(FIXTURES / "broken_security_and_transport.json"),
            "--log-dir",
            str(FIXTURES / "claude_logs"),
            "--format",
            "sarif",
            "--output",
            str(sarif_file),
            "--no-path-check",
            "--base-dir",
            str(REPO_ROOT),
        ]
    ) == int(ExitCode.FINDINGS)
    sarif = json.loads(sarif_file.read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"]) == 1
    driver = sarif["runs"][0]["tool"]["driver"]
    assert driver["name"] == "win-mcp-doctor"
    assert len(driver["rules"]) == 10
    results = sarif["runs"][0]["results"]
    assert len(results) >= 5
    for res in results:
        uri = res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        assert "\\" not in uri


def test_cli_operational_errors_return_exit_code_2(capsys: pytest.CaptureFixture[str]) -> None:
    # No targets provided
    assert main(["audit"]) == int(ExitCode.OPERATIONAL_ERROR)
    assert "No config or log targets" in capsys.readouterr().err

    # Missing config file
    assert main(["audit", "--config", "does_not_exist_12345.json"]) == int(
        ExitCode.OPERATIONAL_ERROR
    )
    assert "Config file not found" in capsys.readouterr().err

    # Missing log file
    assert main(["audit", "--log", "missing_12345.log"]) == int(ExitCode.OPERATIONAL_ERROR)
    assert "Log file not found" in capsys.readouterr().err

    # Missing log dir
    assert main(["audit", "--log-dir", "missing_dir_12345"]) == int(ExitCode.OPERATIONAL_ERROR)
    assert "Log directory not found" in capsys.readouterr().err

    # Unknown rule in --disable
    assert main(
        [
            "audit",
            "--config",
            str(FIXTURES / "clean_antigravity_mcp_config.json"),
            "--disable",
            "MCP999",
        ]
    ) == int(ExitCode.OPERATIONAL_ERROR)
    assert "Unknown rule ID" in capsys.readouterr().err


def test_cli_unicode_rtl_and_mocked_autodiscover(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    assert main(
        [
            "audit",
            "--config",
            str(FIXTURES / "unicode_rtl_config.json"),
            "--format",
            "json",
            "--no-path-check",
        ]
    ) == int(ExitCode.CLEAN)
    data = json.loads(capsys.readouterr().out)
    assert data["summary"]["servers_audited"] == 1

    # Mock auto-discover so tests NEVER read real user configs
    monkeypatch.setattr(
        "win_mcp_doctor.cli.discover_default_paths",
        lambda: ([FIXTURES / "clean_antigravity_mcp_config.json"], []),
    )
    assert main(["audit", "--auto-discover", "--no-path-check"]) == int(ExitCode.CLEAN)
    assert "PASS:" in capsys.readouterr().out
