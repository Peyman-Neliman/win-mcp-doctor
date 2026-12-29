"""Regression tests for v0.2.0: MCP009 (non-existent npx packages, WSL path traps) & redaction."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from win_mcp_doctor import __version__
from win_mcp_doctor.cli import main
from win_mcp_doctor.engine import audit_targets
from win_mcp_doctor.formatters import render_json, render_sarif, render_table
from win_mcp_doctor.models import AuditOptions, ExitCode, Severity
from win_mcp_doctor.redactor import redact_path, redact_text

REPO_ROOT = Path(__file__).resolve().parents[1]

NONEXISTENT_NPM_CASES = (
    ("@modelcontextprotocol/server-fetch", "uvx mcp-server-fetch"),
    ("@modelcontextprotocol/server-git", "uvx mcp-server-git"),
    ("@modelcontextprotocol/server-sqlite", "uvx mcp-server-sqlite"),
    ("@modelcontextprotocol/server-time", "uvx mcp-server-time"),
    ("@modelcontextprotocol/server-sentry", "uvx mcp-server-sentry"),
)

VALID_NPM_TS_SERVERS = (
    "@modelcontextprotocol/server-filesystem",
    "@modelcontextprotocol/server-memory",
    "@modelcontextprotocol/server-everything",
    "@modelcontextprotocol/server-sequential-thinking",
)


def test_audit_targets_defaults_tool_version_to_package_version(tmp_path: Path) -> None:
    cfg = tmp_path / "clean.json"
    cfg.write_text('{"mcpServers": {}}', encoding="utf-8")
    report = audit_targets([cfg], options=AuditOptions(check_executables=False))
    assert report.tool_version == __version__
    assert report.tool_version == "0.4.0"


@pytest.mark.parametrize(("npm_pkg", "expected_uvx"), NONEXISTENT_NPM_CASES)
def test_mcp009_flags_all_five_nonexistent_npm_packages_directly(
    tmp_path: Path, npm_pkg: str, expected_uvx: str
) -> None:
    cfg = tmp_path / "mcp_config.json"
    cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "direct-npx-cmd": {
                        "command": "npx.cmd",
                        "args": ["-y", npm_pkg],
                    },
                    "versioned-pnpx": {
                        "command": "pnpx.cmd",
                        "args": ["--yes", "-q", f"{npm_pkg}@latest"],
                    },
                    "bunx-package-flag": {
                        "command": "bunx.exe",
                        "args": ["-p", f"{npm_pkg}@1.0.0", "run-server"],
                    },
                }
            }
        ),
        encoding="utf-8",
    )
    report = audit_targets([cfg], options=AuditOptions(check_executables=False))
    mcp009 = [f for f in report.findings if f.rule_id == "MCP009"]
    assert len(mcp009) == 3
    for finding in mcp009:
        assert finding.severity is Severity.ERROR
        assert npm_pkg in finding.message
        assert expected_uvx in finding.message
        assert "Python" in finding.message


def test_mcp009_detects_wrapped_cmd_wsl_and_flag_variants(tmp_path: Path) -> None:
    cfg = tmp_path / "wrapped.json"
    cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "cmd-wrapped": {
                        "command": "cmd.exe",
                        "args": ["/c", "npx", "-y", "@modelcontextprotocol/server-fetch@latest"],
                    },
                    "cmd-single-string": {
                        "command": "cmd",
                        "args": ["/c", "npx -y @modelcontextprotocol/server-git"],
                    },
                    "wsl-wrapped": {
                        "command": "wsl.exe",
                        "args": [
                            "-d",
                            "Ubuntu",
                            "--",
                            "npx",
                            "--no-install",
                            "--package=@modelcontextprotocol/server-sqlite@0.6.2",
                            "mcp-server-sqlite",
                        ],
                    },
                    "cmd-wsl-double-wrap": {
                        "command": "cmd.exe",
                        "args": [
                            "/c",
                            "wsl.exe",
                            "-d",
                            "Ubuntu",
                            "npx",
                            "-y",
                            "--registry",
                            "https://registry.npmjs.org",
                            "--",
                            "@modelcontextprotocol/server-time",
                        ],
                    },
                    "pnpm-dlx": {
                        "command": "pnpm.cmd",
                        "args": ["dlx", "@modelcontextprotocol/server-sentry@1.2.3"],
                    },
                    "bun-x-dedup": {
                        "command": "bun.exe",
                        "args": [
                            "x",
                            "-p",
                            "@modelcontextprotocol/server-fetch",
                            "-p",
                            "@modelcontextprotocol/server-fetch@latest",
                            "mcp-server-fetch",
                        ],
                    },
                    "npm-exec": {
                        "command": "npm.cmd",
                        "args": ["exec", "-y", "@modelcontextprotocol/server-git"],
                    },
                    "disabled-ignored": {
                        "command": "npx.cmd",
                        "args": ["-y", "@modelcontextprotocol/server-fetch"],
                        "disabled": True,
                    },
                }
            }
        ),
        encoding="utf-8",
    )
    report = audit_targets([cfg], options=AuditOptions(check_executables=False))
    mcp009 = [f for f in report.findings if f.rule_id == "MCP009"]
    flagged_servers = [f.server_name for f in mcp009 if f.server_name is not None]
    assert sorted(flagged_servers) == [
        "bun-x-dedup",
        "cmd-single-string",
        "cmd-wrapped",
        "cmd-wsl-double-wrap",
        "npm-exec",
        "pnpm-dlx",
        "wsl-wrapped",
    ]
    assert all(f.severity is Severity.ERROR for f in mcp009)


def test_mcp009_does_not_flag_valid_npm_typescript_servers_or_uvx(tmp_path: Path) -> None:
    servers: dict[str, object] = {
        f"ts-{idx}": {
            "command": "C:\\Program Files\\nodejs\\npx.cmd",
            "args": ["-y", f"{pkg}@latest"],
        }
        for idx, pkg in enumerate(VALID_NPM_TS_SERVERS)
    }
    servers["python-uvx-ok"] = {
        "command": "uvx.exe",
        "args": ["mcp-server-fetch"],
    }
    servers["cmd-empty-tail"] = {
        "command": "cmd.exe",
        "args": ["/c"],
    }
    cfg = tmp_path / "valid_npm.json"
    cfg.write_text(json.dumps({"mcpServers": servers}), encoding="utf-8")

    report = audit_targets([cfg], options=AuditOptions(check_executables=False))
    assert [f for f in report.findings if f.rule_id == "MCP009"] == []


def test_mcp009_wsl_mnt_path_in_native_windows_server(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = tmp_path / "mnt_traps.json"
    cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "mnt-in-arg": {
                        "command": "C:\\Program Files\\nodejs\\node.exe",
                        "args": ["/mnt/c/Workspaces/app/server.js"],
                    },
                    "mnt-in-flag": {
                        "command": "uvx.exe",
                        "args": ["mcp-server-sqlite", "--db-path=/mnt/d/data/sample.db"],
                    },
                    "mnt-in-cwd": {
                        "command": "C:\\Program Files\\nodejs\\node.exe",
                        "cwd": "/mnt/c/Workspaces/app",
                        "args": ["dist/index.js"],
                    },
                    "mnt-in-cmd": {
                        "command": "/mnt/c/tools/server.exe",
                        "args": [],
                    },
                    "mnt-drive-root": {
                        "command": "node.exe",
                        "args": ["--root=/mnt/e"],
                    },
                    "non-drive-mount-and-url-ok": {
                        "command": "node.exe",
                        "args": [
                            "/mnt/data/config.json",
                            "https://example.com/mnt/c/docs",
                            "--url=https://example.com/mnt/d/api",
                        ],
                    },
                    "cmd-wsl-ok": {
                        "command": "cmd.exe",
                        "args": [
                            "/c",
                            "wsl.exe",
                            "-d",
                            "Ubuntu",
                            "node",
                            "/mnt/c/Workspaces/app/server.js",
                        ],
                    },
                }
            }
        ),
        encoding="utf-8",
    )

    rep_win = audit_targets(
        [cfg],
        options=AuditOptions(platform_mode="windows", check_executables=False),
    )
    mcp009 = [f for f in rep_win.findings if f.rule_id == "MCP009"]
    by_server = {f.server_name: f for f in mcp009}
    assert set(by_server) == {
        "mnt-in-arg",
        "mnt-in-flag",
        "mnt-in-cwd",
        "mnt-in-cmd",
        "mnt-drive-root",
    }
    assert all(f.severity is Severity.WARNING for f in mcp009)
    assert "C:\\Workspaces\\app\\server.js" in by_server["mnt-in-arg"].remediation
    assert "D:\\data\\sample.db" in by_server["mnt-in-flag"].remediation
    assert "wsl.exe" in by_server["mnt-in-cwd"].remediation

    # Under auto platform on Linux, native Linux servers can use /mnt/c/... freely
    monkeypatch.setattr("win_mcp_doctor.engine.sys.platform", "linux")
    rep_linux = audit_targets(
        [cfg],
        options=AuditOptions(platform_mode="auto", check_executables=False),
    )
    assert [f for f in rep_linux.findings if f.rule_id == "MCP009"] == []


def test_mcp009_windows_drive_path_inside_wsl_and_clean_cd_exemption(tmp_path: Path) -> None:
    cfg = tmp_path / "wsl_win_paths.json"
    cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "wsl-arg-win-path": {
                        "command": "wsl.exe",
                        "args": ["node", "C:\\tools\\server.js"],
                    },
                    "wsl-inner-exe-win-path": {
                        "command": "wsl.exe",
                        "args": ["-d", "Ubuntu", "--", "C:\\tools\\server.py"],
                    },
                    "wsl-flag-win-path": {
                        "command": "wsl.exe",
                        "args": [
                            "-d",
                            "Ubuntu",
                            "-e",
                            "python3",
                            "server.py",
                            "--config=D:/data/cfg.json",
                        ],
                    },
                    "cmd-wsl-win-path": {
                        "command": "cmd.exe",
                        "args": ["/c", "wsl.exe", "-d", "Ubuntu", "node", "C:\\tools\\app.js"],
                    },
                    "wsl-valid-cd-space": {
                        "command": "wsl.exe",
                        "args": ["--cd", "C:\\project", "node", "/mnt/c/project/server.js"],
                    },
                    "wsl-valid-cd-equals": {
                        "command": "wsl.exe",
                        "args": [
                            "-d",
                            "Ubuntu",
                            "--cd=C:\\project",
                            "--",
                            "node",
                            "/mnt/c/project/server.js",
                        ],
                    },
                    "wsl-valid-host-cwd": {
                        "command": "wsl.exe",
                        "cwd": "C:\\project",
                        "args": ["node", "/mnt/c/project/server.js"],
                    },
                }
            }
        ),
        encoding="utf-8",
    )

    report = audit_targets([cfg], options=AuditOptions(check_executables=False))
    mcp009 = [f for f in report.findings if f.rule_id == "MCP009"]
    by_server = {f.server_name: f for f in mcp009}
    assert set(by_server) == {
        "wsl-arg-win-path",
        "wsl-inner-exe-win-path",
        "wsl-flag-win-path",
        "cmd-wsl-win-path",
    }
    for srv_name, finding in by_server.items():
        assert finding.severity is Severity.WARNING, srv_name
        assert "/mnt/" in finding.remediation
        assert "wslpath" in finding.remediation

    # Valid --cd and host cwd servers produce zero findings of any kind
    all_flagged = {f.server_name for f in report.findings}
    assert "wsl-valid-cd-space" not in all_flagged
    assert "wsl-valid-cd-equals" not in all_flagged
    assert "wsl-valid-host-cwd" not in all_flagged


def test_mcp009_disable_flag_and_example_fixture(capsys: pytest.CaptureFixture[str]) -> None:
    example = REPO_ROOT / "examples" / "npx_wsl_traps.json"
    code = main(
        [
            "audit",
            "--config",
            str(example),
            "--no-path-check",
            "--base-dir",
            str(REPO_ROOT),
        ]
    )
    assert code == int(ExitCode.FINDINGS)
    out = capsys.readouterr().out
    assert "MCP009" in out
    assert "uvx mcp-server-fetch" in out
    assert "uvx mcp-server-git" in out
    assert "wsl-clean-cd" not in out

    # Disabling MCP009 clears all findings on the fixture even under --strict
    code_disabled = main(
        [
            "audit",
            "--config",
            str(example),
            "--no-path-check",
            "--strict",
            "--disable",
            "MCP009",
        ]
    )
    assert code_disabled == int(ExitCode.CLEAN)
    assert "PASS:" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("/mnt/c/Users/SecretUser/workspace/server.js", "/mnt/c/~/workspace/server.js"),
        ("/mnt/D/users/SecretUser", "/mnt/D/~"),
        (r"\\wsl$\Ubuntu\home\SecretUser\project\srv.py", r"\\wsl$\Ubuntu\~\project\srv.py"),
        (
            r"\\wsl.localhost\Ubuntu-24.04\home\SecretUser\app",
            r"\\wsl.localhost\Ubuntu-24.04\~\app",
        ),
        ("//wsl$/Ubuntu/home/SecretUser/app", "//wsl$/Ubuntu/~/app"),
        (r"C:\\Users\\SecretUser\\mcp\\server.js", r"~\\mcp\\server.js"),
        (repr(r"C:\Users\SecretUser\mcp\server.js"), r"'~\\mcp\\server.js'"),
        (
            repr(r"\\wsl$\Ubuntu\home\SecretUser\app"),
            r"'\\\\wsl$\\Ubuntu\\~\\app'",
        ),
    ],
)
def test_redact_path_scrubs_wsl_and_double_escaped_user_paths(raw: str, expected: str) -> None:
    cleaned = redact_path(raw)
    assert cleaned == expected
    assert "SecretUser" not in cleaned
    # Idempotency check
    assert redact_path(cleaned) == cleaned
    assert "SecretUser" not in redact_text(raw)


def test_canary_secret_and_wsl_user_paths_never_leak_across_all_formats(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    canary_secret = "CANARY_V020_SECRET_DO_NOT_LEAK_42"
    canary_user = "SecretUser"
    cfg = tmp_path / "privacy_traps.json"
    cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "mnt-user-leak": {
                        "command": "C:\\Program Files\\nodejs\\node.exe",
                        "args": [f"/mnt/c/Users/{canary_user}/app/server.js"],
                        "env": {"API_TOKEN": canary_secret},
                    },
                    "wsl-win-user-leak": {
                        "command": "wsl.exe",
                        "args": ["node", f"C:\\Users\\{canary_user}\\tools\\server.js"],
                    },
                    "wsl-unc-missing": {
                        "command": f"\\\\wsl$\\Ubuntu\\home\\{canary_user}\\bin\\missing.exe",
                        "args": [],
                    },
                    "wsl-localhost-ps1": {
                        "command": f"\\\\wsl.localhost\\Ubuntu\\home\\{canary_user}\\run.ps1",
                        "args": [],
                    },
                    "double-escaped-control-char": {
                        "command": f"C:\\Users\\{canary_user}\new\\tool.exe",
                        "args": [],
                    },
                }
            }
        ),
        encoding="utf-8",
    )

    report = audit_targets(
        [cfg],
        options=AuditOptions(
            platform_mode="windows",
            check_executables=True,
            known_paths=frozenset({r"C:\Program Files\nodejs\node.exe"}),
            known_executables=frozenset({"wsl.exe"}),
        ),
    )
    rules_hit = {f.rule_id for f in report.findings}
    assert {"MCP002", "MCP004", "MCP006", "MCP007", "MCP009"}.issubset(rules_hit)

    for rendered in (render_table(report), render_json(report), render_sarif(report)):
        assert canary_secret not in rendered
        assert canary_user not in rendered

    for fmt in ("table", "json", "sarif"):
        code = main(["audit", "--config", str(cfg), "--format", fmt])
        assert code == int(ExitCode.FINDINGS)
        captured = capsys.readouterr()
        assert canary_secret not in captured.out
        assert canary_secret not in captured.err
        assert canary_user not in captured.out
        assert canary_user not in captured.err


def test_unc_and_wsl_network_executables_never_probe_os_filesystem(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Probing \\\\wsl$\\ or \\\\host\\share via Path.is_file triggers WSL popups / SMB traffic."""
    cfg = tmp_path / "unc_exec.json"
    cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "wsl-share": {
                        "command": r"\\wsl$\Ubuntu\home\SecretUser\bin\srv.exe",
                        "args": [],
                    },
                    "wsl-localhost": {
                        "command": r"\\wsl.localhost\Ubuntu-24.04\home\SecretUser\bin\srv.exe",
                        "args": [],
                    },
                    "smb-share": {
                        "command": r"\\fileserver\share\mcp\srv.exe",
                        "args": [],
                    },
                }
            }
        ),
        encoding="utf-8",
    )

    real_is_file = Path.is_file

    def guarded_is_file(self: Path) -> bool:
        raw = str(self)
        if raw.startswith(("\\\\", "//")) and not raw.startswith(("\\\\?\\", "\\\\.\\")):
            raise AssertionError(f"Live OS probe attempted on UNC/WSL path: {raw}")
        return real_is_file(self)

    monkeypatch.setattr(Path, "is_file", guarded_is_file)

    report = audit_targets(
        [cfg],
        options=AuditOptions(platform_mode="windows", check_executables=True),
    )
    mcp004 = [f for f in report.findings if f.rule_id == "MCP004"]
    assert len(mcp004) == 3
    assert all(f.severity is Severity.WARNING for f in mcp004)
    assert all("SecretUser" not in f.message for f in mcp004)
    assert all("strictly offline" in f.message for f in mcp004)
