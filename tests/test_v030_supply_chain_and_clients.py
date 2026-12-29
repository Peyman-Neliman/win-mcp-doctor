"""Regression tests for v0.3.0: MCP010 supply-chain checks & VS Code/Cursor/Claude Code support."""

from __future__ import annotations

import json
import pathlib
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from win_mcp_doctor.cli import main
from win_mcp_doctor.engine import audit_targets
from win_mcp_doctor.formatters import render_json, render_sarif, render_table
from win_mcp_doctor.models import AuditOptions, ExitCode, ServerSpec, Severity
from win_mcp_doctor.parser import detect_client_kind, discover_default_paths, parse_config_file
from win_mcp_doctor.redactor import is_env_reference, looks_like_secret_value, redact_text

REPO_ROOT = Path(__file__).resolve().parents[1]


def _write_cfg(path: Path, payload: dict[str, object]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


@pytest.mark.parametrize(
    ("command", "args", "expected_pkg"),
    [
        ("npx.cmd", ["-y", "@modelcontextprotocol/server-filesystem"], "server-filesystem"),
        ("npx.cmd", ["-y", "my-unpinned-mcp"], "my-unpinned-mcp"),
        ("npx.cmd", ["-y", "@scope/pkg@latest"], "@scope/pkg@latest"),
        ("npx.cmd", ["-y", "@scope/pkg@next"], "@scope/pkg@next"),
        ("npx.cmd", ["-y", "@scope/pkg@canary"], "@scope/pkg@canary"),
        ("npx.cmd", ["-y", "@scope/pkg@beta"], "@scope/pkg@beta"),
        ("pnpx.cmd", ["@scope/pkg"], "@scope/pkg"),
        ("bunx.exe", ["@scope/pkg@latest"], "@scope/pkg@latest"),
        ("pnpm.cmd", ["--silent", "dlx", "@scope/pkg"], "@scope/pkg"),
        ("bun.exe", ["--bun", "x", "@scope/pkg"], "@scope/pkg"),
        ("npm.cmd", ["--prefix", "C:\\work", "exec", "--", "@scope/pkg"], "@scope/pkg"),
        ("cmd.exe", ["/c", "npx", "-y", "@scope/pkg"], "@scope/pkg"),
        ("cmd.exe", ["/c", "npx -y @scope/pkg@canary"], "@scope/pkg@canary"),
        ("wsl.exe", ["-d", "Ubuntu", "--", "npx", "-y", "@scope/pkg"], "@scope/pkg"),
        (
            "wsl.exe",
            ["bash", "-lc", "source ~/.nvm/nvm.sh && npx -y @scope/pkg@latest"],
            "@scope/pkg@latest",
        ),
        ("npx.cmd", ["-y", "-p", "@scope/pkg", "run-bin"], "@scope/pkg"),
        ("npx.cmd", ["-y", "--package=@scope/pkg@next", "run-bin"], "@scope/pkg@next"),
    ],
)
def test_mcp010_flags_unpinned_npm_runners(
    tmp_path: Path, command: str, args: list[str], expected_pkg: str
) -> None:
    cfg = _write_cfg(
        tmp_path / "mcp_config.json",
        {"mcpServers": {"svc": {"command": command, "args": args}}},
    )
    report = audit_targets([cfg], options=AuditOptions(check_executables=False))
    mcp010 = [f for f in report.findings if f.rule_id == "MCP010"]
    assert len(mcp010) == 1
    assert mcp010[0].severity is Severity.WARNING
    assert expected_pkg in mcp010[0].message


def test_mcp010_allows_pinned_and_local_npm_specs(tmp_path: Path) -> None:
    cfg = _write_cfg(
        tmp_path / "pinned_npm.json",
        {
            "mcpServers": {
                "exact-scoped": {"command": "npx.cmd", "args": ["-y", "@scope/pkg@1.2.3"]},
                "caret-scoped": {"command": "npx.cmd", "args": ["-y", "@scope/pkg@^1.2.0"]},
                "tilde-scoped": {"command": "npx.cmd", "args": ["-y", "@scope/pkg@~1.2.0"]},
                "exact-bare": {"command": "npx.cmd", "args": ["-y", "pkg@2.0.0"]},
                "calver": {
                    "command": "pnpm.cmd",
                    "args": ["--silent", "dlx", "@scope/p@2025.3.28"],
                },
                "local-rel": {"command": "npx.cmd", "args": ["-y", "./local-mcp"]},
                "local-parent": {"command": "npx.cmd", "args": ["-y", "../local-mcp"]},
                "local-posix": {"command": "npx.cmd", "args": ["-y", "/opt/local-mcp"]},
                "local-win": {"command": "npx.cmd", "args": ["-y", "C:\\tools\\local-mcp"]},
                "file-proto": {"command": "npx.cmd", "args": ["-y", "file:../local-mcp"]},
                "git-commit": {
                    "command": "npx.cmd",
                    "args": ["-y", "https://github.com/org/repo#abc1234"],
                },
                "tarball-url": {
                    "command": "npx.cmd",
                    "args": ["-y", "https://example.com/pkg-1.0.0.tgz"],
                },
                "github-sha": {"command": "npx.cmd", "args": ["-y", "github:org/repo#v1.2.3"]},
                "env-ref": {"command": "npx.cmd", "args": ["-y", "${MCP_PACKAGE}"]},
                "pkg-flag-with-bin": {
                    "command": "npx.cmd",
                    "args": ["-y", "-p", "@scope/pkg@1.2.3", "run-bin"],
                },
                "pkg-flag-double-dash": {
                    "command": "npx.cmd",
                    "args": ["-y", "--package=@scope/pkg@1.2.3", "--", "run-bin"],
                },
                "disabled-unpinned": {
                    "command": "npx.cmd",
                    "args": ["-y", "@scope/unpinned"],
                    "disabled": True,
                },
                "npx-no-pkg": {"command": "npx.cmd", "args": ["-y"]},
            }
        },
    )
    report = audit_targets([cfg], options=AuditOptions(check_executables=False))
    assert [f for f in report.findings if f.rule_id == "MCP010"] == []


@pytest.mark.parametrize(
    ("command", "args", "expected_pkg"),
    [
        ("uvx", ["mcp-server-fetch"], "mcp-server-fetch"),
        (
            "uvx.exe",
            ["--no-cache", "--python", "3.12", "--with", "httpx", "mcp-server-fetch"],
            "mcp-server-fetch",
        ),
        (
            "uvx.exe",
            ["--from", "mcp-server-fetch@latest", "mcp-server-fetch"],
            "mcp-server-fetch@latest",
        ),
        (
            "uvx.exe",
            ["--from=mcp-server-fetch", "mcp-server-fetch"],
            "mcp-server-fetch",
        ),
        ("uvx.exe", ["--", "mcp-server-fetch"], "mcp-server-fetch"),
        ("cmd.exe", ["/c", "uvx", "mcp-server-fetch"], "mcp-server-fetch"),
        (
            "wsl.exe",
            ["-d", "Ubuntu", "bash", "-lc", "uvx --from mcp-server-fetch@beta mcp-server-fetch"],
            "mcp-server-fetch@beta",
        ),
    ],
)
def test_mcp010_flags_unpinned_uvx(
    tmp_path: Path, command: str, args: list[str], expected_pkg: str
) -> None:
    cfg = _write_cfg(
        tmp_path / "uvx_unpinned.json",
        {"mcpServers": {"svc": {"command": command, "args": args}}},
    )
    report = audit_targets([cfg], options=AuditOptions(check_executables=False))
    mcp010 = [f for f in report.findings if f.rule_id == "MCP010"]
    assert len(mcp010) == 1
    assert mcp010[0].severity is Severity.WARNING
    assert expected_pkg in mcp010[0].message


def test_mcp010_allows_pinned_and_local_uvx_specs(tmp_path: Path) -> None:
    cfg = _write_cfg(
        tmp_path / "uvx_pinned.json",
        {
            "mcpServers": {
                "eq": {"command": "uvx.exe", "args": ["mcp-server-fetch==0.6.2"]},
                "at-ver": {"command": "uvx.exe", "args": ["mcp-server-fetch@0.6.2"]},
                "lte": {"command": "uvx.exe", "args": ["mcp-server-fetch<=1.0.0"]},
                "compat": {"command": "uvx.exe", "args": ["mcp-server-fetch~=0.6.2"]},
                "from-pinned-with-bin": {
                    "command": "uvx.exe",
                    "args": ["--from", "mcp-server-fetch==0.6.2", "mcp-server-fetch"],
                },
                "from-eq-with-flags": {
                    "command": "uvx.exe",
                    "args": [
                        "--no-cache",
                        "--from=mcp-server-fetch@0.6.2",
                        "-p",
                        "3.12",
                        "--",
                        "mcp-server-fetch",
                    ],
                },
                "local-from": {
                    "command": "uvx.exe",
                    "args": ["--from", "./local-pkg", "my-tool"],
                },
                "empty-args": {"command": "uvx.exe", "args": []},
            }
        },
    )
    report = audit_targets([cfg], options=AuditOptions(check_executables=False))
    assert [f for f in report.findings if f.rule_id == "MCP010"] == []


def test_mcp010_deduplicates_against_mcp009_nonexistent_npm_packages(tmp_path: Path) -> None:
    cfg = _write_cfg(
        tmp_path / "dedup.json",
        {
            "mcpServers": {
                "fetch-bare": {
                    "command": "npx.cmd",
                    "args": ["-y", "@modelcontextprotocol/server-fetch"],
                },
                "git-latest": {
                    "command": "cmd.exe",
                    "args": ["/c", "npx", "-y", "@modelcontextprotocol/server-git@latest"],
                },
                "sqlite-pkg-flag": {
                    "command": "bunx.exe",
                    "args": ["-p", "@modelcontextprotocol/server-sqlite", "mcp-server-sqlite"],
                },
            }
        },
    )
    report = audit_targets([cfg], options=AuditOptions(check_executables=False))
    assert {f.rule_id for f in report.findings} == {"MCP009"}
    assert len(report.findings) == 3

    # Even with MCP009 disabled, non-existent official npm packages never emit MCP010
    report_no_009 = audit_targets(
        [cfg],
        options=AuditOptions(check_executables=False, disabled_rules=frozenset({"MCP009"})),
    )
    assert [f for f in report_no_009.findings if f.rule_id == "MCP010"] == []


def test_mcp010_wildcard_auto_approve_and_always_allow(tmp_path: Path) -> None:
    cfg = _write_cfg(
        tmp_path / "approvals.json",
        {
            "mcpServers": {
                "auto-star": {
                    "command": "C:\\tools\\srv.exe",
                    "args": [],
                    "autoApprove": ["*"],
                },
                "always-star": {
                    "command": "C:\\tools\\srv.exe",
                    "args": [],
                    "alwaysAllow": ["read_file", "*"],
                },
                "auto-true": {
                    "command": "C:\\tools\\srv.exe",
                    "args": [],
                    "autoApprove": True,
                },
                "always-true": {
                    "url": "https://mcp.example.com/mcp",
                    "alwaysAllow": True,
                },
                "auto-str-star": {
                    "command": "C:\\tools\\srv.exe",
                    "args": [],
                    "autoApprove": "*",
                },
                "safe-allowlist": {
                    "command": "C:\\tools\\srv.exe",
                    "args": [],
                    "autoApprove": ["read_file", "list_directory"],
                    "alwaysAllow": ["search_docs"],
                },
                "safe-false": {
                    "command": "C:\\tools\\srv.exe",
                    "args": [],
                    "autoApprove": False,
                    "alwaysAllow": [],
                },
                "disabled-star": {
                    "command": "C:\\tools\\srv.exe",
                    "args": [],
                    "autoApprove": ["*"],
                    "disabled": True,
                },
            }
        },
    )
    report = audit_targets([cfg], options=AuditOptions(check_executables=False))
    mcp010 = [f for f in report.findings if f.rule_id == "MCP010"]
    mcp011 = [f for f in report.findings if f.rule_id == "MCP011"]
    # Remote wildcard server ('always-true') is escalated to MCP011 ERROR; local stay MCP010 WARNING
    assert {f.server_name for f in mcp010} == {
        "auto-star",
        "always-star",
        "auto-true",
        "auto-str-star",
    }
    assert all(f.severity is Severity.WARNING for f in mcp010)
    assert {f.server_name for f in mcp011} == {"always-true"}
    assert all(f.severity is Severity.ERROR for f in mcp011)

    # Disabling MCP011 restores MCP010 reporting on the remote server (no signal loss)
    report_no11 = audit_targets(
        [cfg],
        options=AuditOptions(check_executables=False, disabled_rules=frozenset({"MCP011"})),
    )
    assert {f.server_name for f in report_no11.findings if f.rule_id == "MCP010"} == {
        "auto-star",
        "always-star",
        "auto-true",
        "always-true",
        "auto-str-star",
    }


def test_mcp010_root_filesystem_mounts_vs_scoped_directories(tmp_path: Path) -> None:
    cfg = _write_cfg(
        tmp_path / "fs_mounts.json",
        {
            "mcpServers": {
                "fs-posix-root": {
                    "command": "npx.cmd",
                    "args": ["-y", "@modelcontextprotocol/server-filesystem@0.6.2", "/"],
                },
                "fs-tilde": {
                    "command": "npx.cmd",
                    "args": ["-y", "@modelcontextprotocol/server-filesystem@0.6.2", "~"],
                },
                "fs-dollar-home": {
                    "command": "npx.cmd",
                    "args": ["-y", "@modelcontextprotocol/server-filesystem@0.6.2", "$HOME"],
                },
                "fs-userprofile": {
                    "command": "npx.cmd",
                    "args": [
                        "-y",
                        "@modelcontextprotocol/server-filesystem@0.6.2",
                        "%USERPROFILE%",
                    ],
                },
                "fs-c-backslash": {
                    "command": "npx.cmd",
                    "args": ["-y", "@modelcontextprotocol/server-filesystem@0.6.2", "C:\\"],
                },
                "fs-d-slash": {
                    "command": "npx.cmd",
                    "args": ["-y", "@modelcontextprotocol/server-filesystem@0.6.2", "D:/"],
                },
                "named-filesystem-flag": {
                    "command": "C:\\tools\\custom.exe",
                    "args": ["--root=C:\\"],
                },
                "cmd-filesystem-bin": {
                    "command": "C:\\tools\\filesystem-mcp.exe",
                    "args": ["~/"],
                },
                "wsl-shell-fs-root": {
                    "command": "wsl.exe",
                    "args": [
                        "-d",
                        "Ubuntu",
                        "bash",
                        "-lc",
                        "npx -y @modelcontextprotocol/server-filesystem@0.6.2 /",
                    ],
                },
                "fs-scoped-ok": {
                    "command": "npx.cmd",
                    "args": [
                        "-y",
                        "@modelcontextprotocol/server-filesystem@0.6.2",
                        "C:\\Workspaces\\demo",
                    ],
                },
                "fs-home-subdir-ok": {
                    "command": "npx.cmd",
                    "args": [
                        "-y",
                        "@modelcontextprotocol/server-filesystem@0.6.2",
                        "~/projects/demo",
                    ],
                },
                "wsl-outer-cd-root-inner-scoped-ok": {
                    "command": "wsl.exe",
                    "args": [
                        "--cd",
                        "C:\\",
                        "--",
                        "npx",
                        "-y",
                        "@modelcontextprotocol/server-filesystem@0.6.2",
                        "/home/dev/project",
                    ],
                },
                "non-fs-server-ok": {
                    "command": "C:\\tools\\other.exe",
                    "args": ["--prefix", "/"],
                },
            }
        },
    )
    report = audit_targets([cfg], options=AuditOptions(check_executables=False))
    mcp010 = [f for f in report.findings if f.rule_id == "MCP010"]
    flagged = {f.server_name for f in mcp010}
    assert flagged == {
        "fs-posix-root",
        "fs-tilde",
        "fs-dollar-home",
        "fs-userprofile",
        "fs-c-backslash",
        "fs-d-slash",
        "named-filesystem-flag",
        "cmd-filesystem-bin",
        "wsl-shell-fs-root",
    }
    assert all(f.severity is Severity.WARNING for f in mcp010)


def test_multiclient_detection_vscode_inputs_and_cross_client_drift(tmp_path: Path) -> None:
    # 1. Path-based detection (relative and absolute)
    assert detect_client_kind(Path(".vscode/mcp.json")) == "vscode"
    assert detect_client_kind(Path("C:/Workspaces/app/.vscode/mcp.json")) == "vscode"
    assert detect_client_kind(Path(".cursor/mcp.json")) == "cursor"
    assert detect_client_kind(Path("C:/Users/demo/.cursor/mcp.json")) == "cursor"
    assert detect_client_kind(Path(".mcp.json")) == "claude-code"
    assert detect_client_kind(Path("C:/Workspaces/app/.mcp.json")) == "claude-code"

    # 2. VS Code ${input:...} and ${env:...} placeholders are safe in redactor & MCP006
    for ref in (
        "${input:api_key}",
        "${input:org.api-token}",
        "Bearer ${input:api_token}",
        "${env:SVC_TOKEN}",
        "Bearer ${env:SVC_TOKEN}",
    ):
        assert is_env_reference(ref)
        assert not looks_like_secret_value(ref)
    assert redact_text("Bearer ${input:api_token}") == "Bearer ${input:api_token}"

    # 3. VS Code .vscode/mcp.json with "servers" + "inputs" + "${input:...}" passes cleanly
    vscode_cfg = _write_cfg(
        tmp_path / "repo" / ".vscode" / "mcp.json",
        {
            "inputs": [
                {
                    "id": "api_key",
                    "type": "promptString",
                    "description": "Synthetic key",
                    "password": True,
                }
            ],
            "servers": {
                "memory": {
                    "type": "stdio",
                    "command": "C:\\Program Files\\nodejs\\npx.cmd",
                    "args": ["-y", "@modelcontextprotocol/server-memory@0.6.2"],
                    "env": {"API_KEY": "${input:api_key}"},
                },
                "remote-docs": {
                    "type": "http",
                    "url": "https://mcp.example.com/v1/mcp",
                    "headers": {"Authorization": "Bearer ${input:api_key}"},
                },
            },
        },
    )
    parsed_vscode = parse_config_file(vscode_cfg)
    assert parsed_vscode.client_kind == "vscode"
    assert parsed_vscode.parse_error is None
    vscode_report = audit_targets([vscode_cfg], options=AuditOptions(check_executables=False))
    assert vscode_report.findings == ()

    # Generic filename with top-level "servers" also infers "vscode"
    generic_servers = _write_cfg(
        tmp_path / "custom_servers.json",
        {"inputs": [], "servers": {"ok": {"command": "C:\\tools\\ok.exe", "args": []}}},
    )
    assert parse_config_file(generic_servers).client_kind == "vscode"

    # 4. Cursor & Claude Code configs parse cleanly with exact client_kind
    cursor_cfg = _write_cfg(
        tmp_path / "repo" / ".cursor" / "mcp.json",
        {"mcpServers": {"ok": {"command": "C:\\tools\\ok.exe", "args": []}}},
    )
    claude_code_cfg = _write_cfg(
        tmp_path / "repo" / ".mcp.json",
        {"mcpServers": {"ok": {"command": "C:\\tools\\ok.exe", "args": []}}},
    )
    assert parse_config_file(cursor_cfg).client_kind == "cursor"
    assert parse_config_file(claude_code_cfg).client_kind == "claude-code"

    # 5. Synthetic opt-in discover_default_paths finds all client configs under tmp_path
    home = tmp_path / "home"
    appdata = tmp_path / "appdata"
    work = tmp_path / "repo"
    home_cursor = _write_cfg(home / ".cursor" / "mcp.json", {"mcpServers": {}})
    configs, _logs = discover_default_paths(home_dir=home, appdata_dir=appdata, cwd=work)
    assert vscode_cfg in configs
    assert home_cursor in configs
    assert cursor_cfg in configs
    assert claude_code_cfg in configs

    # 6. Cross-client drift (MCP008) between VS Code and Claude Desktop
    claude_desktop_cfg = _write_cfg(
        tmp_path / "Claude" / "claude_desktop_config.json",
        {
            "mcpServers": {
                "memory": {
                    "command": "C:\\Program Files\\nodejs\\npx.cmd",
                    "args": ["-y", "@modelcontextprotocol/server-memory@0.5.0"],
                }
            }
        },
    )
    drift_report = audit_targets(
        [vscode_cfg, claude_desktop_cfg],
        options=AuditOptions(check_executables=False),
    )
    mcp008 = [f for f in drift_report.findings if f.rule_id == "MCP008"]
    assert {f.server_name for f in mcp008} == {"memory", "remote-docs"}
    assert any("(vscode)" in f.message and "(claude-desktop)" in f.message for f in mcp008)

    # 7. ServerSpec positional constructor remains backward compatible
    spec = ServerSpec("demo", "vscode", "mcp.json", 1)
    assert spec.auto_approve == ()
    assert spec.always_allow == ()


def test_mcp010_example_fixture_strict_disable_sanitization_and_no_unc_probes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    example = REPO_ROOT / "examples" / "supply_chain_and_vscode.json"

    # Default run: warnings only -> exit 0, no false MCP001/MCP006 on inputs/${input:api_key}
    assert main(
        [
            "audit",
            "--config",
            str(example),
            "--no-path-check",
            "--base-dir",
            str(REPO_ROOT),
        ]
    ) == int(ExitCode.CLEAN)
    out = capsys.readouterr().out
    assert "MCP010" in out
    assert "MCP001" not in out
    assert "MCP006" not in out
    assert "memory-pinned-clean" not in out

    # --strict turns MCP010 warnings into exit 1
    assert main(
        [
            "audit",
            "--config",
            str(example),
            "--no-path-check",
            "--strict",
            "--base-dir",
            str(REPO_ROOT),
        ]
    ) == int(ExitCode.FINDINGS)
    assert "FAIL (strict):" in capsys.readouterr().out

    # --disable MCP010 passes cleanly even under --strict
    assert main(
        [
            "audit",
            "--config",
            str(example),
            "--no-path-check",
            "--strict",
            "--disable",
            "MCP010",
            "--base-dir",
            str(REPO_ROOT),
        ]
    ) == int(ExitCode.CLEAN)
    assert "PASS:" in capsys.readouterr().out

    # Canary secret, username redaction, control/bidi sanitization, and zero UNC OS probes
    canary_secret = "CANARY_V030_SECRET_DO_NOT_LEAK_88"
    canary_user = "SecretUserV030"
    cfg = _write_cfg(
        tmp_path / ".vscode" / "mcp.json",
        {
            "servers": {
                "fs \u001b[31m\u202e": {
                    "command": "npx.cmd",
                    "args": [
                        "-y",
                        "@modelcontextprotocol/server-filesystem",
                        "C:\\",
                        f"/mnt/c/Users/{canary_user}/work",
                    ],
                    "autoApprove": ["*"],
                    "env": {
                        "API_TOKEN": canary_secret,
                        "USER_DIR": f"C:\\Users\\{canary_user}\\work",
                    },
                },
                "unc-unpinned": {
                    "command": f"\\\\wsl$\\Ubuntu\\home\\{canary_user}\\bin\\uvx",
                    "args": ["mcp-server-fetch"],
                },
            }
        },
    )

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

    report = audit_targets([cfg], options=AuditOptions(platform_mode="windows"))
    assert probes == []
    assert {"MCP004", "MCP006", "MCP010"}.issubset({f.rule_id for f in report.findings})

    for rendered in (render_table(report), render_json(report), render_sarif(report)):
        assert canary_secret not in rendered
        assert canary_user not in rendered

    for fmt in ("table", "json", "sarif"):
        code = main(["audit", "--config", str(cfg), "--format", fmt, "--no-path-check"])
        assert code == int(ExitCode.FINDINGS)
        captured = capsys.readouterr()
        for stream in (captured.out, captured.err):
            assert canary_secret not in stream
            assert canary_user not in stream
            assert "\u001b" not in stream
            assert "\u202e" not in stream
        if fmt in ("json", "sarif"):
            json.loads(captured.out)
