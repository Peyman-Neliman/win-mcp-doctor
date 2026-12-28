"""Regression tests for Windows package-manager shims (NVM, Scoop, Winget, pnpm/bun) and WSL."""

from __future__ import annotations

import json
from pathlib import Path

from win_mcp_doctor.engine import audit_targets
from win_mcp_doctor.models import AuditOptions, Severity

FIXTURES = Path(__file__).parent / "fixtures"


def test_clean_windows_nvm_scoop_winget_pnpm_bun_and_wsl_pass() -> None:
    known_paths = frozenset(
        {
            r"C:\nvm4w\nodejs\npx.cmd",
            r"C:\Program Files\nodejs\npx.cmd",
            r"C:\Users\demo\scoop\shims\uvx.exe",
            r"C:\Users\demo\AppData\Local\Microsoft\WinGet\Links\uv.exe",
        }
    )
    known_executables = frozenset({"pnpm.cmd", "bun.exe", "wsl.exe"})

    report = audit_targets(
        [FIXTURES / "windows_shims_and_wsl_clean.json"],
        options=AuditOptions(
            platform_mode="windows",
            check_executables=True,
            known_paths=known_paths,
            known_executables=known_executables,
            base_dir=str(FIXTURES),
        ),
    )
    assert report.findings == ()
    assert report.exit_code == 0


def test_broken_nvm_pnpm_bunx_winget_and_wsl_diagnostics() -> None:
    known_paths = frozenset(
        {
            r"C:\nvm4w\nodejs\npx",
            r"C:\Program Files\nodejs\npx",
        }
    )
    known_executables = frozenset({"pnpm.cmd", "bunx.cmd", "wsl.exe"})

    report = audit_targets(
        [FIXTURES / "windows_shims_and_wsl_broken.json"],
        options=AuditOptions(
            platform_mode="windows",
            check_executables=True,
            known_paths=known_paths,
            known_executables=known_executables,
            pathext_env=".EXE;.CMD;.BAT",
            base_dir=str(FIXTURES),
        ),
    )

    by_server: dict[str | None, list[tuple[str, Severity, str]]] = {}
    for finding in report.findings:
        by_server.setdefault(finding.server_name, []).append(
            (finding.rule_id, finding.severity, finding.message)
        )

    # Extensionless NVM shims warn via MCP004 (and Program Files path must not trigger MCP007)
    assert [r for r, _, _ in by_server["nvm-extensionless"]] == ["MCP004"]
    assert by_server["nvm-extensionless"][0][1] is Severity.WARNING
    assert [r for r, _, _ in by_server["nvm-progfiles-extensionless"]] == ["MCP004"]
    assert by_server["nvm-progfiles-extensionless"][0][1] is Severity.WARNING

    # Bare pnpm and bunx resolving to .cmd warn via MCP004
    assert [r for r, _, _ in by_server["bare-pnpm"]] == ["MCP004"]
    assert by_server["bare-pnpm"][0][1] is Severity.WARNING
    assert [r for r, _, _ in by_server["bare-bunx"]] == ["MCP004"]
    assert by_server["bare-bunx"][0][1] is Severity.WARNING

    # WSL without target command triggers MCP007 warning (no false MCP003 on wsl.exe)
    assert [r for r, _, _ in by_server["wsl-interactive-hang"]] == ["MCP007"]
    assert by_server["wsl-interactive-hang"][0][1] is Severity.WARNING

    # WSL with relative --cd triggers MCP003 warning
    assert "MCP003" in {r for r, _, _ in by_server["wsl-relative-cd"]}

    # Missing Winget link triggers MCP004 error
    assert [r for r, _, _ in by_server["winget-missing"]] == ["MCP004"]
    assert by_server["winget-missing"][0][1] is Severity.ERROR


def test_real_filesystem_scoop_bun_and_wsl_exec_variants(tmp_path: Path) -> None:
    scoop_shims = tmp_path / "scoop" / "shims"
    scoop_shims.mkdir(parents=True)
    (scoop_shims / "bun.exe").write_text("", encoding="utf-8")
    (scoop_shims / "pnpm.cmd").write_text("@echo off\n", encoding="utf-8")
    (scoop_shims / "bunx.ps1").write_text("# shim\n", encoding="utf-8")
    (scoop_shims / "wsl.exe").write_text("", encoding="utf-8")

    cfg = tmp_path / "mcp_config.json"
    cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "bun-exe-ok": {"command": "bun", "args": ["run", "C:\\app\\server.ts"]},
                    "bunx-ps1-warn": {"command": "bunx", "args": ["@example/mcp@1.0.0"]},
                    "wsl-cd-equals-ok": {
                        "command": "wsl.exe",
                        "args": [
                            "--distribution=Ubuntu",
                            "--cd=/home/demo/repo",
                            "-e",
                            "python3",
                            "src/server.py",
                        ],
                    },
                    "wsl-bare-exec-hang": {
                        "command": "wsl.exe",
                        "args": ["--system", "--exec"],
                    },
                    "wsl-direct-cmd-ok": {
                        "command": "wsl.exe",
                        "args": ["-d", "Ubuntu", "npx", "-y", "@example/mcp@1.0.0"],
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
            path_env=str(scoop_shims),
            pathext_env=".EXE;.CMD;.BAT;.PS1",
        ),
    )

    by_server = {f.server_name: f for f in report.findings}
    # Native bun.exe on Scoop PATH resolves cleanly without shim warning
    assert "bun-exe-ok" not in by_server
    # Bare bunx resolving to .ps1 shim warns via MCP004
    assert by_server["bunx-ps1-warn"].rule_id == "MCP004"
    assert by_server["bunx-ps1-warn"].severity is Severity.WARNING
    # wsl.exe --cd=/home/demo/repo -e python3 src/server.py passes cleanly
    assert "wsl-cd-equals-ok" not in by_server
    # wsl.exe --system --exec with nothing after --exec warns via MCP007
    assert by_server["wsl-bare-exec-hang"].rule_id == "MCP007"
    assert by_server["wsl-bare-exec-hang"].severity is Severity.WARNING
    # wsl.exe -d Ubuntu npx -y @example/mcp passes cleanly
    assert "wsl-direct-cmd-ok" not in by_server
