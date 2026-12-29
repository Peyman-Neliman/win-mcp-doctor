"""Comprehensive unit and fixture tests for rules MCP001 through MCP008."""

from __future__ import annotations

import json
from pathlib import Path

from win_mcp_doctor.engine import audit_targets
from win_mcp_doctor.models import AuditOptions, ExitCode, Finding, Severity
from win_mcp_doctor.parser import detect_client_kind, discover_default_paths, parse_config_file

FIXTURES = Path(__file__).parent / "fixtures"


def _rule_ids(cfg_paths: list[Path], **opts: object) -> set[str]:
    report = audit_targets(cfg_paths, options=AuditOptions(**opts))  # type: ignore[arg-type]
    return {f.rule_id for f in report.findings}


def test_clean_configs_pass_with_zero_findings() -> None:
    report = audit_targets(
        [
            FIXTURES / "clean_antigravity_mcp_config.json",
            FIXTURES / "clean_claude_desktop_config.json",
        ],
        options=AuditOptions(
            known_paths=frozenset({"C:\\Program Files\\nodejs\\npx.cmd"}),
        ),
    )
    assert report.findings == ()
    assert report.servers_audited == 4
    assert report.exit_code is ExitCode.CLEAN


def test_mcp001_detects_utf8_bom_and_invalid_json(tmp_path: Path) -> None:
    bom_valid = tmp_path / "bom_valid.json"
    bom_valid.write_bytes(
        b"\xef\xbb\xbf"
        + json.dumps({"mcpServers": {"ok": {"command": "C:\\tools\\ok.exe", "args": []}}}).encode(
            "utf-8"
        )
    )
    report = audit_targets(
        [bom_valid],
        options=AuditOptions(known_paths=frozenset({"C:\\tools\\ok.exe"})),
    )
    assert [f.rule_id for f in report.findings] == ["MCP001"]
    assert "BOM" in report.findings[0].message

    broken_report = audit_targets(
        [FIXTURES / "broken_bom_json.json"],
        options=AuditOptions(check_executables=False),
    )
    assert any(f.rule_id == "MCP001" for f in broken_report.findings)


def test_mcp001_structural_validation_errors(tmp_path: Path) -> None:
    bad_root = tmp_path / "bad_root.json"
    bad_root.write_text("[]", encoding="utf-8")
    assert "MCP001" in _rule_ids([bad_root], check_executables=False)

    missing_key = tmp_path / "missing_key.json"
    missing_key.write_text('{"other": {}}', encoding="utf-8")
    assert "MCP001" in _rule_ids([missing_key], check_executables=False)

    bad_fields = tmp_path / "bad_fields.json"
    bad_fields.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "not_obj": "invalid",
                    "bad_types": {
                        "command": "node.exe",
                        "args": "not-a-list",
                        "env": ["not-a-dict"],
                        "headers": "not-a-dict",
                    },
                }
            }
        ),
        encoding="utf-8",
    )
    rep = audit_targets([bad_fields], options=AuditOptions(check_executables=False))
    mcp001_msgs = [f.message for f in rep.findings if f.rule_id == "MCP001"]
    assert len(mcp001_msgs) == 4


def test_mcp002_unescaped_backslashes_and_silent_control_chars() -> None:
    # 1. Raw invalid JSON escape (\s in \server.exe)
    rep_raw = audit_targets(
        [FIXTURES / "broken_windows_paths.json"],
        options=AuditOptions(check_executables=False),
    )
    assert "MCP002" in {f.rule_id for f in rep_raw.findings}

    # 2. Valid JSON with silent \n \t \b \f control-character corruption
    rep_silent = audit_targets(
        [FIXTURES / "silent_escape_corruption.json"],
        options=AuditOptions(check_executables=False),
    )
    assert "MCP002" in {f.rule_id for f in rep_silent.findings}


def test_mcp003_relative_paths_and_absolute_cwd_exemption(tmp_path: Path) -> None:
    cfg = tmp_path / "relative.json"
    cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "rel_no_cwd": {
                        "command": ".\\bin\\server.exe",
                        "args": ["./dist/index.js", "helper.py"],
                    },
                    "rel_bad_cwd": {
                        "command": "node.exe",
                        "cwd": "relative\\subdir",
                        "args": ["dist/app.js"],
                    },
                    "rel_with_abs_cwd": {
                        "command": "node.exe",
                        "cwd": "C:\\Workspaces\\app",
                        "args": ["./dist/index.js"],
                    },
                    "scoped_npm_pkg_ok": {
                        "command": "C:\\Program Files\\nodejs\\npx.cmd",
                        "args": ["-y", "@modelcontextprotocol/server-memory"],
                    },
                }
            }
        ),
        encoding="utf-8",
    )
    rep = audit_targets([cfg], options=AuditOptions(check_executables=False))
    mcp003 = [f for f in rep.findings if f.rule_id == "MCP003"]
    flagged_servers = {f.server_name for f in mcp003}
    assert "rel_no_cwd" in flagged_servers
    assert "rel_bad_cwd" in flagged_servers
    assert "rel_with_abs_cwd" not in flagged_servers
    assert "scoped_npm_pkg_ok" not in flagged_servers


def test_mcp004_executable_resolution_and_windows_cmd_shim(tmp_path: Path) -> None:
    # Create synthetic PATH directory with npx.cmd and python.exe
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    (fake_bin / "npx.cmd").write_text("@echo off\n", encoding="utf-8")
    (fake_bin / "python.exe").write_text("", encoding="utf-8")

    cfg = tmp_path / "exec_check.json"
    cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "missing-bin": {"command": "nonexistent_mcp_tool_xyz", "args": []},
                    "missing-abs": {"command": "C:\\does-not-exist\\mcp.exe", "args": []},
                    "bare-npx": {"command": "npx", "args": ["-y", "@example/mcp"]},
                    "good-python": {"command": "python", "args": ["-m", "my_mcp"]},
                    "disabled-missing": {
                        "command": "totally_missing",
                        "args": [],
                        "disabled": True,
                    },
                }
            }
        ),
        encoding="utf-8",
    )

    rep = audit_targets(
        [cfg],
        options=AuditOptions(
            platform_mode="windows",
            check_executables=True,
            path_env=str(fake_bin),
            pathext_env=".EXE;.CMD;.BAT",
        ),
    )
    by_srv = {f.server_name: f for f in rep.findings if f.rule_id == "MCP004"}
    assert by_srv["missing-bin"].severity is Severity.ERROR
    assert by_srv["missing-abs"].severity is Severity.ERROR
    assert by_srv["bare-npx"].severity is Severity.WARNING
    assert "npx.cmd" in by_srv["bare-npx"].remediation
    assert "good-python" not in by_srv
    assert "disabled-missing" not in by_srv


def test_mcp005_transport_validation(tmp_path: Path) -> None:
    cfg = tmp_path / "transport.json"
    cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "dual": {
                        "command": "node.exe",
                        "url": "https://mcp.example.com/mcp",
                    },
                    "empty": {},
                    "legacy-url": {"url": "https://mcp.example.com/sse"},
                    "cleartext-remote": {"url": "http://remote.example.com/mcp"},
                    "localhost-http-ok": {"url": "http://127.0.0.1:8080/mcp"},
                    "bad-scheme": {"url": "ftp://mcp.example.com/mcp"},
                    "unknown-tr": {
                        "url": "https://mcp.example.com/mcp",
                        "transport": "carrier-pigeon",
                    },
                }
            }
        ),
        encoding="utf-8",
    )
    rep = audit_targets([cfg], options=AuditOptions(check_executables=False))
    by_srv: dict[str | None, list[Finding]] = {}
    for f in rep.findings:
        if f.rule_id == "MCP005":
            by_srv.setdefault(f.server_name, []).append(f)

    assert "dual" in by_srv
    assert "empty" in by_srv
    assert "legacy-url" in by_srv
    assert "cleartext-remote" in by_srv
    assert "bad-scheme" in by_srv
    assert "unknown-tr" in by_srv
    assert "localhost-http-ok" not in by_srv


def test_mcp006_and_mcp007_on_security_and_quoting_fixture() -> None:
    rep = audit_targets(
        [FIXTURES / "broken_security_and_transport.json"],
        options=AuditOptions(check_executables=False),
    )
    rules = {f.rule_id for f in rep.findings}
    assert {"MCP005", "MCP006", "MCP007"}.issubset(rules)

    mcp007_servers = {f.server_name for f in rep.findings if f.rule_id == "MCP007"}
    assert {"quoted-and-leaky", "ps1-direct", "unsplit-cmd", "cmd-missing-c"} == mcp007_servers


def test_mcp008_cross_client_drift_detection() -> None:
    rep = audit_targets(
        [
            FIXTURES / "clean_antigravity_mcp_config.json",
            FIXTURES / "drift_claude_desktop_config.json",
        ],
        options=AuditOptions(check_executables=False),
    )
    mcp008 = [f for f in rep.findings if f.rule_id == "MCP008"]
    servers = {f.server_name for f in mcp008}
    assert {"filesystem", "docs-remote", "claude-only-tool"} == servers


def test_log_correlation_and_client_detection_and_synthetic_autodiscover(tmp_path: Path) -> None:
    log_rep = audit_targets(
        [],
        [FIXTURES / "claude_logs" / "mcp-server-github.log"],
        options=AuditOptions(check_executables=False),
    )
    assert {"MCP001", "MCP004", "MCP005"} == {f.rule_id for f in log_rep.findings}

    # Client flavor detection
    assert detect_client_kind(Path("C:/x/.gemini/config/mcp_config.json")) == "antigravity-global"
    assert detect_client_kind(Path("C:/x/.agents/mcp_config.json")) == "antigravity-workspace"
    assert detect_client_kind(Path("C:/x/Claude/claude_desktop_config.json")) == "claude-desktop"

    # Synthetic auto-discovery isolated strictly inside tmp_path
    home = tmp_path / "home"
    appdata = tmp_path / "appdata"
    work = tmp_path / "work"
    (home / ".gemini" / "config").mkdir(parents=True)
    (work / ".agents").mkdir(parents=True)
    (appdata / "Claude" / "logs").mkdir(parents=True)

    g_cfg = home / ".gemini" / "config" / "mcp_config.json"
    w_cfg = work / ".agents" / "mcp_config.json"
    c_cfg = appdata / "Claude" / "claude_desktop_config.json"
    c_log = appdata / "Claude" / "logs" / "mcp-server-demo.log"
    for p in (g_cfg, w_cfg, c_cfg):
        p.write_text('{"mcpServers": {}}', encoding="utf-8")
    c_log.write_text("info started\n", encoding="utf-8")

    configs, logs = discover_default_paths(home_dir=home, appdata_dir=appdata, cwd=work)
    assert configs == [g_cfg, w_cfg, c_cfg]
    assert logs == [c_log]

    # Verify Unicode / RTL fixture parses cleanly
    rtl = parse_config_file(FIXTURES / "unicode_rtl_config.json")
    assert rtl.parse_error is None
    assert rtl.servers[0].name == "گزارش-mcp"


def test_parser_and_engine_edge_cases(tmp_path: Path) -> None:
    # Invalid UTF-8 bytes (non-UTF-16) and UTF-16 BOM guard
    bad_utf8 = tmp_path / "bad_utf8.json"
    bad_utf8.write_bytes(b"\x80\x81invalid")
    p_utf8 = parse_config_file(bad_utf8)
    assert p_utf8.parse_error is not None and "Invalid UTF-8" in p_utf8.parse_error

    utf16_cfg = tmp_path / "utf16.json"
    utf16_cfg.write_bytes(b"\xff\xfe" + '{"mcpServers": {}}'.encode("utf-16-le"))
    p_utf16 = parse_config_file(utf16_cfg)
    assert p_utf16.parse_error is not None and "UTF-16" in p_utf16.parse_error

    # Non-dict mcpServers
    bad_servers = tmp_path / "bad_servers.json"
    bad_servers.write_text('{"mcpServers": ["not-an-object"]}', encoding="utf-8")
    p_bad = parse_config_file(bad_servers)
    assert p_bad.parse_error is not None

    # VS Code style top-level "servers" fallback + known_executables synthetic lookup
    alt = tmp_path / "antigravity_alt.json"
    alt.write_text(
        json.dumps(
            {
                "servers": {
                    "uv-srv": {"command": "uvx", "args": ["mcp-server-git"]},
                    "npx-shim": {"command": "npx", "args": ["-y", "@example/mcp"]},
                    "missing-srv": {"command": "missing_cli", "args": []},
                }
            }
        ),
        encoding="utf-8",
    )
    rep = audit_targets(
        [alt],
        options=AuditOptions(
            platform_mode="windows",
            check_executables=True,
            known_executables=frozenset({"uvx.exe", "npx.cmd"}),
        ),
    )
    by_srv = {f.server_name: f for f in rep.findings if f.rule_id == "MCP004"}
    assert "uv-srv" not in by_srv
    assert by_srv["npx-shim"].severity is Severity.WARNING
    assert by_srv["missing-srv"].severity is Severity.ERROR

    # Windows cmd "is not recognized" log line + generic bracketed server extraction
    win_log = tmp_path / "mcp.log"
    win_log.write_text(
        "2026-01-15 [docs] 'uvx' is not recognized as an internal or external command\n",
        encoding="utf-8",
    )
    log_rep = audit_targets([], [win_log], options=AuditOptions(check_executables=False))
    assert len(log_rep.findings) == 1
    assert log_rep.findings[0].rule_id == "MCP004"
    assert log_rep.findings[0].server_name == "docs"
