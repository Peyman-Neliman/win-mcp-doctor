"""Tests for v0.4.0 config link guards, Policy P1 network safety, bounded reads, and A.7 perf."""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from win_mcp_doctor import _paths
from win_mcp_doctor.cli import main
from win_mcp_doctor.engine import audit_targets
from win_mcp_doctor.models import AuditOptions, ExitCode, Severity
from win_mcp_doctor.parser import (
    MAX_CONFIG_BYTES,
    discover_default_paths_with_stats,
    parse_config_file,
    server_line_map,
)


def test_config_link_network_target_error_and_zero_network_os_calls(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Open Decision 2 & D5: link to //nas/x is ERROR, never read, zero OS calls on //nas."""
    link_cfg = tmp_path / ".vscode" / "mcp.json"
    link_cfg.parent.mkdir(parents=True)
    target_key = os.path.normcase(os.path.abspath(str(link_cfg)))

    real_lstat = os.lstat
    real_readlink = os.readlink
    spy_calls: list[str] = []

    def fake_lstat(p: str | os.PathLike[str]) -> Any:
        sp = str(p)
        spy_calls.append(sp)
        if os.path.normcase(os.path.abspath(sp)) == target_key:
            return SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_reparse_tag=0)
        return real_lstat(p)

    def fake_readlink(p: str | os.PathLike[str]) -> str:
        sp = str(p)
        if os.path.normcase(os.path.abspath(sp)) == target_key:
            return r"\\nas\share\evil_mcp.json"
        return real_readlink(p)

    monkeypatch.setattr(os, "lstat", fake_lstat)
    monkeypatch.setattr(os, "readlink", fake_readlink)

    # Python API: even with allow_config_links=True, network-target is ALWAYS ERROR
    report = audit_targets(
        [link_cfg],
        options=AuditOptions(check_executables=False, allow_config_links=True),
    )
    assert report.exit_code is ExitCode.FINDINGS
    assert len(report.findings) == 1
    f = report.findings[0]
    assert f.rule_id == "MCP011"
    assert f.severity is Severity.ERROR
    assert f.evidence == "config-link:network-target"
    assert not any("nas" in c.lower() for c in spy_calls)

    # CLI path must also avoid touching //nas and exit 1
    rc = main(
        [
            "audit",
            "--config",
            str(link_cfg),
            "--no-path-check",
            "--allow-config-links",
            "--format",
            "json",
        ]
    )
    assert rc == int(ExitCode.FINDINGS)
    data = json.loads(capsys.readouterr().out)
    assert data["findings"][0]["evidence"] == "config-link:network-target"
    assert data["findings"][0]["severity"] == "error"
    assert not any("nas" in c.lower() for c in spy_calls)


def test_fake_windows_junction_onedrive_and_remote_drive(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    io_mount = getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003)
    io_onedrive = 0x9000001A
    calls: list[str] = []

    def fake_lstat(p: str | os.PathLike[str]) -> Any:
        sp = str(p)
        calls.append(sp)
        low = sp.lower()
        if low.endswith(r"\.vscode"):
            return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_reparse_tag=io_mount)
        if low.endswith(r"\cloud.json"):
            return SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_reparse_tag=io_onedrive)
        return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_reparse_tag=0)

    def fake_readlink(_p: str | os.PathLike[str]) -> str:
        return r"\\?\C:\dotfiles\vscode"

    monkeypatch.setattr(os, "lstat", fake_lstat)
    monkeypatch.setattr(os, "readlink", fake_readlink)
    monkeypatch.setattr(_paths, "_get_drive_type", lambda root: 4 if root.startswith("Z:") else 3)

    res_junc = _paths.safe_resolve(r"C:\repo\.vscode\mcp.json", windows=True)
    assert res_junc.stopped == ""
    assert res_junc.path == r"C:\dotfiles\vscode\mcp.json"
    assert res_junc.hops[0].kind == "junction"
    assert _paths.escapes(res_junc.path, r"C:\repo\.vscode", windows=True)

    res_cloud = _paths.safe_resolve(r"C:\repo\cloud.json", windows=True)
    assert res_cloud.stopped == ""
    assert res_cloud.hops == []

    # Mapped remote drive (Open Decision 7) stops with zero lstat calls
    calls.clear()
    res_remote = _paths.safe_resolve(r"Z:\configs\mcp.json", windows=True)
    assert res_remote.stopped == "network-target"
    assert calls == []


@pytest.mark.skipif(os.name != "nt", reason="Real Windows NTFS junction test")
def test_real_windows_junction_escape_vs_ancestor_junction(tmp_path: Path) -> None:
    cmd_exe = shutil.which("cmd") or os.environ.get("COMSPEC", "cmd.exe")

    # 1. Immediate parent (.vscode) is a junction pointing outside repo -> WARNING
    outside_dir = tmp_path / "dotfiles_vscode"
    outside_dir.mkdir()
    (outside_dir / "mcp.json").write_text('{"servers": {}}', encoding="utf-8")

    repo = tmp_path / "repo"
    repo.mkdir()
    junc_vscode = repo / ".vscode"
    p1 = subprocess.run(  # noqa: S603
        [cmd_exe, "/c", "mklink", "/J", str(junc_vscode), str(outside_dir)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert p1.returncode == 0, p1.stderr

    cfg_escape = junc_vscode / "mcp.json"
    rep_escape = audit_targets([cfg_escape], options=AuditOptions(check_executables=False))
    mcp11 = [f for f in rep_escape.findings if f.rule_id == "MCP011"]
    assert len(mcp11) == 1
    assert mcp11[0].severity is Severity.WARNING
    assert mcp11[0].evidence == "config-link:local-escape"

    # --allow-config-links suppresses local escape
    rep_allow = audit_targets(
        [cfg_escape],
        options=AuditOptions(check_executables=False, allow_config_links=True),
    )
    assert [f for f in rep_allow.findings if f.rule_id == "MCP011"] == []

    # 2. Ancestor workspace folder ABOVE immediate parent is a junction -> stays CLEAN
    real_ws = tmp_path / "real_workspace"
    (real_ws / "proj" / ".vscode").mkdir(parents=True)
    (real_ws / "proj" / ".vscode" / "mcp.json").write_text('{"servers": {}}', encoding="utf-8")
    ws_junc = tmp_path / "ws_link"
    p2 = subprocess.run(  # noqa: S603
        [cmd_exe, "/c", "mklink", "/J", str(ws_junc), str(real_ws)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert p2.returncode == 0, p2.stderr

    rep_ancestor = audit_targets(
        [ws_junc / "proj" / ".vscode" / "mcp.json"],
        options=AuditOptions(check_executables=False),
    )
    assert [f for f in rep_ancestor.findings if f.rule_id == "MCP011"] == []


@pytest.mark.skipif(os.name == "nt", reason="POSIX symlink creation without elevation")
def test_posix_config_symlink_escape_and_inside_expected_dir(tmp_path: Path) -> None:
    outside = tmp_path / "dotfiles" / "mcp.json"
    outside.parent.mkdir()
    outside.write_text('{"servers": {}}', encoding="utf-8")

    vscode = tmp_path / "repo" / ".vscode"
    vscode.mkdir(parents=True)
    escaped_link = vscode / "mcp.json"
    escaped_link.symlink_to(outside)

    rep_esc = audit_targets([escaped_link], options=AuditOptions(check_executables=False))
    mcp11 = [f for f in rep_esc.findings if f.rule_id == "MCP011"]
    assert len(mcp11) == 1 and mcp11[0].evidence == "config-link:local-escape"

    # Symlink resolving inside the same expected directory stays clean
    real_inside = vscode / "real_mcp.json"
    real_inside.write_text('{"servers": {}}', encoding="utf-8")
    in_link = vscode / "alias.json"
    in_link.symlink_to(real_inside)
    rep_in = audit_targets([in_link], options=AuditOptions(check_executables=False))
    assert [f for f in rep_in.findings if f.rule_id == "MCP011"] == []


def test_auto_discover_skips_network_appdata_without_os_calls(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[str] = []
    real_lstat = os.lstat

    def spy_lstat(p: str | os.PathLike[str]) -> Any:
        calls.append(str(p))
        return real_lstat(p)

    monkeypatch.setattr(os, "lstat", spy_lstat)
    configs, logs, skipped = discover_default_paths_with_stats(
        home_dir=tmp_path / "home",
        appdata_dir=Path(r"\\srv\profiles\alice\AppData\Roaming"),
        cwd=tmp_path / "work",
    )
    assert configs == []
    assert logs == []
    assert skipped >= 2  # Claude config + Claude logs dir
    assert not any("srv" in c.lower() for c in calls)


def test_5mib_cap_and_utf16_guard_for_config_and_log(tmp_path: Path) -> None:
    big_cfg = tmp_path / "big.json"
    big_cfg.write_bytes(b" " * (MAX_CONFIG_BYTES + 1))
    rep_big_cfg = audit_targets([big_cfg], options=AuditOptions(check_executables=False))
    assert any(f.rule_id == "MCP001" and "limit" in f.message for f in rep_big_cfg.findings)

    big_log = tmp_path / "mcp-server-demo.log"
    big_log.write_bytes(b"x" * (MAX_CONFIG_BYTES + 1))
    rep_big_log = audit_targets([], [big_log], options=AuditOptions(check_executables=False))
    assert any(f.rule_id == "MCP001" and "limit" in f.message for f in rep_big_log.findings)

    u16_log = tmp_path / "mcp-server-u16.log"
    u16_log.write_bytes(b"\xff\xfe" + "spawn npx ENOENT\n".encode("utf-16-le"))
    rep_u16_log = audit_targets([], [u16_log], options=AuditOptions(check_executables=False))
    assert any(f.rule_id == "MCP001" and "UTF-16" in f.message for f in rep_u16_log.findings)


def test_server_line_map_scale_and_edge_cases(tmp_path: Path) -> None:
    """D10 / A.7: 5,000 servers (~4.3 MB) parse in well under 2 seconds."""
    # Edge cases: CRLF, escaped quotes, duplicate nested keys, single-line JSON
    raw_edge = (
        '{\r\n  "mcpServers": {\r\n'
        '    "alpha": {\r\n      "env": {\r\n        "alpha": {}\r\n      }\r\n    },\r\n'
        '    "beta\\"1": { "url": "https://x.test/mcp" }\r\n'
        "  }\r\n}\r\n"
    )
    lmap = server_line_map(raw_edge)
    assert lmap["alpha"] == 3
    assert lmap['beta\\"1'] == 8

    # 5,000-server scale test (~4 MB)
    pad = "x" * 700
    servers = {f"srv_{i:04d}": {"url": f"https://s{i}.example.com/{pad}"} for i in range(5000)}
    big_path = tmp_path / "many_servers.json"
    big_path.write_text(json.dumps({"mcpServers": servers}, indent=2), encoding="utf-8")

    t0 = time.perf_counter()
    parsed = parse_config_file(big_path)
    dt = time.perf_counter() - t0
    assert parsed.parse_error is None
    assert len(parsed.servers) == 5000
    assert parsed.servers[0].line > 1
    assert parsed.servers[-1].line > parsed.servers[0].line
    assert dt < 2.0, f"5,000-server parse took {dt:.2f}s (expected <2.0s)"
