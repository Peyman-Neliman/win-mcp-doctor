"""Wave 5 audit regressions: MCP004 must never probe mixed-separator UNC commands or PATH dirs."""

from __future__ import annotations

import json
from pathlib import Path, PureWindowsPath

import pytest

from win_mcp_doctor.engine import _is_unc_network_path, audit_targets
from win_mcp_doctor.models import AuditOptions, Severity

MIXED_UNC = (
    "/\\attacker.example\\share\\srv.exe",
    "\\/attacker.example/share/srv.exe",
)


@pytest.mark.parametrize("value", MIXED_UNC)
def test_mixed_separator_unc_is_classified_as_network(value: str) -> None:
    assert PureWindowsPath(value).drive.startswith("\\\\")
    assert _is_unc_network_path(value)


LOCAL = ("C:\\tools\\srv.exe", "\\\\?\\C:\\tools\\srv.exe", "/usr/bin/node")


@pytest.mark.parametrize("value", LOCAL)
def test_local_paths_stay_local(value: str) -> None:
    assert not _is_unc_network_path(value)


def test_mixed_separator_unc_commands_and_path_dirs_are_never_probed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg = tmp_path / ".mcp.json"
    servers = {f"s{i}": {"command": cmd, "args": []} for i, cmd in enumerate(MIXED_UNC)}
    servers["bare"] = {"command": "srv", "args": []}
    cfg.write_text(json.dumps({"mcpServers": servers}), encoding="utf-8")
    probed: list[str] = []
    real_is_file, real_is_dir = Path.is_file, Path.is_dir

    # Record and refuse attacker paths without touching them, so a regression can never
    # reach the network from CI (the real calls only run for local paths).
    def spy_is_file(self: Path) -> bool:
        probed.append(str(self))
        return False if "attacker" in str(self) else real_is_file(self)

    def spy_is_dir(self: Path) -> bool:
        probed.append(str(self))
        return False if "attacker" in str(self) else real_is_dir(self)

    monkeypatch.setattr(Path, "is_file", spy_is_file)
    monkeypatch.setattr(Path, "is_dir", spy_is_dir)
    report = audit_targets(
        [cfg],
        options=AuditOptions(
            platform_mode="windows",
            check_executables=True,
            path_env="\\/attacker.example/share/bin;/\\attacker.example\\share\\bin2",
        ),
    )

    assert not [p for p in probed if "attacker" in p]
    mcp004 = {f.server_name: f for f in report.findings if f.rule_id == "MCP004"}
    for name in ("s0", "s1"):
        assert mcp004[name].severity is Severity.WARNING
        assert "strictly offline" in mcp004[name].message
