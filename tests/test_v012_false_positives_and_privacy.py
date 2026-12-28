"""Regression tests: MCP006 false positives, path privacy, --output errors."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from win_mcp_doctor.cli import main
from win_mcp_doctor.redactor import is_secret_key, redact_path


@pytest.mark.parametrize(
    "key", ["KEYBOARD_LAYOUT", "PASSWORD_FILE", "TOKEN_LIMIT", "API_KEY_PATH", "AUTH_MODE"]
)
def test_settings_about_secrets_are_not_secret_keys(key: str) -> None:
    assert not is_secret_key(key)


@pytest.mark.parametrize("key", ["GITHUB_TOKEN", "API_KEY", "DB_PASSWORD", "SLACK_WEBHOOK"])
def test_real_secret_keys_still_detected(key: str) -> None:
    assert is_secret_key(key)


def test_numeric_and_path_values_under_secret_keys_are_not_flagged(tmp_path: Path) -> None:
    cfg = tmp_path / "c.json"
    cfg.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "s": {
                        "command": "C:/srv/node.exe",
                        "args": ["C:/srv/x.js"],
                        "env": {"MAX_TOKENS": "4096", "API_KEY": "FAKE_EXAMPLE_SECRET_123456"},
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    out = tmp_path / "r.json"
    main(
        ["audit", "--config", str(cfg), "--no-path-check", "--format", "json", "--output", str(out)]
    )
    findings = json.loads(out.read_text(encoding="utf-8"))["findings"]
    flagged = {f["evidence"] for f in findings if f["rule_id"] == "MCP006" and f.get("evidence")}
    assert flagged == {"env.API_KEY=[REDACTED]"}


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (r"C:\Users\alice\AppData\Roaming\Claude\c.json", r"~\AppData\Roaming\Claude\c.json"),
        ("c:/users/bob/x.json", "~/x.json"),
        ("/home/carol/x.json", "~/x.json"),
        (r"D:\Projects\x.json", r"D:\Projects\x.json"),
    ],
)
def test_redact_path(raw: str, expected: str) -> None:
    assert redact_path(raw) == expected


def test_output_to_directory_is_operational_error(tmp_path: Path) -> None:
    cfg = tmp_path / "c.json"
    cfg.write_text('{"mcpServers": {}}', encoding="utf-8")
    assert main(["audit", "--config", str(cfg), "--output", str(tmp_path)]) == 2


def test_bare_npx_is_flagged_without_host_path_check(tmp_path: Path) -> None:
    cfg = tmp_path / "c.json"
    cfg.write_text(
        '{"mcpServers": {"fs": {"command": "npx", "args": ["-y", "@scope/server@1.0.0"]},'
        ' "ok": {"command": "cmd", "args": ["/c", "npx", "-y", "@scope/server@1.0.0"]}}}',
        encoding="utf-8",
    )
    out = tmp_path / "r.json"
    main(
        ["audit", "--config", str(cfg), "--no-path-check", "--format", "json", "--output", str(out)]
    )
    findings = json.loads(out.read_text(encoding="utf-8"))["findings"]
    assert [(f["rule_id"], f["server_name"], f["severity"]) for f in findings] == [
        ("MCP004", "fs", "warning")
    ]
