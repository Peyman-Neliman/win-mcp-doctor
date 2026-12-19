"""Canary secret redaction and privacy firewall tests."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from win_mcp_doctor.cli import main
from win_mcp_doctor.engine import audit_targets
from win_mcp_doctor.formatters import render_json, render_sarif, render_table
from win_mcp_doctor.models import AuditOptions
from win_mcp_doctor.redactor import (
    REDACTED,
    SECRET_KEY_TOKENS,
    is_env_reference,
    is_secret_key,
    looks_like_secret_value,
    redact_args,
    redact_text,
    redact_url,
    redact_value,
)

FIXTURES = Path(__file__).parent / "fixtures"

ALL_CANARIES = (
    "CANARY_SECRET_DO_NOT_LEAK_99",
    "CANARY_BEARER_DO_NOT_LEAK_77",
    "CANARY_PASS_DO_NOT_LEAK_55",
    "CANARY_CLI_KEY_DO_NOT_LEAK_33",
    "CANARY_CLI_TOKEN_DO_NOT_LEAK_22",
    "CANARY_QUERY_KEY_DO_NOT_LEAK_11",
    "CANARY_LOG_TOKEN_DO_NOT_LEAK_88",
    "CANARY_LOG_BEARER_DO_NOT_LEAK_66",
)


@pytest.mark.parametrize("token", SECRET_KEY_TOKENS)
def test_every_required_secret_key_pattern_is_detected(token: str) -> None:
    assert is_secret_key(f"MY_{token}_VALUE")
    assert is_secret_key(token.lower())


def test_benign_keys_and_env_references_are_not_flagged() -> None:
    assert not is_secret_key("AUTHOR")
    assert not is_secret_key("KEYBOARD")
    assert not is_secret_key("LOG_LEVEL")

    for safe_ref in (
        "",
        "${API_TOKEN}",
        "$API_TOKEN",
        "%API_TOKEN%",
        "env:API_TOKEN",
        "wincred:mcp/github",
        "Bearer ${GITHUB_TOKEN}",
        REDACTED,
    ):
        assert is_env_reference(safe_ref), f"Expected safe env ref: {safe_ref}"
        assert not looks_like_secret_value(safe_ref)


def test_redact_helpers_scrub_urls_args_and_free_text() -> None:
    canary = "CANARY_SECRET_DO_NOT_LEAK_99"
    assert redact_value(canary) == REDACTED

    url = f"https://admin:{canary}@mcp.example.com/mcp?api_key={canary}&mode=readonly"
    cleaned_url = redact_url(url)
    assert canary not in cleaned_url
    assert "mode=readonly" in cleaned_url
    assert REDACTED in cleaned_url

    raw_text = (
        f'Authorization: Bearer {canary} | "API_KEY": "{canary}" | '
        f"DB_DSN=postgres://u:{canary}@db.example.com/app | --token {canary}"
    )
    cleaned_text = redact_text(raw_text)
    assert canary not in cleaned_text
    assert cleaned_text.count(REDACTED) >= 4

    redacted_cli = redact_args(("--api-key=" + canary, "--token", canary, "safe-arg"))
    joined = " ".join(redacted_cli)
    assert canary not in joined
    assert "safe-arg" in joined

    # Idempotency: redacting already-redacted text must not corrupt [REDACTED]
    assert redact_text(cleaned_text) == cleaned_text
    assert f"{REDACTED}]" not in redact_text(f"headers.Authorization={REDACTED}")
    assert redact_text("") == ""
    assert redact_url("") == ""

    # Private key, provider tokens, single-quoted assignments, and URL args
    priv = (
        "-----BEGIN RSA PRIVATE KEY-----\n"  # secret-scan: allow-synthetic
        "CANARY_PRIVATE_BODY_DO_NOT_LEAK\n"
        "-----END RSA PRIVATE KEY-----"
    )
    assert looks_like_secret_value(priv)
    assert "CANARY_PRIVATE_BODY_DO_NOT_LEAK" not in redact_text(priv)
    assert looks_like_secret_value("ghp_CANARY000000000000000000")
    assert looks_like_secret_value("https://user:CANARY_PW_DO_NOT_LEAK@host.example/mcp")
    assert looks_like_secret_value("Bearer CANARY_BEARER_DO_NOT_LEAK")
    assert "CANARY_SINGLE_DO_NOT_LEAK" not in redact_text("token='CANARY_SINGLE_DO_NOT_LEAK'")
    assert "CANARY_URL_DO_NOT_LEAK" not in " ".join(
        redact_args((f"https://u:{canary}@example.com/mcp?token={canary}", "--api-key=${SAFE}"))
    )
    assert redact_text("Bearer ${SAFE_TOKEN}") == "Bearer ${SAFE_TOKEN}"
    assert (
        redact_text('{"AUTHOR": "alice", "TOKEN": "${SAFE}"}')
        == '{"AUTHOR": "alice", "TOKEN": "${SAFE}"}'
    )
    assert redact_text("--api-key=${SAFE} --token ${SAFE}") == "--api-key=${SAFE} --token ${SAFE}"


def test_canary_secrets_never_leak_in_table_json_sarif_or_cli(
    capsys: pytest.CaptureFixture[str],
) -> None:
    cfg = FIXTURES / "broken_security_and_transport.json"
    log = FIXTURES / "claude_logs" / "mcp-server-github.log"

    report = audit_targets(
        [cfg],
        [log],
        options=AuditOptions(check_executables=False),
    )
    assert any(f.rule_id == "MCP006" for f in report.findings)

    table_out = render_table(report)
    json_out = render_json(report)
    sarif_out = render_sarif(report)

    for output in (table_out, json_out, sarif_out):
        for canary in ALL_CANARIES:
            assert canary not in output, f"Canary leaked in rendered output: {canary}"

    # Also test end-to-end CLI stdout and stderr across all 3 formats
    for fmt in ("table", "json", "sarif"):
        exit_code = main(
            [
                "audit",
                "--config",
                str(cfg),
                "--log",
                str(log),
                "--format",
                fmt,
                "--no-path-check",
            ]
        )
        assert exit_code == 1
        captured = capsys.readouterr()
        for canary in ALL_CANARIES:
            assert canary not in captured.out
            assert canary not in captured.err

    # Verify JSON and SARIF outputs remain valid parseable JSON after redaction
    assert json.loads(json_out)["summary"]["errors"] >= 1
    assert json.loads(sarif_out)["version"] == "2.1.0"


def test_canary_secret_in_invalid_json_error_is_redacted(tmp_path: Path) -> None:
    canary = "CANARY_SECRET_DO_NOT_LEAK_99"
    broken = tmp_path / "broken_secret.json"
    broken.write_text(
        f'{{"mcpServers": {{"s": {{"env": {{"API_KEY": "{canary}"}},}}',
        encoding="utf-8",
    )
    report = audit_targets([broken], options=AuditOptions(check_executables=False))
    all_text = render_table(report) + render_json(report) + render_sarif(report)
    assert canary not in all_text
    assert any(f.rule_id == "MCP001" for f in report.findings)


def test_canary_secret_in_cross_client_drift_is_redacted(tmp_path: Path) -> None:
    canary = "CANARY_SECRET_DO_NOT_LEAK_99"
    c1 = tmp_path / "mcp_config.json"
    c2 = tmp_path / "claude_desktop_config.json"
    c1.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "svc": {
                        "command": "C:\\tools\\srv.exe",
                        "args": [f"--token={canary}"],
                        "env": {"API_SECRET": canary},
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    c2.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "svc": {
                        "command": "C:\\tools\\srv.exe",
                        "args": ["--mode=fast"],
                        "env": {"API_SECRET": canary, "OTHER_KEY": canary},
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    report = audit_targets([c1, c2], options=AuditOptions(check_executables=False))
    rendered = render_table(report) + render_json(report) + render_sarif(report)
    assert canary not in rendered
    assert any(f.rule_id == "MCP008" for f in report.findings)
    assert any(f.rule_id == "MCP006" for f in report.findings)
