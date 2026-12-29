"""Tests for v0.4.0 MCP011 remote trust, client parity, browser harvest, and disjointness."""

from __future__ import annotations

import json
import re
import time
from pathlib import Path

import pytest

from win_mcp_doctor import _browser
from win_mcp_doctor.cli import main
from win_mcp_doctor.engine import _is_loopback_host, _remote_endpoint, audit_targets
from win_mcp_doctor.models import AuditOptions, ExitCode, ServerSpec, Severity
from win_mcp_doctor.parser import parse_config_file

UNSAFE_CHAR_RE = re.compile(
    "[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069"
    "\U000e0000-\U000e007f\U000e0100-\U000e01ef]"
)


def _write_cfg(path: Path, payload: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def test_remote_endpoint_parity_across_all_clients(tmp_path: Path) -> None:
    fixtures: list[tuple[Path, dict[str, object], str | None, str | None]] = [
        # Antigravity serverUrl
        (
            tmp_path / ".agents" / "mcp_config.json",
            {"mcpServers": {"ag": {"serverUrl": "https://mcp.example.com/mcp"}}},
            "serverUrl",
            "http",
        ),
        # Claude Desktop stdio bridge
        (
            tmp_path / "Claude" / "claude_desktop_config.json",
            {
                "mcpServers": {
                    "cd": {
                        "command": "npx.cmd",
                        "args": ["-y", "mcp-remote@0.1.29", "https://mcp.example.com/mcp"],
                    }
                }
            },
            None,
            None,
        ),
        # VS Code streamable-http / http
        (
            tmp_path / ".vscode" / "mcp.json",
            {"servers": {"vsc": {"type": "streamableHttp", "url": "https://mcp.example.com/mcp"}}},
            "url",
            "http",
        ),
        # Cursor url ending /sse
        (
            tmp_path / ".cursor" / "mcp.json",
            {"mcpServers": {"cur": {"url": "https://mcp.example.com/sse"}}},
            "url",
            "sse",
        ),
        # Claude Code .mcp.json
        (
            tmp_path / "cc" / ".mcp.json",
            {
                "mcpServers": {
                    "cc": {
                        "type": "http",
                        "url": "https://mcp.example.com/mcp",
                        "headers": {"Authorization": "Bearer ${API_TOKEN}"},
                    }
                }
            },
            "url",
            "http",
        ),
        # Gemini-style httpUrl
        (
            tmp_path / "gem" / "mcp_config.json",
            {"mcpServers": {"gem": {"httpUrl": "https://mcp.example.com/mcp"}}},
            "httpUrl",
            "http",
        ),
    ]

    for path, data, expected_url_key, expected_transport in fixtures:
        cfg_path = _write_cfg(path, data)
        parsed = parse_config_file(cfg_path)
        assert parsed.parse_error is None
        assert len(parsed.servers) == 1
        srv = parsed.servers[0]
        assert srv.url_key == expected_url_key
        assert srv.transport_kind == expected_transport
        assert _remote_endpoint(srv) is not None
        report = audit_targets([cfg_path], options=AuditOptions(check_executables=False))
        # Valid non-sse remote configs produce no MCP005 findings
        if expected_transport != "sse":
            assert [f for f in report.findings if f.rule_id == "MCP005"] == []


def test_mcp005_conflicting_url_keys_and_shared_loopback_helper(tmp_path: Path) -> None:
    cfg = _write_cfg(
        tmp_path / "urls.json",
        {
            "mcpServers": {
                "conflict": {
                    "url": "https://a.example.com/mcp",
                    "serverUrl": "https://b.example.com/mcp",
                },
                "same-dup": {
                    "url": "https://same.example.com/mcp",
                    "httpUrl": "https://same.example.com/mcp",
                },
                "loop-sub": {"url": "http://api.localhost:3000/mcp"},
                "loop-127": {"url": "http://127.0.0.2:8080/mcp"},
                "loop-v6": {"url": "http://[::1]:8080/mcp"},
                "lan-http": {"url": "http://192.168.1.5:8080/mcp"},
            }
        },
    )
    report = audit_targets([cfg], options=AuditOptions(check_executables=False))
    mcp5 = [f for f in report.findings if f.rule_id == "MCP005"]
    assert any(
        f.server_name == "conflict"
        and f.severity is Severity.WARNING
        and "conflicting URL keys" in f.message
        for f in mcp5
    )
    assert not any(f.server_name == "same-dup" for f in mcp5)
    assert not any(f.server_name in {"loop-sub", "loop-127", "loop-v6"} for f in mcp5)
    assert any(f.server_name == "lan-http" and "unencrypted" in f.message for f in mcp5)

    assert _is_loopback_host("localhost")
    assert _is_loopback_host("api.localhost")
    assert _is_loopback_host("127.0.0.2")
    assert _is_loopback_host("::1")
    assert _is_loopback_host("[::1]")
    assert _is_loopback_host("0.0.0.0")  # noqa: S104
    assert not _is_loopback_host("192.168.1.5")
    assert not _is_loopback_host("host.docker.internal")


@pytest.mark.parametrize(
    ("srv", "expect_remote"),
    [
        (ServerSpec("s", "generic", "a.json", 1, url="https://mcp.example.com/mcp"), True),
        (ServerSpec("s", "generic", "a.json", 1, url="http://localhost:3000/mcp"), False),
        (ServerSpec("s", "generic", "a.json", 1, url="http://127.0.0.2:3000/mcp"), False),
        (ServerSpec("s", "generic", "a.json", 1, url="http://[::1]:3000/mcp"), False),
        (ServerSpec("s", "generic", "a.json", 1, url="http://api.localhost:3000/mcp"), False),
        (ServerSpec("s", "generic", "a.json", 1, url="http://192.168.1.5/mcp"), True),
        (ServerSpec("s", "generic", "a.json", 1, url="http://host.docker.internal/mcp"), True),
        (
            ServerSpec(
                "s",
                "generic",
                "a.json",
                1,
                command="npx",
                args=("-y", "mcp-remote@0.1.29", "https://x.example.com/sse"),
            ),
            True,
        ),
        (
            ServerSpec(
                "s",
                "generic",
                "a.json",
                1,
                command="mcp-remote",
                args=("http://localhost:3000/mcp",),
            ),
            False,
        ),
        (
            ServerSpec(
                "s",
                "generic",
                "a.json",
                1,
                command="uvx",
                args=("mcp-proxy", "https://x.example.com/sse"),
            ),
            True,
        ),
        (
            ServerSpec(
                "s",
                "generic",
                "a.json",
                1,
                command="supergateway",
                args=("--stdio", "npx -y @org/srv@1.0.0"),
            ),
            False,
        ),
        (
            ServerSpec(
                "s",
                "generic",
                "a.json",
                1,
                command="mcp-proxy",
                args=("--sse-port", "8080"),
            ),
            False,
        ),
        (
            ServerSpec(
                "s",
                "generic",
                "a.json",
                1,
                command="wsl.exe",
                args=("bash", "-lc", "npx mcp-remote https://x.example.com/mcp"),
            ),
            True,
        ),
    ],
)
def test_remote_endpoint_classification(srv: ServerSpec, expect_remote: bool) -> None:
    assert (_remote_endpoint(srv) is not None) is expect_remote


def test_mcp011_remote_wildcard_bridge_and_loopback(tmp_path: Path) -> None:
    cfg = _write_cfg(
        tmp_path / "remote_wc.json",
        {
            "mcpServers": {
                "bridge-wc": {
                    "command": "npx.cmd",
                    "args": ["-y", "mcp-remote@0.1.29", "https://remote.example.com/mcp"],
                    "autoApprove": ["*"],
                },
                "bridge-local": {
                    "command": "npx.cmd",
                    "args": ["-y", "mcp-remote@0.1.29", "http://localhost:3000/mcp"],
                    "autoApprove": ["*"],
                },
                "remote-allowlist": {
                    "url": "https://remote.example.com/mcp",
                    "autoApprove": ["read_graph"],
                },
            }
        },
    )
    report = audit_targets([cfg], options=AuditOptions(check_executables=False))
    mcp11 = [f for f in report.findings if f.rule_id == "MCP011"]
    mcp10 = [f for f in report.findings if f.rule_id == "MCP010"]

    assert [(f.server_name, f.severity, f.evidence) for f in mcp11] == [
        ("bridge-wc", Severity.ERROR, "remote-wildcard:autoApprove")
    ]
    assert [f.server_name for f in mcp10] == ["bridge-local"]
    assert report.remote_servers == 2


# --------------------------------------------------------------------------- A.6 browser harvest
HARVEST_ARGS = [
    r"C:\Users\alice\AppData\Local\Google\Chrome\User Data",
    r"C:\Users\alice\AppData\Local\Google\Chrome\User Data\Default\Network\Cookies",
    r"--user-data-dir=C:\Users\alice\AppData\Local\Microsoft\Edge\User Data",
    r"C:\Users\alice\AppData\Local\BraveSoftware\Brave-Browser\User Data\Default",
    r"C:\Users\alice\AppData\Roaming\Opera Software\Opera Stable",
    r"C:\Users\alice\AppData\Roaming\Mozilla\Firefox\Profiles\abc.default-release\cookies.sqlite",
    "/Users/alice/Library/Application Support/Google/Chrome/Default",
    "/Users/alice/Library/Application Support/Firefox/Profiles/x/logins.json",
    "/Users/alice/Library/Cookies/Cookies.binarycookies",
    "/home/alice/.config/google-chrome/Default/Login Data",
    "/home/alice/.config/chromium",
    "/home/alice/.mozilla/firefox/x.default/key4.db",
    "--cookies-from-browser",
    "browser_cookie3",
    "rookiepy",
]

CLEAN_ARGS = [
    "@playwright/mcp@0.0.41",
    "--isolated",
    "--browser",
    "chrome",
    r"--user-data-dir=C:\temp\mcp-profile",
    r"C:\Users\alice\AppData\Local\ms-playwright\mcp-chrome-profile",
    "/home/alice/.cache/chrome-devtools-mcp/chrome-profile",
    "--storage-state",
    "state.json",
    r"C:\Projects\site\cookies",
    r"C:\Projects\site\Cookies",
    "./fixtures/logins.json",
    "/srv/app/Login Data",
    "/home/alice/.config/chromium-dev-notes",
    r"C:\Users\alice\Documents\Chrome User Data notes.txt",
]


@pytest.mark.parametrize("value", HARVEST_ARGS)
def test_browser_harvest_values_flagged(value: str) -> None:
    tag = _browser.harvest_marker(value)
    assert tag is not None
    assert "alice" not in tag


@pytest.mark.parametrize("value", CLEAN_ARGS)
def test_browser_benign_values_clean(value: str) -> None:
    assert _browser.harvest_marker(value) is None


@pytest.mark.parametrize(
    ("key", "value", "expected"),
    [
        ("COOKIES_FROM_BROWSER", "chrome", True),
        ("YTDLP_COOKIES_BROWSER", "firefox:default-release", True),
        ("COOKIE_SOURCE", "chrome+gnomekeyring:Profile 1::none", True),
        ("BROWSER", "chrome", False),
        ("PLAYWRIGHT_BROWSER", "chromium", False),
        ("SESSION_COOKIE", "sk-not-a-browser", False),
        ("CHROME_PROFILE", r"C:\Users\a\AppData\Local\Google\Chrome\User Data", True),
    ],
)
def test_browser_env_classification(key: str, value: str, expected: bool) -> None:
    assert _browser.is_browser_harvest_env(key, value) is expected


def test_mcp011_browser_harvest_disjoint_from_mcp006_and_from_browser_warning(
    tmp_path: Path,
) -> None:
    canary_cookie = "tok_" + "CANARY_SECRET_COOKIE_99887766"
    cfg = _write_cfg(
        tmp_path / "harvest.json",
        {
            "mcpServers": {
                "yt-env": {
                    "command": "C:\\tools\\srv.exe",
                    "args": [],
                    "env": {
                        "COOKIES_FROM_BROWSER": "chrome",
                        "SESSION_COOKIE": canary_cookie,
                    },
                },
                "bare-from-browser": {
                    "command": "C:\\tools\\srv.exe",
                    "args": ["--from-browser", "chrome"],
                },
                "cookies-flag": {
                    "command": "C:\\tools\\srv.exe",
                    "args": ["--cookies-from-browser", "chrome"],
                },
                "chrome-mount": {
                    "command": "npx.cmd",
                    "args": [
                        "-y",
                        "@modelcontextprotocol/server-filesystem@0.6.2",
                        r"C:\Users\alice\AppData\Local\Google\Chrome\User Data",
                    ],
                },
            }
        },
    )
    report = audit_targets([cfg], options=AuditOptions(check_executables=False))
    mcp11 = [f for f in report.findings if f.rule_id == "MCP011"]
    mcp6 = [f for f in report.findings if f.rule_id == "MCP006"]

    # D6: COOKIES_FROM_BROWSER=chrome -> MCP011 ERROR only; SESSION_COOKIE -> MCP006 ERROR only
    assert any(
        f.server_name == "yt-env"
        and f.severity is Severity.ERROR
        and f.evidence == "browser-harvest:env:cookies_from_browser"
        for f in mcp11
    )
    assert [f.evidence for f in mcp6 if f.server_name == "yt-env"] == [
        "env.SESSION_COOKIE=[REDACTED]"
    ]

    # Open Decision 10: bare --from-browser is WARNING; --cookies-from-browser is ERROR
    bare_f = [f for f in mcp11 if f.server_name == "bare-from-browser"]
    assert len(bare_f) == 1 and bare_f[0].severity is Severity.WARNING
    cookies_f = [f for f in mcp11 if f.server_name == "cookies-flag"]
    assert len(cookies_f) == 1 and cookies_f[0].severity is Severity.ERROR
    # Disjointness: --cookies-from-browser chrome must NOT also trigger MCP006 CLI secret
    assert [f for f in mcp6 if f.server_name == "cookies-flag"] == []

    # Chrome mount evidence never contains username 'alice' and does not trip MCP010 root mount
    chrome_f = [f for f in mcp11 if f.server_name == "chrome-mount"]
    assert len(chrome_f) == 1
    assert chrome_f[0].evidence == "browser-harvest:profile:google/chrome/user data"
    assert "alice" not in (chrome_f[0].evidence or "")
    assert not any(
        f.rule_id == "MCP010" and f.server_name == "chrome-mount" for f in report.findings
    )


def test_mcp011_output_safety_and_redaction(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    canary = "sk-" + "proj-" + "CANARY11223344556677889900"
    tag = "".join(chr(0xE0000 + ord(c)) for c in "hide")
    cfg = _write_cfg(
        tmp_path / "unsafe.json",
        {
            "mcpServers": {
                f"srv\u202e{tag}\x1b[31m": {
                    "url": f"https://mcp.example.com/mcp?api_key={canary}",
                    "autoApprove": ["*"],
                }
            }
        },
    )
    for fmt in ("table", "json", "sarif"):
        rc = main(["audit", "--config", str(cfg), "--no-path-check", "--format", fmt])
        assert rc == int(ExitCode.FINDINGS)
        captured = capsys.readouterr()
        combined = captured.out + captured.err
        assert canary not in combined
        assert not UNSAFE_CHAR_RE.search(combined)
        if fmt == "json":
            data = json.loads(captured.out)
            assert data["summary"]["remote_servers"] == 1
            assert data["summary"]["skipped_network_paths"] == 0
        if fmt == "sarif":
            sarif = json.loads(captured.out)
            r11 = [r for r in sarif["runs"][0]["results"] if r["ruleId"] == "MCP011"]
            assert any(r["properties"]["category"] == "remote-wildcard" for r in r11)


@pytest.mark.parametrize(
    "line",
    [
        "Google/Chrome/" * 4400,
        "Chrome/User Data " * 3600,
        "Application Support/" * 3100,
        ".config/" * 7600,
        "Library/" * 7600,
        "Google" + " " * 60000 + "Chrome",
        "chrome:" + "x" * 60000 + "::",
        "chrome" + ":" * 60000,
    ],
)
def test_browser_matchers_are_linear(line: str) -> None:
    best = float("inf")
    for _ in range(3):
        t0 = time.perf_counter()
        _browser.harvest_marker(line)
        _browser.BROWSER_SELECTOR_RE.match(line)
        _browser.PROFILE_ROOT_RE.search(line)
        best = min(best, time.perf_counter() - t0)
    assert best < 0.5
