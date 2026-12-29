"""MCP011 browser-harvest matchers for MCP server args and env values (linear time)."""

from __future__ import annotations

import re

# End of a path component: a separator, a quote, whitespace or the end of the value.
_END = r"(?=[\\/\"']|\s|$)"

# A real browser profile folder (Windows, macOS, Linux) anywhere in an argument or env value.
# Any credential file (Cookies, Login Data, logins.json, key4.db) sits inside one of these.
PROFILE_ROOT_RE = re.compile(
    r"(?i)(?:"
    r"(?:Google[\\/]+Chrome(?:\s+(?:Beta|Dev|SxS))?|Microsoft[\\/]+Edge(?:\s+(?:Beta|Dev|Canary))?"
    r"|Chromium|BraveSoftware[\\/]+Brave-Browser|Vivaldi)[\\/]+User\s+Data"
    + _END
    + r"|Opera\s+Software[\\/]+Opera\s+(?:GX\s+)?Stable"
    + _END
    + r"|Mozilla[\\/]+Firefox[\\/]+Profiles"
    + _END
    + r"|Application\s+Support[\\/]+(?:Google[\\/]+Chrome|Microsoft\s+Edge|Chromium|Vivaldi|Firefox"
    r"|BraveSoftware[\\/]+Brave-Browser)"
    + _END
    + r"|Library[\\/]+(?:Safari|Cookies)"
    + _END
    + r"|\.config[\\/]+(?:google-chrome(?:-beta|-unstable)?|chromium|microsoft-edge(?:-beta|-dev)?"
    r"|BraveSoftware[\\/]+Brave-Browser|vivaldi)" + _END + r"|\.mozilla[\\/]+firefox" + _END + r")"
)

# Cookie-extraction libraries and flags.
TOOL_MARKER_RE = re.compile(
    r"(?i)\bbrowser[_-]?cookie3\b|\brookiepy\b|\bpycookiecheat\b"
    r"|--cookies-from-browser\b|--from-browser\b"
)

# yt-dlp style selector BROWSER[+KEYRING][:PROFILE][::CONTAINER], as in COOKIES_FROM_BROWSER=chrome.
BROWSER_SELECTOR_RE = re.compile(
    r"(?i)^(?:chrome|chromium|edge|brave|firefox|opera|vivaldi|safari|whale)"
    r"(?:\+[\w-]+)?(?::[^:]*)?(?:::.*)?$"
)


def harvest_marker(value: str) -> str | None:
    """Return a short, redaction-safe evidence tag when ``value`` reaches browser credentials."""
    m = PROFILE_ROOT_RE.search(value)
    if m:
        return "profile:" + re.sub(r"[\\/]+", "/", m.group(0)).lower()
    m = TOOL_MARKER_RE.search(value)
    if m:
        return "tool:" + m.group(0).lower()
    return None


def is_browser_harvest_env(key: str, value: str) -> bool:
    """True when MCP011 owns this env entry; MCP006 must skip it."""
    if "COOKIE" in key.upper() and BROWSER_SELECTOR_RE.match(value.strip()):
        return True
    return harvest_marker(value) is not None
