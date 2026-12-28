"""Secret detection and strict redaction utilities.

Guarantees that sensitive values matching secret patterns (KEY, TOKEN, SECRET,
PASS, AUTH, CREDENTIAL, BEARER, PRIVATE, DSN, WEBHOOK, COOKIE) or known token
formats never appear in diagnostics, logs, table, JSON, or SARIF output.
"""

from __future__ import annotations

import re
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

REDACTED = "[REDACTED]"

SECRET_KEY_TOKENS: tuple[str, ...] = (
    "KEY",
    "TOKEN",
    "SECRET",
    "PASS",
    "AUTH",
    "CREDENTIAL",
    "BEARER",
    "PRIVATE",
    "DSN",
    "WEBHOOK",
    "COOKIE",
)

_SECRET_KEY_RE = re.compile(
    r"(?i)(?:" + "|".join(re.escape(tok) for tok in SECRET_KEY_TOKENS) + r")"
)

# Non-secret keys that happen to contain substrings like AUTH/KEY/PASS in benign contexts
_BENIGN_KEY_EXACT: frozenset[str] = frozenset(
    {
        "AUTHOR",
        "KEYBOARD",
        "KEYMAP",
        "MONKEY",
        "PASSTHROUGH",
        "BYPASS_CACHE",
    }
)

_ENV_REF_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^\$\{[A-Za-z_][A-Za-z0-9_]*\}$"),
    re.compile(r"^\$\{(?:input|env):[A-Za-z0-9_.-]+\}$", re.IGNORECASE),
    re.compile(r"^\$[A-Za-z_][A-Za-z0-9_]*$"),
    re.compile(r"^%[A-Za-z_][A-Za-z0-9_]*%$"),
    re.compile(r"^(?:env|wincred|keychain|op):[A-Za-z0-9_./:-]+$", re.IGNORECASE),
    re.compile(r"^\$env:[A-Za-z_][A-Za-z0-9_]*$", re.IGNORECASE),
)

_ENV_DEFAULT_REF_RE = re.compile(r"^\$\{[A-Za-z_][A-Za-z0-9_]*:-([^{}]*)\}$")

_PROVIDER_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{12,}|github_pat_[A-Za-z0-9_]{12,})\b"),
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"),
    re.compile(r"\bpypi-AgEI[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bnpm_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
    re.compile(r"\b[sr]k_(?:live|test)_[0-9A-Za-z]{16,}\b"),
    re.compile(r"\bsk-(?:proj-|ant-)?[A-Za-z0-9_-]{16,}\b"),
)

_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)"
)
_AUTH_SCHEME_RE = re.compile(
    r"(?i)\b(Bearer|Basic|Token)\s+"
    r"(\$\{(?:(?:input|env):[A-Za-z0-9_.-]+|[A-Za-z_][A-Za-z0-9_]*)\}|\[REDACTED\]|[^\s\"',;\]}]+)"
)
_URI_CRED_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://)([^/\s:@\"']+):([^/\s@\"']+)@")

_JSON_SECRET_KV_RE = re.compile(
    r"""(?i)("([^"]*(?:KEY|TOKEN|SECRET|PASS|AUTH|CREDENTIAL|BEARER|PRIVATE|DSN|WEBHOOK|COOKIE)[^"]*)"\s*:\s*")([^"]*)(")"""
)

_ASSIGN_SECRET_KV_RE = re.compile(
    r"""(?i)\b([A-Z0-9_.-]*(?:KEY|TOKEN|SECRET|PASS|AUTH|CREDENTIAL|BEARER|PRIVATE|DSN|WEBHOOK|COOKIE)[A-Z0-9_.-]*)\s*([:=])\s*(\[REDACTED\]|"[^"]*"|'[^']*'|[^\s,;&"'\]]+)"""
)

_CLI_SECRET_FLAG_EQ_RE = re.compile(
    r"""(?i)(--?[A-Za-z0-9_-]*(?:key|token|secret|pass|auth|credential|bearer|private|dsn|webhook|cookie)[A-Za-z0-9_-]*=)([^\s"']+)"""
)

_CLI_SECRET_FLAG_SPACE_RE = re.compile(
    r"""(?i)(--?[A-Za-z0-9_-]*(?:key|token|secret|pass|auth|credential|bearer|private|dsn|webhook|cookie)[A-Za-z0-9_-]*\s+)([^\s"'-][^\s"']*)"""
)


# Key suffixes that name a *pointer to* or *setting about* a secret, not the secret itself.
_BENIGN_KEY_SUFFIXES: tuple[str, ...] = (
    "_FILE",
    "_PATH",
    "_DIR",
    "_LIMIT",
    "_COUNT",
    "_SIZE",
    "_LENGTH",
    "_TTL",
    "_TIMEOUT",
    "_HEADER",
    "_NAME",
    "_ID_FIELD",
    "_LAYOUT",
    "_MODE",
    "_ENABLED",
)
_BENIGN_KEY_PREFIXES: tuple[str, ...] = ("KEYBOARD", "KEYMAP", "AUTHOR", "PASSTHROUGH", "BYPASS")
_NON_SECRET_VALUE_RE = re.compile(
    r"(?ix)^(?:-?\d+(?:\.\d+)?|true|false|yes|no|on|off|none|null"
    r"|[a-z]:[\\/].*|\\\\.*|\.{0,2}/.*|~[\\/].*)$"
)


# A user-name segment. Spaces are allowed only when another separator follows
# ("C:\Users\Jane Doe\x"), so free text like "C:\Users\bob is missing" keeps its tail.
_USER_SEG = r"(?:[^\\/\s\"'\)\],]+(?: [^\\/\s\"'\)\],]+)*(?=[\\/])|[^\\/\s\"'\)\],]+)"
_WSL_UNC_HOME_RE = re.compile(
    r"(?i)((?:\\{2,4}|//)wsl(?:\$|\.localhost)(?:\\{1,2}|/)[^\\/\s\"']+(?:\\{1,2}|/))"
    r"home(?:\\{1,2}|/)" + _USER_SEG
)
_WSL_MNT_USER_PATH_RE = re.compile(
    r"(?i)(?<![\w.])((?:/|\\{1,2})mnt(?:/|\\{1,2})[A-Z](?:/|\\{1,2}))"
    r"Users(?:/|\\{1,2})" + _USER_SEG
)
_UNC_ADMIN_SHARE_RE = re.compile(
    r"(?i)(?:\\{2,4}|//)[^\\/\s\"']+(?:\\{1,2}|/)[A-Z]\$(?:\\{1,2}|/)Users(?:\\{1,2}|/)" + _USER_SEG
)
_WIN_USER_PATH_RE = re.compile(r"(?i)\b[A-Z]:(?:\\{1,2}|/)Users(?:\\{1,2}|/)" + _USER_SEG)
_POSIX_HOME_RE = re.compile(r"(?<![\w.])/(?:home|Users)/" + _USER_SEG)

# C0/C1 controls (ANSI escapes start with ESC) and Unicode bidi controls ("Trojan Source")
# from config files must never reach a terminal or a JSON/SARIF viewer.
_UNSAFE_OUTPUT_RE = re.compile(
    "[\x00-\x08\x0b-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069]"
)


# Invisible "smuggling" characters (Unicode Tags, variation selectors supplement,
# zero-width and filler characters) are dropped: an AI agent reading the report would
# still see a hidden instruction smuggled into a server name.
_INVISIBLE_OUTPUT_RE = re.compile(
    "[\u00ad\u180e\u200b-\u200d\u2060-\u2064\u3164\ufeff\uffa0"
    "\U000e0000-\U000e007f\U000e0100-\U000e01ef]"
)


def strip_invisible_chars(text: str) -> str:
    """Remove invisible smuggling and zero-width characters."""
    return _INVISIBLE_OUTPUT_RE.sub("", text) if text else text


def sanitize_output(text: str) -> str:
    """Drop invisible characters; replace terminal and bidi controls (not tab/newline) with '?'."""
    return _UNSAFE_OUTPUT_RE.sub("?", strip_invisible_chars(text))


def redact_path(path_text: str) -> str:
    """Replace Windows/WSL/POSIX user-home prefixes (which embed the username) with '~'."""
    if not path_text:
        return path_text
    out = _WSL_UNC_HOME_RE.sub(r"\1~", strip_invisible_chars(path_text))
    out = _WSL_MNT_USER_PATH_RE.sub(r"\1~", out)
    out = _UNC_ADMIN_SHARE_RE.sub("~", out)
    out = _WIN_USER_PATH_RE.sub("~", out)
    return _POSIX_HOME_RE.sub("~", out)


def is_secret_key(name: str) -> bool:
    """Return True if a config key, env var, header, or query param name implies a secret."""
    normalized = name.strip().upper().replace("-", "_")
    if not normalized or normalized in _BENIGN_KEY_EXACT:
        return False
    if normalized.startswith(_BENIGN_KEY_PREFIXES) or normalized.endswith(_BENIGN_KEY_SUFFIXES):
        return False
    return bool(_SECRET_KEY_RE.search(normalized))


def is_obviously_non_secret_value(value: str) -> bool:
    """Numbers, booleans and filesystem paths are settings, not credentials."""
    return bool(_NON_SECRET_VALUE_RE.match(value.strip()))


def _is_default_placeholder(value: str) -> bool:
    """Claude Code '${VAR:-default}': a reference unless the default is itself a secret."""
    match = _ENV_DEFAULT_REF_RE.match(value)
    return match is not None and not looks_like_secret_value(match.group(1))


def is_env_reference(value: str) -> bool:
    """Return True if value uses env/secret-store indirection instead of plaintext."""
    stripped = value.strip()
    if not stripped or stripped == REDACTED:
        return True
    if any(pat.match(stripped) for pat in _ENV_REF_PATTERNS) or _is_default_placeholder(stripped):
        return True
    # Also allow "Bearer ${ENV_VAR}" or "Token $VAR"
    parts = stripped.split(None, 1)
    if len(parts) == 2 and parts[0].lower() in {"bearer", "basic", "token"}:
        token_part = parts[1].strip()
        return (
            token_part == REDACTED
            or any(pat.match(token_part) for pat in _ENV_REF_PATTERNS)
            or _is_default_placeholder(token_part)
        )
    return False


def looks_like_secret_value(value: str) -> bool:
    """Return True if a value matches a known credential format or embedded URI password."""
    stripped = value.strip()
    if not stripped or is_env_reference(stripped):
        return False
    if _PRIVATE_KEY_BLOCK_RE.search(stripped):
        return True
    if _URI_CRED_RE.search(stripped):
        return True
    if _AUTH_SCHEME_RE.search(stripped):
        return True
    return any(pat.search(stripped) for pat in _PROVIDER_SECRET_PATTERNS)


def redact_value(_value: str) -> str:
    """Always replace a secret value completely so no raw characters leak."""
    return REDACTED


def redact_url(url: str) -> str:
    """Redact userinfo credentials and sensitive query parameters from a URL."""
    if not url:
        return url
    masked = _URI_CRED_RE.sub(rf"\1\2:{REDACTED}@", url)
    try:
        parts = urlsplit(masked)
    except ValueError:
        return redact_text(masked)

    if not parts.query:
        return masked

    redacted_pairs: list[tuple[str, str]] = []
    changed = False
    for key, val in parse_qsl(parts.query, keep_blank_values=True):
        if (is_secret_key(key) or looks_like_secret_value(val)) and not is_env_reference(val):
            redacted_pairs.append((key, REDACTED))
            changed = True
        else:
            redacted_pairs.append((key, val))

    if not changed:
        return masked
    new_query = urlencode(redacted_pairs, safe="[]")
    return urlunsplit((parts.scheme, parts.netloc, parts.path, new_query, parts.fragment))


def redact_text(text: str) -> str:
    """Scrub all recognizable secrets and sensitive assignments from arbitrary text."""
    if not text:
        return text

    # Invisible characters inside a value would dodge the patterns below.
    out = _PRIVATE_KEY_BLOCK_RE.sub(REDACTED, strip_invisible_chars(text))
    out = _URI_CRED_RE.sub(rf"\1\2:{REDACTED}@", out)

    def _replace_auth(match: re.Match[str]) -> str:
        scheme, token = match.group(1), match.group(2)
        if is_env_reference(token):
            return match.group(0)
        return f"{scheme} {REDACTED}"

    out = _AUTH_SCHEME_RE.sub(_replace_auth, out)

    def _replace_json_kv(match: re.Match[str]) -> str:
        prefix, key, val, suffix = match.group(1), match.group(2), match.group(3), match.group(4)
        if not is_secret_key(key) or is_env_reference(val):
            return match.group(0)
        return f"{prefix}{REDACTED}{suffix}"

    out = _JSON_SECRET_KV_RE.sub(_replace_json_kv, out)

    def _replace_assign(match: re.Match[str]) -> str:
        key, sep, raw_val = match.group(1), match.group(2), match.group(3)
        unquoted = raw_val.strip("\"'")
        if not is_secret_key(key) or is_env_reference(unquoted):
            return match.group(0)
        if raw_val.startswith('"') and raw_val.endswith('"'):
            return f'{key}{sep}"{REDACTED}"'
        if raw_val.startswith("'") and raw_val.endswith("'"):
            return f"{key}{sep}'{REDACTED}'"
        return f"{key}{sep}{REDACTED}"

    out = _ASSIGN_SECRET_KV_RE.sub(_replace_assign, out)

    def _replace_cli_eq(match: re.Match[str]) -> str:
        flag_eq, val = match.group(1), match.group(2)
        if is_env_reference(val):
            return match.group(0)
        return f"{flag_eq}{REDACTED}"

    out = _CLI_SECRET_FLAG_EQ_RE.sub(_replace_cli_eq, out)

    def _replace_cli_sp(match: re.Match[str]) -> str:
        flag_sp, val = match.group(1), match.group(2)
        if is_env_reference(val):
            return match.group(0)
        return f"{flag_sp}{REDACTED}"

    out = _CLI_SECRET_FLAG_SPACE_RE.sub(_replace_cli_sp, out)

    for pat in _PROVIDER_SECRET_PATTERNS:
        out = pat.sub(REDACTED, out)

    return redact_path(out)


def redact_args(args: tuple[str, ...]) -> tuple[str, ...]:
    """Return a copy of CLI args with any secret flag values or credentials redacted."""
    redacted: list[str] = []
    redact_next = False
    for arg in args:
        if redact_next:
            redacted.append(arg if is_env_reference(arg) else REDACTED)
            redact_next = False
            continue
        if arg.startswith("-") and "=" in arg:
            flag, val = arg.split("=", 1)
            if (
                is_secret_key(flag.lstrip("-")) or looks_like_secret_value(val)
            ) and not is_env_reference(val):
                redacted.append(f"{flag}={REDACTED}")
            else:
                redacted.append(redact_text(arg))
            continue
        if arg.startswith("-") and is_secret_key(arg.lstrip("-")):
            redacted.append(arg)
            redact_next = True
            continue
        if "://" in arg:
            redacted.append(redact_url(arg))
        else:
            redacted.append(redact_text(arg))
    return tuple(redacted)
