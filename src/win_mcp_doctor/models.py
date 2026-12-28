"""Core data models for win-mcp-doctor."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from enum import Enum, IntEnum


class Severity(str, Enum):
    """Diagnostic severity levels aligned with SARIF 2.1.0."""

    ERROR = "error"
    WARNING = "warning"
    INFO = "info"

    @property
    def rank(self) -> int:
        if self is Severity.ERROR:
            return 0
        if self is Severity.WARNING:
            return 1
        return 2


class ExitCode(IntEnum):
    """CLI process exit codes."""

    CLEAN = 0
    FINDINGS = 1
    OPERATIONAL_ERROR = 2


@dataclass(frozen=True)
class RuleSpec:
    """Metadata describing a diagnostic rule."""

    rule_id: str
    title: str
    default_severity: Severity
    category: str
    summary: str
    remediation: str
    help_uri: str


@dataclass(frozen=True)
class Finding:
    """Single immutable diagnostic finding (all sensitive values pre-redacted)."""

    rule_id: str
    severity: Severity
    message: str
    path: str
    line: int = 1
    server_name: str | None = None
    remediation: str = ""
    evidence: str | None = None

    def sort_key(self) -> tuple[int, str, int, str, str]:
        return (
            self.severity.rank,
            self.path.replace("\\", "/").lower(),
            self.line,
            self.rule_id,
            self.server_name or "",
        )


@dataclass(frozen=True)
class ServerSpec:
    """Parsed MCP server entry from a client config file.

    Raw env/header values are intentionally hidden from repr() and only
    inspected internally by the redacting rule engine.
    """

    name: str
    client_kind: str
    source_path: str
    line: int
    command: str | None = None
    args: tuple[str, ...] = ()
    cwd: str | None = None
    url: str | None = None
    transport: str | None = None
    disabled: bool = False
    raw_env: Mapping[str, str] = field(default_factory=dict, repr=False)
    raw_headers: Mapping[str, str] = field(default_factory=dict, repr=False)
    extra_keys: tuple[str, ...] = ()
    auto_approve: tuple[str, ...] | bool = ()
    always_allow: tuple[str, ...] | bool = ()

    @property
    def env_keys(self) -> tuple[str, ...]:
        return tuple(sorted(self.raw_env.keys()))

    @property
    def header_keys(self) -> tuple[str, ...]:
        return tuple(sorted(self.raw_headers.keys()))


@dataclass(frozen=True)
class ParsedConfig:
    """Result of reading and parsing a single MCP configuration file."""

    path: str
    client_kind: str
    has_bom: bool = False
    parse_error: str | None = None
    parse_error_line: int = 1
    servers: tuple[ServerSpec, ...] = ()
    raw_text: str = field(default="", repr=False)
    # VS Code "inputs": (id, string default, password flag) for inputs that carry a default.
    input_defaults: tuple[tuple[str, str, bool], ...] = ()
    inputs_line: int = 1


@dataclass(frozen=True)
class LogFindingSeed:
    """Pre-redacted diagnostic event extracted from an MCP log file."""

    path: str
    line: int
    server_name: str | None
    kind: str
    executable: str | None
    redacted_snippet: str


@dataclass(frozen=True)
class AuditOptions:
    """Deterministic options controlling rule execution."""

    platform_mode: str = "windows"
    check_executables: bool = True
    strict: bool = False
    disabled_rules: frozenset[str] = frozenset()
    path_env: str | None = None
    pathext_env: str | None = None
    known_executables: frozenset[str] | None = None
    known_paths: frozenset[str] | None = None
    base_dir: str | None = None


@dataclass(frozen=True)
class AuditReport:
    """Complete immutable audit report ready for rendering."""

    tool_version: str
    config_targets: tuple[str, ...]
    log_targets: tuple[str, ...]
    servers_audited: int
    findings: tuple[Finding, ...]
    strict: bool = False

    @property
    def error_count(self) -> int:
        return sum(1 for f in self.findings if f.severity is Severity.ERROR)

    @property
    def warning_count(self) -> int:
        return sum(1 for f in self.findings if f.severity is Severity.WARNING)

    @property
    def info_count(self) -> int:
        return sum(1 for f in self.findings if f.severity is Severity.INFO)

    @property
    def exit_code(self) -> ExitCode:
        if self.error_count > 0:
            return ExitCode.FINDINGS
        if self.strict and self.warning_count > 0:
            return ExitCode.FINDINGS
        return ExitCode.CLEAN
