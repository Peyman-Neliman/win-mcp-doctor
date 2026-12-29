"""Output formatters for win-mcp-doctor: table, JSON, and SARIF 2.1.0."""

from __future__ import annotations

import json
from typing import Any

from win_mcp_doctor.models import AuditReport, RuleSpec, Severity
from win_mcp_doctor.rules import RULES

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
TOOL_INFO_URI = "https://github.com/Peyman-Neliman/win-mcp-doctor"


def _sarif_level(severity: Severity) -> str:
    if severity is Severity.ERROR:
        return "error"
    if severity is Severity.WARNING:
        return "warning"
    return "note"


def _sarif_uri(path: str) -> str:
    return path.replace("\\", "/")


def render_table(report: AuditReport) -> str:
    """Render a crisp, deterministic ASCII table suitable for terminals and CI logs."""
    lines: list[str] = [
        f"win-mcp-doctor v{report.tool_version} | configs={len(report.config_targets)} | "
        f"logs={len(report.log_targets)} | servers={report.servers_audited}",
    ]

    if not report.findings:
        lines.append("PASS: No MCP configuration or log issues detected.")
        return "\n".join(lines)

    rows = [
        (
            f.severity.value.upper(),
            f.rule_id,
            f"{f.path}:{f.line}",
            f.server_name or "-",
            f.message,
        )
        for f in report.findings
    ]

    headers = ("SEVERITY", "RULE", "LOCATION", "SERVER", "MESSAGE")
    widths = [max(len(headers[i]), *(len(r[i]) for r in rows)) for i in range(4)]

    header_line = (
        f"{headers[0]:<{widths[0]}}  {headers[1]:<{widths[1]}}  "
        f"{headers[2]:<{widths[2]}}  {headers[3]:<{widths[3]}}  {headers[4]}"
    )
    sep_line = "-" * min(110, max(len(header_line), 72))
    lines.append(sep_line)
    lines.append(header_line)
    lines.append(sep_line)

    for sev, rule_id, loc, srv, msg in rows:
        lines.append(
            f"{sev:<{widths[0]}}  {rule_id:<{widths[1]}}  "
            f"{loc:<{widths[2]}}  {srv:<{widths[3]}}  {msg}"
        )

    lines.append(sep_line)
    status = "FAIL" if report.exit_code != 0 else "WARN"
    mode = " (strict)" if report.strict else ""
    lines.append(
        f"{status}{mode}: {report.error_count} error(s), {report.warning_count} warning(s), "
        f"{report.info_count} info(s)."
    )
    return "\n".join(lines)


def render_json(report: AuditReport) -> str:
    """Render deterministic schema-versioned JSON output."""
    payload: dict[str, Any] = {
        "schema_version": "1.0",
        "tool": "win-mcp-doctor",
        "tool_version": report.tool_version,
        "strict": report.strict,
        "exit_code": int(report.exit_code),
        "targets": {
            "configs": list(report.config_targets),
            "logs": list(report.log_targets),
        },
        "summary": {
            "servers_audited": report.servers_audited,
            "remote_servers": report.remote_servers,
            "skipped_network_paths": report.skipped_network_paths,
            "total_findings": len(report.findings),
            "errors": report.error_count,
            "warnings": report.warning_count,
            "infos": report.info_count,
        },
        "findings": [
            {
                "rule_id": f.rule_id,
                "severity": f.severity.value,
                "path": f.path,
                "line": f.line,
                "server_name": f.server_name,
                "message": f.message,
                "remediation": f.remediation,
                "evidence": f.evidence,
            }
            for f in report.findings
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def render_sarif(report: AuditReport) -> str:
    """Render SARIF 2.1.0 output compatible with GitHub Code Scanning."""
    sarif_rules = [
        {
            "id": r.rule_id,
            "name": r.title.replace(" ", ""),
            "shortDescription": {"text": r.title},
            "fullDescription": {"text": r.summary},
            "help": {"text": r.remediation},
            "helpUri": r.help_uri,
            "defaultConfiguration": {"level": _sarif_level(r.default_severity)},
            "properties": {"tags": ["mcp", "windows", r.category]},
        }
        for r in RULES
    ]

    results: list[dict[str, Any]] = []
    for f in report.findings:
        props: dict[str, Any] = {"remediation": f.remediation}
        if f.server_name:
            props["serverName"] = f.server_name
        if f.evidence:
            props["evidence"] = f.evidence
            if f.rule_id == "MCP011" and ":" in f.evidence:
                props["category"] = f.evidence.split(":", 1)[0]

        results.append(
            {
                "ruleId": f.rule_id,
                "level": _sarif_level(f.severity),
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": _sarif_uri(f.path)},
                            "region": {"startLine": f.line},
                        }
                    }
                ],
                "properties": props,
            }
        )

    sarif_doc: dict[str, Any] = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "win-mcp-doctor",
                        "version": report.tool_version,
                        "informationUri": TOOL_INFO_URI,
                        "rules": sarif_rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2, ensure_ascii=False)


def render_rules_table(rules: tuple[RuleSpec, ...] = RULES) -> str:
    """Render all built-in diagnostic rules as a readable table."""
    id_w = max(len("RULE"), *(len(r.rule_id) for r in rules))
    sev_w = max(len("SEVERITY"), *(len(r.default_severity.value.upper()) for r in rules))
    cat_w = max(len("CATEGORY"), *(len(r.category) for r in rules))

    header = f"{'RULE':<{id_w}}  {'SEVERITY':<{sev_w}}  {'CATEGORY':<{cat_w}}  TITLE"
    sep = "-" * max(len(header), 72)
    lines = [header, sep]
    for r in rules:
        lines.append(
            f"{r.rule_id:<{id_w}}  {r.default_severity.value.upper():<{sev_w}}  "
            f"{r.category:<{cat_w}}  {r.title}"
        )
    return "\n".join(lines)


def render_rules_json(rules: tuple[RuleSpec, ...] = RULES) -> str:
    """Render all built-in diagnostic rules as JSON."""
    payload = [
        {
            "rule_id": r.rule_id,
            "title": r.title,
            "default_severity": r.default_severity.value,
            "category": r.category,
            "summary": r.summary,
            "remediation": r.remediation,
            "help_uri": r.help_uri,
        }
        for r in rules
    ]
    return json.dumps(payload, indent=2, ensure_ascii=False)
