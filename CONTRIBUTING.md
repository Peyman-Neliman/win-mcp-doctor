# Contributing to win-mcp-doctor

Thank you for considering contributing to **win-mcp-doctor**!

## Development Setup (Windows & Cross-Platform)

Requires Python `>=3.10`. Use an isolated virtual environment:

```powershell
python -m venv .venv
.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

On Linux/macOS:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -e ".[dev]"
```

## Running Quality Checks Locally

Always set `PYTHONUTF8=1` on Windows when running tests or CLI commands with Unicode fixtures:

```powershell
$env:PYTHONUTF8 = "1"
.venv\Scripts\ruff.exe check src tests
.venv\Scripts\ruff.exe format --check src tests
.venv\Scripts\mypy.exe --strict src tests
.venv\Scripts\pytest.exe --cov=src/win_mcp_doctor --cov-report=term-missing
.venv\Scripts\pip-audit.exe --local --skip-editable
```

## Adding or Updating a Rule (`MCP00X`)

1. Register the rule metadata (`RuleSpec`) in `src/win_mcp_doctor/rules.py` with a unique ID, default severity, concise summary, and actionable remediation.
2. Implement deterministic, read-only rule evaluation in `src/win_mcp_doctor/engine.py`.
   - **Never** execute configured commands, spawn user scripts, or mutate inspected config/log files.
   - **Always** scrub sensitive strings via `win_mcp_doctor.redactor`.
3. Add **synthetic** fixtures under `tests/fixtures/`—never commit real local configs, personal usernames, or real credentials.
4. Add unit tests covering:
   - True positives and clean/exempted happy paths
   - Windows path/quoting quirks and UTF-8/Unicode inputs
   - Secret canary assertions proving synthetic secrets never leak in `table`, `json`, or `sarif` output
5. Update `README.md` (rules table) and `CHANGELOG.md`.

## Pull Request Checklist

- [ ] Read-only & zero-execution guarantees preserved
- [ ] All secret values redacted and verified with canary tests
- [ ] `ruff check`, `ruff format --check`, and `mypy --strict` pass cleanly
- [ ] `pytest --cov` passes with >=85% overall (>=90% core) coverage
- [ ] Only synthetic fixtures added under `tests/fixtures/` or `examples/`
