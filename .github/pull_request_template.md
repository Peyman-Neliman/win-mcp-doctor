## Summary

- What does this PR change and why?

## Safety & Privacy Verification

- [ ] Read-only & zero-execution guarantees preserved (no spawning of configured commands)
- [ ] All secret patterns redacted to `[REDACTED]` and covered by canary tests
- [ ] Only synthetic fixtures added (zero real configs, machine usernames, or credentials)

## Local Checks

- [ ] `ruff check src tests`
- [ ] `ruff format --check src tests`
- [ ] `mypy --strict src tests`
- [ ] `pytest --cov=src/win_mcp_doctor`
