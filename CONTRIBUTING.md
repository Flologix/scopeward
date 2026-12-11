# Contributing to Scopeward

Thanks for helping. Bug reports, new scanner parsers, report improvements and docs are all welcome.

## Development setup

```sh
uv sync
uv run pytest
```

The lab in `docker-compose.yml` (ZAP + OWASP Juice Shop) is the target for manual testing.
Never point tests or examples at systems you don't own.

## Adding a scanner

1. Add a `parse_<scanner>` function in `src/scopeward/findings.py` that returns `Finding` objects.
2. Teach `detect()` to recognize its output, and register it in `PARSERS`.
3. Add a small, **real** output sample to `tests/fixtures/` (trim it, and mask any secrets) and extend the tests.
4. If it scans network targets, run it through `require_scope()` in `runners.py` so it is scope-enforced and audited.

## Ground rules

- Scanner output is untrusted input. Never mark it safe in templates, and keep the report's CSP intact.
- Anything that sends data off the machine (telemetry, OOB callbacks, cloud APIs) must be opt-in.
- Keep pull requests focused, and include tests for behavior changes.

By contributing you agree that your contributions are licensed under the Apache License 2.0.
