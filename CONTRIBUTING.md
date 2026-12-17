# Contributing

Bug reports, policy design proposals, portability tests, and small focused pull
requests are welcome. Please identify the AgentShield and Git versions, operating
system, expected and actual decisions, and provide a minimized synthetic
reproduction. Never submit real credentials or private repository files.

Before proposing changes, run:

```sh
python -m unittest discover -s tests -v
python -m compileall -q agent_shield
```

Tests should use temporary local repositories and avoid external network calls.
Add a regression test for new findings, policy behavior, or edge cases.
Keep runtime dependencies at zero except Git; document any proposal to change this.
Preserve machine-readable findings and fail-closed error behavior. Changes to the
JSON schema should be documented and versioned.
