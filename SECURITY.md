# Security

## Supported versions

0.1.x is experimental and receives security fixes as the project is maintained.

## Reporting a vulnerability

Use the repository's private vulnerability reporting feature if it is enabled.
Do not publish real credentials, sensitive repository contents, or exploitable
details in public issues. If private reporting is not available, open a brief issue
requesting a private contact route without including sensitive details.

Please describe the affected version, inspection mode, policy, an isolated
reproduction with synthetic data, expected decision, and actual decision.

## Threat model

AgentShield checks a change set against a trusted policy. It assumes trusted
execution and repository metadata. It does not isolate the agent, attest to a
remote repository, guarantee atomicity in mutable worktrees, or provide exhaustive
credential discovery. For a hostile candidate, run the audit from a trusted
installation and use immutable base and head commit IDs. Require a successful
audit before accepting changes. Human review and independent security tools remain
important.
