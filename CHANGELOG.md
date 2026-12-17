# Changelog

## 0.1.0 — 2026-12-17

Initial experimental release:

- Audit working-tree, staged, and commit-pair Git changes.
- Built-in and strict JSON policies, including baseline-pinned policy loading.
- Protected paths, allowlists, deletion rules, binary checks, path/file/content budgets.
- Specific credential-signature checks that report rule identifiers, not matched text.
- Symlink/special-file checks and conservative worktree index flag handling.
- Deterministic JSON reports with policy and scanned-content SHA-256 digests.
- Local unit and integration tests, sample policy, and project test workflow.
