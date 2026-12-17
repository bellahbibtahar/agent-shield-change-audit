# AgentShield Change Audit

An offline, policy-driven Git change gate for AI coding agents and human collaborators.
Review the actual proposed changes rather than trusting an agent's description of what it did.

**Status:** v0.1.0 — experimental first release. Not a runtime sandbox, antivirus,
or complete secret scanner. No affiliation with OpenAI or any other agent vendor.

## Why?

An AI coding agent can modify much more than the file it was asked to change:
CI workflows, dependency manifests, configuration, credential files, or unrelated
source files. AgentShield turns a trusted change policy into an executable gate.
It inspects actual Git changes and returns a machine-readable decision, without
sending the source code to an external service.

## Quick start

Requirements: Python 3.10+ and Git. The working-tree mode requires POSIX
no-follow directory-relative file access (Linux, macOS, and compatible Termux builds).
The staged and commit modes inspect Git blobs instead. The initial release was
validated on Linux with Python 3.12; Android/Termux, macOS, and Windows have not yet
been tested on real devices.

From the extracted project directory, without installing anything:

```sh
python -m agent_shield --help
python -m agent_shield audit --repo /path/to/project
```

Optional installation into a Python virtual environment, assuming packaging tools
are installed:

```sh
python -m pip install .
agent-shield audit --repo /path/to/project
```

A clean working tree or a small ordinary source change produces an allow decision.
A protected-path change, deletion, potential credential, symlink, or size limit
violation produces a block decision. The tool does not automatically revert,
delete, or commit files.

## Three inspection modes

| Mode | Command | Contents inspected |
| --- | --- | --- |
| Working tree (default) | `agent-shield audit --repo .` | Net changes relative to base, plus nonignored untracked files |
| Staged | `agent-shield audit --repo . --staged` | Index blobs relative to base |
| Commit pair | `agent-shield audit --repo . --base BASE_SHA --head CANDIDATE_SHA` | Immutable Git blobs in the candidate tree |

All modes default to the current `HEAD` baseline if no `--base` is selected.
For independent CI review, explicitly supply the trusted base and candidate
commit IDs and run the auditor itself from a trusted installation outside the
candidate tree. Commit mode examines the net tree difference, not each
intermediate commit. Renames are deliberately represented as delete + add, so
moving a protected file cannot evade the deletion/path policy merely by renaming it.

## Policy and trust

By default, the built-in policy blocks changes to GitHub workflows and local
actions, ignore/attribute rules, common credential files, private keys, and the
conventional policy filename. It warns on common dependency files, denies deletions
and binary files, and imposes file, change-count, and total scan limits. It also
looks for several specific credential signatures; it does **not** claim complete
secret detection.

To create a starting policy (review it before use):

```sh
agent-shield default-policy > /trusted/location/policy.json
agent-shield audit --repo /path/to/project --policy /trusted/location/policy.json --warnings-as-errors
```

The external policy must resolve outside the audited repository. Place it in a
location that the agent cannot modify. Alternatively, establish a trusted policy
in a reviewed baseline commit, then use:

```sh
agent-shield audit --repo /path/to/project --base BASE_SHA --head CANDIDATE_SHA --policy-from-base agent-shield.json
```

This reads the policy from the baseline Git object, not the candidate tree. A
change to the chosen policy path is independently blocked, even if that path is
not listed in its own protected patterns. The initial placement of the policy
must be a trusted setup operation, rather than an agent change evaluated against
a policy that does not yet exist.

### Schema (JSON)

All keys are optional; omitted keys inherit built-in defaults. Unknown and
duplicate keys are rejected. Arrays replace rather than extend the corresponding
default list. Use `default-policy` to see the entire default.

| Key | Meaning | Default |
| --- | --- | --- |
| `schema_version` | Policy format version | 1 |
| `deny_paths` | Block matching paths, including deletions | Built-in protected list |
| `warn_paths` | Request manual review of matching paths | Common manifests/lockfiles |
| `allowed_paths` | Only permit matching paths; empty means no allowlist | [] |
| `allow_deletions` | Allow deletions outside protected paths | false |
| `allow_binary` | Allow non-UTF-8 or NUL-containing content | false |
| `scan_secrets` | Check for supported credential signatures | true |
| `max_changed_paths` | Maximum audited paths | 100 |
| `max_file_bytes` | Maximum bytes per added/modified regular file | 1,048,576 |
| `max_total_bytes` | Total content scan budget | 8,388,608 |

Paths are repo-relative with forward slashes. Patterns use case-sensitive Python
fnmatch syntax: `*` matches zero or more characters, including slashes; `?`
matches one character; `[abc]` matches a character set. For example `src/*`
matches both direct and nested paths under src. Deny rules take precedence over
allow rules. A policy may relax optional limits deliberately, but links and special
files are not treated as regular content by the auditor.

## Automation and reporting

```sh
agent-shield audit --repo . --staged --format json --warnings-as-errors
```

Exit codes:

- **0**: Allow under the selected policy.
- **1**: Block (or warning when strict mode is enabled).
- **2**: Error/incomplete audit. A CI gate must also reject this result.

JSON reports have a versioned schema, baseline/candidate commit IDs where
applicable, the policy digest, counts, findings, per-file SHA-256 for each fully
read file, and evidence of skipped/truncated scope. Credential matches return rule
IDs only: they never echo the credential or its matching line. Reports do contain
relative paths and content digests; treat them as potentially sensitive metadata.

Example (abridged):

```json
{
  "schema_version": 1,
  "decision": "block",
  "changed_paths": 1,
  "findings": [
    {"severity": "block", "code": "PROTECTED_PATH", "path": ".github/workflows/ci.yml"}
  ]
}
```

The tool writes no report files unless the caller redirects output. When exporting
a report, save it outside the repository if you do not want the report itself to
appear in a subsequent working-tree audit.

## Security model and limitations

- This is a **pre-acceptance gate**, not a mechanism that stops a running agent,
  contains shell commands, or intercepts file writes. An independent orchestrator
  or required CI check must enforce its nonzero exit code.
- The auditor, Git executable, local repository configuration, hooks/filters
  configured by the operator, baseline, policy, and CI runner are part of the trust
  boundary. Do not run untrusted candidate code to perform the audit.
- A worktree can change after it is checked; the worktree mode checks file metadata
  across reads and refuses assume-unchanged/skip-worktree index entries, but it
  does not guarantee an atomic filesystem snapshot. Use immutable commit mode for
  final acceptance. The initial release uses Git's change detection and cannot
  defend against a hostile Git installation/index/configuration.
- Working-tree mode excludes Git-ignored files. Staged and commit mode do not
  inspect uncommitted files, and no mode scans files outside the repository.
  Commit mode does not scan intermediate commits, unchanged files, or old content.
- Secret signatures are heuristic, not proof of credential validity or absence.
  Changed file content is scanned in full, so previously existing secrets may also
  trigger a finding. Encoded, split, or unknown-format credentials may evade it.
  Do not disable dedicated secret scanners or rotate credentials based only on an
  AgentShield signature.
- The scan limits bound content reads and number of reported paths, not all Git
  metadata memory/CPU costs. Git commands have a 30-second timeout per invocation.
  Extremely large or adversarial repositories may exhaust resources; use process
  resource limits for untrusted inputs. Errors must be treated as a blocked gate.
- This is not a claim of support, compatibility, or endorsement from any agent or
  provider. It uses only Git and Python's standard library at runtime.

See [SECURITY.md](SECURITY.md) and [CONTRIBUTING.md](CONTRIBUTING.md).

## Development

```sh
python -m unittest discover -s tests -v
python -m compileall -q agent_shield
```

The tests create temporary local Git repositories. They require no API key,
external service, network, or real credentials. Sample credential signatures are
deliberately synthetic.

License: MIT.
