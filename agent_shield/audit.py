"""Evaluate a change set without executing repository content."""
from __future__ import annotations

import hashlib
import re
from dataclasses import asdict, dataclass
from typing import Any

from .gitops import AuditError, Change, GitRepo, worktree_file
from .policy import Policy, matches

SECRET_RULES = (
    ("PRIVATE_KEY", re.compile(rb"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----")),
    ("GITHUB_TOKEN", re.compile(rb"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})(?![A-Za-z0-9_])")),
    ("AWS_ACCESS_KEY_ID", re.compile(rb"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z0-9])")),
    ("STRIPE_LIVE_KEY", re.compile(rb"(?<![A-Za-z0-9_])(?:sk|rk)_live_[A-Za-z0-9]{16,}")),
    ("OPENAI_API_KEY", re.compile(rb"(?<![A-Za-z0-9_-])sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}(?![A-Za-z0-9_-])")),
)

@dataclass(frozen=True)
class Finding:
    severity: str
    code: str
    path: str | None = None

def is_binary(data: bytes) -> bool:
    if b"\x00" in data:
        return True
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return True
    return False

def read_changed(repo: GitRepo, change: Change, mode: str, limit: int) -> tuple[str, int, bytes | None]:
    if change.new_mode in ("120000", "160000"):
        return "special", 0, None
    if mode == "worktree":
        return worktree_file(repo.root, change.path, limit)
    if change.new_mode not in ("100644", "100755"):
        return "special", 0, None
    size, raw = repo.blob(change.new_oid, limit)
    return "regular", size, raw

def audit(repo: GitRepo, policy: Policy, base: str, mode: str, head: str | None,
          policy_source: str = "builtin", policy_path: str | None = None,
          warnings_as_errors: bool = False) -> dict[str, Any]:
    changes = repo.changes(base, mode, head)
    findings: list[Finding] = []
    files: list[dict[str, Any]] = []
    total_read = 0
    total_bytes = 0
    observed: set[str] = set()
    def add(severity: str, code: str, path: str | None = None) -> None:
        findings.append(Finding(severity, code, path))
    if len(changes) > policy.max_changed_paths:
        add("block", "TOO_MANY_PATHS")
    # Do not scan an unbounded number of files or emit an unbounded report.
    for change in changes[:policy.max_changed_paths]:
        path = change.path
        if path in observed:
            raise AuditError("Duplicate change path (possibly unmerged index).")
        observed.add(path)
        item: dict[str, Any] = {"path": path, "status": change.status,
                                "old_mode": change.old_mode, "new_mode": change.new_mode}
        files.append(item)
        if policy_path is not None and path == policy_path:
            add("block", "TRUSTED_POLICY_CHANGED", path)
        if matches(path, policy.deny_paths):
            add("block", "PROTECTED_PATH", path)
        if policy.allowed_paths and not matches(path, policy.allowed_paths):
            add("block", "OUTSIDE_ALLOWED_PATHS", path)
        if matches(path, policy.warn_paths):
            add("warning", "REVIEW_SENSITIVE_PATH", path)
        if change.status not in ("A", "D", "M", "T"):
            add("block", "UNSUPPORTED_CHANGE_STATUS", path)
            continue
        if change.status == "D":
            if not policy.allow_deletions:
                add("block", "DELETION_NOT_ALLOWED", path)
            continue
        if change.old_mode in ("120000", "160000") or change.new_mode in ("120000", "160000"):
            add("block", "LINK_OR_SUBMODULE", path)
            continue
        remaining = max(0, policy.max_total_bytes - total_read)
        limit = min(policy.max_file_bytes, remaining)
        kind, size, data = read_changed(repo, change, mode, limit)
        if kind != "regular":
            add("block", "LINK_OR_SPECIAL_FILE", path)
            continue
        item["size"] = size
        total_bytes += size
        if size > policy.max_file_bytes:
            add("block", "FILE_SIZE_LIMIT", path)
        if size > remaining or total_bytes > policy.max_total_bytes:
            add("block", "TOTAL_SCAN_BUDGET", path)
        if data is None:
            continue
        total_read += len(data)
        item["sha256"] = hashlib.sha256(data).hexdigest()
        if is_binary(data) and not policy.allow_binary:
            add("block", "BINARY_NOT_ALLOWED", path)
        if policy.scan_secrets:
            for code, pattern in SECRET_RULES:
                if pattern.search(data):
                    add("block", f"POTENTIAL_SECRET_{code}", path)
    blocks = sum(f.severity == "block" for f in findings)
    warnings = sum(f.severity == "warning" for f in findings)
    return {
        "schema_version": 1, "decision": "block" if blocks or (warnings and warnings_as_errors) else "allow",
        "mode": mode, "base": base, "head": head, "policy_source": policy_source,
        "policy_sha256": policy.digest(), "warnings_as_errors": warnings_as_errors,
        "changed_paths": len(changes), "reported_paths": len(files),
        "observed_bytes": total_bytes, "scanned_bytes": total_read,
        "blocks": blocks, "warnings": warnings, "findings": [asdict(f) for f in findings],
        "files": files,
    }
