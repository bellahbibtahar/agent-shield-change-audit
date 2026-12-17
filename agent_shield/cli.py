"""Command-line interface. Exit 0 = allow, 1 = block, 2 = audit error."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Sequence

from . import __version__
from .audit import audit
from .gitops import AuditError, GitRepo
from .policy import Policy, PolicyError

def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="agent-shield", description="Offline policy audit for Git changes.")
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="command", required=True)
    a = sub.add_parser("audit", help="Evaluate working-tree, staged, or commit-to-commit changes")
    a.add_argument("--repo", type=Path, default=Path("."))
    a.add_argument("--base", default="HEAD", help="Trusted baseline commit or ref")
    mode = a.add_mutually_exclusive_group()
    mode.add_argument("--staged", action="store_true", help="Audit the Git index")
    mode.add_argument("--head", help="Audit an immutable commit rather than the working tree")
    source = a.add_mutually_exclusive_group()
    source.add_argument("--policy", type=Path, help="Trusted policy file OUTSIDE the audited repository")
    source.add_argument("--policy-from-base", metavar="PATH", help="Policy path read from the trusted base commit")
    a.add_argument("--format", choices=("text", "json"), default="text")
    a.add_argument("--warnings-as-errors", action="store_true")
    sub.add_parser("default-policy", help="Print the default JSON policy")
    return p

def main(argv: Sequence[str] | None = None) -> int:
    args = parser().parse_args(argv)
    if args.command == "default-policy":
        print(json.dumps(json.loads(Policy().canonical()), indent=2, ensure_ascii=True))
        return 0
    try:
        repo = GitRepo(args.repo)
        base = repo.commit(args.base)
        head = repo.commit(args.head) if args.head is not None else None
        mode = "commit" if head is not None else "staged" if args.staged else "worktree"
        policy = Policy()
        source = "builtin"
        if args.policy:
            path = args.policy.resolve()
            if path.is_relative_to(repo.root):
                raise PolicyError("External policy must be outside the audited repository; use --policy-from-base instead.")
            with path.open("rb") as fp:
                policy = Policy.from_json(fp.read(65_537))
            source = "external"
        elif args.policy_from_base:
            policy = Policy.from_json(repo.policy_blob(base, args.policy_from_base))
            source = "trusted-base"
        report = audit(repo, policy, base, mode, head, source, args.policy_from_base, args.warnings_as_errors)
    except (AuditError, PolicyError, OSError, ValueError) as error:
        # Never return an allow decision on incomplete inspection.
        message = str(error) if isinstance(error, (AuditError, PolicyError)) else "Unable to complete the audit."
        if args.format == "json":
            print(json.dumps({"schema_version": 1, "decision": "error", "error": message}, ensure_ascii=True))
        else:
            print("ERROR: " + message, file=sys.stderr)
        return 2
    if args.format == "json":
        print(json.dumps(report, indent=2, sort_keys=True, ensure_ascii=True))
    else:
        print(f"AgentShield: {report['decision'].upper()} | {report['mode']} | {report['changed_paths']} changed path(s)")
        print(f"Block findings: {report['blocks']} | Warnings: {report['warnings']} | Scanned: {report['scanned_bytes']} bytes")
        for finding in report["findings"]:
            path = "" if finding["path"] is None else " " + json.dumps(finding["path"], ensure_ascii=True)
            print(f"{finding['severity'].upper()}: {finding['code']}{path}")
    return 1 if report["decision"] == "block" else 0
