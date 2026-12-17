"""Bounded Git queries and no-follow POSIX worktree reads."""
from __future__ import annotations

import os
import re
import stat
import subprocess
from dataclasses import dataclass
from pathlib import Path

OID = re.compile(r"(?:[0-9a-f]{40}|[0-9a-f]{64})\Z")

class AuditError(RuntimeError):
    """The audit could not establish a trustworthy result."""

@dataclass(frozen=True)
class Change:
    path: str
    status: str
    old_mode: str
    new_mode: str
    new_oid: str

def validate_path(path: str) -> None:
    if (not path or path.startswith("/") or "\x00" in path or
        any(p in ("", ".", "..") for p in path.split("/"))):
        raise AuditError("Unsafe repository-relative path.")

def decode_path(raw: bytes) -> str:
    path = os.fsdecode(raw)
    validate_path(path)
    return path

class GitRepo:
    def __init__(self, path: Path) -> None:
        self.root = path.resolve()
        raw = self.run("rev-parse", "--show-toplevel")
        # Git returns a single path followed by a newline, including embedded newlines.
        self.root = Path(os.fsdecode(raw.removesuffix(b"\n"))).resolve()

    def run(self, *args: str) -> bytes:
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        env.update(GIT_TERMINAL_PROMPT="0", GIT_OPTIONAL_LOCKS="0",
                   LC_ALL="C")
        try:
            result = subprocess.run(
                ["git", "--no-optional-locks", "-c", "core.fsmonitor=false",
                 "-C", str(self.root), *args],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
                timeout=30, env=env,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise AuditError("Git unavailable or query timed out.") from error
        if result.returncode:
            # Git errors can contain private paths, repository URLs or arbitrary bytes.
            raise AuditError(f"Git query failed ({args[0]}, exit {result.returncode}).")
        return result.stdout

    def commit(self, ref: str) -> str:
        raw = self.run("rev-parse", "--verify", "--end-of-options", ref + "^{commit}")
        oid = raw.strip().decode("ascii", errors="replace")
        if not OID.fullmatch(oid):
            raise AuditError("Git did not return a valid commit ID.")
        return oid

    def changes(self, base: str, mode: str, head: str | None) -> list[Change]:
        cmd = ["diff", "--raw", "-z", "--no-abbrev", "--no-renames",
               "--no-ext-diff", "--no-textconv", "--ignore-submodules=none"]
        if mode == "staged":
            cmd.append("--cached")
        cmd.append(base)
        if mode == "commit":
            if head is None:
                raise AuditError("Missing head commit.")
            cmd.append(head)
        cmd.append("--")
        changes = parse_raw(self.run(*cmd))
        if mode == "worktree":
            # These index flags can deliberately suppress working-tree changes.
            tagged = self.run("ls-files", "-v", "-z", "--")
            for entry in tagged.split(b"\0"):
                if not entry:
                    continue
                if len(entry) < 3 or entry[1:2] != b" ":
                    raise AuditError("Malformed Git index entry.")
                if entry[:1].islower() or entry[:1] == b"S":
                    raise AuditError("Worktree audit refuses assume-unchanged or skip-worktree entries.")
            tracked = {c.path: c for c in changes}
            raw = self.run("ls-files", "--others", "--exclude-standard", "-z", "--")
            if raw and not raw.endswith(b"\0"):
                raise AuditError("Malformed untracked path data.")
            for item in raw.split(b"\0"):
                if not item:
                    continue
                path = decode_path(item)
                if path in tracked:
                    previous = tracked[path]
                    if previous.status != "D":
                        raise AuditError("Ambiguous tracked/untracked path.")
                    # A staged deletion can coexist with a recreated untracked file.
                    changes.remove(previous)
                    changes.append(Change(path, "M", previous.old_mode, "worktree", ""))
                else:
                    changes.append(Change(path, "A", "000000", "worktree", ""))
        return sorted(changes, key=lambda c: (c.path, c.status))

    def blob_size(self, oid: str) -> int:
        if not OID.fullmatch(oid) or not oid.strip("0"):
            raise AuditError("Missing or invalid blob ID.")
        try:
            size = int(self.run("cat-file", "-s", oid).strip())
        except ValueError as error:
            raise AuditError("Invalid Git blob size.") from error
        if size < 0:
            raise AuditError("Negative blob size.")
        return size

    def blob(self, oid: str, limit: int) -> tuple[int, bytes | None]:
        size = self.blob_size(oid)
        if size > limit:
            return size, None
        raw = self.run("cat-file", "blob", oid)
        if len(raw) != size:
            raise AuditError("Blob size changed unexpectedly.")
        return size, raw

    def policy_blob(self, base: str, path: str) -> bytes:
        validate_path(path)
        raw = self.run("ls-tree", "-z", base, "--", ":(literal)" + path)
        records = [r for r in raw.split(b"\0") if r]
        if len(records) != 1:
            raise AuditError("Trusted policy is missing or ambiguous in base commit.")
        meta, sep, name = records[0].partition(b"\t")
        parts = meta.split()
        if (not sep or os.fsdecode(name) != path or len(parts) != 3 or
                parts[0] not in (b"100644", b"100755") or parts[1] != b"blob"):
            raise AuditError("Trusted policy is not a regular Git blob.")
        _, value = self.blob(parts[2].decode("ascii"), 65_536)
        if value is None:
            raise AuditError("Trusted policy exceeds 64 KiB.")
        return value

def parse_raw(raw: bytes) -> list[Change]:
    if not raw:
        return []
    if not raw.endswith(b"\0"):
        raise AuditError("Malformed Git diff termination.")
    records = raw[:-1].split(b"\0")
    if len(records) % 2:
        raise AuditError("Malformed raw Git diff.")
    result = []
    for i in range(0, len(records), 2):
        fields = records[i].split()
        if len(fields) != 5 or not fields[0].startswith(b":"):
            raise AuditError("Malformed raw Git diff record.")
        try:
            old_mode, new_mode, old_oid, new_oid, status = [f.decode("ascii") for f in fields]
        except UnicodeError as error:
            raise AuditError("Malformed raw Git metadata.") from error
        old_mode = old_mode[1:]
        if (not re.fullmatch(r"[0-7]{6}", old_mode) or
                not re.fullmatch(r"[0-7]{6}", new_mode) or
                not OID.fullmatch(old_oid) or not OID.fullmatch(new_oid) or
                status not in {"A", "D", "M", "T", "U", "X", "B"}):
            raise AuditError("Unsupported Git diff record.")
        result.append(Change(decode_path(records[i+1]), status, old_mode, new_mode, new_oid))
    return result

def worktree_file(root: Path, path: str, limit: int) -> tuple[str, int, bytes | None]:
    """Read only a regular POSIX file; never follow a symlink in any path component."""
    validate_path(path)
    if not hasattr(os, "O_NOFOLLOW") or os.open not in os.supports_dir_fd:
        raise AuditError("Safe worktree reads require POSIX dirfd and O_NOFOLLOW support.")
    dirflags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(root, dirflags)
    try:
        parts = path.split("/")
        for component in parts[:-1]:
            nxt = os.open(component, dirflags, dir_fd=fd)
            os.close(fd)
            fd = nxt
        info = os.stat(parts[-1], dir_fd=fd, follow_symlinks=False)
        if not stat.S_ISREG(info.st_mode):
            return "special", 0, None
        if info.st_size > limit:
            return "regular", info.st_size, None
        # O_NONBLOCK prevents a raced replacement with a FIFO from blocking open.
        f = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        with os.fdopen(f, "rb") as stream:
            before = os.fstat(stream.fileno())
            if not stat.S_ISREG(before.st_mode):
                return "special", 0, None
            if before.st_size > limit:
                return "regular", before.st_size, None
            data = stream.read(limit + 1)
            after = os.fstat(stream.fileno())
        signature = lambda s: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
        if signature(info) != signature(before) or signature(before) != signature(after):
            raise AuditError("Worktree file changed during audit.")
        if len(data) > limit or len(data) != after.st_size:
            raise AuditError("Worktree file size changed during audit.")
        return "regular", len(data), data
    except OSError as error:
        raise AuditError("Worktree path unreadable or replaced during audit.") from error
    finally:
        os.close(fd)
