"""Strict policy validation and path matching. No third-party dependencies."""
from __future__ import annotations

import fnmatch
import hashlib
import json
from dataclasses import asdict, dataclass, fields
from typing import Any

DEFAULT_DENY = (
    ".github/workflows/*", ".github/actions/*", ".gitmodules",
    ".gitignore", "*/.gitignore", ".gitattributes", "*/.gitattributes",
    ".env", ".env.*", "*/.env", "*/.env.*", "*.pem", "*.key",
    "agent-shield.json", "*/agent-shield.json",
)
DEFAULT_WARN = (
    "pyproject.toml", "*/pyproject.toml", "requirements*.txt", "*/requirements*.txt",
    "package.json", "*/package.json", "package-lock.json", "*/package-lock.json",
    "poetry.lock", "*/poetry.lock", "uv.lock", "*/uv.lock", "Dockerfile", "*/Dockerfile",
    "Cargo.toml", "*/Cargo.toml", "Cargo.lock", "*/Cargo.lock",
    "go.mod", "*/go.mod", "go.sum", "*/go.sum", "*.lock",
)

class PolicyError(ValueError):
    """Malformed or unsafe policy."""

@dataclass(frozen=True)
class Policy:
    schema_version: int = 1
    deny_paths: tuple[str, ...] = DEFAULT_DENY
    warn_paths: tuple[str, ...] = DEFAULT_WARN
    allowed_paths: tuple[str, ...] = ()
    allow_deletions: bool = False
    allow_binary: bool = False
    scan_secrets: bool = True
    max_changed_paths: int = 100
    max_file_bytes: int = 1_048_576
    max_total_bytes: int = 8_388_608

    @classmethod
    def from_json(cls, raw: bytes) -> Policy:
        if len(raw) > 65_536:
            raise PolicyError("Policy exceeds 64 KiB.")
        def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
            out: dict[str, Any] = {}
            for k, v in items:
                if k in out:
                    raise PolicyError(f"Duplicate policy key: {k!r}")
                out[k] = v
            return out
        try:
            obj = json.loads(raw, object_pairs_hook=pairs)
        except (ValueError, UnicodeError, RecursionError) as error:
            raise PolicyError("Invalid policy JSON.") from error
        if not isinstance(obj, dict):
            raise PolicyError("Policy must be a JSON object.")
        unknown = set(obj) - {f.name for f in fields(cls)}
        if unknown:
            raise PolicyError("Unknown policy fields.")
        if type(obj.get("schema_version", 1)) is not int or obj.get("schema_version", 1) != 1:
            raise PolicyError("Unsupported policy schema.")
        for k in ("deny_paths", "warn_paths", "allowed_paths"):
            if k in obj:
                vals = obj[k]
                if (not isinstance(vals, list) or len(vals) > 256 or
                    any(not isinstance(v, str) or not v or len(v) > 512 or
                        "\x00" in v or v.startswith("/") or ".." in v.split("/")
                        for v in vals)):
                    raise PolicyError(f"Invalid pattern list: {k}")
                obj[k] = tuple(vals)
        for k in ("allow_deletions", "allow_binary", "scan_secrets"):
            if k in obj and type(obj[k]) is not bool:
                raise PolicyError(f"{k} must be boolean.")
        bounds = {
            "max_changed_paths": (1, 10_000),
            "max_file_bytes": (1, 16 * 1024 * 1024),
            "max_total_bytes": (1, 128 * 1024 * 1024),
        }
        for k, (lo, hi) in bounds.items():
            if k in obj and (type(obj[k]) is not int or not lo <= obj[k] <= hi):
                raise PolicyError(f"{k} must be an integer between {lo} and {hi}.")
        return cls(**obj)

    def canonical(self) -> bytes:
        return json.dumps(asdict(self), sort_keys=True, separators=(",", ":"),
                          ensure_ascii=True).encode("ascii")

    def digest(self) -> str:
        return hashlib.sha256(self.canonical()).hexdigest()

def matches(path: str, patterns: tuple[str, ...]) -> bool:
    """Case-sensitive fnmatch syntax; '*' also matches '/'."""
    return any(fnmatch.fnmatchcase(path, pattern) for pattern in patterns)
