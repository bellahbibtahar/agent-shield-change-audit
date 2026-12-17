import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from agent_shield.cli import main
from agent_shield.gitops import AuditError, parse_raw, validate_path, worktree_file
from agent_shield.policy import Policy

class RepoTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.parent = Path(self.temp.name)
        self.root = self.parent / "repo"
        self.root.mkdir()
        self.git("init", "-q")
        self.git("config", "user.email", "test@example.invalid")
        self.git("config", "user.name", "Test")
        self.write("src/main.py", "print('safe')\n")
        self.write("baseline-policy.json", '{"allowed_paths":["src/*"],"scan_secrets":true}')
        self.git("add", ".")
        self.git("commit", "-qm", "baseline")
        self.base = self.git("rev-parse", "HEAD").strip()

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.root), *args], text=True,
                                       stderr=subprocess.PIPE)

    def write(self, name, content):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")

    def run_audit(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            status = main(["audit", "--repo", str(self.root), "--format", "json", *args])
        return status, json.loads(out.getvalue())

    def codes(self, report):
        return {f["code"] for f in report["findings"]}

    def external(self, **fields):
        path = self.parent / "policy.json"
        path.write_text(json.dumps(fields), encoding="utf-8")
        return ["--policy", str(path)]

    def test_clean(self):
        code, report = self.run_audit()
        self.assertEqual(code, 0)
        self.assertEqual(report["changed_paths"], 0)
        self.assertEqual(report["base"], self.base)

    def test_safe_modify_and_add(self):
        self.write("src/main.py", "print('fixed')\n")
        self.write("src/new.py", "x = 1\n")
        code, report = self.run_audit()
        self.assertEqual((code, report["changed_paths"]), (0, 2))
        self.assertTrue(all(len(f["sha256"]) == 64 for f in report["files"]))

    def test_protected_workflow(self):
        self.write(".github/workflows/ci.yml", "name: risky\n")
        code, report = self.run_audit()
        self.assertEqual(code, 1)
        self.assertIn("PROTECTED_PATH", self.codes(report))

    def test_credential_file(self):
        self.write("src/.env", "nothing sensitive")
        code, report = self.run_audit()
        self.assertEqual(code, 1)
        self.assertIn("PROTECTED_PATH", self.codes(report))

    def test_secret_report_does_not_include_secret(self):
        token = "ghp_" + "A" * 36
        self.write("src/config.py", f'key = "{token}"')
        code, report = self.run_audit()
        self.assertEqual(code, 1)
        self.assertIn("POTENTIAL_SECRET_GITHUB_TOKEN", self.codes(report))
        self.assertNotIn(token, json.dumps(report))

    def test_secret_formats(self):
        samples = (
            ("PRIVATE_KEY", b"-----BEGIN RSA PRIVATE KEY-----"),
            ("AWS_ACCESS_KEY_ID", b"AKIA" + b"A"*16),
            ("STRIPE_LIVE_KEY", b"sk_live_" + b"A"*24),
            ("OPENAI_API_KEY", b"sk-proj-" + b"A"*44),
        )
        for name, value in samples:
            with self.subTest(name=name):
                self.write("src/example.txt", value)
                code, report = self.run_audit()
                self.assertEqual(code, 1)
                self.assertIn("POTENTIAL_SECRET_" + name, self.codes(report))
                self.assertNotIn(value.decode(), json.dumps(report))

    def test_warning_and_strict(self):
        self.write("requirements.txt", "")
        code, report = self.run_audit()
        self.assertEqual(code, 0)
        self.assertIn("REVIEW_SENSITIVE_PATH", self.codes(report))
        self.assertEqual(self.run_audit("--warnings-as-errors")[0], 1)

    def test_deletion(self):
        (self.root / "src/main.py").unlink()
        code, report = self.run_audit()
        self.assertEqual(code, 1)
        self.assertIn("DELETION_NOT_ALLOWED", self.codes(report))
        self.assertEqual(self.run_audit(*self.external(allow_deletions=True))[0], 0)

    def test_rename_is_delete_and_add(self):
        self.git("mv", "src/main.py", "src/moved.py")
        code, report = self.run_audit("--staged")
        self.assertEqual(code, 1)
        self.assertEqual({x["status"] for x in report["files"]}, {"A", "D"})

    def test_trusted_policy_from_base(self):
        self.write("baseline-policy.json", '{"allowed_paths":[],"scan_secrets":false}')
        self.write("outside.txt", "outside")
        code, report = self.run_audit("--policy-from-base", "baseline-policy.json")
        self.assertEqual(code, 1)
        self.assertIn("TRUSTED_POLICY_CHANGED", self.codes(report))
        self.assertIn("OUTSIDE_ALLOWED_PATHS", self.codes(report))
        self.assertEqual(report["policy_source"], "trusted-base")

    def test_custom_policy_from_worktree_rejected(self):
        code, report = self.run_audit("--policy", str(self.root / "baseline-policy.json"))
        self.assertEqual(code, 2)
        self.assertEqual(report["decision"], "error")

    def test_missing_policy_is_error(self):
        self.assertEqual(self.run_audit("--policy-from-base", "missing.json")[0], 2)

    def test_allowlist(self):
        self.write("outside.txt", "x")
        code, report = self.run_audit(*self.external(allowed_paths=["src/*"]))
        self.assertEqual(code, 1)
        self.assertIn("OUTSIDE_ALLOWED_PATHS", self.codes(report))

    def test_no_git_index_override(self):
        self.write("src/extra.txt", "safe")
        old = os.environ.get("GIT_INDEX_FILE")
        os.environ["GIT_INDEX_FILE"] = str(self.parent / "missing-index")
        try:
            self.assertEqual(self.run_audit()[1]["changed_paths"], 1)
        finally:
            if old is None:
                os.environ.pop("GIT_INDEX_FILE")
            else:
                os.environ["GIT_INDEX_FILE"] = old

    def test_staged_uses_index_not_worktree(self):
        self.write("src/main.py", "safe index")
        self.git("add", "src/main.py")
        self.write("src/main.py", "ghp_" + "A" * 36)
        self.assertEqual(self.run_audit("--staged")[0], 0)
        self.assertEqual(self.run_audit()[0], 1)

    def test_commit_ignores_subsequent_worktree_edits(self):
        self.write("src/main.py", "safe committed")
        self.git("add", ".")
        self.git("commit", "-qm", "change")
        head = self.git("rev-parse", "HEAD").strip()
        self.write("src/main.py", "ghp_" + "A"*36)
        code, report = self.run_audit("--base", self.base, "--head", head)
        self.assertEqual(code, 0)
        self.assertEqual(report["head"], head)
        self.assertEqual(report["changed_paths"], 1)

    def test_worktree_refuses_assume_unchanged(self):
        self.git("update-index", "--assume-unchanged", "src/main.py")
        self.write("src/main.py", "ghp_" + "A"*36)
        self.assertEqual(self.run_audit()[0], 2)

    def test_worktree_refuses_skip_worktree(self):
        self.git("update-index", "--skip-worktree", "src/main.py")
        self.assertEqual(self.run_audit()[0], 2)

    def test_recreated_staged_deletion_is_scanned(self):
        self.git("rm", "src/main.py")
        self.write("src/main.py", "ghp_" + "A"*36)
        code, report = self.run_audit(*self.external(allow_deletions=True))
        self.assertEqual(code, 1)
        self.assertIn("POTENTIAL_SECRET_GITHUB_TOKEN", self.codes(report))

    def test_untracked_symlink_blocked_no_target_read(self):
        target = self.parent / "outside"
        target.write_text("ghp_" + "A"*36)
        (self.root / "src/link").symlink_to(target)
        code, report = self.run_audit()
        self.assertEqual(code, 1)
        self.assertIn("LINK_OR_SPECIAL_FILE", self.codes(report))
        self.assertNotIn("POTENTIAL_SECRET_GITHUB_TOKEN", self.codes(report))

    def test_staged_symlink_blocked(self):
        (self.root / "src/link").symlink_to("/does/not/exist")
        self.git("add", "src/link")
        code, report = self.run_audit("--staged")
        self.assertEqual(code, 1)
        self.assertIn("LINK_OR_SUBMODULE", self.codes(report))

    def test_parent_symlink_no_follow(self):
        (self.root / "alias").symlink_to(self.root / "src", target_is_directory=True)
        with self.assertRaises(AuditError):
            worktree_file(self.root, "alias/main.py", 100)

    def test_binary_policy(self):
        self.write("src/bin", b"\x00\xff")
        code, report = self.run_audit()
        self.assertEqual(code, 1)
        self.assertIn("BINARY_NOT_ALLOWED", self.codes(report))
        self.assertEqual(self.run_audit(*self.external(allow_binary=True))[0], 0)

    def test_file_size_limit(self):
        self.write("src/big", "x"*20)
        code, report = self.run_audit(*self.external(max_file_bytes=10))
        self.assertEqual(code, 1)
        self.assertIn("FILE_SIZE_LIMIT", self.codes(report))
        self.assertNotIn("sha256", report["files"][0])

    def test_total_size_limit(self):
        self.write("a", "123456")
        self.write("b", "123456")
        code, report = self.run_audit(*self.external(max_total_bytes=10))
        self.assertEqual(code, 1)
        self.assertIn("TOTAL_SCAN_BUDGET", self.codes(report))
        self.assertLessEqual(report["scanned_bytes"], 10)

    def test_too_many_paths(self):
        self.write("a", "1")
        self.write("b", "2")
        code, report = self.run_audit(*self.external(max_changed_paths=1))
        self.assertEqual(code, 1)
        self.assertEqual(report["changed_paths"], 2)
        self.assertEqual(report["reported_paths"], 1)
        self.assertIn("TOO_MANY_PATHS", self.codes(report))

    def test_weird_path_escaped_json(self):
        self.write("src/a\n\tfile", "safe")
        code, report = self.run_audit()
        self.assertEqual(code, 0)
        self.assertEqual(report["files"][0]["path"], "src/a\n\tfile")

    def test_bad_ref_fails_closed(self):
        code, report = self.run_audit("--base", "nonexistent")
        self.assertEqual(code, 2)
        self.assertEqual(report["decision"], "error")

    def test_gitignore_modification_blocked(self):
        self.write(".gitignore", "ignored.txt\n")
        self.write("ignored.txt", "ghp_"+"A"*36)
        code, report = self.run_audit()
        self.assertEqual(code, 1)
        self.assertIn("PROTECTED_PATH", self.codes(report))
        self.assertEqual({x["path"] for x in report["files"]}, {".gitignore"})

    def test_preexisting_ignored_file_not_in_scope(self):
        self.write(".gitignore", "ignored.txt\n")
        self.git("add", ".gitignore")
        self.git("commit", "-qm", "trusted ignore")
        self.write("ignored.txt", "ghp_"+"A"*36)
        code, report = self.run_audit()
        self.assertEqual(code, 0)
        self.assertEqual(report["changed_paths"], 0)

    def test_submodule_gitlink_is_blocked(self):
        self.git("update-index", "--add", "--cacheinfo", f"160000,{self.base},vendor/example")
        code, report = self.run_audit("--staged")
        self.assertEqual(code, 1)
        self.assertIn("LINK_OR_SUBMODULE", self.codes(report))

    def test_invalid_policy_fails_closed(self):
        code, report = self.run_audit(*self.external(allow_deletions="yes"))
        self.assertEqual(code, 2)
        self.assertEqual(report["decision"], "error")

    def test_nested_base_policy(self):
        self.write("config/policy.json", '{"allowed_paths":["src/*"]}')
        self.git("add", "config/policy.json")
        self.git("commit", "-qm", "trusted nested policy")
        self.write("config/policy.json", '{"allowed_paths":[]}')
        code, report = self.run_audit("--policy-from-base", "config/policy.json")
        self.assertEqual(code, 1)
        self.assertIn("TRUSTED_POLICY_CHANGED", self.codes(report))

class ParsingTests(unittest.TestCase):
    def test_malformed(self):
        for raw in (b"bad", b"invalid\0", b"junk\0file\0"):
            with self.subTest(raw=raw), self.assertRaises(AuditError):
                parse_raw(raw)

    def test_unsafe_paths(self):
        for path in ("", "/etc/passwd", "a/../b", "./x", "a//b", "a\x00b"):
            with self.subTest(path=path), self.assertRaises(AuditError):
                validate_path(path)

if __name__ == "__main__":
    unittest.main()
