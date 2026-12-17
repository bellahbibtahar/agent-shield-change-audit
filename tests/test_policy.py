import json
import unittest

from agent_shield.policy import Policy, PolicyError, matches

class PolicyTests(unittest.TestCase):
    def test_defaults_round_trip(self):
        p = Policy()
        self.assertEqual(Policy.from_json(p.canonical()), p)
        self.assertEqual(Policy.from_json(p.canonical()).digest(), p.digest())

    def test_policy_partial_override(self):
        p = Policy.from_json(b'{"allow_deletions":true,"max_file_bytes":100}')
        self.assertTrue(p.allow_deletions)
        self.assertEqual(p.max_file_bytes, 100)
        self.assertEqual(p.deny_paths, Policy().deny_paths)

    def test_invalid_values(self):
        cases = [
            b'[]', b'bad', b'{"schema_version":2}', b'{"schema_version":true}',
            b'{"allow_binary":1}', b'{"max_changed_paths":false}', b'{"max_file_bytes":0}',
            b'{"max_total_bytes":999999999999}', b'{"extra":true}', b'{"allowed_paths":"src/*"}',
            b'{"deny_paths":["../x"]}', b'{"deny_paths":["/absolute"]}', b'{"deny_paths":[""]}',
            b'{"deny_paths":[7]}', b'{"max_file_bytes":10,"max_file_bytes":20}',
            b'{"scan_secrets":"false"}', b'x' * 65537,
        ]
        for case in cases:
            with self.subTest(case=case[:50]), self.assertRaises(PolicyError):
                Policy.from_json(case)

    def test_pattern_semantics(self):
        self.assertTrue(matches("src/a/b.py", ("src/*",)))
        self.assertFalse(matches("SRC/a.py", ("src/*",)))
        self.assertTrue(matches(".github/workflows/build.yml", Policy().deny_paths))
