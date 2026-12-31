import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from mcp_config_review import core


class ReviewTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def config(self, filename, values):
        p = self.root / filename
        p.write_text(json.dumps(values), encoding="utf-8")
        return p

    def servers(self, left, right):
        a = core.load_config(self.config("baseline.json", {"mcpServers": left}))
        b = core.load_config(self.config("proposed.json", {"mcpServers": right}))
        return core.review(a, b)

    def test_change_to_secret_is_reported_but_neither_secret_is_in_output(self):
        r = self.servers({"private-host-name": {"command": "sensitive_path", "env": {"API_KEY": "TEST_OLD_123"}}},
                         {"private-host-name": {"command": "sensitive_path", "env": {"API_KEY": "TEST_NEW_456"}}})
        self.assertEqual(r["summary"]["changed"], 1)
        self.assertEqual(r["entries"][0]["changed_fields"], ["environment"])
        self.assertEqual(r["entries"][0]["flags_after"], ["REVIEW_LITERAL_SENSITIVE_ENV"])
        for token in ("private-host-name", "sensitive_path", "API_KEY", "TEST_OLD_123", "TEST_NEW_456"):
            self.assertNotIn(token, json.dumps(r))

    def test_no_names_or_values_in_any_report_field(self):
        unique = "SENSITIVE_MARKER_3873"
        r = self.servers({}, {unique: {"command": unique, "args": [unique],
                                        "cwd": unique, "other": {unique: unique}}})
        self.assertNotIn(unique, json.dumps(r))
        self.assertEqual(r["summary"]["added"], 1)
        self.assertEqual(r["entries"][0]["server"], 1)

    def test_map_order_does_not_matter(self):
        a = {"s": {"command": "node", "env": {"A": "1", "B": "2"}}}
        b = {"s": {"env": {"B": "2", "A": "1"}, "command": "node"}}
        r = self.servers(a, b)
        self.assertEqual(r["summary"]["unchanged"], 1)
        self.assertFalse(core.needs_review(r))

    def test_argument_order_matters(self):
        r = self.servers({"a": {"command": "node", "args": ["one", "two"]}},
                         {"a": {"command": "node", "args": ["two", "one"]}})
        self.assertEqual(r["entries"][0]["changed_fields"], ["arguments"])

    def test_boolean_diff_is_not_equal_to_number(self):
        r = self.servers({"a": {"command": "node", "custom": True}},
                         {"a": {"command": "node", "custom": 1}})
        self.assertEqual(r["entries"][0]["changed_fields"], ["other_settings"])

    def test_add_remove_change(self):
        r = self.servers({"b": {"command": "node"}, "c": {"command": "node"}, "d": {"command": "node"}},
                         {"a": {"command": "node"}, "c": {"command": "python"}, "d": {"command": "node"}})
        self.assertEqual(r["summary"], {"added": 1, "removed": 1, "changed": 1, "unchanged": 1})
        self.assertEqual([e["status"] for e in r["entries"]], ["added", "removed", "changed", "unchanged"])

    def test_remote_http_not_loopback(self):
        for value in ("http://example.invalid/mcp", "http://localhost.evil.invalid/mcp",
                      "http://192.0.2.1/mcp"):
            with self.subTest(value=value):
                self.assertIn("REVIEW_HTTP_NON_LOOPBACK", core.risk_flags({"url": value}))

    def test_loopback_http_is_a_valid_development_case(self):
        for value in ("http://127.0.0.1:8080/mcp", "http://localhost/mcp", "http://[::1]/mcp"):
            self.assertNotIn("REVIEW_HTTP_NON_LOOPBACK", core.risk_flags({"url": value}))

    def test_userinfo_and_query_do_not_echo_credentials(self):
        r = self.servers({}, {"a": {"url": "https://test-user:test-pw@example.invalid/?secret=VALUE"}})
        e = r["entries"][0]
        self.assertEqual(e["new_flags"], ["REVIEW_URL_QUERY", "REVIEW_URL_USERINFO"])
        for value in ("test-user", "test-pw", "VALUE", "example.invalid"):
            self.assertNotIn(value, json.dumps(r))

    def test_malformed_url(self):
        for value in ("not a url", "https://[malformed", "https://example.invalid:invalid/mcp"):
            self.assertIn("REVIEW_URL_FORMAT", core.risk_flags({"url": value}))

    def test_references_do_not_count_as_literal_tokens(self):
        settings = {"command": "node", "env": {
            "API_TOKEN": "${API_TOKEN}", "PASSWORD": "${env:PASS}", "API_KEY": "${input:api-key}"},
            "headers": {"Authorization": "Bearer ${TOKEN}"}}
        self.assertEqual(core.risk_flags(settings), [])

    def test_shell_wildcard_sandbox_and_environment_file_flags(self):
        flags = core.risk_flags({"command": r"C:\Windows\System32\cmd.exe",
                                 "tools": ["*"], "sandboxEnabled": False, "envFile": ".env"})
        for flag in ("REVIEW_SHELL_LAUNCHER", "REVIEW_WILDCARD_TOOLS",
                     "REVIEW_EXPLICIT_SANDBOX_DISABLED", "REVIEW_ENVIRONMENT_FILE"):
            self.assertIn(flag, flags)

    def test_new_flags_excludes_existing_ones(self):
        r = self.servers({"a": {"url": "http://example.invalid/mcp"}},
                         {"a": {"url": "http://example.invalid/mcp", "tools": ["*"]}})
        self.assertEqual(r["entries"][0]["new_flags"], ["REVIEW_WILDCARD_TOOLS"])

    def test_identical_but_flagged_requires_review(self):
        a = {"a": {"url": "http://example.invalid/mcp"}}
        r = self.servers(a, a)
        self.assertTrue(core.needs_review(r))

    def test_vscode_and_toml_inputs_compare(self):
        js = core.load_config(self.config("vscode.json", {"servers": {"docs": {"command": "node", "args": ["one"]}}}))
        p = self.root / "config.toml"
        p.write_text('[mcp_servers.docs]\ncommand = "node"\nargs = ["one"]\n', encoding="utf-8")
        toml = core.load_config(p)
        self.assertEqual(core.review(js, toml)["summary"]["unchanged"], 1)

    def test_duplicate_json_keys_rejected_without_echo(self):
        p = self.root / "duplicate.json"
        p.write_text('{"mcpServers":{"SENSITIVE":{"command":"node","command":"python"}}}')
        with self.assertRaisesRegex(core.ConfigError, "^duplicate JSON key$"):
            core.load_config(p)

    def test_ambiguous_map_rejected(self):
        p = self.config("ambiguous.json", {"mcpServers": {}, "servers": {}})
        with self.assertRaises(core.ConfigError):
            core.load_config(p)

    def test_invalid_inputs_rejected(self):
        for obj in ([], {}, {"mcpServers": []}, {"mcpServers": {"s": 1}},
                    {"mcpServers": {"s": {"env": {}}}},
                    {"mcpServers": {"s": {"command": "node", "args": [12]}}},
                    {"mcpServers": {"s": {"command": "node", "env": {"TOKEN": 12}}}},
                    {"mcpServers": {"s": {"command": "node", "url": "https://example.invalid"}}}):
            with self.subTest(obj=obj):
                with self.assertRaises(core.ConfigError):
                    core.load_config(self.config("bad.json", obj))

    def test_nonfinite_and_large_input_rejected(self):
        p = self.root / "invalid.json"
        for input_text in ('{"mcpServers":{"a":{"command":"node","x":NaN}}}',
                           '{"mcpServers":{"a":{"command":"node","x":1e9999}}}',
                           " " * (core.MAX_BYTES + 1)):
            p.write_text(input_text)
            with self.assertRaises(core.ConfigError):
                core.load_config(p)

    def test_deep_nesting_rejected(self):
        obj = 0
        for _ in range(core.MAX_DEPTH + 1):
            obj = [obj]
        p = self.config("deep.json", {"mcpServers": {"s": {"command": "node", "x": obj}}})
        with self.assertRaises(core.ConfigError):
            core.load_config(p)

    def test_cli_exit_codes_no_source_mutation(self):
        a = self.config("before.json", {"mcpServers": {"a": {"command": "node"}}})
        b = self.config("after.json", {"mcpServers": {"a": {"command": "node", "args": ["FAKE_SECRET_VALUE"]}}})
        before_bytes = a.read_bytes(), b.read_bytes()
        cmd = [sys.executable, "-m", "mcp_config_review"]
        unchanged = subprocess.run(cmd + [str(a), str(a), "--json"], capture_output=True, text=True)
        self.assertEqual(unchanged.returncode, 0, unchanged.stderr)
        changed = subprocess.run(cmd + [str(a), str(b), "--json"], capture_output=True, text=True)
        self.assertEqual(changed.returncode, 1, changed.stderr)
        self.assertEqual(json.loads(changed.stdout)["summary"]["changed"], 1)
        self.assertNotIn("FAKE_SECRET_VALUE", changed.stdout)
        malformed = self.root / "secret-file-name.json"
        malformed.write_text('{"TOKEN": "MUST_NOT_ECHO"')
        failure = subprocess.run(cmd + [str(a), str(malformed)], capture_output=True, text=True)
        self.assertEqual(failure.returncode, 2, failure.stderr)
        self.assertNotIn("MUST_NOT_ECHO", failure.stderr)
        self.assertNotIn("secret-file-name", failure.stderr)
        self.assertEqual((a.read_bytes(), b.read_bytes()), before_bytes)

    def test_no_execution_or_network(self):
        from mcp_config_review.__main__ import main
        a = self.config("a.json", {"mcpServers": {"a": {"command": "node", "args": ["file.js"]}}})
        b = self.config("b.json", {"mcpServers": {"a": {"url": "https://example.invalid/mcp"}}})
        with patch("subprocess.run", side_effect=AssertionError("process attempted")), \
             patch("socket.create_connection", side_effect=AssertionError("network attempted")), \
             patch("socket.socket", side_effect=AssertionError("network attempted")):
            with patch("builtins.print"):
                self.assertEqual(main([str(a), str(b)]), 1)


if __name__ == "__main__":
    unittest.main()
