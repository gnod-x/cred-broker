import base64
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cred_broker import providers
from cred_broker.execution import ExecutionBudget, ExecutionTimeout


class ProviderTests(unittest.TestCase):
    def test_connection_schema_matches_validator_and_contains_no_values(self):
        for provider, (required, optional, secret_required, secret_optional) in providers.FIELDS.items():
            schema = providers.connection_schema(provider)
            self.assertIn("auth_mode", schema)
            settings = schema["settings"]
            self.assertEqual(set(settings["properties"]), set(required) | set(optional))
            self.assertEqual(set(settings["required"]), set(required))
            self.assertFalse(settings["additionalProperties"])
            secret = schema["secret"]
            expected_secret = set() if provider == "gmail" else set(secret_required) | set(secret_optional)
            self.assertEqual(set(secret["properties"]), expected_secret)
            self.assertEqual(set(secret["required"]), set() if provider == "gmail" else set(secret_required))
            self.assertFalse(secret["additionalProperties"])
            for name, field in secret["properties"].items():
                self.assertTrue(field["writeOnly"], name)
            serialized = json.dumps(schema)
            for value in ("fake-secret", "ibk_fake123", "private material", "refresh_token"):
                self.assertNotIn(value, serialized)
            self.assertTrue(schema["resource_constraints"]["source"])
            self.assertNotEqual(schema["resource_constraints"]["items"].get("pattern"), "configured-host-and-port")
            self.assertTrue(schema["tools"])
            for tool in schema["tools"]:
                self.assertFalse(tool["inputSchema"]["additionalProperties"])
                self.assertIn("resource", tool["inputSchema"]["required"])

    def test_schema_text_boundaries_and_validator_normalization(self):
        ssh = providers.connection_schema("ssh")
        settings = {"host": "a" * 256, "port": "65535", "user": "reader",
                    "host_key": "ssh-ed25519 ZmFrZQ==", "services": ["one.service", "one.service"]}
        with patch("cred_broker.providers.ssh_exec.load_private_key"):
            normalized, _ = providers.validate_connection("ssh", settings, {"private_key": "fixture"})
        resource = providers.resource_list("ssh", normalized)[0]["id"]
        self.assertEqual(len(resource), 262)
        self.assertGreaterEqual(ssh["resource_constraints"]["items"]["maxLength"], len(resource))
        self.assertNotIn("uniqueItems", ssh["settings"]["properties"]["services"])
        self.assertEqual(normalized["services"], ["one.service"])
        email = providers.connection_schema("gmail")["settings"]["properties"]["email"]
        self.assertIsNotNone(re.search(email["not"]["pattern"], "a\x00@b"))
        with self.assertRaises(ValueError):
            providers.validate_connection("gmail", {"email": "a\x00@b"},
                                          {"client_id": "fixture", "client_secret": "fixture", "refresh_token": "fixture"})
        host = ssh["settings"]["properties"]["host"]
        self.assertEqual(host["maxLength"], 256)
        for bad in ("!valid.example", "valid.example!", "valid.example\n"):
            self.assertIsNone(re.search(host["pattern"], bad))
            with patch("cred_broker.providers.ssh_exec.load_private_key"):
                with self.assertRaises(ValueError):
                    providers.validate_connection("ssh", {**settings, "host": bad}, {"private_key": "fixture"})
        numeric_string = ssh["settings"]["properties"]["port"]["oneOf"][1]
        self.assertEqual(numeric_string["serverValidation"]["numericMaximum"], 65535)
        with patch("cred_broker.providers.ssh_exec.load_private_key"):
            with self.assertRaises(ValueError):
                providers.validate_connection("ssh", {**settings, "port": "65536"}, {"private_key": "fixture"})

    def test_ssh_private_key_is_prevalidated(self):
        settings = {"host": "ssh.example.test", "port": 22, "user": "reader",
                    "host_key": "ssh-ed25519 ZmFrZQ==", "services": ["sample.service"]}
        with patch("cred_broker.providers.ssh_exec.load_private_key",
                   side_effect=providers.ssh_exec.SSHError("synthetic-private-key", "invalid_private_key")):
            with self.assertRaisesRegex(providers.InvalidSSHPrivateKey, "Invalid SSH private key") as invalid:
                providers.validate_private_key("ssh", {"private_key": "fixture"})
        self.assertEqual(invalid.exception.code, "invalid_private_key")

    def test_ssh_key_preflight_accepts_plain_and_rejects_bad_or_encrypted(self):
        key = ed25519.Ed25519PrivateKey.generate()
        plain = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                  serialization.NoEncryption()).decode()
        encrypted = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                      serialization.BestAvailableEncryption(b"fixture-passphrase")).decode()
        providers.validate_private_key("ssh", {"private_key": plain})
        with self.assertRaises(providers.InvalidSSHPrivateKey) as invalid:
            providers.validate_private_key("ssh", {"private_key": "not a private key"})
        self.assertEqual(invalid.exception.code, "invalid_private_key")
        with self.assertRaises(providers.InvalidSSHPrivateKey) as encrypted_error:
            providers.validate_private_key("ssh", {"private_key": encrypted})
        self.assertEqual(encrypted_error.exception.code, "encrypted_private_key")

    def test_schema_secret_and_conditional_tool_boundaries(self):
        schema = providers.connection_schema("instabox")
        field = schema["secret"]["properties"]["read_key"]
        for key in ("ibk_" + "a" * 252, "ibk_" + "a" * 253, "ibk_valid\n", "xibk_valid"):
            accepted = len(key) <= field["maxLength"] and re.search(field["pattern"], key) is not None
            try:
                providers.validate_connection("instabox", {"machines": ["one"]}, {"read_key": key})
                valid = True
            except ValueError:
                valid = False
            self.assertEqual(accepted, valid, repr(key))
        diagnostic = next(tool for tool in schema["tools"] if tool["name"] == "instabox_diagnostics")
        self.assertEqual(diagnostic["requires_secret"], ["diagnostic_key"])
        self.assertNotIn("instabox_diagnostics", [tool["name"] for tool in providers.tool_specs("instabox", {"machines": ["one"]})])
        private = providers.connection_schema("ssh")["secret"]["properties"]["private_key"]
        self.assertIsNotNone(re.search(private["pattern"], "line one\nline two"))
        self.assertIsNone(re.search(private["pattern"], "line\x00two"))
        self.assertEqual(private["minLength"], 1)
        self.assertEqual(private["maxLength"], 32768)

    def test_tool_schema_reports_runtime_string_constraints_and_is_independent(self):
        gmail = providers.connection_schema("gmail")
        read = next(tool for tool in gmail["tools"] if tool["name"] == "gmail_read")
        message = read["inputSchema"]["properties"]["message_id"]
        for bad in ("id!", "id\n", "a" * 129):
            self.assertIsNone(re.search(message["pattern"], bad))
        query = gmail["tools"][0]["inputSchema"]["properties"]["query"]
        self.assertEqual(query["minLength"], 1)
        self.assertEqual(query["maxLength"], 256)
        query["maxLength"] = 1
        self.assertEqual(providers.connection_schema("gmail")["tools"][0]["inputSchema"]["properties"]["query"]["maxLength"], 256)
        self.assertEqual(providers.TOOLS["gmail"]["search"][1]["query"]["maxLength"], 256)

    def test_connection_schema_rejects_future_provider(self):
        with self.assertRaises(ValueError):
            providers.connection_schema("feishu")
        with self.assertRaises(ValueError):
            providers.connection_schema("unknown")

    def test_gmail_schema_and_argument_bounds_match_execution(self):
        settings = {"email": "reader@example.test"}
        secret = {"client_id": "fake-client", "client_secret": "fake-secret", "refresh_token": "fake-refresh"}
        schema = providers.tool_specs("gmail", settings)[0]["inputSchema"]["properties"]
        self.assertEqual(schema["limit"]["maximum"], 25)
        self.assertEqual(schema["query"]["maxLength"], 256)
        with patch("cred_broker.provider_gmail.call") as execute:
            for args in ({"query": "x", "limit": 26}, {"query": "x" * 257}):
                with self.assertRaises(ValueError):
                    providers.call("gmail", "gmail_search", settings["email"], args, settings, secret)
            execute.assert_not_called()

    def test_instabox_uses_only_read_key_and_fixed_query(self):
        settings = {"machines": ["sample"]}
        secret = {"read_key": "ibk_fake123", "diagnostic_key": "ibk_fake456"}
        response = b'{"machine":{"id":"abc","name":"sample","state":"running","metadata":{"key":"ibk_fake123"}}}'
        with patch("cred_broker.providers._process", return_value=(0, response)) as process:
            result = providers.call("instabox", "instabox_describe", "sample", {}, settings, secret)
            argv, env = process.call_args.args
            self.assertEqual(argv[1:], ["--server", "https://api.instabox.sh", "get", "sample", "--json"])
            self.assertEqual(env["INSTABOX_API_KEY"], secret["read_key"])
            self.assertFalse(Path(env["HOME"]).exists())
            self.assertEqual(result, {"id": "abc", "name": "sample", "state": "running"})
            with self.assertRaises(PermissionError):
                providers.call("instabox", "describe", "other", {}, settings, secret)
            with self.assertRaises(PermissionError):
                providers.call("instabox", "exec", "sample", {}, settings, secret)
            process.assert_called_once()


    def test_instabox_diagnostics_has_separate_key_and_fixed_commands(self):
        settings = {"machines": ["sample"]}
        secret = {"read_key": "ibk_fake123", "diagnostic_key": "ibk_fake456"}
        self.assertNotIn("instabox_diagnostics", [s["name"] for s in providers.tool_specs("instabox", settings)])
        self.assertIn("instabox_diagnostics", [s["name"] for s in providers.tool_specs("instabox", settings, secret)])
        response = b'{"stdout":"ibk_fake456","stderr":"","exitCode":0,"truncated":false}'
        with patch("cred_broker.providers._process", return_value=(0, response)) as process:
            for action, argv_end in [("uptime", ["/usr/bin/uptime"]), ("disk", ["/usr/bin/df", "-h", "/data"]), ("memory", ["/usr/bin/free", "-m"])]:
                result = providers.call("instabox", "instabox_diagnostics", "sample", {"action": action}, settings, secret)
                argv, env = process.call_args.args
                self.assertEqual(argv[1:], ["--server", "https://api.instabox.sh", "exec", "sample", "--json", "--timeout", "8", "--", *argv_end])
                self.assertEqual(env["INSTABOX_API_KEY"], secret["diagnostic_key"])
                self.assertEqual(result["stdout"], "***")
            for arguments in ({"action": "uptime; id"}, {"action": "disk", "argv": ["id"]}):
                with self.assertRaises(ValueError):
                    providers.call("instabox", "diagnostics", "sample", arguments, settings, secret)
            with self.assertRaises(PermissionError):
                providers.call("instabox", "diagnostics", "other", {"action": "disk"}, settings, secret)
            with self.assertRaises(PermissionError):
                providers.call("instabox", "diagnostics", "sample", {"action": "disk"}, settings, {"read_key": secret["read_key"]})
            self.assertEqual(process.call_count, 3)

    def test_redaction_replaces_only_exact_credentials(self):
        secret = {"private_key": "BEGIN\nprivate material\nEND"}
        result = providers._redact({"token": "ordinary text", "body": "BEGIN a story END", "privateKey": "unrelated", "actual": secret["private_key"]}, secret)
        self.assertEqual(result, {"token": "ordinary text", "body": "BEGIN a story END", "privateKey": "unrelated", "actual": "***"})

    def test_ssh_checks_exact_unit_and_sanitizes_response(self):
        settings = {"host": "ssh.example.test", "port": 2222, "user": "diagnostics",
                    "host_key": "ssh-ed25519 ZmFrZQ==", "services": ["sample.service"]}
        secret = {"private_key": "fake-key-for-test"}
        resource = "ssh.example.test:2222"
        with patch("cred_broker.providers._process", return_value=(0, b"fake-key-for-test")) as process:
            result = providers.call("ssh", "ssh_logs", resource, {"unit": "sample.service", "lines": 4}, settings, secret)
            argv, _ = process.call_args.args
            self.assertIn("-oStrictHostKeyChecking=yes", argv)
            self.assertIn("-oIdentitiesOnly=yes", argv)
            self.assertIn("--lines=4 --unit=sample.service", argv[-1])
            self.assertEqual(result["stdout"], "***")
            for unit in ("other.service", "sample.service; id"):
                with self.assertRaises((ValueError, PermissionError)):
                    providers.call("ssh", "logs", resource, {"unit": unit}, settings, secret)
            with self.assertRaises(ValueError):
                providers.call("ssh", "logs", resource, {"unit": "sample.service", "lines": True}, settings, secret)
            process.assert_called_once()

    def test_provider_result_budget_rejects_oversized_payload(self):
        settings = {"host": "ssh.example.test", "port": 2222, "user": "diagnostics",
                    "host_key": "ssh-ed25519 ZmFrZQ==", "services": ["sample.service"]}
        secret = {"private_key": "fake-key-for-test"}
        with patch("cred_broker.providers._ssh_call", return_value={"stdout": "x" * providers.RESULT_LIMIT}):
            with self.assertRaisesRegex(RuntimeError, "result exceeded"):
                providers.call("ssh", "ssh_logs", "ssh.example.test:2222",
                               {"unit": "sample.service", "lines": 4}, settings, secret)

    def test_execution_budget_is_absolute_and_provider_process_honors_it(self):
        budget = ExecutionBudget(0.05)
        with self.assertRaises(ExecutionTimeout):
            budget.timeout(1)
            time.sleep(0.08)
            budget.remaining()
        with self.assertRaises(ExecutionTimeout):
            providers._process([sys.executable, "-c", "import time; time.sleep(2)"],
                               {"PATH": os.environ.get("PATH", "")}, timeout=5,
                               budget=ExecutionBudget(0.05))

    def test_process_timeout_kills_group_after_leader_exits_with_stdout_inheritor(self):
        with tempfile.TemporaryDirectory() as root:
            pid_file = Path(root) / "child.pid"
            child_code = "import time; time.sleep(30)"
            parent_code = (
                "import subprocess,sys; "
                "child=subprocess.Popen([sys.executable,'-c',sys.argv[1]]); "
                "open(sys.argv[2],'w').write(str(child.pid)); "
                "print('leader-exit', flush=True)"
            )
            with self.assertRaisesRegex(RuntimeError, "timed out"):
                providers._process([sys.executable, "-c", parent_code, child_code, str(pid_file)],
                                   {"PATH": os.environ.get("PATH", "")}, timeout=0.3)
            child_pid = int(pid_file.read_text())
            deadline = time.monotonic() + 2
            while time.monotonic() < deadline:
                try:
                    stat = Path(f"/proc/{child_pid}/stat").read_text()
                except (FileNotFoundError, ProcessLookupError):
                    break
                state = stat.rsplit(") ", 1)[-1][:1]
                if state == "Z":
                    break
                time.sleep(0.02)
            else:
                self.fail("descendant holding stdout survived process-group cleanup")

    def test_process_output_limit_kills_process_group_and_handles_missing_group(self):
        with tempfile.TemporaryDirectory() as root:
            pid_file = Path(root) / "child.pid"
            child_code = "import time; time.sleep(30)"
            parent_code = (
                "import subprocess,sys; "
                "child=subprocess.Popen([sys.executable,'-c',sys.argv[1]]); "
                "open(sys.argv[2],'w').write(str(child.pid)); "
                "sys.stdout.write('x'*70000); sys.stdout.flush()"
            )
            with self.assertRaisesRegex(RuntimeError, "output exceeded"):
                providers._process([sys.executable, "-c", parent_code, child_code, str(pid_file)],
                                   {"PATH": os.environ.get("PATH", "")}, timeout=5)
            child_pid = int(pid_file.read_text())
            deadline = time.monotonic() + 2
            while time.monotonic() < deadline:
                try:
                    stat = Path(f"/proc/{child_pid}/stat").read_text()
                except (FileNotFoundError, ProcessLookupError):
                    break
                if stat.rsplit(") ", 1)[-1][:1] == "Z":
                    break
                time.sleep(0.02)
            else:
                self.fail("descendant survived output-limit cleanup")

        with patch("cred_broker.providers.os.killpg", side_effect=ProcessLookupError):
            code, output = providers._process([sys.executable, "-c", "print('done')"],
                                              {"PATH": os.environ.get("PATH", "")}, timeout=2)
        self.assertEqual(code, 0)
        self.assertEqual(output, b"done\n")

    def test_github_app_signing_repository_permissions_and_projection(self):
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        secret = {"private_key": private_key.private_bytes(serialization.Encoding.PEM,
                  serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()).decode()}
        settings = {"app_id": 11, "installation_id": 22, "repositories": ["Example/Repo"]}
        responses = [{"id": 22}, {"token": "fake-installation-token"}, [{"name": "file", "path": "file",
                      "type": "file", "size": 10, "sha": "blob-sha", "download_url": "https://example.test/private"}]]
        with patch("cred_broker.providers._json", side_effect=responses) as request:
            result = providers.call("github", "github_contents", "example/repo", {}, settings, secret)
            installation, token, contents = request.call_args_list
            self.assertTrue(installation.args[0].endswith("/repos/example/repo/installation"))
            jwt = installation.args[1]["Authorization"].split()[1]
            header, payload, signature = jwt.split(".")
            private_key.public_key().verify(base64.urlsafe_b64decode(signature + "=="), f"{header}.{payload}".encode(),
                                            padding.PKCS1v15(), hashes.SHA256())
            self.assertEqual(json.loads(token.args[2]), {"repositories": ["repo"], "permissions": {"contents": "read"}})
            self.assertEqual(contents.args[1]["Authorization"], "Bearer fake-installation-token")
            self.assertEqual(result, {"entries": [{"name": "file", "path": "file", "type": "file", "size": 10,
                                                   "sha": "blob-sha"}]})
        with patch("cred_broker.providers._json", return_value={"id": 44}) as request:
            with self.assertRaises(RuntimeError):
                providers.call("github", "issues", "example/repo", {}, settings, secret)
            request.assert_called_once()

    def test_github_write_tools_request_only_action_permission_and_project_results(self):
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        secret = {"private_key": private_key.private_bytes(serialization.Encoding.PEM,
                  serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()).decode()}
        settings = {"app_id": 11, "installation_id": 22, "repositories": ["example/repo"]}
        cases = [
            ("github_write_file", {"path": "docs/guide.md", "content": "hello", "message": "Update guide"},
             {"contents": "write"}, "PUT", "/contents/docs/guide.md", {"content": {"path": "docs/guide.md", "sha": "newsha", "html_url": "https://github.test/file"}, "commit": {"sha": "commitsha"}},
             {"content": "aGVsbG8=", "message": "Update guide"}),
            ("github_write_file", {"path": "README.md", "content": "updated", "message": "Fix docs", "sha": "a" * 40},
             {"contents": "write"}, "PUT", "/contents/README.md", {"content": {"path": "README.md", "sha": "newsha"}, "commit": {"sha": "commitsha"}},
             {"content": "dXBkYXRlZA==", "message": "Fix docs", "sha": "a" * 40}),
            ("github_create_issue", {"title": "Bug", "body": "Details"},
             {"issues": "write"}, "POST", "/issues", {"number": 7, "title": "Bug", "state": "open", "html_url": "https://github.test/issues/7"},
             {"title": "Bug", "body": "Details"}),
            ("github_comment_issue", {"issue_number": 7, "body": "Investigating"},
             {"issues": "write"}, "POST", "/issues/7/comments",
             [{"number": 7, "state": "open"}, {"id": 19, "html_url": "https://github.test/comment/19"}],
             {"body": "Investigating"}),
            ("github_close_issue", {"issue_number": 7},
             {"issues": "write"}, "PATCH", "/issues/7",
             [{"number": 7, "state": "open"}, {"number": 7, "state": "closed", "html_url": "https://github.test/issues/7"}],
             {"state": "closed"}),
            ("github_comment_pr", {"pull_number": 8, "body": "Looks good"},
             {"pull_requests": "write"}, "POST", "/issues/8/comments",
             [{"number": 8, "state": "open"}, {"id": 21, "html_url": "https://github.test/comment/21"}],
             {"body": "Looks good"}),
            ("github_close_pr", {"pull_number": 8},
             {"pull_requests": "write"}, "PATCH", "/pulls/8",
             [{"number": 8, "state": "closed", "html_url": "https://github.test/pulls/8"}],
             {"state": "closed"}),
            ("github_merge_pr", {"pull_number": 8, "merge_method": "squash"},
             {"contents": "write"}, "PUT", "/pulls/8/merge",
             [{"merged": True, "sha": "merge-sha", "message": "Merged"}],
             {"merge_method": "squash"}),
        ]
        for tool, arguments, permission, method, endpoint, response_list, payload in cases:
            responses = response_list if isinstance(response_list, list) else [response_list]
            with self.subTest(tool=tool), patch("cred_broker.providers._json", side_effect=[
                    {"id": 22}, {"token": "fake-installation-token"}, *responses]) as request:
                result = providers.call("github", tool, "example/repo", arguments, settings, secret)
                token_payload = json.loads(request.call_args_list[1].args[2])
                self.assertEqual(token_payload, {"repositories": ["repo"], "permissions": permission})
                write_request = request.call_args_list[-1]
                self.assertTrue(write_request.args[0].endswith(endpoint))
                self.assertEqual(write_request.kwargs["method"], method)
                self.assertEqual(json.loads(write_request.args[2]), payload)
                self.assertNotIn("fake-installation-token", str(result))

    def test_github_issue_and_pr_write_tools_enforce_object_type_boundary(self):
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        secret = {"private_key": private_key.private_bytes(serialization.Encoding.PEM,
                  serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()).decode()}
        settings = {"app_id": 11, "installation_id": 22, "repositories": ["example/repo"]}
        # Issue tools must reject PR numbers (GitHub issue payload contains "pull_request").
        for tool, args in (
            ("github_comment_issue", {"issue_number": 9, "body": "cross-boundary"}),
            ("github_close_issue", {"issue_number": 9}),
        ):
            with self.subTest(tool=tool), patch("cred_broker.providers._json", side_effect=[
                {"id": 22}, {"token": "fake-token"}, {"number": 9, "pull_request": {"url": "https://api.github.com/pulls/9"}},
            ]) as request:
                with self.assertRaises(PermissionError):
                    providers.call("github", tool, "example/repo", args, settings, secret)
                # Stopped right after preflight GET; no POST/PATCH mutation issued.
                self.assertEqual(request.call_count, 3)

        # comment_pr must check /pulls/{number} first and refuse non-PR numbers before posting.
        with patch("cred_broker.providers._json", side_effect=[
            {"id": 22}, {"token": "fake-token"}, providers.ProviderError("not found", category="failed"),
        ]) as request:
            with self.assertRaises(providers.ProviderError):
                providers.call("github", "github_comment_pr", "example/repo",
                               {"pull_number": 7, "body": "on-plain-issue"}, settings, secret)
            self.assertEqual(request.call_count, 3)
            self.assertTrue(request.call_args_list[2].args[0].endswith("/pulls/7"))

    def test_github_write_path_sha_content_and_merge_method_are_restricted(self):
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        secret = {"private_key": private_key.private_bytes(serialization.Encoding.PEM,
                  serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()).decode()}
        settings = {"app_id": 11, "installation_id": 22, "repositories": ["example/repo"]}
        invalid = [
            ("github_write_file", {"path": ".github/workflows/ci.yml", "content": "x", "message": "x"}),
            ("github_write_file", {"path": ".github/actions/ci/action.yml", "content": "x", "message": "x"}),
            ("github_write_file", {"path": "../secret", "content": "x", "message": "x"}),
            ("github_write_file", {"path": "README.md", "content": "é" * 21000, "message": "x"}),
            ("github_write_file", {"path": "README.md", "content": "x", "message": "x", "sha": "bad"}),
            ("github_merge_pr", {"pull_number": 8, "merge_method": "delete-branch"}),
            ("github_comment_issue", {"issue_number": 0, "body": "x"}),
        ]
        for tool, arguments in invalid:
            with self.subTest(tool=tool), patch("cred_broker.providers._json") as request:
                with self.assertRaises((ValueError, PermissionError)):
                    providers.call("github", tool, "example/repo", arguments, settings, secret)
                request.assert_not_called()

        properties = {tool["name"]: tool["inputSchema"] for tool in providers.tool_specs("github", settings)}
        self.assertEqual(properties["github_write_file"]["properties"]["content"]["maxLength"], 40960)
        self.assertEqual(properties["github_merge_pr"]["properties"]["merge_method"]["enum"],
                         ["merge", "squash", "rebase"])

    def test_execution_budget_enforces_slow_drip_http_and_gmail_forwarding(self):
        from http.server import BaseHTTPRequestHandler, HTTPServer
        import threading
        from cred_broker.execution import ExecutionBudget, ExecutionTimeout
        from cred_broker import provider_gmail

        class SlowDripHandler(BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                try:
                    self.wfile.write(b'{"a":"')
                    self.wfile.flush()
                    for _ in range(40):
                        time.sleep(0.05)
                        self.wfile.write(b"x" * 16)
                        self.wfile.flush()
                    self.wfile.write(b'"}')
                    self.wfile.flush()
                except OSError:
                    pass

            def log_message(self, *_args):
                pass

        server = HTTPServer(("127.0.0.1", 0), SlowDripHandler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{server.server_port}/slow"
            start = time.monotonic()
            with self.assertRaises(ExecutionTimeout):
                providers._json(url, budget=ExecutionBudget(0.18))
            self.assertLess(time.monotonic() - start, 1.5)

            start = time.monotonic()
            with self.assertRaises(ExecutionTimeout):
                provider_gmail.google_json(url, budget=ExecutionBudget(0.18))
            self.assertLess(time.monotonic() - start, 1.5)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

        seen_budgets = []
        budget = ExecutionBudget(5, max_output=64)
        def fake_gmail_call(action, resource, arguments, settings, secret, *, budget=None):
            seen_budgets.append(budget)
            return {"ok": True, "payload": "x" * 10}
        settings = {"email": "reader@example.com"}
        secret = {"client_id": "cid", "client_secret": "csec", "refresh_token": "rtok"}
        with patch("cred_broker.provider_gmail.call", side_effect=fake_gmail_call):
            result = providers.call("gmail", "gmail_search", "reader@example.com", {"query": "hi"},
                                    settings, secret, budget=budget)
        self.assertEqual(result["ok"], True)
        self.assertEqual(seen_budgets, [budget])

        tiny_budget = ExecutionBudget(5, max_output=12)
        with patch("cred_broker.provider_gmail.call", return_value={"payload": "a" * 30}):
            with self.assertRaisesRegex(RuntimeError, "output exceeded"):
                providers.call("gmail", "gmail_search", "reader@example.com", {"query": "hi"},
                               settings, secret, budget=tiny_budget)

    def test_process_closed_stdout_hang_raises_execution_timeout_and_cleans_group(self):
        from cred_broker.execution import ExecutionBudget, ExecutionTimeout

        with tempfile.TemporaryDirectory() as root:
            pid_file = Path(root) / "child.pid"
            parent_code = (
                "import os, subprocess, sys, time; "
                "child = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
                "open(sys.argv[1], 'w').write(str(child.pid)); "
                "os.close(1); "
                "time.sleep(30)"
            )
            with self.assertRaises(ExecutionTimeout):
                providers._process(
                    [sys.executable, "-c", parent_code, str(pid_file)],
                    {"PATH": os.environ.get("PATH", "")},
                    timeout=5,
                    budget=ExecutionBudget(0.25),
                )
            child_pid = int(pid_file.read_text())
            deadline = time.monotonic() + 2
            while time.monotonic() < deadline:
                try:
                    stat = Path(f"/proc/{child_pid}/stat").read_text()
                except (FileNotFoundError, ProcessLookupError):
                    break
                if stat.rsplit(") ", 1)[-1][:1] == "Z":
                    break
                time.sleep(0.02)
            else:
                self.fail("descendant survived closed-stdout hang timeout cleanup")

    def test_redact_replaces_longer_overlapping_secrets_first(self):
        redacted = providers._redact(
            {"text": "leaked secret-token-suffix and secret"},
            {"short": "secret", "long": "secret-token-suffix"},
        )
        self.assertEqual(redacted["text"], "leaked *** and ***")
        self.assertNotIn("token-suffix", redacted["text"])

    def test_chunked_slow_drip_error_body_and_step_timeouts_honor_execution_budget(self):
        import socket
        import threading
        from urllib.error import URLError
        from cred_broker.execution import ExecutionBudget, ExecutionTimeout
        from cred_broker import provider_gmail

        # Raw TCP server dribbling HTTP/1.1 chunked framing + trailers past a 120ms budget.
        def serve_once(payload_chunks):
            listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(("127.0.0.1", 0))
            listener.listen(2)
            port = listener.getsockname()[1]

            def worker():
                try:
                    conn, _ = listener.accept()
                    with conn:
                        conn.settimeout(2)
                        conn.recv(4096)
                        for delay, raw in payload_chunks:
                            if delay:
                                time.sleep(delay)
                            conn.sendall(raw)
                except OSError:
                    pass
                finally:
                    listener.close()

            thread = threading.Thread(target=worker, daemon=True)
            thread.start()
            return port, thread

        chunked_drip = [
            (0.0, b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/json\r\n\r\n"),
            (0.04, b"2\r\n"),
            (0.04, b"{}\r\n"),
            (0.04, b"0"),
            (0.04, b"\r\n"),
            (0.04, b"X-Slow: 1\r\n"),
            (0.04, b"\r\n"),
        ]
        port, thread = serve_once(chunked_drip)
        start = time.monotonic()
        with self.assertRaises(ExecutionTimeout):
            providers._json(f"http://127.0.0.1:{port}/chunked", budget=ExecutionBudget(0.10))
        self.assertLess(time.monotonic() - start, 1.0)
        thread.join(timeout=2)

        # Slow-drip HTTP 400 error body on Gmail token endpoint must raise ExecutionTimeout, not reauth_required.
        err_drip = [
            (0.0, b"HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: 27\r\n\r\n"),
            (0.05, b'{"error":'),
            (0.05, b'"invalid_'),
            (0.05, b'grant"}  '),
        ]
        port2, thread2 = serve_once(err_drip)
        start = time.monotonic()
        with patch.object(provider_gmail, "TOKEN_URL", f"http://127.0.0.1:{port2}/token"):
            with self.assertRaises(ExecutionTimeout):
                provider_gmail.google_json(f"http://127.0.0.1:{port2}/token", budget=ExecutionBudget(0.08))
        self.assertLess(time.monotonic() - start, 1.0)
        thread2.join(timeout=2)

        # Step-level socket/URLError timeout must raise ExecutionTimeout even before 30s overall budget expires.
        for err in (TimeoutError("step timed out"), URLError(TimeoutError("step timed out"))):
            with self.subTest(err=type(err).__name__):
                with patch.object(providers, "build_opener") as build:
                    build.return_value.open.side_effect = err
                    with self.assertRaises(ExecutionTimeout):
                        providers._json("http://127.0.0.1:9/x", budget=ExecutionBudget(30))
                with patch.object(provider_gmail, "build_opener") as build:
                    build.return_value.open.side_effect = err
                    with self.assertRaises(ExecutionTimeout):
                        provider_gmail.google_json("http://127.0.0.1:9/x", budget=ExecutionBudget(30))


if __name__ == "__main__":
    unittest.main()
