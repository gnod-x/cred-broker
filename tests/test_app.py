"""Integration checks for the real management app; no live upstream accounts."""
import asyncio
import os
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import httpx

from cred_broker import __version__
from cred_broker.app import create_app
from cred_broker.config import Config
from cred_broker.store import MasterKey

ADMIN = "test-admin-not-a-real-secret"


def config(root, public_origin="", admin_password=""):
    root = Path(root)
    return Config(root, root / "db", root / "key", "127.0.0.1:8765", root / "web.token",
                  ADMIN, "", "{}", "cb_session", 10, 65536, None,
                  public_origin=public_origin, admin_password=admin_password)


class ManagementTest(unittest.TestCase):
    def test_async_connection_update_does_not_block_health_checks(self):
        with tempfile.TemporaryDirectory() as root:
            started = threading.Event()
            release = threading.Event()

            def blocked_update(*args, **kwargs):
                started.set()
                self.assertTrue(release.wait(2))
                return {"id": kwargs.get("ident", "fixture")}

            async def exercise():
                app = create_app(config(root))
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://localhost",
                                             headers={"X-Admin-Token": ADMIN}) as client:
                    with patch("cred_broker.control.Control.update_connection", side_effect=blocked_update):
                        update = asyncio.create_task(client.patch(
                            "/admin/api/v1/connections/fixture", json={"label": "updated"}))
                        self.assertTrue(await asyncio.to_thread(started.wait, 1))
                        started_at = time.monotonic()
                        health = await asyncio.wait_for(client.get("/healthz"), 0.5)
                        self.assertLess(time.monotonic() - started_at, 0.5)
                        self.assertEqual(health.status_code, 200)
                        release.set()
                        response = await update
                    self.assertEqual(response.status_code, 200)

            asyncio.run(exercise())

    def test_github_schema_lists_separately_grantable_write_tools(self):
        with tempfile.TemporaryDirectory() as root:
            app = create_app(config(root))
            asyncio.run(self.github_schema_flow(app))

    async def github_schema_flow(self, app):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://localhost",
                                     headers={"X-Admin-Token": ADMIN}) as client:
            response = await client.get("/admin/api/v1/providers/github/schema")
            self.assertEqual(response.status_code, 200)
            schema = response.json()["schema"]
            tools = {item["name"] for item in schema["tools"]}
            self.assertTrue({"github_contents", "github_write_file", "github_create_issue", "github_comment_issue",
                             "github_close_issue", "github_comment_pr", "github_close_pr", "github_merge_pr"} <= tools)
            self.assertNotIn("github_delete_file", tools)
            self.assertNotIn("github_manage_repository", tools)
            self.assertNotIn("github_manage_actions", tools)
            merge = next(item for item in schema["tools"] if item["name"] == "github_merge_pr")
            self.assertEqual(merge["inputSchema"]["properties"]["merge_method"]["enum"],
                             ["merge", "squash", "rebase"])

            private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048).private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption()).decode()
            created = await client.post("/admin/api/v1/connections", json={
                "provider": "github", "label": "GitHub fixture",
                "settings": {"app_id": 11, "installation_id": 22, "repositories": ["example/repo"]},
                "secret": {"private_key": private_key}})
            self.assertEqual(created.status_code, 201)
            ident = created.json()["connection"]["id"]
            grant = await client.post("/admin/api/v1/grants", json={
                "client": "github-fixture-ai", "connection_id": ident,
                "resources": ["example/repo"], "tools": ["github_contents", "github_merge_pr"],
                "ttl_seconds": 300})
            self.assertEqual(grant.status_code, 201)
            self.assertEqual(grant.json()["grant"]["tools"], ["github_contents", "github_merge_pr"])
            self.assertNotIn(private_key, created.text)

    def test_browser_sessions_and_login_throttling(self):
        with tempfile.TemporaryDirectory() as root:
            asyncio.run(self.session_flow(create_app(config(root))))

    def test_browser_password_is_separate_from_api_token(self):
        password = "correct horse battery staple"
        with tempfile.TemporaryDirectory() as root:
            app = create_app(config(root, admin_password=password))
            asyncio.run(self.password_flow(app, password))

    def test_ssh_connection_preflight_rotation_and_scope_guard_api(self):
        key = ed25519.Ed25519PrivateKey.generate()
        private_key = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                        serialization.NoEncryption()).decode()
        encrypted_key = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                          serialization.BestAvailableEncryption(b"synthetic-test-passphrase")).decode()
        with tempfile.TemporaryDirectory() as root:
            asyncio.run(self.ssh_update_flow(create_app(config(root)), private_key, encrypted_key))

    async def ssh_update_flow(self, app, private_key, encrypted_key):
        settings = {"host": "ssh.example.test", "port": 22, "user": "reader",
                    "host_key": "ssh-ed25519 ZmFrZQ==", "services": ["fixture.service"]}
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://localhost",
                                     headers={"X-Admin-Token": ADMIN}) as client:
            bad = await client.post("/admin/api/v1/connections", json={
                "provider": "ssh", "label": "SSH fixture", "settings": settings,
                "secret": {"private_key": "not a private key"}})
            self.assertEqual(bad.status_code, 400)
            self.assertEqual(bad.json()["detail"]["code"], "invalid_private_key")
            self.assertNotIn("not a private key", bad.text)

            created = await client.post("/admin/api/v1/connections", json={
                "provider": "ssh", "label": "SSH fixture", "settings": settings,
                "secret": {"private_key": private_key}})
            self.assertEqual(created.status_code, 201)
            ident = created.json()["connection"]["id"]
            self.assertNotIn("private_key", created.text)

            encrypted = await client.patch(f"/admin/api/v1/connections/{ident}", json={
                "secret": {"private_key": encrypted_key}})
            self.assertEqual(encrypted.status_code, 400)
            self.assertEqual(encrypted.json()["detail"]["code"], "encrypted_private_key")
            self.assertNotIn("passphrase", encrypted.text)

            grant = await client.post("/admin/api/v1/grants", json={
                "client": "ssh-fixture-ai", "connection_id": ident,
                "resources": ["ssh.example.test:22"], "tools": ["ssh_status"], "ttl_seconds": 300})
            self.assertEqual(grant.status_code, 201)
            grant_id = grant.json()["grant"]["id"]

            renamed = await client.patch(f"/admin/api/v1/connections/{ident}", json={"label": "SSH renamed"})
            self.assertEqual(renamed.status_code, 200)
            self.assertEqual(renamed.json()["connection"]["label"], "SSH renamed")
            self.assertNotIn("private_key", renamed.text)

            unchanged = await client.patch(f"/admin/api/v1/connections/{ident}", json={"label": "SSH renamed"})
            self.assertEqual(unchanged.status_code, 200)
            self.assertEqual(unchanged.json()["connection"]["label"], "SSH renamed")

            rotated = await client.patch(f"/admin/api/v1/connections/{ident}", json={
                "secret": {"private_key": private_key}})
            self.assertEqual(rotated.status_code, 200)
            self.assertNotIn("private_key", rotated.text)

            blocked = await client.patch(f"/admin/api/v1/connections/{ident}", json={
                "settings": {**settings, "host": "other.example.test"}})
            self.assertEqual(blocked.status_code, 409)
            self.assertEqual(blocked.json()["detail"]["code"], "active_grants")

            typo = await client.patch(f"/admin/api/v1/connections/{ident}", json={
                "label": "Should not apply", "secrect": {"private_key": "ignored"}})
            self.assertEqual(typo.status_code, 400)
            listed = await client.get("/admin/api/v1/connections")
            row = next(item for item in listed.json()["connections"] if item["id"] == ident)
            self.assertEqual(row["label"], "SSH renamed")
            self.assertNotIn("private_key", listed.text)
            grants = await client.get("/admin/api/v1/grants")
            retained = next(item for item in grants.json()["grants"] if item["id"] == grant_id)
            self.assertIsNone(retained["revoked_at"])

    async def password_flow(self, app, password):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://localhost") as client:
            logged = await client.post("/login", data={"token": password})
            self.assertEqual(logged.status_code, 303)
            self.assertNotIn(password, logged.headers["set-cookie"])
            self.assertEqual((await client.get("/admin/api/v1/ready")).status_code, 200)

        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://localhost") as client:
            self.assertEqual((await client.get("/admin/api/v1/ready",
                                               headers={"X-Admin-Token": password})).status_code, 401)
            self.assertEqual((await client.get("/admin/api/v1/ready",
                                               headers={"X-Admin-Token": ADMIN})).status_code, 200)

    async def session_flow(self, app):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://localhost") as client:
            old_cookie = {"Cookie": "cb_session=" + ADMIN}
            self.assertEqual((await client.get("/admin/api/v1/connections", headers=old_cookie)).status_code, 401)
            self.assertEqual((await client.get("/admin/api/v1/connections", headers={
                **old_cookie, "X-Admin-Token": ADMIN})).status_code, 200)
            logged = await client.post("/login", data={"token": ADMIN})
            first = logged.cookies["cb_session"]
            self.assertNotEqual(first, ADMIN)
            self.assertNotIn(ADMIN, logged.headers["set-cookie"])
            logged = await client.post("/login", data={"token": ADMIN})
            second = logged.cookies["cb_session"]
            self.assertNotEqual(first, second)
            self.assertEqual((await client.get("/admin/api/v1/connections", headers={
                "Cookie": "cb_session=" + first})).status_code, 401)
            await client.post("/logout")
            self.assertEqual((await client.get("/admin/api/v1/connections", headers={
                "Cookie": "cb_session=" + second})).status_code, 401)
            for _ in range(6):
                bad = await client.post("/login", data={"token": "synthetic-wrong-token"})
                self.assertEqual(bad.status_code, 401)
            blocked = await client.post("/login", data={"token": ADMIN})
            self.assertEqual(blocked.status_code, 429)
            self.assertEqual(blocked.headers["retry-after"], "60")
            self.assertNotIn(ADMIN, blocked.text)

    def test_configured_https_origin_is_exact_and_keeps_secure_cookie(self):
        with tempfile.TemporaryDirectory() as root:
            app = create_app(config(root, "https://broker.example"))
            asyncio.run(self.public_origin_flow(app))

    async def public_origin_flow(self, app):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://localhost") as client:
            origin = "https://broker.example"
            logged = await client.post("/login", headers={"Origin": origin}, data={"token": ADMIN})
            self.assertEqual(logged.status_code, 303)
            self.assertIn("Secure", logged.headers["set-cookie"])
            session_cookie = "cb_session=" + logged.cookies["cb_session"]
            self.assertNotIn(ADMIN, logged.headers["set-cookie"])
            authenticated = await client.get("/admin/api/v1/connections", headers={
                "Origin": origin, "Cookie": session_cookie,
            })
            self.assertEqual(authenticated.status_code, 200)
            managed = await client.post("/admin/api/v1/connections", headers={
                "Origin": origin, "Cookie": session_cookie,
            }, json={})
            self.assertEqual(managed.status_code, 400)
            cross = await client.post("/admin/api/v1/connections", headers={
                "Origin": "https://attacker.example", "Cookie": session_cookie,
            }, json={})
            self.assertEqual(cross.status_code, 403)
            malformed = await client.post("/logout", headers={"Origin": "http://[invalid"})
            self.assertEqual(malformed.status_code, 403)
            empty = await client.post("/logout", headers={"Origin": ""})
            self.assertEqual(empty.status_code, 403)
            logout = await client.post("/logout", headers={"Origin": origin})
            self.assertEqual(logout.status_code, 303)
            self.assertIn("Secure", logout.headers["set-cookie"])

    def test_public_origin_rejects_path_and_credentials(self):
        for origin in (
            "https://broker.example/admin", "https://user@broker.example", "https://broker.example?",
            "https://broker.example#", "https://broker.example:", "https://broker.example:0",
        ):
            with tempfile.TemporaryDirectory() as root:
                with self.assertRaisesRegex(RuntimeError, "CB_PUBLIC_ORIGIN"):
                    create_app(config(root, origin))

    def test_public_origin_normalizes_scheme_host_and_default_port(self):
        with tempfile.TemporaryDirectory() as root:
            app = create_app(config(root, "HTTPS://Broker.Example:443"))
            asyncio.run(self.public_origin_flow(app))

    def test_full_flow_and_input_boundaries(self):
        with tempfile.TemporaryDirectory() as root, patch.dict(os.environ, {
            "CB_GOOGLE_CLIENT_ID": "", "CB_GOOGLE_CLIENT_SECRET": "", "CB_GOOGLE_REDIRECT_URI": "",
        }):
            app = create_app(config(root))
            asyncio.run(asyncio.wait_for(self.flow(app, Path(root)), 20))

    async def flow(self, app, root):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://localhost") as client:
            self.assertEqual((await client.get("/admin/api/v1/connections")).status_code, 401)
            self.assertEqual((await client.get("/admin/api/v1/ready")).status_code, 401)
            self.assertEqual((await client.get("/admin/api/v1/audit/export.csv")).status_code, 401)
            self.assertEqual((await client.get("/admin/api/v1/providers/ssh/schema")).status_code, 401)
            health = await client.get("/healthz")
            self.assertEqual(health.status_code, 200)
            self.assertEqual(set(health.json()), {"ok", "ts"})
            page = await client.get("/")
            self.assertEqual(page.status_code, 200)
            self.assertNotIn(ADMIN, page.text)
            self.assertIn("script-src 'self'", page.headers["content-security-policy"])
            bad = await client.post("/login", data={"token": "错误令牌"})
            self.assertEqual(bad.status_code, 401)
            logged = await client.post("/login", data={"token": ADMIN})
            self.assertEqual(logged.status_code, 303)
            cookie = logged.headers["set-cookie"]
            self.assertIn("HttpOnly", cookie)
            self.assertIn("SameSite=strict", cookie)
            ready = await client.get("/admin/api/v1/ready")
            self.assertEqual(ready.status_code, 200)
            self.assertEqual(ready.json()["version"], __version__)
            self.assertEqual(ready.json()["storage"], "ready")
            self.assertEqual(ready.json()["key"], "ready")
            self.assertEqual(ready.json()["migrations"], "current")
            self.assertIn("instabox", ready.json()["providers"])
            self.assertNotIn(str(root), ready.text)
            schema = await client.get("/admin/api/v1/providers/instabox/schema")
            self.assertEqual(schema.status_code, 200)
            self.assertEqual(schema.json()["provider"], "instabox")
            self.assertEqual(schema.json()["schema"]["auth_mode"], "api_key")
            self.assertTrue(schema.json()["schema"]["secret"]["properties"]["read_key"]["writeOnly"])
            self.assertNotIn("ibk_only_a_fixture", schema.text)
            self.assertEqual((await client.get("/admin/api/v1/providers/feishu/schema")).status_code, 404)
            exported = await client.get("/admin/api/v1/audit/export.csv")
            self.assertEqual(exported.status_code, 200)
            self.assertEqual(exported.headers["content-type"], "text/csv; charset=utf-8")
            self.assertIn('attachment; filename="cred-broker-audit.csv"', exported.headers["content-disposition"])
            self.assertIn("Cache-Control", exported.headers)
            self.assertEqual(exported.text.splitlines()[0], "ts,client,action,connection_id,resource,outcome")
            self.assertNotIn("token", exported.text.lower())
            self.assertEqual((await client.get("/admin/api/v1/audit/export.csv?after=2&before=1")).status_code, 400)
            self.assertEqual((await client.get("/admin")).status_code, 200)
            self.assertEqual((await client.get("/static/console.js")).status_code, 200)
            self.assertEqual((await client.get("/admin/api/overview")).status_code, 404)
            self.assertEqual((await client.get("/mcp/tools")).status_code, 404)
            cross = await client.post("/admin/api/v1/connections", headers={"Origin": "http://outside.invalid"}, json={})
            self.assertEqual(cross.status_code, 403)
            invalid = await client.post("/admin/api/v1/connections", json={"secret": {"key": "do-not-echo"}})
            self.assertEqual(invalid.status_code, 400)
            self.assertNotIn("do-not-echo", invalid.text)
            sent = {"provider": "instabox", "label": "<script>alert(1)</script>",
                    "settings": {"machines": ["fixture-machine"]}, "secret": {"read_key": "ibk_only_a_fixture"}}
            created = await client.post("/admin/api/v1/connections", json=sent)
            self.assertEqual(created.status_code, 201, created.text)
            self.assertNotIn("ibk_only_a_fixture", created.text)
            connection = created.json()["connection"]
            self.assertEqual(connection["health"], {"checked_at": None, "ok": None})
            with patch("cred_broker.providers.test_connection", return_value={
                    "ok": True, "read_key": "ibk_only_a_fixture"}):
                tested = await client.post("/admin/api/v1/connections/" + connection["id"] + "/test")
            self.assertEqual(tested.status_code, 200)
            self.assertNotIn("ibk_only_a_fixture", tested.text)
            listed_connection = (await client.get("/admin/api/v1/connections")).json()["connections"][0]
            self.assertEqual(listed_connection["health"]["ok"], True)
            self.assertIsInstance(listed_connection["health"]["checked_at"], int)
            result = await client.post("/admin/api/v1/grants", json={
                "client": "integration", "connection_id": connection["id"], "resources": ["fixture-machine"],
                "tools": ["instabox_describe"], "ttl_seconds": 120,
            })
            self.assertEqual(result.status_code, 201, result.text)
            grant, token = result.json()["grant"], result.json()["token"]
            self.assertGreater(grant["expires_at"], grant["created_at"])
            for endpoint in ("/connections", "/grants", "/audit"):
                listing = await client.get("/admin/api/v1" + endpoint)
                self.assertNotIn(token, listing.text)
                self.assertNotIn("ibk_only_a_fixture", listing.text)
            headers = {"Authorization": "Bearer " + token, "Accept": "application/json, text/event-stream"}
            rpc = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
            tools = await client.post("/mcp", json=rpc, headers=headers)
            self.assertEqual(tools.status_code, 200, tools.text)
            self.assertEqual([row["name"] for row in tools.json()["result"]["tools"]], ["instabox_describe"])
            self.assertNotIn("ibk_only_a_fixture", tools.text)
            bad_reissue = await client.post("/admin/api/v1/grants/" + grant["id"] + "/reissue",
                                            json={"ttl_seconds": 86401})
            self.assertEqual(bad_reissue.status_code, 400)
            malformed_reissue = await client.post(
                "/admin/api/v1/grants/" + grant["id"] + "/reissue",
                content=b"[]", headers={"Content-Type": "application/json"})
            self.assertEqual(malformed_reissue.status_code, 400)
            self.assertEqual((await client.post("/mcp", json=rpc, headers=headers)).status_code, 200)
            reissued = await client.post("/admin/api/v1/grants/" + grant["id"] + "/reissue",
                                         json={"ttl_seconds": 120})
            self.assertEqual(reissued.status_code, 201, reissued.text)
            next_grant, next_token = reissued.json()["grant"], reissued.json()["token"]
            self.assertNotEqual(token, next_token)
            self.assertEqual(next_grant["client"], grant["client"])
            self.assertEqual(next_grant["connection_id"], grant["connection_id"])
            self.assertEqual(next_grant["resources"], grant["resources"])
            self.assertEqual(next_grant["tools"], grant["tools"])
            self.assertEqual(next_grant["expires_at"] - next_grant["created_at"], 120)
            for endpoint in ("/connections", "/grants", "/audit"):
                listing = await client.get("/admin/api/v1" + endpoint)
                self.assertNotIn(next_token, listing.text)
            self.assertEqual((await client.post("/mcp", json=rpc, headers=headers)).status_code, 401)
            next_headers = {"Authorization": "Bearer " + next_token,
                            "Accept": "application/json, text/event-stream"}
            self.assertEqual((await client.post("/mcp", json=rpc, headers=next_headers)).status_code, 200)
            await client.post("/admin/api/v1/grants/" + next_grant["id"] + "/revoke")
            self.assertEqual((await client.post("/mcp", json=rpc, headers=next_headers)).status_code, 401)
            self.assertEqual((await client.post("/mcp", json=rpc, headers=headers)).status_code, 401)
            await client.delete("/admin/api/v1/connections/" + connection["id"])
            self.assertEqual((await client.get("/admin/api/v1/connections")).json()["connections"], [])
            await client.post("/logout")
            self.assertEqual((await client.get("/admin/api/v1/connections")).status_code, 401)
            for path in root.iterdir():
                if path.is_file() and path.name != "key":
                    self.assertNotIn(b"ibk_only_a_fixture", path.read_bytes())
                    self.assertNotIn(token.encode(), path.read_bytes())

    def test_binary_master_key_reload(self):
        with tempfile.TemporaryDirectory() as root:
            key = Path(root) / "key"
            key.write_bytes(b"\n" + b"k" * 30 + b"\r")
            loaded = MasterKey(key)
            nonce = b"x" * 12
            ciphertext = loaded.aead().encrypt(nonce, b"fixture", b"fixture")
            self.assertEqual(MasterKey(key).aead().decrypt(nonce, ciphertext, b"fixture"), b"fixture")



class T03ManagementOutcomeTests(unittest.TestCase):
    def test_ready_pairing_is_safe_and_unproven_is_not_a_storage_failure(self):
        from types import SimpleNamespace
        from cred_broker.control import Control
        from cred_broker.store import Store
        with tempfile.TemporaryDirectory() as root:
            root = Path(root)
            store = Store(MasterKey(root / "key"), root / "db")
            control = Control(store)
            for pairing in ("verified", "unproven", "synthetic-private-error"):
                with self.subTest(pairing=pairing):
                    control.store = SimpleNamespace(db_path=store.db_path, key=store.key, pairing_status=pairing)
                    ready = control.ready()
                    self.assertEqual(ready["storage"], "ready")
                    self.assertEqual(ready["key"], "ready")
                    self.assertEqual(ready["key_pairing"], pairing if pairing != "synthetic-private-error" else "unavailable")
                    self.assertNotIn("synthetic-private-error", str(ready))

    def test_unknown_external_connection_test_is_not_a_definite_failure(self):
        from cred_broker.control import Control, OutcomeUnknown
        with tempfile.TemporaryDirectory() as root:
            app = create_app(config(root))
            async def request():
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://localhost") as client:
                    with patch.object(Control, "test_connection", side_effect=OutcomeUnknown()) as execute:
                        response = await client.post("/admin/api/v1/connections/fixture/test",
                                                     headers={"X-Admin-Token": ADMIN})
                    execute.assert_called_once_with("fixture")
                    self.assertEqual(response.status_code, 200)
                    self.assertFalse(response.json()["ok"])
                    self.assertEqual(response.json()["outcome"], "outcome_unknown")
                    self.assertFalse(response.json()["retryable"])
                    self.assertIn("do not retry automatically", response.json()["result"])
                    self.assertNotIn("Connection test failed", response.text)
            asyncio.run(request())

    def test_first_issue_audit_failure_returns_no_token_and_leaves_no_grant(self):
        from cred_broker.control import Control
        with tempfile.TemporaryDirectory() as root:
            app = create_app(config(root))
            async def request():
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://localhost",
                                             headers={"X-Admin-Token": ADMIN}) as client:
                    created = await client.post("/admin/api/v1/connections", json={
                        "provider": "instabox", "label": "Fixture", "settings": {"machines": ["fixture-machine"]},
                        "secret": {"read_key": "ibk_fixture"}})
                    self.assertEqual(created.status_code, 201)
                    ident = created.json()["connection"]["id"]
                    before_audit = (await client.get("/admin/api/v1/audit")).json()
                    with patch.object(Control, "_write_audit", side_effect=RuntimeError("synthetic-private-audit-error")):
                        response = await client.post("/admin/api/v1/grants", json={
                            "client": "fixture-ai", "connection_id": ident, "resources": ["fixture-machine"],
                            "tools": ["instabox_describe"], "ttl_seconds": 120})
                    self.assertEqual(response.status_code, 503)
                    self.assertNotIn("synthetic-private-audit-error", response.text)
                    self.assertNotIn('"token"', response.text)
                    self.assertEqual((await client.get("/admin/api/v1/grants")).json(), {"grants": []})
                    self.assertEqual((await client.get("/admin/api/v1/audit")).json(), before_audit)
            asyncio.run(request())

    def test_ready_reports_schema_version_and_test_connection_timeout_returns_fixed_code(self):
        from cred_broker.control import Control, ProviderTimedOut
        from cred_broker.schema import SCOPED_SCHEMA_VERSION
        with tempfile.TemporaryDirectory() as root:
            app = create_app(config(root))
            async def request():
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://localhost",
                                             headers={"X-Admin-Token": ADMIN}) as client:
                    ready = (await client.get("/admin/api/v1/ready")).json()
                    self.assertEqual(ready["migrations"], "current")
                    self.assertEqual(ready["schema_version"], SCOPED_SCHEMA_VERSION)
                    with patch.object(Control, "test_connection", side_effect=ProviderTimedOut()) as execute:
                        response = await client.post("/admin/api/v1/connections/fixture/test")
                    execute.assert_called_once_with("fixture")
                    self.assertEqual(response.status_code, 200)
                    self.assertEqual(response.json()["ok"], False)
                    self.assertEqual(response.json()["code"], "timeout")
            asyncio.run(request())

if __name__ == "__main__":
    unittest.main()
