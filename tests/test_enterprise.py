"""Enterprise capability tests: T05 conformance, T09 pagination/prune/v2 migration,
T10 health categories & Gmail single-flight cache, T11 key rotation, T12 observability & status.
All fixtures are synthetic and strictly isolated from production paths.
"""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, redirect_stderr, redirect_stdout
from io import BytesIO, StringIO
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import httpx

from cred_broker import __version__, backup_check, control as control_module, key_rotate, provider_gmail, providers, status_cmd
from cred_broker.app import create_app
from cred_broker.config import Config
from cred_broker.observability import BrokerMetrics, sanitize_request_id
from cred_broker.schema import SCOPED_SCHEMA_VERSION, StorageValidationError, validate_scoped_schema
from cred_broker.store import MasterKey, Store

ADMIN_TOKEN = "enterprise-fixture-admin-token-0123456789"


def make_config(root: Path, *, admin_password: str = "") -> Config:
    return Config(
        data_dir=root,
        db_path=root / "broker.db",
        master_key_path=root / "master.key",
        binding="127.0.0.1:8765",
        web_token_path=root / "web.token",
        admin_token=ADMIN_TOKEN,
        mcp_token="",
        hosts_json="{}",
        request_timeout=10,
        max_output_bytes=65536,
        ssh_known_hosts=None,
        session_cookie="cb_session",
        admin_password=admin_password,
    )


class T05ConformanceTests(unittest.TestCase):
    def test_admin_and_mcp_tool_schemas_are_aligned_with_read_only_hints(self):
        sample_settings = {
            "gmail": ({"email": "reader@example.test"}, {"client_id": "c", "client_secret": "s", "refresh_token": "r"}),
            "ssh": ({"host": "host.local", "port": 22, "user": "ops", "host_key": "ssh-ed25519 AAAA", "services": ["app.service"]},
                    {"private_key": "fake"}),
            "github": ({"app_id": 1, "installation_id": 2, "repositories": ["org/repo"]}, {"private_key": "fake"}),
            "instabox": ({"machines": ["box1"]}, {"read_key": "ibk_read", "diagnostic_key": "ibk_diag"}),
        }
        write_tools = {
            "github_write_file", "github_create_issue", "github_comment_issue",
            "github_close_issue", "github_comment_pr", "github_close_pr", "github_merge_pr",
        }
        for provider, (settings, secret) in sample_settings.items():
            admin_tools = {t["name"]: t for t in providers.connection_schema(provider)["tools"]}
            mcp_tools = {t["name"]: t for t in providers.tool_specs(provider, settings, secret)}
            self.assertEqual(set(admin_tools), set(mcp_tools))
            for name, mcp_tool in mcp_tools.items():
                admin_tool = admin_tools[name]
                expected_ro = name not in write_tools
                self.assertEqual(admin_tool["readOnly"], expected_ro, name)
                self.assertEqual(mcp_tool["annotations"]["readOnlyHint"], expected_ro, name)
                admin_props = {k: v for k, v in admin_tool["inputSchema"]["properties"].items() if k != "resource"}
                mcp_props = mcp_tool["inputSchema"]["properties"]
                self.assertEqual(set(admin_props), set(mcp_props), name)
                for key in mcp_props:
                    for constraint in ("type", "minLength", "maxLength", "minimum", "maximum", "pattern"):
                        self.assertEqual(admin_props[key].get(constraint), mcp_props[key].get(constraint),
                                         f"{name}.{key}.{constraint}")

        # Runtime enforces gmail message_id pattern before touching provider_gmail.
        with patch("cred_broker.provider_gmail.call") as gmail_call:
            with self.assertRaises(ValueError):
                providers.call("gmail", "gmail_read", "reader@example.test",
                               {"message_id": "../bad"}, sample_settings["gmail"][0], sample_settings["gmail"][1])
            gmail_call.assert_not_called()


class T09PaginationPruneAndV2MigrationTests(unittest.TestCase):
    def test_v1_schema_migrates_atomically_to_v2_preserving_records(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root)
            key = MasterKey(path / "key")
            store = Store(key, path / "db")
            nonce = b"n" * 12
            ct = key.aead().encrypt(
                nonce,
                json.dumps({"settings": {"machines": ["m1"]}, "secret": {"read_key": "ibk_v1"}}).encode(),
                b"c_v1",
            )
            with closing(store._conn()) as db, db:
                db.executescript("""
                    CREATE TABLE scoped_connections (
                        id TEXT PRIMARY KEY, label TEXT NOT NULL, provider TEXT NOT NULL,
                        nonce BLOB NOT NULL, ciphertext BLOB NOT NULL, created_at INTEGER NOT NULL,
                        health_checked_at INTEGER, health_ok INTEGER
                    );
                    CREATE TABLE scoped_grants (
                        id TEXT PRIMARY KEY, client TEXT NOT NULL, connection_id TEXT NOT NULL,
                        resources TEXT NOT NULL, tools TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE,
                        created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, revoked_at INTEGER
                    );
                    CREATE TABLE scoped_audit (
                        ts INTEGER NOT NULL, client TEXT NOT NULL, action TEXT NOT NULL,
                        connection_id TEXT NOT NULL, resource TEXT, outcome TEXT NOT NULL
                    );
                    CREATE TABLE scoped_schema_meta (
                        id INTEGER PRIMARY KEY CHECK (id = 1), version INTEGER NOT NULL, updated_at INTEGER NOT NULL
                    );
                """)
                db.execute(
                    "INSERT INTO scoped_connections VALUES ('c_v1','V1','instabox',?,?,100,150,1)",
                    (nonce, ct),
                )
                db.execute("INSERT INTO scoped_schema_meta VALUES (1, 1, 100)")

            control = control_module.Control(store)
            ready = control.ready()
            self.assertEqual(ready["migrations"], "current")
            self.assertEqual(ready["schema_version"], SCOPED_SCHEMA_VERSION)
            conn = control.connection("c_v1")
            self.assertEqual(conn["health_status"], "ok")
            self.assertEqual(conn["credential_version"], 1)

    def test_cursor_pagination_decrypts_only_page_and_prune_preserves_live_grants(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root)
            control = control_module.Control(Store(MasterKey(path / "key"), path / "db"))
            created_ids = []
            for idx in range(7):
                c = control.create_connection(
                    "instabox", f"Box {idx}", {"machines": [f"m{idx}"]}, {"read_key": f"ibk_key_{idx}"}
                )
                created_ids.append(c["id"])

            # Verify connections_page only decrypts rows in the returned page (limit=2 -> at most 2 decrypts).
            real_private = control._private
            decrypt_calls = []
            def counting_private(row):
                decrypt_calls.append(row["id"])
                return real_private(row)
            with patch.object(control, "_private", side_effect=counting_private):
                page1 = control.connections_page(limit=2)
            self.assertEqual(len(page1["connections"]), 2)
            self.assertEqual(len(decrypt_calls), 2)
            self.assertIsNotNone(page1["next_cursor"])

            # Walk all pages and confirm complete, non-overlapping coverage.
            seen = [c["id"] for c in page1["connections"]]
            cursor = page1["next_cursor"]
            while cursor:
                page = control.connections_page(limit=2, cursor=cursor)
                seen.extend(c["id"] for c in page["connections"])
                cursor = page["next_cursor"]
            self.assertEqual(len(seen), len(created_ids))
            self.assertEqual(seen, [c["id"] for c in control.connections()])

            with self.assertRaises(ValueError):
                control.connections_page(limit=2, cursor="not-a-valid-cursor")

            # Seed active, old-revoked, and old-expired grants.
            live_grant, live_token = control.create_grant("ai", created_ids[0], ["m0"], ["instabox_describe"], 3600)
            rev_grant, rev_token = control.create_grant("ai", created_ids[0], ["m0"], ["instabox_describe"], 3600)
            control.revoke(rev_grant["id"])
            exp_grant, exp_token = control.create_grant("ai", created_ids[1], ["m1"], ["instabox_describe"], 60)
            old_ts = int(time.time()) - 40 * 86400
            with control.db() as db:
                db.execute("UPDATE scoped_grants SET revoked_at=? WHERE id=?", (old_ts, rev_grant["id"]))
                db.execute("UPDATE scoped_grants SET expires_at=? WHERE id=?", (old_ts, exp_grant["id"]))

            # Filtered grants pagination & EXPLAIN QUERY PLAN index check.
            active_page = control.grants_page(limit=10, status="active")
            self.assertEqual([g["id"] for g in active_page["grants"]], [live_grant["id"]])
            revoked_page = control.grants_page(limit=10, status="revoked")
            self.assertEqual([g["id"] for g in revoked_page["grants"]], [rev_grant["id"]])
            expired_page = control.grants_page(limit=10, status="expired")
            self.assertEqual([g["id"] for g in expired_page["grants"]], [exp_grant["id"]])

            with control.db() as db:
                plan = " ".join(
                    str(r[3]) for r in db.execute(
                        "EXPLAIN QUERY PLAN SELECT * FROM scoped_grants WHERE connection_id=? AND revoked_at IS NULL AND expires_at > ?",
                        (created_ids[0], int(time.time())),
                    )
                )
            self.assertIn("scoped_grants_connection_idx", plan)

            # Dry-run prune leaves everything untouched; real prune removes only old revoked by default.
            dry = control.prune_grants(older_than_seconds=30 * 86400, include_expired=False, dry_run=True)
            self.assertEqual(dry["matched"], 1)
            self.assertEqual(dry["deleted"], 0)

            applied = control.prune_grants(older_than_seconds=30 * 86400, include_expired=False, dry_run=False)
            self.assertEqual(applied["deleted"], 1)
            self.assertIsNotNone(control.resolve(live_token))
            self.assertIsNone(control.resolve(rev_token))
            # Expired grant was preserved by default so operator can still inspect/reissue unless include_expired=True.
            self.assertEqual([g["id"] for g in control.grants_page(limit=10, status="expired")["grants"]], [exp_grant["id"]])

            applied_exp = control.prune_grants(older_than_seconds=30 * 86400, include_expired=True, dry_run=False)
            self.assertEqual(applied_exp["deleted"], 1)
            self.assertIsNotNone(control.resolve(live_token))
            self.assertIsNone(control.resolve(exp_token))

            # Audit cursor pagination.
            a1 = control.audit_page(limit=3)
            self.assertEqual(len(a1["audit"]), 3)
            self.assertIsNotNone(a1["next_cursor"])
            a2 = control.audit_page(limit=3, cursor=a1["next_cursor"])
            self.assertTrue(len(a2["audit"]) > 0)


class T10HealthStatusAndGmailCacheTests(unittest.TestCase):
    def tearDown(self):
        provider_gmail.invalidate_token_cache()

    def test_classified_provider_errors_update_health_status_without_leaking_body(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root)
            control = control_module.Control(Store(MasterKey(path / "key"), path / "db"))
            conn = control.create_connection(
                "gmail", "Mailbox", {"email": "me@example.test"},
                {"client_id": "cid", "client_secret": "csec", "refresh_token": "rtok"},
            )
            self.assertEqual(conn["health_status"], "untested")
            self.assertEqual(conn["credential_version"], 1)

            cases = [
                (HTTPError(provider_gmail.TOKEN_URL, 429, "Too Many", {}, BytesIO(b"secret-body")), "rate_limited"),
                (HTTPError(provider_gmail.TOKEN_URL, 400, "Bad", {}, BytesIO(b'{"error":"invalid_grant"}')), "reauth_required"),
                (HTTPError(provider_gmail.API + "/profile", 403, "Forbidden", {}, BytesIO(b"secret-body")), "permission_denied"),
            ]
            for err, expected_status in cases:
                with self.subTest(expected=expected_status), patch.object(provider_gmail, "build_opener") as build:
                    build.return_value.open.side_effect = err
                    with self.assertRaises(control_module.ProviderTestFailed) as caught:
                        control.test_connection(conn["id"])
                    self.assertEqual(caught.exception.category, expected_status)
                    self.assertNotIn("secret-body", str(caught.exception))
                updated = control.connection(conn["id"])
                self.assertEqual(updated["health"]["ok"], False)
                self.assertEqual(updated["health_status"], expected_status)

            # Identity mismatch classification.
            with patch.object(provider_gmail, "google_json", side_effect=[
                {"access_token": "tok1", "expires_in": 3600},
                {"emailAddress": "wrong@example.test"},
            ]):
                with self.assertRaises(control_module.ProviderTestFailed) as caught:
                    control.test_connection(conn["id"])
                self.assertEqual(caught.exception.category, "identity_mismatch")
            self.assertEqual(control.connection(conn["id"])["health_status"], "identity_mismatch")

    def test_gmail_single_flight_cache_isolated_by_version_and_invalidated_on_rotation(self):
        provider_gmail.invalidate_token_cache()
        refresh_calls = []
        profile_calls = []
        gate = threading.Event()

        def fake_google_json(url, *, access_token=None, forms=None, budget=None):
            if url == provider_gmail.TOKEN_URL:
                refresh_calls.append(forms["refresh_token"])
                gate.wait(2)
                return {"access_token": "cached-" + forms["refresh_token"], "expires_in": 3600, "scope": provider_gmail.SCOPE}
            if url.endswith("/profile"):
                profile_calls.append(access_token)
                return {"emailAddress": "me@example.test"}
            return {"messages": []}

        settings = {"email": "me@example.test"}
        secret_v1 = {"client_id": "cid", "client_secret": "csec", "refresh_token": "rtok-v1"}
        secret_v2 = {"client_id": "cid", "client_secret": "csec", "refresh_token": "rtok-v2"}

        with patch.object(provider_gmail, "google_json", side_effect=fake_google_json):
            with ThreadPoolExecutor(max_workers=4) as pool:
                futures = [
                    pool.submit(
                        provider_gmail.call, "search", "me@example.test", {"query": "hi"},
                        settings, secret_v1, cache_key="connA", credential_version=1,
                    )
                    for _ in range(4)
                ]
                time.sleep(0.05)
                gate.set()
                for fut in futures:
                    self.assertEqual(fut.result()["count"], 0)
            # Single-flight: only 1 refresh for all 4 concurrent calls, yet all 4 still verified mailbox profile.
            self.assertEqual(refresh_calls, ["rtok-v1"])
            self.assertEqual(len(profile_calls), 4)

            # Credential version bump uses a separate slot and never reuses v1 token.
            provider_gmail.call("search", "me@example.test", {"query": "hi"},
                                settings, secret_v2, cache_key="connA", credential_version=2)
            self.assertEqual(refresh_calls, ["rtok-v1", "rtok-v2"])

            # Different connection ID never shares token cache.
            provider_gmail.call("search", "me@example.test", {"query": "hi"},
                                settings, secret_v1, cache_key="connB", credential_version=1)
            self.assertEqual(len(refresh_calls), 3)

            # Explicit invalidation forces fresh token fetch.
            provider_gmail.invalidate_token_cache("connA")
            provider_gmail.call("search", "me@example.test", {"query": "hi"},
                                settings, secret_v2, cache_key="connA", credential_version=2)
            self.assertEqual(len(refresh_calls), 4)


class T11KeyRotationTests(unittest.TestCase):
    def test_offline_key_rotation_dry_run_apply_and_full_app_boot(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root)
            db_path = path / "broker.db"
            old_key = path / "master.key"
            new_key = path / "master.key.new"

            store = Store(MasterKey(old_key), db_path)
            store.put_credential("legacy-api", "api_key", {"key": "legacy-secret-value"})
            control = control_module.Control(store)
            conn = control.create_connection("instabox", "Box", {"machines": ["m1"]}, {"read_key": "ibk_before"})
            grant, token = control.create_grant("ai", conn["id"], ["m1"], ["instabox_describe"], 3600)

            # Convert to standalone DELETE journal (no sidecars).
            with closing(sqlite3.connect(db_path)) as db:
                db.execute("PRAGMA journal_mode=DELETE")
            os.chmod(db_path, 0o600)
            os.chmod(old_key, 0o400)
            old_bytes = db_path.read_bytes()

            # Dry-run leaves database untouched and creates no new key.
            out = StringIO()
            with redirect_stdout(out), redirect_stderr(out):
                code = key_rotate.run([
                    "--db", str(db_path), "--old-key", str(old_key),
                    "--new-key", str(new_key), "--generate-new-key", "--dry-run",
                ])
            self.assertEqual(code, 0, out.getvalue())
            self.assertEqual(db_path.read_bytes(), old_bytes)
            self.assertFalse(new_key.exists())

            # Real rotation with generated key.
            out = StringIO()
            with redirect_stdout(out), redirect_stderr(out):
                code = key_rotate.run([
                    "--db", str(db_path), "--old-key", str(old_key),
                    "--new-key", str(new_key), "--generate-new-key",
                ])
            self.assertEqual(code, 0, out.getvalue())
            self.assertTrue(new_key.exists())
            self.assertEqual(new_key.stat().st_mode & 0o777, 0o400)
            self.assertTrue(old_key.exists(), "Old key must never be deleted by rotation")

            # Backup-check passes with new key and fails with old key.
            buf = StringIO()
            with redirect_stdout(buf), redirect_stderr(buf):
                self.assertEqual(backup_check.run(["--db", str(db_path), "--key", str(new_key)]), 0)
            buf = StringIO()
            with redirect_stdout(buf), redirect_stderr(buf):
                self.assertEqual(backup_check.run(["--db", str(db_path), "--key", str(old_key)]), 1)

            # Full HTTP app starts cleanly with rotated DB + new key and honors existing grant token.
            cfg = make_config(path)
            cfg = Config(**{**cfg.__dict__, "master_key_path": new_key})
            app = create_app(cfg)
            async def check_app():
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://localhost") as client:
                    ready = await client.get("/admin/api/v1/ready", headers={"X-Admin-Token": ADMIN_TOKEN})
                    self.assertEqual(ready.status_code, 200)
                    self.assertEqual(ready.json()["key_pairing"], "verified")
                    tools = await client.post(
                        "/mcp",
                        headers={"Authorization": f"Bearer {token}"},
                        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                    )
                    self.assertEqual(tools.status_code, 200)
                    self.assertEqual([t["name"] for t in tools.json()["result"]["tools"]], ["instabox_describe"])
            asyncio.run(check_app())

    def test_rotation_rejects_sidecars_wrong_key_and_existing_target(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root)
            db_path = path / "broker.db"
            old_key = path / "old.key"
            new_key = path / "new.key"
            Store(MasterKey(old_key), db_path)
            with closing(sqlite3.connect(db_path)) as db:
                db.execute("PRAGMA journal_mode=DELETE")
            before = db_path.read_bytes()

            # Sidecar present -> rejected.
            Path(str(db_path) + "-wal").touch()
            with self.assertRaises(ValueError):
                key_rotate.rotate_database_key(db_path, old_key, new_key, generate_new_key=True)
            Path(str(db_path) + "-wal").unlink()

            # Existing target with --generate-new-key -> rejected.
            new_key.write_bytes(b"z" * 32)
            with self.assertRaises(ValueError):
                key_rotate.rotate_database_key(db_path, old_key, new_key, generate_new_key=True)
            self.assertEqual(db_path.read_bytes(), before)


class T12ObservabilityAndStatusTests(unittest.TestCase):
    def test_request_id_metrics_and_anonymous_rejections_do_not_flood_audit(self):
        self.assertEqual(sanitize_request_id("valid_id-1.2"), "valid_id-1.2")
        self.assertTrue(sanitize_request_id("bad id\r\nheader").startswith("req_"))
        self.assertTrue(sanitize_request_id("x" * 100).startswith("req_"))

        with tempfile.TemporaryDirectory() as root:
            path = Path(root)
            app = create_app(make_config(path, admin_password="browser-secret-password"))
            async def exercise():
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://localhost") as client:
                    r1 = await client.get("/healthz", headers={"X-Request-Id": "trace-123"})
                    self.assertEqual(r1.status_code, 200)
                    self.assertEqual(r1.headers.get("x-request-id"), "trace-123")

                    r2 = await client.get("/healthz", headers={"X-Request-Id": "bad\nvalue"})
                    self.assertTrue(r2.headers.get("x-request-id", "").startswith("req_"))

                    # Unauth metrics is 401 and counted without adding scoped_audit rows.
                    self.assertEqual((await client.get("/admin/api/v1/metrics")).status_code, 401)
                    self.assertEqual((await client.post("/mcp", headers={"Authorization": "Bearer bad"},
                                                        json={"jsonrpc": "2.0", "id": 1, "method": "ping"})).status_code, 401)
                    self.assertEqual((await client.post("/login", data={"token": "wrong-pass"})).status_code, 401)

                    audit = (await client.get("/admin/api/v1/audit", headers={"X-Admin-Token": ADMIN_TOKEN})).json()["audit"]
                    self.assertEqual(audit, [])

                    metrics = (await client.get("/admin/api/v1/metrics", headers={"X-Admin-Token": ADMIN_TOKEN})).json()
                    self.assertEqual(metrics["auth_rejections"]["admin_api_unauthorized"], 1)
                    self.assertEqual(metrics["auth_rejections"]["mcp_unauthorized"], 1)
                    self.assertEqual(metrics["auth_rejections"]["admin_login_failed"], 1)
                    self.assertNotIn(ADMIN_TOKEN, json.dumps(metrics))
                    self.assertNotIn("browser-secret-password", json.dumps(metrics))

                    # Pagination & prune endpoints via HTTP API.
                    created = await client.post(
                        "/admin/api/v1/connections",
                        headers={"X-Admin-Token": ADMIN_TOKEN},
                        json={"provider": "instabox", "label": "ApiBox", "settings": {"machines": ["b1"]},
                              "secret": {"read_key": "ibk_api"}},
                    )
                    self.assertEqual(created.status_code, 201)
                    self.assertEqual(created.json()["connection"]["health_status"], "untested")
                    self.assertEqual(created.json()["connection"]["credential_version"], 1)

                    paged = await client.get("/admin/api/v1/connections?limit=1", headers={"X-Admin-Token": ADMIN_TOKEN})
                    self.assertEqual(paged.status_code, 200)
                    self.assertIn("next_cursor", paged.json())
                    self.assertEqual(len(paged.json()["connections"]), 1)

                    prune = await client.post("/admin/api/v1/grants/prune", headers={"X-Admin-Token": ADMIN_TOKEN},
                                              json={"dry_run": True})
                    self.assertEqual(prune.status_code, 200)
                    self.assertEqual(prune.json()["dry_run"], True)
            asyncio.run(exercise())

    def test_status_cli_reports_version_and_hides_secrets(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root)
            db_path = path / "broker.db"
            key_path = path / "master.key"
            control_module.Control(Store(MasterKey(key_path), db_path))
            with closing(sqlite3.connect(db_path)) as db:
                db.execute("PRAGMA journal_mode=DELETE")
            os.chmod(db_path, 0o600)
            os.chmod(key_path, 0o400)
            env = {
                "CB_DATA_DIR": str(path),
                "CB_ADMIN_TOKEN": ADMIN_TOKEN,
                "CB_ADMIN_PASSWORD": "my-super-secret-browser-pw",
                "CB_BIND": "127.0.0.1:8765",
            }
            buf = StringIO()
            with patch.dict(os.environ, env, clear=True), redirect_stdout(buf), redirect_stderr(buf):
                code = status_cmd.run(["--json"])
            self.assertEqual(code, 0, buf.getvalue())
            output = buf.getvalue()
            self.assertNotIn(ADMIN_TOKEN, output)
            self.assertNotIn("my-super-secret-browser-pw", output)
            parsed = json.loads(output)
            self.assertEqual(parsed["version"], __version__)
            self.assertEqual(parsed["schema_version"], SCOPED_SCHEMA_VERSION)
            self.assertEqual(parsed["migrations"], "current")
            self.assertTrue(parsed["credentials"]["admin_password"]["configured"])

    def test_codex_review_regressions_cache_schema_and_security_request_id(self):
        # 1. Failed refreshes leave zero leaked in-flight locks.
        cache = provider_gmail._AccessTokenCache(max_entries=2)
        for idx in range(8):
            with self.assertRaises(RuntimeError):
                cache.get_or_refresh(f"conn-{idx}", 1, lambda: (_ for _ in ()).throw(RuntimeError("boom")))
        self.assertEqual(len(cache._in_flight), 0)
        # Non-cacheable TTL also cleans up in-flight locks.
        self.assertEqual(cache.get_or_refresh("short-ttl", 1, lambda: ("tok-short", 10)), "tok-short")
        self.assertEqual(len(cache._in_flight), 0)

        # 2. Invalidation or clear during an in-flight refresh prevents BOTH refresher and queued waiter writeback.
        for op_name in ("invalidate", "clear"):
            with self.subTest(op=op_name):
                started_a = threading.Event()
                release_a = threading.Event()
                waiter_refreshed = threading.Event()
                calls = []

                def refresher_a():
                    calls.append("A")
                    started_a.set()
                    release_a.wait(2)
                    return "stale-token-a", 3600

                def refresher_b():
                    calls.append("B")
                    waiter_refreshed.set()
                    return "stale-token-b", 3600

                with ThreadPoolExecutor(max_workers=2) as pool:
                    fut_a = pool.submit(cache.get_or_refresh, "race-conn", 1, refresher_a)
                    self.assertTrue(started_a.wait(2))
                    fut_b = pool.submit(cache.get_or_refresh, "race-conn", 1, refresher_b)
                    # Wait deterministically until waiter B is registered on the same flight.
                    deadline = time.monotonic() + 2
                    while time.monotonic() < deadline:
                        with cache._guard:
                            flight = cache._in_flight.get(("race-conn", 1))
                            if flight is not None and flight.waiters == 2:
                                break
                        time.sleep(0.005)
                    else:
                        self.fail("Waiter B did not join in-flight lock")
                    if op_name == "invalidate":
                        cache.invalidate("race-conn")
                    else:
                        cache.clear()
                    release_a.set()
                    self.assertEqual(fut_a.result(), "stale-token-a")
                    self.assertEqual(fut_b.result(), "stale-token-b")
                self.assertEqual(calls, ["A", "B"])
                self.assertEqual(len(cache._in_flight), 0)
                # Neither A nor queued waiter B may repopulate cache; caller C must fetch fresh token.
                fresh = cache.get_or_refresh("race-conn", 1, lambda: (f"fresh-{op_name}", 3600))
                self.assertEqual(fresh, f"fresh-{op_name}")
                cache.clear()

        # 3. Database claiming schema v2 while missing v2 columns must fail closed without patching.
        with tempfile.TemporaryDirectory() as root:
            path = Path(root)
            db_path = path / "broken-v2.db"
            key_path = path / "master.key"
            store = Store(MasterKey(key_path), db_path)
            with closing(sqlite3.connect(db_path)) as db:
                db.execute(
                    "CREATE TABLE scoped_connections ("
                    "id TEXT PRIMARY KEY, label TEXT NOT NULL, provider TEXT NOT NULL, "
                    "nonce BLOB NOT NULL, ciphertext BLOB NOT NULL, created_at INTEGER NOT NULL)"
                )
                db.execute(
                    "CREATE TABLE scoped_grants ("
                    "id TEXT PRIMARY KEY, client TEXT NOT NULL, connection_id TEXT NOT NULL, "
                    "resources TEXT NOT NULL, tools TEXT NOT NULL, token_hash TEXT NOT NULL UNIQUE, "
                    "created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL, revoked_at INTEGER)"
                )
                db.execute(
                    "CREATE TABLE scoped_audit ("
                    "ts INTEGER NOT NULL, client TEXT NOT NULL, action TEXT NOT NULL, "
                    "connection_id TEXT NOT NULL, resource TEXT NOT NULL, outcome TEXT NOT NULL)"
                )
                db.execute(
                    "CREATE TABLE scoped_schema_meta ("
                    "id INTEGER PRIMARY KEY CHECK (id = 1), version INTEGER NOT NULL, updated_at INTEGER NOT NULL)"
                )
                db.execute("INSERT INTO scoped_schema_meta VALUES (1, 2, 1700000000)")
                db.execute("PRAGMA journal_mode=DELETE")
                db.commit()
            os.chmod(db_path, 0o600)
            os.chmod(key_path, 0o400)
            before_bytes = db_path.read_bytes()
            with self.assertRaises(StorageValidationError):
                control_module.Control(store)
            self.assertEqual(db_path.read_bytes(), before_bytes)
            with closing(sqlite3.connect(db_path)) as db:
                with self.assertRaises(StorageValidationError):
                    validate_scoped_schema(db)

        # 4. HttpSecurityMiddleware rejection responses include sanitized X-Request-Id.
        with tempfile.TemporaryDirectory() as root:
            path = Path(root)
            cfg = make_config(path)
            app = create_app(cfg)

            async def check_rejects():
                transport = httpx.ASGITransport(app=app)
                async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8765") as client:
                    bad_origin = await client.get(
                        "/healthz",
                        headers={"Origin": "http://evil.example", "X-Request-Id": "req-reject-403"},
                    )
                    self.assertEqual(bad_origin.status_code, 403)
                    self.assertEqual(bad_origin.headers.get("x-request-id"), "req-reject-403")

                    bad_host = await client.get(
                        "/healthz",
                        headers={"Host": "evil.example:8765", "X-Request-Id": "bad\nheader"},
                    )
                    self.assertEqual(bad_host.status_code, 400)
                    self.assertTrue(bad_host.headers.get("x-request-id", "").startswith("req_"))
            asyncio.run(check_rejects())


if __name__ == "__main__":
    unittest.main()
