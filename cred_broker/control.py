"""Connection and scope storage for the current broker API."""
import base64
import hashlib
import json
import secrets
import sqlite3
import time
import threading
import inspect
from contextlib import closing, contextmanager

from . import provider_gmail, providers
from .execution import ExecutionBudget, ExecutionTimeout
from .schema import ensure_scoped_schema, inspect_scoped_schema, validate_scoped_schema

HEALTH_STATUSES = frozenset({
    "untested", "ok", "timeout", "rate_limited", "reauth_required",
    "permission_denied", "identity_mismatch", "failed",
})
MAX_PAGE_LIMIT = 200
MAX_CURSOR_LENGTH = 512


def _encode_cursor(payload: dict) -> str:
    raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _decode_cursor(token: str, expected_keys: tuple[str, ...]) -> dict:
    if not isinstance(token, str) or not token or len(token) > MAX_CURSOR_LENGTH:
        raise ValueError("Invalid cursor")
    try:
        padded = token + "=" * (-len(token) % 4)
        decoded = json.loads(base64.urlsafe_b64decode(padded.encode("ascii")).decode("utf-8"))
    except Exception:
        raise ValueError("Invalid cursor") from None
    if not isinstance(decoded, dict) or set(decoded) != set(expected_keys):
        raise ValueError("Invalid cursor")
    return decoded


def _provider_error_category(exc: Exception) -> str:
    category = getattr(exc, "category", None)
    if isinstance(category, str) and category in HEALTH_STATUSES and category not in {"untested", "ok", "timeout"}:
        return category
    return "failed"


class OutcomeUnknown(RuntimeError):
    """An admitted external operation has no reliably recorded local outcome."""

    outcome = "outcome_unknown"
    retryable = False

    def __init__(self):
        super().__init__(
            "The operation may have completed, but its outcome could not be recorded. "
            "Do not retry automatically."
        )


class ConnectionUpdateConflict(RuntimeError):
    """A connection scope cannot change while grants still depend on it."""


class ProviderOverloaded(RuntimeError):
    """No provider call slot is available; the external action was not started."""


class ProviderTimedOut(RuntimeError):
    """A provider action exceeded the absolute execution budget."""


class ProviderTestFailed(RuntimeError):
    """A connection test failed with a sanitized category."""

    def __init__(self, category: str = "failed"):
        super().__init__("Connection test failed")
        self.category = category if category in HEALTH_STATUSES else "failed"


class Control:
    def __init__(self, store, *, execution_timeout=30, max_output=65536, metrics=None):
        self.store = store
        self.execution_timeout = execution_timeout
        self.max_output = max_output
        self.metrics = metrics
        self._admission = threading.RLock()
        self._connection_lock = threading.RLock()
        self._provider_slots = threading.BoundedSemaphore(2)
        self._in_flight_slots = 0
        self._slot_lock = threading.Lock()
        if self.store.db_path.exists():
            uri = self.store.db_path.resolve().as_uri() + "?mode=ro"
            with closing(sqlite3.connect(uri, uri=True, timeout=10)) as ro_db:
                ro_db.execute("PRAGMA trusted_schema=OFF")
                validate_scoped_schema(ro_db)
        with self.db() as db:
            ensure_scoped_schema(db)

    @contextmanager
    def db(self):
        with closing(self.store._conn()) as db, db:
            yield db

    @contextmanager
    def provider_slot(self):
        if not self._provider_slots.acquire(blocking=False):
            raise ProviderOverloaded()
        with self._slot_lock:
            self._in_flight_slots += 1
        try:
            yield
        finally:
            with self._slot_lock:
                self._in_flight_slots -= 1
            self._provider_slots.release()

    def in_flight_slots(self) -> int:
        with self._slot_lock:
            return self._in_flight_slots

    @staticmethod
    def _provider_invoke(function, *args, **optional_kwargs):
        """Invoke providers while keeping simple test doubles source compatible."""
        target = getattr(function, "side_effect", None)
        inspect_target = target if callable(target) else function
        try:
            parameters = inspect.signature(inspect_target).parameters.values()
            accepts_var_kw = any(p.kind is inspect.Parameter.VAR_KEYWORD for p in parameters)
            accepted_names = {p.name for p in parameters}
        except (TypeError, ValueError):
            accepts_var_kw = True
            accepted_names = set()
        if accepts_var_kw:
            return function(*args, **optional_kwargs)
        filtered = {k: v for k, v in optional_kwargs.items() if k in accepted_names}
        return function(*args, **filtered)

    def _record_metric(self, kind: str, provider: str, outcome: str, duration_ms: float) -> None:
        if self.metrics is not None:
            self.metrics.record_provider_event(kind, provider, outcome, duration_ms)

    def create_connection(self, provider, label, settings, secret):
        if not isinstance(label, str) or not label.strip() or len(label) > 120:
            raise ValueError("Invalid label")
        settings, secret = providers.validate_connection(provider, settings, secret)
        providers.validate_private_key(provider, secret)
        ident, nonce = secrets.token_hex(16), secrets.token_bytes(12)
        payload = json.dumps({"settings": settings, "secret": secret}).encode()
        ciphertext = self.store.key.aead().encrypt(nonce, payload, ident.encode())
        with self.db() as db:
            db.execute(
                "INSERT INTO scoped_connections "
                "(id,label,provider,nonce,ciphertext,created_at,credential_version) "
                "VALUES (?,?,?,?,?,?,1)",
                (ident, label.strip(), provider, nonce, ciphertext, int(time.time())),
            )
            row = db.execute("SELECT * FROM scoped_connections WHERE id=?", (ident,)).fetchone()
            connection = self._public(row)
            self._write_audit(db, "admin", "connection.create", ident, None, "ok")
        return connection

    def update_connection(self, ident, label=None, settings=None, secret=None):
        """Atomically update non-secret settings and/or rotate a connection secret.

        Secret-only changes preserve existing grants and increment credential_version.
        Scope changes are rejected while active grants exist so a host/resource
        change cannot silently invalidate or broaden an already issued grant.
        """
        if label is not None and (not isinstance(label, str) or not label.strip() or len(label) > 120):
            raise ValueError("Invalid label")
        if settings is not None and not isinstance(settings, dict):
            raise ValueError("Invalid settings")
        if secret is not None and not isinstance(secret, dict):
            raise ValueError("Invalid secret")
        with self._connection_lock, self._admission, self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM scoped_connections WHERE id=?", (ident,)).fetchone()
            if row is None:
                raise KeyError(ident)
            current = self._private(row)
            next_settings = current["settings"] if settings is None else settings
            next_secret = current["secret"] if secret is None else secret
            clean_settings, clean_secret = providers.validate_connection(
                row["provider"], next_settings, next_secret)
            if secret is not None:
                providers.validate_private_key(row["provider"], clean_secret)
            settings_changed = clean_settings != current["settings"]
            if settings_changed:
                active = db.execute(
                    "SELECT count(*) FROM scoped_grants WHERE connection_id=? AND revoked_at IS NULL AND expires_at>?",
                    (ident, int(time.time())),
                ).fetchone()[0]
                if active:
                    raise ConnectionUpdateConflict()
            next_label = row["label"]
            if label is not None:
                next_label = label.strip()
            label_changed = next_label != row["label"]
            if not (label_changed or settings_changed or secret is not None):
                return self._public(row)
            nonce = secrets.token_bytes(12)
            payload = json.dumps({"settings": clean_settings, "secret": clean_secret}).encode()
            ciphertext = self.store.key.aead().encrypt(nonce, payload, ident.encode())
            next_version = (row["credential_version"] or 1) + (1 if secret is not None else 0)
            db.execute(
                "UPDATE scoped_connections "
                "SET label=?, nonce=?, ciphertext=?, health_checked_at=NULL, health_ok=NULL, "
                "health_status=NULL, credential_version=? WHERE id=?",
                (next_label, nonce, ciphertext, next_version, ident),
            )
            categories = []
            if label_changed:
                categories.append("label")
            if settings_changed:
                categories.append("scope")
            if secret is not None:
                categories.append("credential")
            self._write_audit(db, "admin", "connection.update." + "+".join(categories), ident, None, "ok")
            updated = db.execute("SELECT * FROM scoped_connections WHERE id=?", (ident,)).fetchone()
            public = self._public(updated)
        if secret is not None or settings_changed:
            provider_gmail.invalidate_token_cache(ident)
        return public

    def _private(self, row):
        payload = self.store.key.aead().decrypt(row["nonce"], row["ciphertext"], row["id"].encode())
        return json.loads(payload)

    @staticmethod
    def specs(provider, settings, secret=None):
        specs = []
        for spec in providers.tool_specs(provider, settings, secret):
            schema = spec.get("inputSchema", {})
            properties = {**schema.get("properties", {}), "resource": {"type": "string"}}
            required = list(dict.fromkeys([*schema.get("required", []), "resource"]))
            specs.append({**spec, "inputSchema": {**schema, "type": "object", "properties": properties,
                                                 "required": required, "additionalProperties": False}})
        return specs

    def _public(self, row):
        config = self._private(row)
        settings = config["settings"]
        provider = row["provider"]
        raw_status = row["health_status"]
        if raw_status in HEALTH_STATUSES:
            health_status = raw_status
        elif row["health_ok"] is True or row["health_ok"] == 1:
            health_status = "ok"
        elif row["health_ok"] is False or row["health_ok"] == 0:
            health_status = "failed"
        else:
            health_status = "untested"
        return {**{key: row[key] for key in ("id", "label", "provider", "created_at")},
                "health": {"checked_at": row["health_checked_at"],
                            "ok": None if row["health_ok"] is None else bool(row["health_ok"])},
                "health_status": health_status,
                "credential_version": row["credential_version"] or 1,
                "settings": settings, "resources": providers.resource_list(provider, settings),
                "tools": self.specs(provider, settings, config["secret"])}

    def connection(self, ident):
        with self.db() as db:
            row = db.execute("SELECT * FROM scoped_connections WHERE id=?", (ident,)).fetchone()
        if row is None:
            raise KeyError(ident)
        return self._public(row)

    def connections(self):
        with self.db() as db:
            rows = db.execute("SELECT * FROM scoped_connections ORDER BY created_at,id").fetchall()
        return [self._public(row) for row in rows]

    def connections_page(self, *, limit=50, cursor=None, provider=None):
        """Return bounded, stably-ordered connections, decrypting only the current page."""
        if type(limit) is not int or not 1 <= limit <= MAX_PAGE_LIMIT:
            raise ValueError("Invalid page limit")
        if provider is not None and (not isinstance(provider, str) or not provider or len(provider) > 64):
            raise ValueError("Invalid provider filter")
        clauses, params = [], []
        if provider is not None:
            clauses.append("provider = ?")
            params.append(provider)
        if cursor is not None:
            cur = _decode_cursor(cursor, ("created_at", "id"))
            if type(cur["created_at"]) is not int or not isinstance(cur["id"], str):
                raise ValueError("Invalid cursor")
            clauses.append("(created_at > ? OR (created_at = ? AND id > ?))")
            params.extend((cur["created_at"], cur["created_at"], cur["id"]))
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        with self.db() as db:
            rows = db.execute(
                "SELECT * FROM scoped_connections" + where + " ORDER BY created_at ASC, id ASC LIMIT ?",
                [*params, limit + 1],
            ).fetchall()
        has_more = len(rows) > limit
        page_rows = rows[:limit]
        next_cursor = (_encode_cursor({"created_at": page_rows[-1]["created_at"], "id": page_rows[-1]["id"]})
                       if has_more and page_rows else None)
        return {"connections": [self._public(row) for row in page_rows], "next_cursor": next_cursor}

    def test_connection(self, ident):
        with self._connection_lock:
            return self._test_connection_locked(ident)

    def _test_connection_locked(self, ident):
        with self.db() as db:
            row = db.execute("SELECT * FROM scoped_connections WHERE id=?", (ident,)).fetchone()
        if row is None:
            raise KeyError(ident)
        config = self._private(row)
        provider_name = row["provider"]
        cred_version = row["credential_version"] or 1
        started = time.monotonic()
        try:
            with self.provider_slot():
                budget = ExecutionBudget(self.execution_timeout, max_output=self.max_output)
                result = self._provider_invoke(
                    providers.test_connection, provider_name, config["settings"], config["secret"],
                    budget=budget, cache_key=ident, credential_version=cred_version,
                )
        except ProviderOverloaded:
            self._record_metric("test", provider_name, "overloaded", (time.monotonic() - started) * 1000)
            raise
        except ExecutionTimeout:
            self._record_metric("test", provider_name, "timeout", (time.monotonic() - started) * 1000)
            try:
                with self.db() as db:
                    db.execute(
                        "UPDATE scoped_connections SET health_checked_at=?, health_ok=0, health_status='timeout' WHERE id=?",
                        (int(time.time()), ident),
                    )
                    self._write_audit(db, "admin", "connection.test", ident, None, "timeout")
            except Exception:
                raise OutcomeUnknown() from None
            raise ProviderTimedOut() from None
        except Exception as exc:
            category = _provider_error_category(exc)
            self._record_metric("test", provider_name, category, (time.monotonic() - started) * 1000)
            try:
                with self.db() as db:
                    db.execute(
                        "UPDATE scoped_connections SET health_checked_at=?, health_ok=0, health_status=? WHERE id=?",
                        (int(time.time()), category, ident),
                    )
                    self._write_audit(db, "admin", "connection.test", ident, None, "failed")
            except Exception:
                raise OutcomeUnknown() from None
            raise ProviderTestFailed(category) from None
        try:
            result = self._redact(result, config["secret"])
            with self.db() as db:
                db.execute(
                    "UPDATE scoped_connections SET health_checked_at=?, health_ok=1, health_status='ok' WHERE id=?",
                    (int(time.time()), ident),
                )
                self._write_audit(db, "admin", "connection.test", ident, None, "ok")
        except Exception:
            self._record_metric("test", provider_name, "outcome_unknown", (time.monotonic() - started) * 1000)
            raise OutcomeUnknown() from None
        self._record_metric("test", provider_name, "ok", (time.monotonic() - started) * 1000)
        return result

    def disconnect(self, ident):
        with self._connection_lock, self._admission, self.db() as db:
            if not db.execute("DELETE FROM scoped_connections WHERE id=?", (ident,)).rowcount:
                raise KeyError(ident)
            db.execute("UPDATE scoped_grants SET revoked_at=? WHERE connection_id=? AND revoked_at IS NULL",
                       (int(time.time()), ident))
            self._write_audit(db, "admin", "connection.disconnect", ident, None, "ok")
        provider_gmail.invalidate_token_cache(ident)

    @staticmethod
    def _grant(row):
        return {key: json.loads(row[key]) if key in ("resources", "tools") else row[key]
                for key in row.keys() if key != "token_hash"}

    def grants(self):
        with self.db() as db:
            return [self._grant(row) for row in db.execute(
                "SELECT * FROM scoped_grants ORDER BY created_at DESC,id DESC")]

    def grants_page(self, *, limit=50, cursor=None, connection_id=None, status=None):
        """Return bounded, stably-ordered grants with optional connection/status filter."""
        if type(limit) is not int or not 1 <= limit <= MAX_PAGE_LIMIT:
            raise ValueError("Invalid page limit")
        if connection_id is not None and (not isinstance(connection_id, str) or not connection_id or len(connection_id) > 64):
            raise ValueError("Invalid connection filter")
        if status is not None and status not in {"active", "revoked", "expired"}:
            raise ValueError("Invalid grant status filter")
        now = int(time.time())
        clauses, params = [], []
        if connection_id is not None:
            clauses.append("connection_id = ?")
            params.append(connection_id)
        if status == "active":
            clauses.append("revoked_at IS NULL AND expires_at > ?")
            params.append(now)
        elif status == "revoked":
            clauses.append("revoked_at IS NOT NULL")
        elif status == "expired":
            clauses.append("revoked_at IS NULL AND expires_at <= ?")
            params.append(now)
        if cursor is not None:
            cur = _decode_cursor(cursor, ("created_at", "id"))
            if type(cur["created_at"]) is not int or not isinstance(cur["id"], str):
                raise ValueError("Invalid cursor")
            clauses.append("(created_at < ? OR (created_at = ? AND id < ?))")
            params.extend((cur["created_at"], cur["created_at"], cur["id"]))
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        with self.db() as db:
            rows = db.execute(
                "SELECT * FROM scoped_grants" + where + " ORDER BY created_at DESC, id DESC LIMIT ?",
                [*params, limit + 1],
            ).fetchall()
        has_more = len(rows) > limit
        page_rows = rows[:limit]
        next_cursor = (_encode_cursor({"created_at": page_rows[-1]["created_at"], "id": page_rows[-1]["id"]})
                       if has_more and page_rows else None)
        return {"grants": [self._grant(row) for row in page_rows], "next_cursor": next_cursor}

    def prune_grants(self, *, older_than_seconds=30 * 86400, include_expired=False, dry_run=True):
        """Remove old historical revoked (and optionally expired) grants without affecting live grants."""
        if type(older_than_seconds) is not int or not 0 <= older_than_seconds <= 10 * 365 * 86400:
            raise ValueError("Invalid retention window")
        if type(include_expired) is not bool or type(dry_run) is not bool:
            raise ValueError("Invalid prune options")
        now = int(time.time())
        cutoff = now - older_than_seconds
        if include_expired:
            where = "(revoked_at IS NOT NULL AND revoked_at <= ?) OR (revoked_at IS NULL AND expires_at <= ?)"
            params = (cutoff, cutoff)
        else:
            where = "revoked_at IS NOT NULL AND revoked_at <= ?"
            params = (cutoff,)
        with self._admission, self.db() as db:
            if not dry_run:
                db.execute("BEGIN IMMEDIATE")
            matched = db.execute("SELECT count(*) FROM scoped_grants WHERE " + where, params).fetchone()[0]
            deleted = 0
            if not dry_run and matched > 0:
                deleted = db.execute("DELETE FROM scoped_grants WHERE " + where, params).rowcount
                self._write_audit(db, "admin", "grant.prune", "system", None, "ok")
        return {"dry_run": dry_run, "matched": matched, "deleted": deleted, "cutoff": cutoff}

    def create_grant(self, client, connection_id, resources, tools, ttl_seconds):
        if (not isinstance(client, str) or not client.strip() or len(client) > 120
                or type(ttl_seconds) is not int or not 1 <= ttl_seconds <= 86400):
            raise ValueError("Invalid client or expiry")
        # Resource IDs are generated by their provider (SSH host:port can be 262
        # characters). Exact membership below remains the authority for scope.
        for selection, limit in ((resources, 512), (tools, 200)):
            if not isinstance(selection, list) or not 1 <= len(selection) <= 100 or not all(
                    isinstance(value, str) and 0 < len(value) <= limit for value in selection):
                raise ValueError("Invalid scope")
        token, ident = "cb_" + secrets.token_urlsafe(32), secrets.token_hex(16)
        now = int(time.time())
        with self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM scoped_connections WHERE id=?", (connection_id,)).fetchone()
            if row is None:
                raise KeyError(connection_id)
            connection = self._public(row)
            if (not set(resources) <= {item["id"] for item in connection["resources"]}
                    or not set(tools) <= {item["name"] for item in connection["tools"]}):
                raise ValueError("Unknown resource or tool")
            db.execute(
                "INSERT INTO scoped_grants "
                "(id,client,connection_id,resources,tools,token_hash,created_at,expires_at,revoked_at) "
                "VALUES (?,?,?,?,?,?,?,?,NULL)",
                (ident, client.strip(), connection_id, json.dumps(list(dict.fromkeys(resources))),
                 json.dumps(list(dict.fromkeys(tools))), self._hash(token), now, now + ttl_seconds),
            )
            grant = self._grant(db.execute("SELECT * FROM scoped_grants WHERE id=?", (ident,)).fetchone())
            self._write_audit(db, "admin", "grant.create", connection_id, None, "ok")
        return grant, token

    def reissue_grant(self, ident, ttl_seconds):
        if type(ttl_seconds) is not int or not 1 <= ttl_seconds <= 86400:
            raise ValueError("Invalid expiry")
        token = "cb_" + secrets.token_urlsafe(32)
        now = int(time.time())
        with self._admission, self.db() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM scoped_grants WHERE id=?", (ident,)).fetchone()
            if row is None:
                raise KeyError(ident)
            if row["revoked_at"] is not None:
                raise PermissionError("Revoked grant")
            connection = db.execute("SELECT * FROM scoped_connections WHERE id=?",
                                    (row["connection_id"],)).fetchone()
            if connection is None:
                raise KeyError(row["connection_id"])
            # Keep the original scope, but validate it against the current connection.
            public = self._public(connection)
            resources, tools = json.loads(row["resources"]), json.loads(row["tools"])
            if (not set(resources) <= {item["id"] for item in public["resources"]}
                    or not set(tools) <= {item["name"] for item in public["tools"]}):
                raise ValueError("Scope unavailable")
            new_id = secrets.token_hex(16)
            db.execute(
                "INSERT INTO scoped_grants "
                "(id,client,connection_id,resources,tools,token_hash,created_at,expires_at,revoked_at) "
                "VALUES (?,?,?,?,?,?,?,?,NULL)",
                (new_id, row["client"], row["connection_id"], row["resources"],
                 row["tools"], self._hash(token), now, now + ttl_seconds),
            )
            db.execute("UPDATE scoped_grants SET revoked_at=coalesce(revoked_at,?) WHERE id=?",
                       (now, ident))
            self._write_audit(db, "admin", "grant.reissue", row["connection_id"], None, "ok")
            grant = self._grant(db.execute("SELECT * FROM scoped_grants WHERE id=?", (new_id,)).fetchone())
        return grant, token

    def ready(self):
        from . import __version__

        storage = "unavailable"
        migrations = "incomplete"
        schema_version = None
        try:
            uri = self.store.db_path.resolve().as_uri() + "?mode=ro"
            with closing(sqlite3.connect(uri, uri=True, timeout=1)) as db:
                db.execute("PRAGMA trusted_schema=OFF")
                db.execute("SELECT 1").fetchone()
                migrations, schema_version = inspect_scoped_schema(db)
            storage = "ready"
        except (OSError, sqlite3.Error, ValueError):
            pass
        try:
            self.store.key.aead()
            key = "ready"
        except (OSError, ValueError):
            key = "unavailable"
        pairing = getattr(self.store, "pairing_status", "unproven")
        if not isinstance(pairing, str) or pairing not in {"verified", "unproven"}:
            pairing = "unavailable"
        return {"version": __version__, "storage": storage, "key": key, "key_pairing": pairing,
                "migrations": migrations, "schema_version": schema_version,
                "providers": [item["id"] for item in providers.catalog() if item["supported"]]}

    def revoke(self, ident):
        with self._admission, self.db() as db:
            row = db.execute("SELECT connection_id FROM scoped_grants WHERE id=?", (ident,)).fetchone()
            if row is None:
                raise KeyError(ident)
            if not db.execute("UPDATE scoped_grants SET revoked_at=coalesce(revoked_at,?) WHERE id=?",
                              (int(time.time()), ident)).rowcount:
                raise KeyError(ident)
            self._write_audit(db, "admin", "grant.revoke", row["connection_id"], None, "ok")

    @staticmethod
    def _hash(token):
        return hashlib.sha256(token.encode()).hexdigest()

    def resolve(self, token):
        if not token or len(token) > 256:
            return None
        with self.db() as db:
            row = db.execute("""SELECT g.* FROM scoped_grants g JOIN scoped_connections c
                                ON c.id=g.connection_id WHERE g.token_hash=?
                                AND g.revoked_at IS NULL AND g.expires_at>?""",
                             (self._hash(token), int(time.time()))).fetchone()
        return self._grant(row) if row else None

    def discover(self, grant):
        with self.db() as db:
            active = db.execute("SELECT 1 FROM scoped_grants WHERE id=? AND revoked_at IS NULL AND expires_at>?",
                                (grant["id"], int(time.time()))).fetchone()
        if not active:
            raise PermissionError("Unauthorized")
        specs = self.connection(grant["connection_id"])["tools"]
        result = []
        for spec in specs:
            if spec["name"] in grant["tools"]:
                schema = spec["inputSchema"]
                properties = {**schema["properties"], "resource": {"type": "string", "enum": grant["resources"]}}
                result.append({**spec, "inputSchema": {**schema, "properties": properties}})
        return result

    def audit(self):
        with self.db() as db:
            return [dict(row) for row in db.execute("SELECT * FROM scoped_audit ORDER BY rowid DESC LIMIT 200")]

    def audit_page(self, *, limit=100, cursor=None, connection_id=None, action=None, outcome=None):
        """Return bounded, stably-ordered audit entries with cursor pagination and filters."""
        if type(limit) is not int or not 1 <= limit <= MAX_PAGE_LIMIT:
            raise ValueError("Invalid page limit")
        for value in (connection_id, action, outcome):
            if value is not None and (not isinstance(value, str) or not value or len(value) > 120):
                raise ValueError("Invalid audit filter")
        clauses, params = [], []
        if connection_id is not None:
            clauses.append("connection_id = ?")
            params.append(connection_id)
        if action is not None:
            clauses.append("action = ?")
            params.append(action)
        if outcome is not None:
            clauses.append("outcome = ?")
            params.append(outcome)
        if cursor is not None:
            cur = _decode_cursor(cursor, ("rowid",))
            if type(cur["rowid"]) is not int or cur["rowid"] < 1:
                raise ValueError("Invalid cursor")
            clauses.append("rowid < ?")
            params.append(cur["rowid"])
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        with self.db() as db:
            rows = db.execute(
                "SELECT rowid AS _rowid, ts, client, action, connection_id, resource, outcome "
                "FROM scoped_audit" + where + " ORDER BY rowid DESC LIMIT ?",
                [*params, limit + 1],
            ).fetchall()
        has_more = len(rows) > limit
        page_rows = rows[:limit]
        next_cursor = _encode_cursor({"rowid": page_rows[-1]["_rowid"]}) if has_more and page_rows else None
        items = [
            {k: row[k] for k in ("ts", "client", "action", "connection_id", "resource", "outcome")}
            for row in page_rows
        ]
        return {"audit": items, "next_cursor": next_cursor}

    def audit_export(self, after=None, before=None):
        """Return at most the retained audit rows for a bounded time range."""
        if after is not None and (type(after) is not int or not 0 <= after <= 2**63 - 1):
            raise ValueError("Invalid after")
        if before is not None and (type(before) is not int or not 0 <= before <= 2**63 - 1):
            raise ValueError("Invalid before")
        now = int(time.time())
        end = now if before is None else before
        start = max(0, end - 31 * 86400) if after is None else after
        if start > end or end > now or end - start > 31 * 86400:
            raise ValueError("Audit range is invalid or too wide")
        clauses, params = [], []
        clauses.extend(("ts >= ?", "ts <= ?"))
        params.extend((start, end))
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        with self.db() as db:
            rows = db.execute(
                "SELECT ts,client,action,connection_id,resource,outcome "
                "FROM scoped_audit" + where + " ORDER BY rowid DESC LIMIT 5000", params
            ).fetchall()
        return [dict(row) for row in rows]

    def _audit(self, client, action, connection_id, resource, outcome):
        with self.db() as db:
            self._write_audit(db, client, action, connection_id, resource, outcome)

    @staticmethod
    def _write_audit(db, client, action, connection_id, resource, outcome):
        db.execute(
            "INSERT INTO scoped_audit (ts,client,action,connection_id,resource,outcome) VALUES (?,?,?,?,?,?)",
            (int(time.time()), client, action, connection_id, resource, outcome),
        )
        db.execute("DELETE FROM scoped_audit WHERE rowid NOT IN (SELECT rowid FROM scoped_audit ORDER BY rowid DESC LIMIT 5000)")

    def _audit_call(self, grant, action, resource, outcome):
        self._audit(grant["client"], action if action in grant["tools"] else "unknown_tool",
                    grant["connection_id"], resource if resource in grant["resources"] else None, outcome)

    @staticmethod
    def _redact(result, secret):
        sensitive = []
        def collect(value):
            if isinstance(value, dict):
                for item in value.values():
                    collect(item)
            elif isinstance(value, list):
                for item in value:
                    collect(item)
            elif isinstance(value, str) and value:
                sensitive.append(value)
        collect(secret)
        def scrub(value):
            if isinstance(value, dict):
                return {str(key): "***" if any(part in str(key).lower() for part in
                        ("password", "secret", "token", "authorization", "private_key", "api_key"))
                        else scrub(item) for key, item in value.items()}
            if isinstance(value, list):
                return [scrub(item) for item in value]
            if isinstance(value, str):
                for item in sorted(sensitive, key=len, reverse=True):
                    value = value.replace(item, "***")
            return value
        return scrub(result)

    def call(self, token, action, resource, arguments):
        # Admission is serialized with revocation/disconnection. An admitted
        # request may finish; revocation denies every subsequent admission.
        with self._admission:
            grant = self.resolve(token)
            if grant is None:
                raise PermissionError("Unauthorized")
            if (not isinstance(arguments, dict) or action not in grant["tools"]
                    or resource not in grant["resources"]):
                self._audit_call(grant, action, resource, "denied")
                raise ValueError("Scope denied")
            with self.db() as db:
                row = db.execute("SELECT * FROM scoped_connections WHERE id=?",
                                 (grant["connection_id"],)).fetchone()
            if row is None:
                raise PermissionError("Unauthorized")
            config = self._private(row)
        provider_name = row["provider"]
        cred_version = row["credential_version"] or 1
        started = time.monotonic()
        try:
            with self.provider_slot():
                budget = ExecutionBudget(self.execution_timeout, max_output=self.max_output)
                result = self._provider_invoke(
                    providers.call, provider_name, action, resource,
                    arguments, config["settings"], config["secret"],
                    budget=budget, cache_key=grant["connection_id"], credential_version=cred_version,
                )
        except ProviderOverloaded:
            self._record_metric("call", provider_name, "overloaded", (time.monotonic() - started) * 1000)
            raise
        except ExecutionTimeout:
            self._record_metric("call", provider_name, "timeout", (time.monotonic() - started) * 1000)
            try:
                self._audit_call(grant, action, resource, "timeout")
            except Exception:
                raise OutcomeUnknown() from None
            raise ProviderTimedOut() from None
        except Exception as exc:
            category = _provider_error_category(exc)
            self._record_metric("call", provider_name, category, (time.monotonic() - started) * 1000)
            try:
                self._audit_call(grant, action, resource, "failed")
            except Exception:
                raise OutcomeUnknown() from None
            raise RuntimeError("Provider call failed") from None
        try:
            result = self._redact(result, config["secret"])
            self._audit_call(grant, action, resource, "ok")
        except Exception:
            # Never turn an already executed operation into a safe-to-retry
            # failure merely because local projection/audit persistence failed.
            self._record_metric("call", provider_name, "outcome_unknown", (time.monotonic() - started) * 1000)
            raise OutcomeUnknown() from None
        self._record_metric("call", provider_name, "ok", (time.monotonic() - started) * 1000)
        return result
