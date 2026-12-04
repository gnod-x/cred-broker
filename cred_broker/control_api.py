import csv
import asyncio
import io

from fastapi import Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, StrictInt, ValidationError

from . import providers
from .control import (
    ConnectionUpdateConflict,
    OutcomeUnknown,
    ProviderOverloaded,
    ProviderTestFailed,
    ProviderTimedOut,
)


class ConnectionInput(BaseModel):
    provider: str
    label: str
    settings: dict
    secret: dict


class ConnectionUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    label: str | None = None
    settings: dict | None = None
    secret: dict | None = None


class GrantInput(BaseModel):
    client: str
    connection_id: str
    resources: list[str]
    tools: list[str]
    ttl_seconds: StrictInt


class GrantPruneInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    older_than_seconds: StrictInt = 30 * 86400
    include_expired: bool = False
    dry_run: bool = True


def _csv_cell(value):
    text = "" if value is None else str(value)
    if text.startswith(("\t", "\r", "\n")) or text.lstrip(" \t\r\n").startswith(("=", "+", "-", "@")):
        return "'" + text
    return text


def register_control_api(app, control, require_admin, google_oauth_enabled=False,
                         metrics=None, active_sessions_fn=None):
    prefix = "/admin/api/v1"
    admin = [Depends(require_admin)]

    @app.get(prefix + "/ready", dependencies=admin)
    def ready():
        return control.ready()

    @app.get(prefix + "/metrics", dependencies=admin)
    def get_metrics():
        if metrics is None:
            return {"in_flight_provider_slots": control.in_flight_slots(), "active_admin_sessions": 0,
                    "auth_rejections": {}, "provider_events": {}, "provider_duration_ms": {}}
        active_sessions = active_sessions_fn() if callable(active_sessions_fn) else 0
        return metrics.snapshot(
            in_flight_slots=control.in_flight_slots(),
            active_sessions=active_sessions,
        )

    @app.get(prefix + "/providers", dependencies=admin)
    def list_providers():
        return {"providers": providers.catalog(), "google_oauth_enabled": google_oauth_enabled}

    @app.get(prefix + "/providers/{provider}/schema", dependencies=admin)
    def provider_schema(provider: str):
        try:
            return {"provider": provider, "schema": providers.connection_schema(provider)}
        except ValueError:
            raise HTTPException(404, "Provider unavailable") from None

    @app.get(prefix + "/connections", dependencies=admin)
    def list_connections(limit: int | None = None, cursor: str | None = None, provider: str | None = None):
        if limit is None and cursor is None and provider is None:
            return {"connections": control.connections()}
        try:
            return control.connections_page(
                limit=50 if limit is None else limit, cursor=cursor, provider=provider
            )
        except ValueError:
            raise HTTPException(400, "Invalid connection query") from None

    @app.post(prefix + "/connections", dependencies=admin, status_code=201)
    async def create_connection(request: Request):
        try:
            data = ConnectionInput(**(await request.json()))
        except (ValidationError, ValueError, TypeError):
            raise HTTPException(400, "Invalid connection") from None
        if data.provider in {"gmail", "google"}:
            raise HTTPException(400, "OAuth required")
        try:
            connection = await asyncio.to_thread(control.create_connection, **dict(data))
            return {"connection": connection}
        except providers.InvalidSSHPrivateKey as exc:
            raise HTTPException(400, {"code": exc.code, "message": "SSH private key is not usable"}) from None
        except ValueError:
            raise HTTPException(400, "Invalid connection") from None
        except Exception:
            raise HTTPException(503, "Local change could not be confirmed; refresh state before retrying") from None

    @app.post(prefix + "/connections/{ident}/test", dependencies=admin)
    def test_connection(ident: str):
        try:
            return {"ok": True, "result": control.test_connection(ident)}
        except KeyError:
            raise HTTPException(404, "Connection unavailable") from None
        except OutcomeUnknown:
            return {"ok": False, "outcome": "outcome_unknown", "retryable": False,
                    "result": "The connection test may have completed; do not retry automatically"}
        except ProviderOverloaded:
            return {"ok": False, "code": "overloaded", "result": "Provider capacity is temporarily full"}
        except ProviderTimedOut:
            return {"ok": False, "code": "timeout", "result": "Connection test exceeded the execution deadline"}
        except ProviderTestFailed as exc:
            code = "connection_failed" if exc.category == "failed" else exc.category
            return {"ok": False, "code": code, "result": "Connection test failed"}
        except Exception:
            return {"ok": False, "code": "connection_failed", "result": "Connection test failed"}

    @app.patch(prefix + "/connections/{ident}", dependencies=admin)
    async def update_connection(ident: str, request: Request):
        try:
            data = ConnectionUpdate(**(await request.json()))
        except (ValidationError, ValueError, TypeError):
            raise HTTPException(400, "Invalid connection update") from None
        if data.label is None and data.settings is None and data.secret is None:
            raise HTTPException(400, "No connection changes")
        try:
            connection = await asyncio.to_thread(control.update_connection, **dict(data), ident=ident)
            return {"connection": connection}
        except providers.InvalidSSHPrivateKey as exc:
            raise HTTPException(400, {"code": exc.code, "message": "SSH private key is not usable"}) from None
        except KeyError:
            raise HTTPException(404, "Connection unavailable") from None
        except ConnectionUpdateConflict:
            raise HTTPException(409, {"code": "active_grants", "message": "Revoke active grants before changing connection scope"}) from None
        except ValueError:
            raise HTTPException(400, "Invalid connection update") from None
        except Exception:
            raise HTTPException(503, "Local change could not be confirmed; refresh state before retrying") from None

    @app.delete(prefix + "/connections/{ident}", dependencies=admin, status_code=204)
    def disconnect(ident: str):
        try:
            control.disconnect(ident)
        except KeyError:
            raise HTTPException(404, "Connection unavailable") from None
        except Exception:
            raise HTTPException(503, "Local change could not be confirmed; refresh state before retrying") from None
        return Response(status_code=204)

    @app.get(prefix + "/grants", dependencies=admin)
    def list_grants(limit: int | None = None, cursor: str | None = None,
                    connection_id: str | None = None, status: str | None = None):
        if limit is None and cursor is None and connection_id is None and status is None:
            return {"grants": control.grants()}
        try:
            return control.grants_page(
                limit=50 if limit is None else limit, cursor=cursor,
                connection_id=connection_id, status=status,
            )
        except ValueError:
            raise HTTPException(400, "Invalid grant query") from None

    @app.post(prefix + "/grants/prune", dependencies=admin)
    async def prune_grants(request: Request):
        try:
            raw = await request.json()
            data = GrantPruneInput(**(raw if isinstance(raw, dict) else {}))
            if not isinstance(raw, dict):
                raise ValueError("Invalid prune payload")
        except (ValidationError, ValueError, TypeError):
            raise HTTPException(400, "Invalid grant prune request") from None
        try:
            return await asyncio.to_thread(
                control.prune_grants,
                older_than_seconds=data.older_than_seconds,
                include_expired=data.include_expired,
                dry_run=data.dry_run,
            )
        except ValueError:
            raise HTTPException(400, "Invalid grant prune request") from None
        except Exception:
            raise HTTPException(503, "Local change could not be confirmed; refresh state before retrying") from None

    @app.post(prefix + "/grants", dependencies=admin, status_code=201)
    async def create_grant(request: Request):
        try:
            data = GrantInput(**(await request.json()))
        except (ValidationError, ValueError, TypeError):
            raise HTTPException(400, "Invalid grant") from None
        try:
            grant, token = await asyncio.to_thread(control.create_grant, **dict(data))
            return {"grant": grant, "token": token}
        except KeyError:
            raise HTTPException(404, "Connection unavailable") from None
        except ValueError:
            raise HTTPException(400, "Invalid scope") from None
        except Exception:
            raise HTTPException(503, "Local change could not be confirmed; refresh state before retrying") from None

    @app.post(prefix + "/grants/{ident}/revoke", dependencies=admin)
    def revoke(ident: str):
        try:
            control.revoke(ident)
        except KeyError:
            raise HTTPException(404, "Grant unavailable") from None
        except Exception:
            raise HTTPException(503, "Local change could not be confirmed; refresh state before retrying") from None
        return {"ok": True}

    @app.post(prefix + "/grants/{ident}/reissue", dependencies=admin, status_code=201)
    async def reissue(ident: str, request: Request):
        try:
            body = await request.json()
            if not isinstance(body, dict):
                raise ValueError("Invalid reissue payload")
            ttl_seconds = body.get("ttl_seconds", 86400)
            grant, token = await asyncio.to_thread(control.reissue_grant, ident, ttl_seconds)
            return {"grant": grant, "token": token}
        except KeyError:
            raise HTTPException(404, "Grant unavailable") from None
        except PermissionError:
            raise HTTPException(409, "Grant revoked") from None
        except ValueError:
            raise HTTPException(400, "Invalid expiry or scope") from None
        except Exception:
            raise HTTPException(503, "Local change could not be confirmed; refresh state before retrying") from None

    @app.get(prefix + "/audit", dependencies=admin)
    def audit(limit: int | None = None, cursor: str | None = None,
              connection_id: str | None = None, action: str | None = None, outcome: str | None = None):
        if limit is None and cursor is None and connection_id is None and action is None and outcome is None:
            return {"audit": control.audit()}
        try:
            return control.audit_page(
                limit=100 if limit is None else limit, cursor=cursor,
                connection_id=connection_id, action=action, outcome=outcome,
            )
        except ValueError:
            raise HTTPException(400, "Invalid audit query") from None

    @app.get(prefix + "/audit/export.csv", dependencies=admin)
    def export_audit(after: int | None = None, before: int | None = None):
        try:
            rows = control.audit_export(after, before)
        except ValueError:
            raise HTTPException(400, "Invalid audit range") from None
        fields = ("ts", "client", "action", "connection_id", "resource", "outcome")

        stream = io.StringIO(newline="")
        writer = csv.writer(stream, lineterminator="\r\n")
        writer.writerow(fields)
        for row in rows:
            writer.writerow([_csv_cell(row[field]) for field in fields])
        return Response(
            content=stream.getvalue(), media_type="text/csv", headers={
                "Content-Disposition": 'attachment; filename="cred-broker-audit.csv"',
                "Cache-Control": "no-store",
            },
        )
