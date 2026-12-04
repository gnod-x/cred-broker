"""Read-only operator status summary without exposing secrets or credential values."""

from __future__ import annotations

import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import stat
import sys

from . import __version__
from .config import load_config
from .schema import SCOPED_SCHEMA_VERSION, inspect_scoped_schema


def _file_status(path: Path, expected_mode: int) -> dict:
    try:
        info = path.stat()
        return {
            "exists": True,
            "regular_file": stat.S_ISREG(info.st_mode),
            "mode_ok": stat.S_IMODE(info.st_mode) == expected_mode,
            "owner_ok": info.st_uid == os.geteuid(),
        }
    except OSError:
        return {"exists": False, "regular_file": False, "mode_ok": False, "owner_ok": False}


def collect_status() -> dict:
    cfg = load_config()
    db_info = _file_status(cfg.db_path, 0o600)
    key_info = _file_status(cfg.master_key_path, 0o400)

    migrations = "uninitialized"
    schema_version = None
    if db_info["exists"]:
        database = cfg.db_path.resolve()
        has_sidecars = any(Path(str(database) + s).exists() for s in ("-wal", "-shm", "-journal"))
        if has_sidecars:
            migrations = "live_wal_skipped"
        else:
            try:
                uri = database.as_uri() + "?mode=ro&immutable=1"
                with closing(sqlite3.connect(uri, uri=True, timeout=1)) as db:
                    db.execute("PRAGMA trusted_schema=OFF")
                    migrations, schema_version = inspect_scoped_schema(db)
            except (OSError, sqlite3.Error, ValueError):
                migrations = "unavailable"

    return {
        "version": __version__,
        "supported_schema_version": SCOPED_SCHEMA_VERSION,
        "schema_version": schema_version,
        "migrations": migrations,
        "binding": cfg.binding,
        "public_origin_configured": bool(cfg.public_origin),
        "allowed_origins_count": len(cfg.allowed_origins),
        "legacy_enabled": cfg.legacy_enabled,
        "credentials": {
            "admin_token": {"configured": True, "source": "env:CB_ADMIN_TOKEN"},
            "admin_password": {
                "configured": bool(cfg.admin_password),
                "source": "env:CB_ADMIN_PASSWORD" if cfg.admin_password else "not_configured",
            },
            "google_oauth_configured": all(
                bool(os.environ.get(name))
                for name in ("CB_GOOGLE_CLIENT_ID", "CB_GOOGLE_CLIENT_SECRET", "CB_GOOGLE_REDIRECT_URI")
            ),
        },
        "storage": {
            "master_key": key_info,
            "database": db_info,
        },
        "limits": {
            "request_timeout": cfg.request_timeout,
            "max_output_bytes": cfg.max_output_bytes,
            "body_read_timeout": cfg.body_read_timeout,
            "max_request_body_bytes": cfg.max_request_body_bytes,
        },
    }


def run(args: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m cred_broker status")
    parser.add_argument("--json", action="store_true", dest="as_json")
    options = parser.parse_args(args or [])
    try:
        data = collect_status()
    except (RuntimeError, ValueError):
        if options.as_json:
            print(json.dumps({"ok": False, "error": "invalid_configuration"}))
        else:
            print("FAIL status: invalid runtime configuration", file=sys.stderr)
        return 1

    if options.as_json:
        print(json.dumps(data, ensure_ascii=False))
        return 0

    print(f"cred-broker {data['version']} (schema supported={data['supported_schema_version']}, current={data['schema_version']}, state={data['migrations']})")
    print(f"binding={data['binding']} allowed_origins={data['allowed_origins_count']} legacy={data['legacy_enabled']}")
    print(f"admin_token=configured (env:CB_ADMIN_TOKEN) admin_password={'configured (env:CB_ADMIN_PASSWORD)' if data['credentials']['admin_password']['configured'] else 'not_configured'}")
    print(f"master_key={data['storage']['master_key']} database={data['storage']['database']}")
    return 0
