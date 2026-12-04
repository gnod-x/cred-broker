"""Controlled offline master-key rotation with full pre- and post-verification.

Operates strictly on standalone SQLite databases (no -wal/-shm/-journal sidecars)
during a maintenance window. Never overwrites or deletes the old key; writes a
private temporary copy, re-encrypts every legacy and scoped record with fresh
random nonces and existing AADs, verifies every ciphertext with the new key,
and only then atomically publishes the rotated database.
"""

from __future__ import annotations

import argparse
from contextlib import closing
import os
from pathlib import Path
import secrets
import shutil
import sqlite3
import stat
import sys
import tempfile

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .backup_check import validate_records
from .schema import StorageValidationError


def _sync_dir(path: Path) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _read_key_bytes(path: Path) -> bytes:
    if not path.is_file():
        raise ValueError("主密钥必须是可读的普通文件。")
    raw = path.read_bytes()
    if len(raw) != 32:
        raise ValueError("主密钥必须恰好为 32 字节。")
    return raw


def _check_no_sidecars(db_path: Path) -> None:
    resolved = db_path.resolve(strict=True)
    for candidate in {db_path, resolved}:
        for suffix in ("-wal", "-shm", "-journal"):
            if Path(str(candidate) + suffix).exists():
                raise ValueError("发现 SQLite 旁路文件。请先停止服务，或使用独立备份副本执行轮换。")


def rotate_database_key(
    db_path: Path,
    old_key_path: Path,
    new_key_path: Path,
    *,
    dry_run: bool = False,
    generate_new_key: bool = False,
) -> dict[str, int | bool]:
    """Re-encrypt all legacy and scoped records from old_key to new_key safely."""
    if not db_path.is_file():
        raise ValueError("数据库必须是可读的普通文件。")
    _check_no_sidecars(db_path)

    old_raw = _read_key_bytes(old_key_path)
    if generate_new_key:
        if new_key_path.exists() or new_key_path.is_symlink():
            raise ValueError("新主密钥目标路径已存在，拒绝覆盖。")
        new_raw = secrets.token_bytes(32)
    else:
        new_raw = _read_key_bytes(new_key_path)
    if secrets.compare_digest(old_raw, new_raw):
        raise ValueError("新主密钥不能与旧主密钥相同。")

    old_cipher = AESGCM(old_raw)
    new_cipher = AESGCM(new_raw)

    # Phase 1: strictly read-only preflight on original database.
    ro_uri = db_path.resolve(strict=True).as_uri() + "?mode=ro&immutable=1"
    with closing(sqlite3.connect(ro_uri, uri=True)) as ro_db:
        ro_db.execute("PRAGMA trusted_schema=OFF")
        if ro_db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
            raise StorageValidationError("SQLite 完整性检查失败，中止轮换。")
        counts = validate_records(ro_db, old_cipher)

    if dry_run:
        return {"dry_run": True, "legacy": counts["legacy"], "scoped": counts["scoped"]}

    # Phase 2: clone to private temporary file in the same directory and re-encrypt.
    tmp_db_fd, tmp_db_str = tempfile.mkstemp(prefix=".broker-rotate-db-", dir=db_path.parent)
    os.close(tmp_db_fd)
    tmp_db = Path(tmp_db_str)
    tmp_key: Path | None = None
    try:
        os.chmod(tmp_db, 0o600)
        shutil.copyfile(db_path, tmp_db)
        os.chmod(tmp_db, 0o600)

        with closing(sqlite3.connect(tmp_db, timeout=10)) as rw_db:
            rw_db.execute("PRAGMA trusted_schema=OFF")
            rw_db.execute("PRAGMA journal_mode=DELETE")
            rw_db.execute("BEGIN IMMEDIATE")
            tables = {row[0] for row in rw_db.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")}

            for name, nonce, ciphertext in rw_db.execute(
                "SELECT name, nonce, ciphertext FROM credentials"
            ).fetchall():
                plaintext = old_cipher.decrypt(nonce, ciphertext, name.encode())
                new_nonce = secrets.token_bytes(12)
                new_ciphertext = new_cipher.encrypt(new_nonce, plaintext, name.encode())
                rw_db.execute(
                    "UPDATE credentials SET nonce=?, ciphertext=? WHERE name=?",
                    (new_nonce, new_ciphertext, name),
                )

            if "scoped_connections" in tables:
                for ident, nonce, ciphertext in rw_db.execute(
                    "SELECT id, nonce, ciphertext FROM scoped_connections"
                ).fetchall():
                    plaintext = old_cipher.decrypt(nonce, ciphertext, ident.encode())
                    new_nonce = secrets.token_bytes(12)
                    new_ciphertext = new_cipher.encrypt(new_nonce, plaintext, ident.encode())
                    rw_db.execute(
                        "UPDATE scoped_connections SET nonce=?, ciphertext=? WHERE id=?",
                        (new_nonce, new_ciphertext, ident),
                    )
            rw_db.commit()

        # Remove any transient journal if SQLite left one and fsync before verifying.
        for suffix in ("-wal", "-shm", "-journal"):
            Path(str(tmp_db) + suffix).unlink(missing_ok=True)
        with tmp_db.open("rb") as fh:
            os.fsync(fh.fileno())

        # Phase 3: full independent read-only verification with the NEW key.
        verify_uri = tmp_db.resolve(strict=True).as_uri() + "?mode=ro&immutable=1"
        with closing(sqlite3.connect(verify_uri, uri=True)) as verify_db:
            verify_db.execute("PRAGMA trusted_schema=OFF")
            if verify_db.execute("PRAGMA integrity_check").fetchall() != [("ok",)]:
                raise StorageValidationError("轮换后数据库完整性验证失败，已保留原文件。")
            verified_counts = validate_records(verify_db, new_cipher)
        if verified_counts != counts:
            raise StorageValidationError("轮换后记录数量不一致，已保留原文件。")

        # Phase 4: publish new key (if generated) first without overwrite, then atomic db replace.
        if generate_new_key:
            new_key_path.parent.mkdir(parents=True, exist_ok=True)
            kfd, kstr = tempfile.mkstemp(prefix=".broker-rotate-key-", dir=new_key_path.parent)
            tmp_key = Path(kstr)
            with os.fdopen(kfd, "wb") as fh:
                os.fchmod(fh.fileno(), 0o400)
                fh.write(new_raw)
                fh.flush()
                os.fsync(fh.fileno())
            os.link(tmp_key, new_key_path)
            _sync_dir(new_key_path.parent)

        orig_mode = stat.S_IMODE(db_path.stat().st_mode)
        os.chmod(tmp_db, orig_mode if orig_mode in (0o600, 0o640) else 0o600)
        os.replace(tmp_db, db_path)
        _sync_dir(db_path.parent)
        tmp_db = None  # published
        return {"dry_run": False, "legacy": verified_counts["legacy"], "scoped": verified_counts["scoped"]}
    finally:
        if tmp_db is not None:
            for suffix in ("", "-wal", "-shm", "-journal"):
                Path(str(tmp_db) + suffix).unlink(missing_ok=True)
        if tmp_key is not None:
            tmp_key.unlink(missing_ok=True)


def run(args: list[str]) -> int:
    parser = argparse.ArgumentParser(prog="python -m cred_broker rotate-key")
    parser.add_argument("--db", required=True, type=Path)
    parser.add_argument("--old-key", required=True, type=Path)
    parser.add_argument("--new-key", required=True, type=Path)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--generate-new-key", action="store_true")
    options = parser.parse_args(args)

    try:
        summary = rotate_database_key(
            options.db,
            options.old_key,
            options.new_key,
            dry_run=options.dry_run,
            generate_new_key=options.generate_new_key,
        )
    except InvalidTag:
        print("旧主密钥解密失败，已保留原数据库和主密钥。", file=sys.stderr)
        return 1
    except (StorageValidationError, ValueError, OSError, sqlite3.Error) as exc:
        print(str(exc), file=sys.stderr)
        return 1

    if summary["dry_run"]:
        print(f"DRY-RUN 校验通过：待重加密 {summary['scoped']} 条连接记录和 {summary['legacy']} 条旧版凭证。")
    else:
        print(f"主密钥轮换完成并通过新密钥全量校验：已重加密 {summary['scoped']} 条连接记录和 {summary['legacy']} 条旧版凭证。")
    return 0
