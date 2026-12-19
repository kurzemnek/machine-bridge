"""Hosted access grants with hard UTC expiration timers.

Tokens are issued by the operator and sent to clients to connect their amoCRM
account and AI analyst to operator-hosted hardware. Raw tokens are never stored
at rest (only SHA-256 hashes), and no OAuth secrets or proofs ever live here.

The remote analyst gateway opens this database in strict read_only mode
(SQLite ?mode=ro, PRAGMA query_only=ON, zero write locks).
"""

from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import math
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import time

from .amocrm import CURRENCIES, _origin
from .core import _tenant
from .errors import BridgeError
from .oauth import MAX_DATABASE_BYTES, _MAX_ACCOUNT_ID, _private_database

MAX_GRANTS = 1000
MIN_TTL_SECONDS = 60
MAX_TTL_SECONDS = 5 * 365 * 86400
MAX_QPM = 600
DEFAULT_QPM = 60

_GRANT_ID = re.compile(r"hg_[0-9a-f]{24}\Z")
_TOKEN = re.compile(r"mbh_[A-Za-z0-9_-]{43}\Z")
_TTL = re.compile(r"([1-9][0-9]{0,7})([smhd]?)\Z", re.IGNORECASE)
_LABEL = re.compile(r"[^\x00-\x1f\x7f]{0,80}\Z")


def _iso(timestamp: float | None) -> str | None:
    if timestamp is None:
        return None
    return datetime.fromtimestamp(int(timestamp), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_ttl(spec: int | str) -> int:
    """Parse a TTL into bounded integer seconds (e.g. '30m', '24h', '7d', 3600)."""
    if type(spec) is int:
        seconds = spec
    elif type(spec) is str:
        match = _TTL.fullmatch(spec.strip())
        if not match:
            raise BridgeError("hosted_ttl_invalid")
        amount = int(match.group(1))
        unit = match.group(2).lower()
        multiplier = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[unit]
        seconds = amount * multiplier
    else:
        raise BridgeError("hosted_ttl_invalid")
    if not MIN_TTL_SECONDS <= seconds <= MAX_TTL_SECONDS:
        raise BridgeError("hosted_ttl_invalid")
    return seconds


def parse_expires_at(value: int | float | str, *, now: float) -> float:
    """Parse an explicit UTC expiry timestamp or ISO-8601 Z string."""
    try:
        if type(value) in (int, float) and math.isfinite(value):
            timestamp = float(value)
        elif type(value) is str and len(value) == 20:
            parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
            if parsed.strftime("%Y-%m-%dT%H:%M:%SZ") != value:
                raise ValueError
            timestamp = parsed.timestamp()
        else:
            raise ValueError
    except (ValueError, OverflowError):
        raise BridgeError("hosted_expiry_invalid") from None
    remaining = timestamp - now
    if remaining < MIN_TTL_SECONDS or remaining > MAX_TTL_SECONDS:
        raise BridgeError("hosted_expiry_invalid")
    return timestamp


def _token_hash(token: str) -> str:
    if type(token) is not str or not _TOKEN.fullmatch(token):
        raise BridgeError("hosted_token_invalid")
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def _grant_id(value: str) -> str:
    if type(value) is not str or not _GRANT_ID.fullmatch(value):
        raise BridgeError("hosted_grant_invalid")
    return value


def _account_pin(account_id, subdomain):
    if account_id is None and subdomain is None:
        return None, None
    if account_id is None or subdomain is None:
        raise BridgeError("hosted_grant_invalid")
    if type(account_id) is not int or not 1 <= account_id <= _MAX_ACCOUNT_ID:
        raise BridgeError("hosted_grant_invalid")
    _origin(subdomain)
    return account_id, subdomain


def _status(row, now: float) -> tuple[str, int]:
    if row["revoked_at"] is not None:
        return "revoked", 0
    remaining = row["expires_at"] - now
    if remaining <= 0:
        return "expired", 0
    return "active", int(remaining)


def _public_grant(row, now: float) -> dict:
    status, remaining = _status(row, now)
    return {
        "grant_id": row["grant_id"],
        "token_prefix": row["token_prefix"],
        "tenant": row["tenant"],
        "account_id": row["account_id"],
        "subdomain": row["subdomain"],
        "currency": row["currency"],
        "status": status,
        "created_at": _iso(row["created_at"]),
        "expires_at": _iso(row["expires_at"]),
        "expires_at_unix": int(row["expires_at"]),
        "remaining_seconds": remaining,
        "revoked_at": _iso(row["revoked_at"]),
        "connected": row["connected_at"] is not None,
        "connected_at": _iso(row["connected_at"]),
        "last_used_at": _iso(row["last_used_at"]),
        "query_count": row["query_count"],
        "max_queries_per_minute": row["max_queries_per_minute"],
        "label": row["label"],
    }


def _check_database_path(path: Path, *, read_only: bool, group_readable: bool) -> None:
    """Verify safe permissions and reject symlinks/world-access."""
    if not read_only and not group_readable:
        _private_database(path)
        return
    perm_mask = 0o007 if (read_only or group_readable) else 0o077
    try:
        if not read_only:
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o750 if group_readable else 0o700)
        parent_info = path.parent.lstat()
        if not stat.S_ISDIR(parent_info.st_mode) or parent_info.st_mode & perm_mask:
            raise OSError
        if read_only:
            descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            try:
                info = os.fstat(descriptor)
                if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                        or info.st_size > MAX_DATABASE_BYTES or info.st_mode & 0o007):
                    raise OSError
            finally:
                os.close(descriptor)
        else:
            mode = 0o640 if group_readable else 0o600
            descriptor = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, mode)
            try:
                info = os.fstat(descriptor)
                if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                        or info.st_size > MAX_DATABASE_BYTES):
                    raise OSError
                os.fchmod(descriptor, mode)
            finally:
                os.close(descriptor)
        for suffix in ("-journal", "-wal", "-shm"):
            sidecar = Path(str(path) + suffix)
            if sidecar.exists() or sidecar.is_symlink():
                info = sidecar.lstat()
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_mode & perm_mask:
                    raise OSError
    except (OSError, ValueError):
        raise BridgeError("hosted_storage_error") from None


class HostedStore:
    """Private SQLite store for time-limited hosted access grants (no OAuth secrets)."""

    def __init__(
        self,
        db_path: Path | str,
        *,
        clock=time.time,
        read_only: bool = False,
        group_readable: bool = False,
    ):
        self._db_path = Path(db_path).absolute()
        self._clock = clock
        self._read_only = bool(read_only)
        self._group_readable = bool(group_readable)
        _check_database_path(self._db_path, read_only=self._read_only, group_readable=self._group_readable)
        if not self._read_only:
            with self._transaction() as connection:
                connection.execute("""CREATE TABLE IF NOT EXISTS hosted_grants (
                    grant_id TEXT PRIMARY KEY,
                    token_hash TEXT UNIQUE NOT NULL,
                    token_prefix TEXT NOT NULL,
                    tenant TEXT NOT NULL,
                    account_id INTEGER,
                    subdomain TEXT,
                    currency TEXT,
                    created_at REAL NOT NULL,
                    expires_at REAL NOT NULL,
                    revoked_at REAL,
                    connected_at REAL,
                    last_used_at REAL,
                    query_count INTEGER NOT NULL DEFAULT 0,
                    max_queries_per_minute INTEGER NOT NULL DEFAULT 60,
                    label TEXT NOT NULL DEFAULT ''
                )""")
                connection.execute("""CREATE UNIQUE INDEX IF NOT EXISTS idx_hosted_active_tenant
                    ON hosted_grants(tenant)
                    WHERE revoked_at IS NULL""")
                connection.execute("""CREATE UNIQUE INDEX IF NOT EXISTS idx_hosted_active_account
                    ON hosted_grants(account_id)
                    WHERE account_id IS NOT NULL AND revoked_at IS NULL""")

    def __repr__(self) -> str:
        return "<HostedStore trusted private state>"

    def _now(self) -> float:
        try:
            value = self._clock()
            if type(value) not in (int, float) or not math.isfinite(value) or not 0 <= value < 10**12:
                raise ValueError
            return float(value)
        except Exception:
            raise BridgeError("hosted_invalid_clock") from None

    @contextmanager
    def _read_connection(self):
        connection = None
        try:
            _check_database_path(self._db_path, read_only=True, group_readable=True)
            connection = sqlite3.connect(self._db_path.as_uri() + "?mode=ro", uri=True, timeout=2)
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA query_only=ON")
            connection.execute("PRAGMA temp_store=MEMORY")
            yield connection
        except BridgeError:
            raise
        except (sqlite3.Error, OSError, ValueError):
            raise BridgeError("hosted_storage_error") from None
        finally:
            if connection is not None:
                connection.close()

    @contextmanager
    def _transaction(self):
        if self._read_only:
            raise BridgeError("hosted_storage_error")
        connection = None
        try:
            _check_database_path(self._db_path, read_only=False, group_readable=self._group_readable)
            connection = sqlite3.connect(self._db_path, timeout=5, isolation_level=None)
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA journal_mode=DELETE")
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("PRAGMA secure_delete=ON")
            connection.execute("PRAGMA temp_store=MEMORY")
            page_size = connection.execute("PRAGMA page_size").fetchone()[0]
            connection.execute("PRAGMA max_page_count=" + str(MAX_DATABASE_BYTES // page_size))
            connection.execute("BEGIN IMMEDIATE")
            yield connection
            connection.commit()
        except BridgeError:
            if connection is not None:
                connection.rollback()
            raise
        except sqlite3.IntegrityError:
            if connection is not None:
                connection.rollback()
            raise BridgeError("hosted_grant_conflict") from None
        except (sqlite3.Error, OSError, ValueError, OverflowError):
            if connection is not None:
                connection.rollback()
            raise BridgeError("hosted_storage_error") from None
        finally:
            if connection is not None:
                connection.close()

    def _resolve_deadline(self, now: float, *, ttl=None, expires_at=None, base: float | None = None) -> float:
        if (ttl is None) == (expires_at is None):
            raise BridgeError("hosted_ttl_invalid")
        if ttl is not None:
            seconds = parse_ttl(ttl)
            anchor = now if base is None else max(now, base)
            deadline = anchor + seconds
            if deadline - now > MAX_TTL_SECONDS:
                raise BridgeError("hosted_expiry_invalid")
            return deadline
        return parse_expires_at(expires_at, now=now)

    def create_grant(
        self,
        tenant: str,
        *,
        ttl: int | str | None = None,
        expires_at: int | float | str | None = None,
        account_id: int | None = None,
        subdomain: str | None = None,
        currency: str | None = None,
        label: str = "",
        max_queries_per_minute: int = DEFAULT_QPM,
    ) -> dict:
        """Create a new hosted access grant and return the one-time bearer token."""
        _tenant(tenant)
        account_id, subdomain = _account_pin(account_id, subdomain)
        if currency is not None and (type(currency) is not str or currency not in CURRENCIES):
            raise BridgeError("hosted_grant_invalid")
        if type(label) is not str or not _LABEL.fullmatch(label):
            raise BridgeError("hosted_grant_invalid")
        if type(max_queries_per_minute) is not int or not 1 <= max_queries_per_minute <= MAX_QPM:
            raise BridgeError("hosted_grant_invalid")

        now = self._now()
        deadline = self._resolve_deadline(now, ttl=ttl, expires_at=expires_at)
        grant_id = "hg_" + secrets.token_hex(12)
        token = "mbh_" + secrets.token_urlsafe(32)
        token_hash = _token_hash(token)
        token_prefix = token[:10]

        with self._transaction() as connection:
            total = connection.execute("SELECT COUNT(*) FROM hosted_grants").fetchone()[0]
            if total >= MAX_GRANTS:
                raise BridgeError("hosted_capacity_reached")
            connection.execute(
                """INSERT INTO hosted_grants
                   (grant_id, token_hash, token_prefix, tenant, account_id, subdomain,
                    currency, created_at, expires_at, max_queries_per_minute, label)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (grant_id, token_hash, token_prefix, tenant, account_id, subdomain,
                 currency, now, deadline, max_queries_per_minute, label),
            )
            row = connection.execute("SELECT * FROM hosted_grants WHERE grant_id = ?", (grant_id,)).fetchone()
        result = _public_grant(row, now)
        result["access_token"] = token
        return result

    def authenticate(self, token: str) -> dict:
        """Read-only verification of token hash, revocation state and exact UTC expiry."""
        token_hash = _token_hash(token)
        now = self._now()
        with self._read_connection() as connection:
            row = connection.execute(
                "SELECT * FROM hosted_grants WHERE token_hash = ?", (token_hash,)
            ).fetchone()
        if row is None:
            raise BridgeError("hosted_token_invalid")
        if row["revoked_at"] is not None:
            raise BridgeError("hosted_token_revoked")
        if now >= row["expires_at"]:
            raise BridgeError("hosted_token_expired")
        return _public_grant(row, now)

    def verify_grant_active(self, grant_id: str, *, expected_token_hash: str | None = None,
                            expected_currency: str | None = None) -> dict:
        """Read-only check that grant is active, unrevoked, unexpired, and unrotated."""
        _grant_id(grant_id)
        now = self._now()
        with self._read_connection() as connection:
            row = connection.execute(
                "SELECT * FROM hosted_grants WHERE grant_id = ?", (grant_id,)
            ).fetchone()
        if row is None:
            raise BridgeError("hosted_grant_not_found")
        if row["revoked_at"] is not None:
            raise BridgeError("hosted_token_revoked")
        if now >= row["expires_at"]:
            raise BridgeError("hosted_token_expired")
        if expected_token_hash is not None and row["token_hash"] != expected_token_hash:
            raise BridgeError("hosted_token_revoked")
        if expected_currency is not None and row["currency"] is not None and row["currency"] != expected_currency:
            raise BridgeError("hosted_currency_mismatch")
        return _public_grant(row, now)

    def record_usage(self, grant_id: str) -> None:
        if self._read_only:
            return
        _grant_id(grant_id)
        now = self._now()
        with self._transaction() as connection:
            connection.execute(
                "UPDATE hosted_grants SET query_count = query_count + 1, last_used_at = ? WHERE grant_id = ?",
                (now, grant_id),
            )

    def check_bind_candidate(self, token: str, account_id: int, subdomain: str, currency: str) -> tuple[dict, str]:
        """Read-only pre-check before burning JWT jti or mutating any database."""
        token_hash = _token_hash(token)
        account_id, subdomain = _account_pin(account_id, subdomain)
        if type(currency) is not str or currency not in CURRENCIES:
            raise BridgeError("hosted_grant_invalid")
        now = self._now()
        with self._read_connection() as connection:
            row = connection.execute(
                "SELECT * FROM hosted_grants WHERE token_hash = ?", (token_hash,)
            ).fetchone()
            if row is None:
                raise BridgeError("hosted_token_invalid")
            if row["revoked_at"] is not None:
                raise BridgeError("hosted_token_revoked")
            if now >= row["expires_at"]:
                raise BridgeError("hosted_token_expired")
            if row["connected_at"] is not None and row["account_id"] is None:
                raise BridgeError("hosted_account_mismatch")
            if row["account_id"] is not None:
                if row["account_id"] != account_id or row["subdomain"] != subdomain:
                    raise BridgeError("hosted_account_mismatch")
            else:
                conflict = connection.execute(
                    "SELECT 1 FROM hosted_grants WHERE account_id = ? AND revoked_at IS NULL",
                    (account_id,),
                ).fetchone()
                if conflict is not None:
                    raise BridgeError("hosted_grant_conflict")
            if row["currency"] is not None and row["currency"] != currency:
                raise BridgeError("hosted_currency_mismatch")
        return _public_grant(row, now), token_hash

    def bind_account(self, token: str, account_id: int, subdomain: str, currency: str) -> dict:
        """Verify an active token and atomically bind or confirm its amoCRM account."""
        token_hash = _token_hash(token)
        account_id, subdomain = _account_pin(account_id, subdomain)
        if type(currency) is not str or currency not in CURRENCIES:
            raise BridgeError("hosted_grant_invalid")
        now = self._now()
        with self._transaction() as connection:
            row = connection.execute(
                "SELECT * FROM hosted_grants WHERE token_hash = ?", (token_hash,)
            ).fetchone()
            if row is None:
                raise BridgeError("hosted_token_invalid")
            if row["revoked_at"] is not None:
                raise BridgeError("hosted_token_revoked")
            if now >= row["expires_at"]:
                raise BridgeError("hosted_token_expired")
            if row["connected_at"] is not None and row["account_id"] is None:
                raise BridgeError("hosted_account_mismatch")
            if row["account_id"] is not None:
                if row["account_id"] != account_id or row["subdomain"] != subdomain:
                    raise BridgeError("hosted_account_mismatch")
                if row["currency"] is not None and row["currency"] != currency:
                    raise BridgeError("hosted_currency_mismatch")
                if row["currency"] is None:
                    connection.execute(
                        "UPDATE hosted_grants SET currency = ? WHERE grant_id = ?",
                        (currency, row["grant_id"]),
                    )
            else:
                if row["currency"] is not None and row["currency"] != currency:
                    raise BridgeError("hosted_currency_mismatch")
                connection.execute(
                    "UPDATE hosted_grants SET account_id = ?, subdomain = ?, currency = ? WHERE grant_id = ?",
                    (account_id, subdomain, currency, row["grant_id"]),
                )
            updated = connection.execute(
                "SELECT * FROM hosted_grants WHERE grant_id = ?", (row["grant_id"],)
            ).fetchone()
        return _public_grant(updated, now)

    def mark_connected(
        self,
        grant_id: str,
        account_id: int,
        subdomain: str,
        currency: str,
        *,
        expected_token_hash: str | None = None,
    ) -> dict:
        _grant_id(grant_id)
        account_id, subdomain = _account_pin(account_id, subdomain)
        if type(currency) is not str or currency not in CURRENCIES:
            raise BridgeError("hosted_grant_invalid")
        now = self._now()
        with self._transaction() as connection:
            row = connection.execute(
                "SELECT * FROM hosted_grants WHERE grant_id = ?", (grant_id,)
            ).fetchone()
            if row is None:
                raise BridgeError("hosted_grant_not_found")
            if row["revoked_at"] is not None:
                raise BridgeError("hosted_token_revoked")
            if now >= row["expires_at"]:
                raise BridgeError("hosted_token_expired")
            if expected_token_hash is not None and row["token_hash"] != expected_token_hash:
                raise BridgeError("hosted_token_revoked")
            if row["connected_at"] is not None and row["account_id"] is None:
                raise BridgeError("hosted_account_mismatch")
            if row["account_id"] is not None and (row["account_id"] != account_id or row["subdomain"] != subdomain):
                raise BridgeError("hosted_account_mismatch")
            if row["currency"] is not None and row["currency"] != currency:
                raise BridgeError("hosted_currency_mismatch")
            connection.execute(
                """UPDATE hosted_grants
                   SET account_id = ?, subdomain = ?, currency = ?,
                       connected_at = COALESCE(connected_at, ?)
                   WHERE grant_id = ?""",
                (account_id, subdomain, currency, now, grant_id),
            )
            updated = connection.execute(
                "SELECT * FROM hosted_grants WHERE grant_id = ?", (grant_id,)
            ).fetchone()
        return _public_grant(updated, now)

    def connect_grant(
        self,
        grant_id: str,
        *,
        currency: str | None = None,
    ) -> dict:
        """Mark an active grant connected for an operator-bound non-amoCRM source (Bitrix24, 1C, manual)."""
        _grant_id(grant_id)
        if currency is not None and (type(currency) is not str or currency not in CURRENCIES):
            raise BridgeError("hosted_grant_invalid")
        now = self._now()
        with self._transaction() as connection:
            row = connection.execute(
                "SELECT * FROM hosted_grants WHERE grant_id = ?", (grant_id,)
            ).fetchone()
            if row is None:
                raise BridgeError("hosted_grant_not_found")
            if row["revoked_at"] is not None:
                raise BridgeError("hosted_token_revoked")
            if now >= row["expires_at"]:
                raise BridgeError("hosted_token_expired")
            if row["account_id"] is not None or row["subdomain"] is not None:
                raise BridgeError("hosted_account_mismatch")
            if currency is not None and row["currency"] is not None and row["currency"] != currency:
                raise BridgeError("hosted_currency_mismatch")
            if row["currency"] is None and currency is None:
                raise BridgeError("hosted_grant_invalid")
            connection.execute(
                """UPDATE hosted_grants
                   SET currency = COALESCE(currency, ?),
                       connected_at = COALESCE(connected_at, ?)
                   WHERE grant_id = ?""",
                (currency, now, grant_id),
            )
            updated = connection.execute(
                "SELECT * FROM hosted_grants WHERE grant_id = ?", (grant_id,)
            ).fetchone()
        return _public_grant(updated, now)

    def active_tenant_grant(self, tenant: str) -> dict | None:
        """Return the active unrevoked grant metadata for a tenant, or None."""
        _tenant(tenant)
        now = self._now()
        with self._read_connection() as connection:
            row = connection.execute(
                """SELECT * FROM hosted_grants
                   WHERE tenant = ? AND revoked_at IS NULL AND expires_at > ?""",
                (tenant, now),
            ).fetchone()
        return None if row is None else _public_grant(row, now)

    def extend_grant(
        self,
        grant_id: str,
        *,
        ttl: int | str | None = None,
        expires_at: int | float | str | None = None,
    ) -> dict:
        """Extend or revive an unrevoked grant's expiration timer without changing the token."""
        _grant_id(grant_id)
        now = self._now()
        with self._transaction() as connection:
            row = connection.execute(
                "SELECT * FROM hosted_grants WHERE grant_id = ?", (grant_id,)
            ).fetchone()
            if row is None:
                raise BridgeError("hosted_grant_not_found")
            if row["revoked_at"] is not None:
                raise BridgeError("hosted_grant_revoked")
            deadline = self._resolve_deadline(now, ttl=ttl, expires_at=expires_at, base=row["expires_at"])
            connection.execute(
                "UPDATE hosted_grants SET expires_at = ? WHERE grant_id = ?", (deadline, grant_id)
            )
            updated = connection.execute(
                "SELECT * FROM hosted_grants WHERE grant_id = ?", (grant_id,)
            ).fetchone()
        return _public_grant(updated, now)

    def rotate_grant(
        self,
        grant_id: str,
        *,
        ttl: int | str | None = None,
        expires_at: int | float | str | None = None,
    ) -> dict:
        """Replace token hash immediately (old token dies at once); optionally update timer."""
        _grant_id(grant_id)
        now = self._now()
        token = "mbh_" + secrets.token_urlsafe(32)
        token_hash = _token_hash(token)
        token_prefix = token[:10]
        with self._transaction() as connection:
            row = connection.execute(
                "SELECT * FROM hosted_grants WHERE grant_id = ?", (grant_id,)
            ).fetchone()
            if row is None:
                raise BridgeError("hosted_grant_not_found")
            if row["revoked_at"] is not None:
                raise BridgeError("hosted_grant_revoked")
            if ttl is not None or expires_at is not None:
                deadline = self._resolve_deadline(now, ttl=ttl, expires_at=expires_at)
            else:
                if row["expires_at"] <= now:
                    raise BridgeError("hosted_token_expired")
                deadline = row["expires_at"]
            connection.execute(
                "UPDATE hosted_grants SET token_hash = ?, token_prefix = ?, expires_at = ? WHERE grant_id = ?",
                (token_hash, token_prefix, deadline, grant_id),
            )
            updated = connection.execute(
                "SELECT * FROM hosted_grants WHERE grant_id = ?", (grant_id,)
            ).fetchone()
        result = _public_grant(updated, now)
        result["access_token"] = token
        return result

    def revoke_grant(self, grant_id: str) -> dict:
        """Permanently kill a grant immediately across gateway, onboarding and sync."""
        _grant_id(grant_id)
        now = self._now()
        with self._transaction() as connection:
            row = connection.execute(
                "SELECT * FROM hosted_grants WHERE grant_id = ?", (grant_id,)
            ).fetchone()
            if row is None:
                raise BridgeError("hosted_grant_not_found")
            connection.execute(
                "UPDATE hosted_grants SET revoked_at = COALESCE(revoked_at, ?) WHERE grant_id = ?",
                (now, grant_id),
            )
            updated = connection.execute(
                "SELECT * FROM hosted_grants WHERE grant_id = ?", (grant_id,)
            ).fetchone()
        return _public_grant(updated, now)

    def inspect_grant(self, grant_id: str) -> dict:
        _grant_id(grant_id)
        now = self._now()
        with self._read_connection() as connection:
            row = connection.execute(
                "SELECT * FROM hosted_grants WHERE grant_id = ?", (grant_id,)
            ).fetchone()
        if row is None:
            raise BridgeError("hosted_grant_not_found")
        return _public_grant(row, now)

    def list_grants(self, *, status: str | None = None) -> list[dict]:
        if status is not None and status not in ("active", "expired", "revoked"):
            raise BridgeError("hosted_grant_invalid")
        now = self._now()
        with self._read_connection() as connection:
            rows = connection.execute(
                "SELECT * FROM hosted_grants ORDER BY created_at DESC, grant_id ASC"
            ).fetchall()
        grants = [_public_grant(row, now) for row in rows]
        if status is not None:
            grants = [item for item in grants if item["status"] == status]
        return grants

    def is_tenant_active(self, tenant: str) -> bool:
        _tenant(tenant)
        now = self._now()
        with self._read_connection() as connection:
            row = connection.execute(
                """SELECT 1 FROM hosted_grants
                   WHERE tenant = ? AND revoked_at IS NULL AND expires_at > ?""",
                (tenant, now),
            ).fetchone()
        return row is not None

    def connected_tenants(self) -> list[dict]:
        now = self._now()
        with self._read_connection() as connection:
            rows = connection.execute(
                "SELECT * FROM hosted_grants WHERE connected_at IS NOT NULL ORDER BY tenant ASC"
            ).fetchall()
        return [_public_grant(row, now) for row in rows]
