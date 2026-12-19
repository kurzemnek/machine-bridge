"""Durable, bounded trusted OAuth broker; no HTTP or external token receiver.

The host must provide HTTPS, secure browser cookies and periodic cleanup(). The
shared integration secret exists only in this trusted process. No authorization
codes, tickets, state, sessions or proof values are stored, only their hashes.
Token pairs are briefly stored in this private SQLite DB until one-time claim.
"""
from contextlib import contextmanager
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import time
from urllib.parse import urlencode

from . import amocrm
from .errors import BridgeError

TTL_SECONDS = 15 * 60
MAX_INSTALLATIONS = 1000
_MAX_ACCOUNT_ID = (1 << 63) - 1
_TENANT = re.compile(r"[a-z][a-z0-9_-]{0,47}\Z")
_HASH = re.compile(r"[0-9a-f]{64}\Z")
_BEARER = re.compile(r"[A-Za-z0-9_-]{32,256}\Z")
MAX_DATABASE_BYTES = 64 * 1024 * 1024


def _hash(value):
    if not isinstance(value, str) or not _BEARER.fullmatch(value):
        raise BridgeError("oauth_invalid_request")
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _private_database(path):
    try:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        parent_info = path.parent.lstat()
        if (not stat.S_ISDIR(parent_info.st_mode)
                or parent_info.st_mode & 0o077):
            # Never chmod a caller's existing directory, such as /tmp or a
            # shared project root. It must already be private, or newly created.
            raise OSError
        descriptor = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            info = os.fstat(descriptor)
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                    or info.st_size > MAX_DATABASE_BYTES):
                raise OSError
            os.fchmod(descriptor, 0o600)
        finally:
            os.close(descriptor)
        # Private directory is required; reject unsafe persistent sidecars left
        # by another configuration before opening/recovering the database.
        for suffix in ("-journal", "-wal", "-shm"):
            sidecar = Path(str(path) + suffix)
            if sidecar.exists() or sidecar.is_symlink():
                info = sidecar.lstat()
                if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                        or info.st_mode & 0o077):
                    raise OSError
    except (OSError, ValueError):
        raise BridgeError("oauth_storage_error") from None


class OAuthBroker:
    def __init__(self, db_path, client_id, client_secret, redirect_uri, *,
                 transport=None, clock=time.time):
        amocrm._configuration(client_id, redirect_uri)
        amocrm._credential(client_secret)
        self._db_path = Path(db_path)
        self._client_id = client_id
        self._client_secret = client_secret
        self._redirect_uri = redirect_uri
        self._transport = transport or amocrm._stdlib_transport
        self._clock = clock
        _private_database(self._db_path)
        with self._transaction(initialize=True, initialize_metadata=True) as connection:
            connection.execute("""CREATE TABLE IF NOT EXISTS installations (
                installation_id TEXT PRIMARY KEY,
                tenant TEXT NOT NULL,
                subdomain TEXT NOT NULL,
                currency TEXT NOT NULL,
                challenge TEXT NOT NULL,
                ticket_hash TEXT UNIQUE,
                state_hash TEXT UNIQUE,
                session_hash TEXT,
                phase TEXT NOT NULL,
                expires_at REAL NOT NULL,
                account_id INTEGER,
                tokens TEXT
            )""")
            columns = {row[1] for row in connection.execute("PRAGMA table_info(installations)")}
            if "expected_account_id" not in columns:
                connection.execute("ALTER TABLE installations ADD COLUMN expected_account_id INTEGER")
            self._remove_expired(connection)

    @property
    def client_id(self):
        return self._client_id

    @property
    def redirect_uri(self):
        return self._redirect_uri

    def __repr__(self):
        return "<OAuthBroker trusted private state>"

    def _now(self):
        try:
            value = self._clock()
            if (type(value) not in (int, float) or not math.isfinite(value)
                    or not 0 <= value < 10 ** 12):
                raise ValueError
            return value
        except Exception:
            raise BridgeError("oauth_invalid_clock") from None

    def _verify_configuration(self, connection, *, initialize=False):
        if initialize:
            connection.execute("""CREATE TABLE IF NOT EXISTS oauth_configuration (
                singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
                client_id TEXT NOT NULL,
                redirect_uri TEXT NOT NULL
            )""")
        row = connection.execute("""SELECT client_id, redirect_uri
            FROM oauth_configuration WHERE singleton = 1""").fetchone()
        if row is None and initialize:
            # An unbound legacy database with live rows cannot be attributed
            # safely to the new configuration. Fresh/empty state may be bound.
            previous = connection.execute("""SELECT 1 FROM sqlite_master
                WHERE type = 'table' AND name = 'installations'""").fetchone()
            if previous and connection.execute("SELECT 1 FROM installations LIMIT 1").fetchone():
                raise BridgeError("oauth_configuration_mismatch")
            connection.execute("""INSERT INTO oauth_configuration
                (singleton, client_id, redirect_uri) VALUES (1, ?, ?)""",
                (self._client_id, self._redirect_uri))
            return
        if row is None or (row[0], row[1]) != (self._client_id, self._redirect_uri):
            raise BridgeError("oauth_configuration_mismatch")

    @contextmanager
    def _transaction(self, *, initialize=False, initialize_metadata=False):
        connection = None
        try:
            _private_database(self._db_path)
            connection = sqlite3.connect(self._db_path, timeout=5, isolation_level=None)
            connection.row_factory = sqlite3.Row
            connection.execute("PRAGMA journal_mode=DELETE")
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute("PRAGMA secure_delete=ON")
            connection.execute("PRAGMA temp_store=MEMORY")
            page_size = connection.execute("PRAGMA page_size").fetchone()[0]
            connection.execute("PRAGMA max_page_count=" + str(MAX_DATABASE_BYTES // page_size))
            connection.execute("BEGIN IMMEDIATE")
            self._verify_configuration(connection, initialize=initialize_metadata)
            if not initialize:
                self._remove_expired(connection)
                # Expiry cleanup must survive a rejected request's rollback.
                connection.commit()
                connection.execute("BEGIN IMMEDIATE")
                self._verify_configuration(connection)
            yield connection
            connection.commit()
        except BridgeError:
            if connection is not None:
                connection.rollback()
            raise
        except (sqlite3.Error, OSError, ValueError, OverflowError):
            if connection is not None:
                connection.rollback()
            raise BridgeError("oauth_storage_error") from None
        finally:
            if connection is not None:
                connection.close()

    def _remove_expired(self, connection):
        now = self._now()
        count = connection.execute("DELETE FROM installations WHERE expires_at <= ?", (now,)).rowcount
        for table in ("pairing_codes", "pairing_jti", "hosted_pending_claims"):
            present = connection.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                                         (table,)).fetchone()
            if present:
                count += connection.execute("DELETE FROM " + table + " WHERE expires_at <= ?", (now,)).rowcount
        return count

    def cleanup(self):
        """Remove expired records and their short-lived tokens; call periodically."""
        with self._transaction(initialize=True) as connection:
            return self._remove_expired(connection)

    def _insert_installation(self, connection, subdomain, tenant, currency,
                             claim_challenge, *, expected_account_id=None):
        """Trusted transaction helper; caller must hold this broker's transaction.

        Pairing uses this to consume its code and create the pinned installation
        atomically. It is never an unauthenticated provisioning endpoint.
        """
        amocrm._origin(subdomain)
        if not isinstance(tenant, str) or not _TENANT.fullmatch(tenant):
            raise BridgeError("oauth_invalid_request")
        if not isinstance(currency, str) or currency not in amocrm.CURRENCIES:
            raise BridgeError("oauth_invalid_request")
        if not isinstance(claim_challenge, str) or not _HASH.fullmatch(claim_challenge):
            raise BridgeError("oauth_invalid_request")
        if (expected_account_id is not None
                and (type(expected_account_id) is not int or not 1 <= expected_account_id <= _MAX_ACCOUNT_ID)):
            raise BridgeError("oauth_invalid_request")
        installation = secrets.token_urlsafe(32)
        ticket = secrets.token_urlsafe(32)
        count = connection.execute("SELECT COUNT(*) FROM installations").fetchone()[0]
        if count >= MAX_INSTALLATIONS:
            raise BridgeError("oauth_capacity_reached")
        connection.execute("""INSERT INTO installations
            (installation_id, tenant, subdomain, currency, challenge,
             ticket_hash, phase, expires_at, expected_account_id)
            VALUES (?, ?, ?, ?, ?, ?, 'provisioned', ?, ?)""",
            (installation, tenant, subdomain, currency, claim_challenge,
             _hash(ticket), self._now() + TTL_SECONDS, expected_account_id))
        return {"installation_id": installation, "ticket": ticket}

    def provision(self, subdomain, tenant, currency, claim_challenge, *, expected_account_id=None):
        """Trusted operator only. Never expose provision as an unauthenticated API."""
        with self._transaction() as connection:
            return self._insert_installation(connection, subdomain, tenant, currency,
                claim_challenge, expected_account_id=expected_account_id)

    def begin(self, ticket):
        ticket_hash = _hash(ticket)
        state, session = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
        with self._transaction() as connection:
            row = connection.execute("""SELECT installation_id FROM installations
                WHERE ticket_hash = ? AND phase = 'provisioned'""", (ticket_hash,)).fetchone()
            if row is None:
                raise BridgeError("oauth_invalid_ticket")
            connection.execute("""UPDATE installations SET ticket_hash = NULL,
                state_hash = ?, session_hash = ?, phase = 'pending'
                WHERE installation_id = ?""", (_hash(state), _hash(session), row[0]))
        return {"state": state, "session": session, "authorization_url":
                "https://www.amocrm.ru/oauth?" + urlencode({
                    "client_id": self._client_id, "state": state, "mode": "post_message"})}

    def _fail_exchange(self, installation):
        with self._transaction() as connection:
            connection.execute("""UPDATE installations SET phase = 'failed',
                state_hash = NULL, session_hash = NULL, ticket_hash = NULL,
                tokens = NULL, account_id = NULL WHERE installation_id = ?""", (installation,))

    def callback(self, state, session, referer, code=None, error=None, platform='1'):
        state_hash, session_hash = _hash(state), _hash(session)
        denied = error is not None
        with self._transaction() as connection:
            row = connection.execute("""SELECT * FROM installations
                WHERE state_hash = ? AND phase = 'pending'""", (state_hash,)).fetchone()
            if row is None or not hmac.compare_digest(row["session_hash"], session_hash):
                raise BridgeError("oauth_invalid_callback")
            installation, subdomain = row["installation_id"], row["subdomain"]
            expected_account_id = row["expected_account_id"]
            if not denied:
                host = subdomain + ".amocrm.ru"
                if (not isinstance(referer, str) or referer not in (host, "https://" + host)
                        or type(platform) is not str or platform != '1'):
                    raise BridgeError("oauth_invalid_callback")
                try:
                    amocrm._credential(code)
                except BridgeError:
                    raise BridgeError("oauth_invalid_callback") from None
            # Persist the transition before any one-use network exchange.
            connection.execute("""UPDATE installations SET phase = ?,
                state_hash = NULL, session_hash = NULL WHERE installation_id = ?""",
                ("failed" if denied else "exchanging", installation))
        if denied:
            raise BridgeError("oauth_authorization_failed")
        try:
            tokens = amocrm.exchange_code(subdomain, self._client_id, self._client_secret,
                self._redirect_uri, code, transport=self._transport)
            status, _, body = amocrm._request(self._transport, "GET",
                amocrm._origin(subdomain) + "/api/v4/account",
                {"Authorization": "Bearer " + tokens["access_token"],
                 "Accept": "application/hal+json, application/json"})
            if status != 200:
                raise BridgeError("oauth_authorization_failed")
            account = amocrm._json(body)
            account_id = account.get("id")
            if (type(account_id) is not int or not 1 <= account_id <= _MAX_ACCOUNT_ID
                    or account.get("subdomain", subdomain) != subdomain
                    or (expected_account_id is not None and account_id != expected_account_id)):
                raise BridgeError("oauth_authorization_failed")
            with self._transaction() as connection:
                row = connection.execute("""SELECT phase FROM installations
                    WHERE installation_id = ?""", (installation,)).fetchone()
                if row is None or row[0] != "exchanging":
                    raise BridgeError("oauth_authorization_failed")
                connection.execute("""UPDATE installations SET phase = 'ready',
                    tokens = ?, account_id = ? WHERE installation_id = ?""",
                    (json.dumps(tokens, separators=(",", ":")), account_id, installation))
            return installation
        except Exception:
            # Do not retry the code exchange, including after network ambiguity.
            # A process crash leaves exchanging and also cannot replay the state.
            self._fail_exchange(installation)
            raise BridgeError("oauth_authorization_failed") from None

    def claim_status(self, installation_id, proof):
        """Readiness only; a verified proof never consumes the pending handoff."""
        _hash(installation_id)
        proof_hash = _hash(proof)
        with self._transaction() as connection:
            row = connection.execute("""SELECT challenge, phase, expires_at
                FROM installations WHERE installation_id = ?""", (installation_id,)).fetchone()
            if row is None or not hmac.compare_digest(row["challenge"], proof_hash):
                raise BridgeError("oauth_invalid_claim")
            phase = row["phase"]
            if phase in ("provisioned", "pending", "exchanging"):
                phase = "waiting"
            elif phase not in ("ready", "failed"):
                raise BridgeError("oauth_storage_error")
            remaining = row["expires_at"] - self._now()
            if remaining <= 0:
                raise BridgeError("oauth_invalid_claim")
            return {"phase": phase, "expires_in": min(TTL_SECONDS, int(remaining))}

    def claim(self, installation_id, proof):
        _hash(installation_id)  # Same bounded opaque format, ID is not a secret.
        proof_hash = _hash(proof)
        with self._transaction() as connection:
            row = connection.execute("SELECT * FROM installations WHERE installation_id = ?",
                                     (installation_id,)).fetchone()
            if row is None or not hmac.compare_digest(row["challenge"], proof_hash):
                raise BridgeError("oauth_invalid_claim")
            if row["phase"] != "ready":
                raise BridgeError("oauth_not_ready")
            try:
                tokens = amocrm._normalized_tokens(json.loads(row["tokens"]))
            except (BridgeError, ValueError, TypeError):
                raise BridgeError("oauth_storage_error") from None
            result = {"tokens": tokens, "subdomain": row["subdomain"],
                "account_id": row["account_id"], "tenant": row["tenant"],
                "currency": row["currency"], "client_id": self._client_id,
                "redirect_uri": self._redirect_uri}
            # secure_delete=ON clears values from SQLite free cells. DELETE
            # journal is removed at commit; there is no retained active token copy.
            connection.execute("DELETE FROM installations WHERE installation_id = ?", (installation_id,))
        return result
