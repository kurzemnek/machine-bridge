"""Authenticated amoCRM widget pairing; no HTTP, logs or browser token storage.

The widget's disposable HS256 JWT authenticates issuance. An anonymous worker
can redeem only a pre-existing random, short-lived code. Code consumption and
pinned OAuth creation share one broker transaction. No application secret or
worker proof is returned; the worker owns and retains its proof.

JWT contract: https://www.amocrm.ru/developers/content/oauth/disposable-tokens
This pilot supports a configured account allowlist and self_hosted mode only.
"""
import base64
import binascii
import hashlib
import hmac
import json
import math
import re
import secrets
from urllib.parse import urlencode, urlsplit
from uuid import UUID

from .amocrm import CURRENCIES, _origin
from .errors import BridgeError
from .oauth import TTL_SECONDS, _HASH, _MAX_ACCOUNT_ID, _TENANT, _hash

CODE_TTL = 600
MAX_ACTIVE_ACCOUNT = 4
MAX_ACTIVE_GLOBAL = 128
MAX_JTI = 1024
MAX_JWT_SECONDS = 3600
CLOCK_SKEW = 30
_BASE64URL = re.compile(r"[A-Za-z0-9_-]+\Z")
_CODE = re.compile(r"[A-Za-z0-9_-]{43}\Z")
_AMO_ORIGIN = re.compile(r"https://([a-z0-9][a-z0-9-]{0,62})\.amocrm\.ru\Z")


def _invalid_token():
    raise BridgeError("pairing_invalid_token") from None


def _uuid(value):
    if type(value) is not str or len(value) != 36 or str(UUID(value)) != value:
        raise ValueError
    return value


def _decode(segment):
    if type(segment) is not str or not _BASE64URL.fullmatch(segment):
        raise ValueError
    value = base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))
    if base64.urlsafe_b64encode(value).decode().rstrip("=") != segment:
        raise ValueError
    return value


def _object(raw):
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError
            result[key] = value
        return result
    def invalid(_):
        raise ValueError
    value = json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid)
    if type(value) is not dict:
        raise ValueError
    return value


class PairingService:
    def __init__(self, broker, accounts=None, *, clock=None, hosted_store=None):
        self._broker = broker
        self._clock = clock if clock is not None else broker._now
        self._hosted_store = hosted_store
        try:
            _uuid(broker.client_id)
            parsed = urlsplit(broker.redirect_uri)
            if parsed.scheme != "https" or not parsed.netloc or parsed.username or parsed.password:
                raise ValueError
            self._audience = "https://" + parsed.netloc
            if accounts is None:
                if hosted_store is None:
                    raise ValueError
                accounts = {}
            if type(accounts) is not dict or len(accounts) > MAX_ACTIVE_GLOBAL:
                raise ValueError
            if len(accounts) == 0 and hosted_store is None:
                raise ValueError
            normalized = {}
            for account_id, subdomain in accounts.items():
                if type(account_id) is str:
                    if not re.fullmatch(r"[1-9][0-9]{0,18}", account_id):
                        raise ValueError
                    account_id = int(account_id)
                if type(account_id) is not int or not 1 <= account_id <= _MAX_ACCOUNT_ID or account_id in normalized:
                    raise ValueError
                _origin(subdomain)
                normalized[account_id] = subdomain
            if len(set(normalized.values())) != len(normalized):
                raise ValueError
            self._accounts = normalized
            self._origins = frozenset(_origin(s) for s in normalized.values())
        except (ValueError, TypeError, AttributeError, BridgeError):
            raise BridgeError("pairing_configuration_invalid") from None
        with broker._transaction() as connection:
            connection.execute("""CREATE TABLE IF NOT EXISTS pairing_codes (
                code_hash TEXT PRIMARY KEY, account_id INTEGER NOT NULL,
                subdomain TEXT NOT NULL, currency TEXT NOT NULL, mode TEXT NOT NULL,
                expires_at REAL NOT NULL
            )""")
            connection.execute("""CREATE TABLE IF NOT EXISTS pairing_jti (
                jti_hash TEXT PRIMARY KEY, expires_at REAL NOT NULL
            )""")
            connection.execute("""CREATE TABLE IF NOT EXISTS hosted_pending_claims (
                installation_id TEXT PRIMARY KEY,
                grant_id TEXT NOT NULL,
                tenant TEXT NOT NULL,
                token_hash TEXT NOT NULL,
                proof TEXT NOT NULL,
                expires_at REAL NOT NULL
            )""")

    def __repr__(self):
        return "<PairingService trusted private state>"

    def _now(self):
        try:
            value = self._clock()
            if type(value) not in (int, float) or not math.isfinite(value) or not 0 <= value < 10**12:
                raise ValueError
            return value
        except Exception:
            raise BridgeError("pairing_invalid_clock") from None

    def allowed_origin(self, origin):
        if type(origin) is not str:
            return False
        if origin in self._origins:
            return True
        if self._hosted_store is not None:
            match = _AMO_ORIGIN.fullmatch(origin)
            if match:
                try:
                    _origin(match.group(1))
                    return True
                except BridgeError:
                    return False
        return False

    def _verify(self, token, *, allow_dynamic_account=False):
        now = self._now()
        try:
            if type(token) is not str or not 1 <= len(token) <= 8192:
                raise ValueError
            header_part, claims_part, signature_part = token.split(".")
            if len(header_part) > 1024 or len(claims_part) > 6144:
                raise ValueError
            header = _object(_decode(header_part))
            if (set(header) - {"alg", "typ"} or header.get("alg") != "HS256"
                    or header.get("typ", "JWT") != "JWT"):
                raise ValueError
            signature = _decode(signature_part)
            expected = hmac.new(self._broker._client_secret.encode(),
                                (header_part + "." + claims_part).encode("ascii"), hashlib.sha256).digest()
            if len(signature) != 32 or not hmac.compare_digest(signature, expected):
                raise ValueError
            claims = _object(_decode(claims_part))
            for key in ("iat", "nbf", "exp", "account_id", "user_id"):
                if type(claims.get(key)) is not int:
                    raise ValueError
            iat, nbf, expiry = (claims[k] for k in ("iat", "nbf", "exp"))
            if (not 0 <= iat <= nbf < expiry < 10**12 or expiry - iat > MAX_JWT_SECONDS
                    or iat > now + CLOCK_SKEW or nbf > now + CLOCK_SKEW or expiry <= now - CLOCK_SKEW):
                raise ValueError
            account_id = claims["account_id"]
            if not 1 <= account_id <= _MAX_ACCOUNT_ID:
                raise ValueError
            subdomain = self._accounts.get(account_id)
            if not subdomain and allow_dynamic_account:
                iss = claims.get("iss")
                match = _AMO_ORIGIN.fullmatch(iss) if type(iss) is str else None
                if not match:
                    raise ValueError
                subdomain = match.group(1)
                _origin(subdomain)
            if (not subdomain or not 1 <= claims["user_id"] <= _MAX_ACCOUNT_ID
                    or claims.get("iss") != _origin(subdomain)
                    or claims.get("aud") != self._audience
                    or _uuid(claims.get("client_uuid")) != self._broker.client_id
                    or ("subdomain" in claims and claims["subdomain"] != subdomain)):
                raise ValueError
            jti = _uuid(claims.get("jti"))
            return account_id, subdomain, hashlib.sha256(jti.encode()).hexdigest(), expiry + CLOCK_SKEW
        except (ValueError, TypeError, KeyError, UnicodeError, binascii.Error, RecursionError, BridgeError):
            _invalid_token()

    def issue(self, jwt, currency, mode, origin, *, grant_token=None):
        if type(currency) is not str or currency not in CURRENCIES or mode not in ("self_hosted", "hosted"):
            raise BridgeError("pairing_invalid_request")
        if mode == "self_hosted":
            if grant_token is not None:
                raise BridgeError("pairing_invalid_request")
            account_id, subdomain, jti_hash, jti_expiry = self._verify(jwt)
            if not self.allowed_origin(origin) or origin != _origin(subdomain):
                raise BridgeError("pairing_origin_denied")
            now, code = self._now(), secrets.token_urlsafe(32)
            with self._broker._transaction() as connection:
                connection.execute("DELETE FROM pairing_codes WHERE expires_at <= ?", (now,))
                connection.execute("DELETE FROM pairing_jti WHERE expires_at <= ?", (now,))
                if connection.execute("SELECT 1 FROM pairing_jti WHERE jti_hash=?", (jti_hash,)).fetchone():
                    raise BridgeError("pairing_token_replayed")
                active = connection.execute("SELECT COUNT(*) FROM pairing_codes").fetchone()[0]
                per_account = connection.execute("SELECT COUNT(*) FROM pairing_codes WHERE account_id=?", (account_id,)).fetchone()[0]
                jtis = connection.execute("SELECT COUNT(*) FROM pairing_jti").fetchone()[0]
                if active >= MAX_ACTIVE_GLOBAL or per_account >= MAX_ACTIVE_ACCOUNT or jtis >= MAX_JTI:
                    raise BridgeError("pairing_capacity_reached")
                connection.execute("INSERT INTO pairing_jti VALUES (?, ?)", (jti_hash, jti_expiry))
                connection.execute("INSERT INTO pairing_codes VALUES (?, ?, ?, ?, ?, ?)",
                    (_hash(code), account_id, subdomain, currency, mode, now + CODE_TTL))
            return {"code": code, "expires_in": CODE_TTL, "account": _origin(subdomain),
                    "subdomain": subdomain, "mode": mode, "currency": currency}

        if self._hosted_store is None:
            raise BridgeError("pairing_hosted_unavailable")
        if type(grant_token) is not str or not grant_token:
            raise BridgeError("hosted_token_invalid")
        account_id, subdomain, jti_hash, jti_expiry = self._verify(jwt, allow_dynamic_account=True)
        if not self.allowed_origin(origin) or origin != _origin(subdomain):
            raise BridgeError("pairing_origin_denied")
        # Read-only pre-check: mutates nothing if JWT jti is replayed or broker fails.
        candidate, token_hash = self._hosted_store.check_bind_candidate(
            grant_token, account_id, subdomain, currency
        )
        now = self._now()
        proof = secrets.token_urlsafe(32)
        challenge = hashlib.sha256(proof.encode("ascii")).hexdigest()
        with self._broker._transaction() as connection:
            connection.execute("DELETE FROM pairing_jti WHERE expires_at <= ?", (now,))
            connection.execute("DELETE FROM hosted_pending_claims WHERE expires_at <= ?", (now,))
            if connection.execute("SELECT 1 FROM pairing_jti WHERE jti_hash=?", (jti_hash,)).fetchone():
                raise BridgeError("pairing_token_replayed")
            jtis = connection.execute("SELECT COUNT(*) FROM pairing_jti").fetchone()[0]
            pending = connection.execute("SELECT COUNT(*) FROM hosted_pending_claims").fetchone()[0]
            if jtis >= MAX_JTI or pending >= MAX_ACTIVE_GLOBAL:
                raise BridgeError("pairing_capacity_reached")
            connection.execute("INSERT INTO pairing_jti VALUES (?, ?)", (jti_hash, jti_expiry))
            provisioned = self._broker._insert_installation(
                connection, subdomain, candidate["tenant"], currency, challenge,
                expected_account_id=account_id,
            )
            connection.execute(
                """INSERT INTO hosted_pending_claims
                   (installation_id, grant_id, tenant, token_hash, proof, expires_at)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (provisioned["installation_id"], candidate["grant_id"], candidate["tenant"],
                 token_hash, proof, now + TTL_SECONDS),
            )
        try:
            grant = self._hosted_store.bind_account(grant_token, account_id, subdomain, currency)
        except BridgeError:
            with self._broker._transaction() as connection:
                connection.execute("DELETE FROM hosted_pending_claims WHERE installation_id = ?",
                                   (provisioned["installation_id"],))
                connection.execute("DELETE FROM installations WHERE installation_id = ?",
                                   (provisioned["installation_id"],))
            raise
        return {
            "mode": "hosted",
            "account": _origin(subdomain),
            "subdomain": subdomain,
            "currency": currency,
            "tenant": grant["tenant"],
            "connect_url": self._audience + "/connect?" + urlencode({"ticket": provisioned["ticket"]}),
            "expires_in": TTL_SECONDS,
            "grant_expires_at": grant["expires_at"],
            "grant_remaining_seconds": grant["remaining_seconds"],
        }

    def redeem(self, code, challenge, tenant, currency):
        if (type(code) is not str or not _CODE.fullmatch(code)
                or type(challenge) is not str or not _HASH.fullmatch(challenge)
                or type(tenant) is not str or not _TENANT.fullmatch(tenant)
                or type(currency) is not str or currency not in CURRENCIES):
            raise BridgeError("pairing_invalid_request")
        now = self._now()
        with self._broker._transaction() as connection:
            row = connection.execute("SELECT * FROM pairing_codes WHERE code_hash=? AND expires_at>?",
                                     (_hash(code), now)).fetchone()
            if row is None or row["currency"] != currency or row["mode"] != "self_hosted":
                raise BridgeError("pairing_code_invalid")
            if self._accounts.get(row["account_id"]) != row["subdomain"]:
                raise BridgeError("pairing_code_invalid")
            provisioned = self._broker._insert_installation(connection, row["subdomain"], tenant,
                currency, challenge, expected_account_id=row["account_id"])
            connection.execute("DELETE FROM pairing_codes WHERE code_hash=?", (_hash(code),))
        return {"version": 1, "installation_id": provisioned["installation_id"],
                "subdomain": row["subdomain"], "tenant": tenant, "currency": currency,
                "client_id": self._broker.client_id, "redirect_uri": self._broker.redirect_uri,
                "service_origin": self._audience,
                "connect_url": self._audience + "/connect?" + urlencode({"ticket": provisioned["ticket"]})}
