import base64
import hashlib
import hmac
import json
from pathlib import Path
import secrets
import sqlite3
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

from machine_bridge.errors import BridgeError
from machine_bridge.oauth import OAuthBroker
from machine_bridge.pairing import PairingService, CODE_TTL, CLOCK_SKEW

CLIENT = "b7fe76d5-9305-44c7-a068-e925ba75060c"
SECRET = "SYNTHETIC_PAIRING_SHARED_SECRET"
REDIRECT = "https://bridge.example/callback"
ORIGIN = "https://synthetic.amocrm.ru"


def encoded(value):
    raw = value if isinstance(value, bytes) else json.dumps(value, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def signed(claims, header=None, secret=SECRET):
    left = encoded(header if header is not None else {"alg": "HS256", "typ": "JWT"}) + "." + encoded(claims)
    signature = hmac.new(secret.encode(), left.encode(), hashlib.sha256).digest()
    return left + "." + encoded(signature)


class PairingTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.path = Path(temporary.name) / "private" / "broker.sqlite3"
        self.now = 1794300000
        self.requests = []
        self.account = 12345
        self.broker = OAuthBroker(self.path, CLIENT, SECRET, REDIRECT,
            transport=self.transport, clock=lambda: self.now)
        self.service = PairingService(self.broker, {12345: "synthetic", 23456: "second"})
        self.proof = secrets.token_urlsafe(32)
        self.challenge = hashlib.sha256(self.proof.encode()).hexdigest()

    def transport(self, method, url, headers, body, timeout, maximum):
        self.requests.append(method)
        value = ({"access_token": "SYNTHETIC_ACCESS", "refresh_token": "SYNTHETIC_REFRESH"}
                 if method == "POST" else {"id": self.account, "subdomain": "synthetic"})
        return 200, {}, json.dumps(value).encode()

    def claims(self, **changes):
        return {"iss": ORIGIN, "aud": "https://bridge.example", "jti": str(uuid4()),
            "iat": self.now, "nbf": self.now, "exp": self.now + 1800,
            "account_id": 12345, "user_id": 67890, "client_uuid": CLIENT,
            "subdomain": "synthetic", **changes}

    def issue(self, claims=None, **changes):
        return self.service.issue(signed(claims or self.claims()),
            changes.get("currency", "RUB"), changes.get("mode", "self_hosted"),
            changes.get("origin", ORIGIN))

    def redeem(self, issued, **changes):
        return self.service.redeem(issued["code"], changes.get("challenge", self.challenge),
            changes.get("tenant", "pilot"), changes.get("currency", "RUB"))

    def count(self, table):
        with sqlite3.connect(self.path) as connection:
            count = connection.execute("SELECT COUNT(*) FROM " + table).fetchone()[0]
        connection.close()
        return count

    def error(self, operation, code):
        with self.assertRaises(BridgeError) as caught:
            operation()
        self.assertEqual(caught.exception.code, code)
        self.assertTrue(caught.exception.__suppress_context__ or caught.exception.__context__ is None)
        for private in (SECRET, self.proof, "SYNTHETIC_ACCESS", "SYNTHETIC_REFRESH"):
            self.assertNotIn(private, str(caught.exception))

    def test_full_pairing_metadata_and_callback_pinned_account(self):
        token_claims = self.claims()
        issued = self.issue(token_claims)
        self.assertEqual(set(issued), {"code", "expires_in", "account", "subdomain", "mode", "currency"})
        self.assertEqual((issued["account"], issued["expires_in"]), (ORIGIN, 600))
        invitation = self.redeem(issued)
        self.assertEqual(set(invitation), {"version", "installation_id", "subdomain", "tenant", "currency",
            "client_id", "redirect_uri", "service_origin", "connect_url"})
        for value in (issued["code"], token_claims["jti"], SECRET, self.proof):
            self.assertNotIn(value.encode(), self.path.read_bytes())
        ticket = parse_qs(urlsplit(invitation["connect_url"]).query)["ticket"][0]
        pending = self.broker.begin(ticket)
        self.broker.callback(pending["state"], pending["session"], ORIGIN, code="SYNTHETIC_CODE")
        credentials = self.broker.claim(invitation["installation_id"], self.proof)
        self.assertEqual(credentials["account_id"], 12345)
        self.assertEqual(self.requests, ["POST", "GET"])
        self.assertEqual(self.count("pairing_codes"), 0)

    def test_callback_account_mismatch_cannot_claim(self):
        invitation = self.redeem(self.issue())
        ticket = parse_qs(urlsplit(invitation["connect_url"]).query)["ticket"][0]
        pending = self.broker.begin(ticket)
        self.account = 99999
        self.error(lambda: self.broker.callback(pending["state"], pending["session"], ORIGIN,
                                               code="SYNTHETIC_CODE"), "oauth_authorization_failed")
        self.error(lambda: self.broker.claim(invitation["installation_id"], self.proof), "oauth_not_ready")
        self.assertNotIn(b"SYNTHETIC_ACCESS", self.path.read_bytes())

    def test_operator_expected_account_pin_and_legacy_default(self):
        for expected, success in [(None, True), (12345, True), (99999, False)]:
            provision = self.broker.provision("synthetic", "legacy", "RUB", self.challenge,
                                               expected_account_id=expected)
            pending = self.broker.begin(provision["ticket"])
            operation = lambda: self.broker.callback(pending["state"], pending["session"], ORIGIN, code="code")
            if success:
                operation()
                self.assertEqual(self.broker.claim(provision["installation_id"], self.proof)["account_id"], 12345)
            else:
                self.error(operation, "oauth_authorization_failed")

    def test_invalid_signatures_headers_segments_and_duplicate_json(self):
        claims = self.claims()
        tokens = [None, "", "a.b", "a.b.c.d", "x" * 8193,
            signed(claims, secret="wrong"), signed(claims, {"alg": "none"}),
            signed(claims, {"alg": "HS512"}), signed(claims, {"alg": "HS256", "crit": []}),
            signed(claims, {"alg": "HS256", "typ": "OTHER"}),
            signed(claims, b'{"alg":"HS256","alg":"HS256"}'),
            signed(json.dumps(claims).encode()[:-1] + b',"account_id":12345}'),
            signed(claims) + "=", signed(claims).split(".")[0] + ".e30.AAAA"]
        for token in tokens:
            with self.subTest(token_type=type(token).__name__):
                self.error(lambda: self.service.issue(token, "RUB", "self_hosted", ORIGIN), "pairing_invalid_token")
        self.assertEqual(self.count("pairing_codes"), 0)
        self.assertEqual(self.count("pairing_jti"), 0)
        self.assertEqual(self.requests, [])

    def test_bad_claims_account_issuer_audience_client_dates_and_jti(self):
        cases = [{"account_id": True}, {"account_id": "12345"}, {"account_id": 99999},
            {"user_id": True}, {"user_id": 0}, {"user_id": 2**63},
            {"iss": "http://synthetic.amocrm.ru"}, {"iss": ORIGIN + "/"},
            {"iss": ORIGIN + ":443"}, {"iss": "https://synthetic.amocrm.ru.evil.example"},
            {"iss": "https://second.amocrm.ru"}, {"subdomain": "second"},
            {"aud": ["https://bridge.example"]}, {"aud": "https://bridge.example/"},
            {"client_uuid": str(uuid4())}, {"client_uuid": CLIENT.upper()},
            {"jti": "not-a-uuid"}, {"jti": str(uuid4()).replace("-", "")},
            {"iat": True}, {"exp": float(self.now + 1800)}, {"nbf": "0"},
            {"exp": self.now - 31, "iat": self.now - 100, "nbf": self.now - 100},
            {"iat": self.now + 31, "nbf": self.now + 31},
            {"nbf": self.now + 31}, {"exp": self.now + 3601},
            {"iat": -1}, {"exp": self.now}, {"exp": self.now, "nbf": self.now - 1, "iat": self.now - 1}]
        # The final case remains valid within documented clock skew.
        cases.pop()
        for changes in cases:
            with self.subTest(changes=changes):
                self.error(lambda: self.issue(self.claims(**changes)), "pairing_invalid_token")
        for missing in ("iss", "aud", "jti", "iat", "nbf", "exp", "account_id", "user_id", "client_uuid"):
            claims = self.claims(); del claims[missing]
            self.error(lambda: self.issue(claims), "pairing_invalid_token")
        self.assertEqual(self.count("pairing_codes"), 0)

    def test_clock_skew_and_optional_subdomain(self):
        claims = self.claims(iat=self.now + 30, nbf=self.now + 30)
        del claims["subdomain"]
        self.issue(claims)
        self.issue(self.claims(iat=self.now - 100, nbf=self.now - 100, exp=self.now - 29))
        self.error(lambda: self.issue(self.claims(iat=self.now - 100, nbf=self.now - 100,
                                                  exp=self.now - 30)), "pairing_invalid_token")

    def test_strict_origin_and_origin_matches_jwt_account(self):
        for origin in [None, "null", ORIGIN + "/", ORIGIN + ":443", ORIGIN.upper(),
                       "http://synthetic.amocrm.ru", "https://second.amocrm.ru", "https://bridge.example"]:
            self.error(lambda: self.issue(origin=origin), "pairing_origin_denied")
        self.assertTrue(self.service.allowed_origin(ORIGIN))
        self.assertFalse(self.service.allowed_origin(ORIGIN + "/"))
        self.assertEqual(self.count("pairing_jti"), 0)

    def test_jti_one_use_and_code_one_use(self):
        claims = self.claims()
        issued = self.issue(claims)
        self.error(lambda: self.issue(claims), "pairing_token_replayed")
        self.redeem(issued)
        self.error(lambda: self.redeem(issued), "pairing_code_invalid")
        self.error(lambda: self.issue(claims), "pairing_token_replayed")

    def test_code_expiry_and_broker_cleanup_remove_pairing_tables_rows(self):
        issued = self.issue()
        self.now += CODE_TTL
        self.error(lambda: self.redeem(issued), "pairing_code_invalid")
        self.assertEqual(self.count("pairing_codes"), 0)
        self.assertEqual(self.count("pairing_jti"), 1)
        self.now += 1800 + CLOCK_SKEW
        self.broker.cleanup()
        self.assertEqual(self.count("pairing_jti"), 0)

    def test_invalid_redeem_challenge_tenant_currency_does_not_burn_code(self):
        issued = self.issue()
        for changes in [{"challenge": self.proof}, {"challenge": "a" * 63},
                        {"challenge": "G" * 64}, {"tenant": "../other"},
                        {"tenant": "Other"}, {"currency": "CAD"}]:
            self.error(lambda: self.redeem(issued, **changes), "pairing_invalid_request")
        self.error(lambda: self.redeem(issued, currency="EUR"), "pairing_code_invalid")
        invitation = self.redeem(issued)
        self.error(lambda: self.broker.claim(invitation["installation_id"], secrets.token_urlsafe(32)),
                   "oauth_invalid_claim")
        self.assertEqual(self.broker.claim_status(invitation["installation_id"], self.proof)["phase"], "waiting")

    def test_hosted_mode_unavailable_creates_nothing_and_does_not_burn_jti(self):
        claims = self.claims()
        self.error(lambda: self.issue(claims, mode="hosted"), "pairing_hosted_unavailable")
        self.assertEqual(self.count("pairing_codes"), 0)
        self.assertEqual(self.count("pairing_jti"), 0)
        self.issue(claims)

    def test_per_account_global_and_jti_caps_with_expired_cleanup(self):
        for _ in range(4): self.issue()
        self.error(lambda: self.issue(), "pairing_capacity_reached")
        self.now += CODE_TTL
        self.issue()
        with patch("machine_bridge.pairing.MAX_ACTIVE_GLOBAL", 1):
            self.error(lambda: self.issue(self.claims(account_id=23456, iss="https://second.amocrm.ru",
                subdomain="second"), origin="https://second.amocrm.ru"), "pairing_capacity_reached")
        with patch("machine_bridge.pairing.MAX_JTI", 1):
            self.error(lambda: self.issue(), "pairing_capacity_reached")
        self.now += 4000
        self.issue()
        self.assertEqual(self.count("pairing_jti"), 1)

    def test_redeem_capacity_failure_rolls_back_code_consumption(self):
        issued = self.issue()
        with patch("machine_bridge.oauth.MAX_INSTALLATIONS", 0):
            self.error(lambda: self.redeem(issued), "oauth_capacity_reached")
        self.assertEqual(self.count("pairing_codes"), 1)
        self.redeem(issued)
        self.assertEqual(self.count("pairing_codes"), 0)

    def test_concurrent_redeem_has_exactly_one_installation(self):
        issued = self.issue()
        barrier = threading.Barrier(2)
        outcomes = []
        def redeem():
            barrier.wait()
            try: outcomes.append(self.redeem(issued))
            except BridgeError as error: outcomes.append(error.code)
        threads = [threading.Thread(target=redeem) for _ in range(2)]
        for thread in threads: thread.start()
        for thread in threads: thread.join(5); self.assertFalse(thread.is_alive())
        self.assertEqual(sum(isinstance(outcome, dict) for outcome in outcomes), 1)
        self.assertIn("pairing_code_invalid", outcomes)
        self.assertEqual(self.count("installations"), 1)

    def test_concurrent_jti_issue_exactly_one_code(self):
        claims = self.claims()
        barrier = threading.Barrier(2)
        outcomes = []
        def issue():
            barrier.wait()
            try: outcomes.append(self.issue(claims))
            except BridgeError as error: outcomes.append(error.code)
        threads = [threading.Thread(target=issue) for _ in range(2)]
        for thread in threads: thread.start()
        for thread in threads: thread.join(5); self.assertFalse(thread.is_alive())
        self.assertEqual(sum(isinstance(outcome, dict) for outcome in outcomes), 1)
        self.assertIn("pairing_token_replayed", outcomes)
        self.assertEqual(self.count("pairing_codes"), 1)

    def test_restart_preserves_jti_code_and_expected_account(self):
        claims = self.claims()
        issued = self.issue(claims)
        restarted = OAuthBroker(self.path, CLIENT, SECRET, REDIRECT, clock=lambda: self.now)
        service = PairingService(restarted, {"12345": "synthetic"})
        self.error(lambda: service.issue(signed(claims), "RUB", "self_hosted", ORIGIN), "pairing_token_replayed")
        invitation = service.redeem(issued["code"], self.challenge, "pilot", "RUB")
        with sqlite3.connect(self.path) as connection:
            row = connection.execute("SELECT expected_account_id FROM installations WHERE installation_id=?",
                                     (invitation["installation_id"],)).fetchone()
        connection.close()
        self.assertEqual(row[0], 12345)

    def test_configuration_allowlist_canonical_keys_and_safe_repr(self):
        self.assertNotIn(SECRET, repr(self.service))
        for accounts in [{}, {True: "synthetic"}, {"012345": "synthetic"},
                         {"+12345": "synthetic"}, {0: "synthetic"}, {2**63: "synthetic"},
                         {12345: "https://synthetic.amocrm.ru"},
                         {12345: "synthetic", 23456: "synthetic"}, {12345: "synthetic", "12345": "other"}]:
            self.error(lambda: PairingService(self.broker, accounts), "pairing_configuration_invalid")
        PairingService(self.broker, {"12345": "synthetic"})

    def test_old_installation_schema_migrates_without_weakening_legacy_flow(self):
        # Rebuild only the newly added empty column to emulate a v0.5 broker DB.
        with sqlite3.connect(self.path) as connection:
            connection.execute("ALTER TABLE installations DROP COLUMN expected_account_id")
        connection.close()
        restarted = OAuthBroker(self.path, CLIENT, SECRET, REDIRECT, clock=lambda: self.now)
        registered = restarted.provision("synthetic", "legacy", "RUB", self.challenge)
        self.assertIn("installation_id", registered)


if __name__ == "__main__":
    unittest.main()
