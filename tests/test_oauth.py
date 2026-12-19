import hashlib
import json
from pathlib import Path
import secrets
import sqlite3
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

from machine_bridge.errors import BridgeError
from machine_bridge.oauth import OAuthBroker, TTL_SECONDS

SECRET = "synthetic-shared-secret"
CLIENT = "synthetic-client"
REDIRECT = "https://bridge.example/oauth/callback"
ACCESS = "synthetic-access-token-private"
REFRESH = "synthetic-refresh-token-private"
SOURCE = "synthetic-personal-source-body"


def response(value, status=200):
    return status, {}, json.dumps(value).encode()


class Transport:
    def __init__(self, replies=None):
        self.replies = list(replies if replies is not None else [
            response({"access_token": ACCESS, "refresh_token": REFRESH, "expires_in": 86400}),
            response({"id": 99, "subdomain": "example", "name": SOURCE}),
        ])
        self.requests = []

    def __call__(self, method, url, headers, body, timeout, maximum):
        self.requests.append((method, url, headers, body, timeout, maximum))
        reply = self.replies.pop(0)
        if isinstance(reply, Exception):
            raise reply
        if callable(reply):
            return reply()
        return reply


class OAuthTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "private" / "oauth.sqlite3"
        self.now = 1794000000.0
        self.transport = Transport()
        self.broker = self.new_broker()
        self.proof = secrets.token_urlsafe(32)
        self.challenge = hashlib.sha256(self.proof.encode()).hexdigest()

    def new_broker(self, transport=None, **kwargs):
        return OAuthBroker(self.path, CLIENT, SECRET, REDIRECT,
            transport=transport or self.transport, clock=lambda: self.now, **kwargs)

    def provision(self):
        return self.broker.provision("example", "customer", "RUB", self.challenge)

    def pending(self):
        provisioned = self.provision()
        return provisioned, self.broker.begin(provisioned["ticket"])

    def ready(self):
        provisioned, pending = self.pending()
        self.broker.callback(pending["state"], pending["session"], "example.amocrm.ru", code="synthetic-code")
        return provisioned, pending

    def rows(self):
        with sqlite3.connect(self.path) as connection:
            result = connection.execute("SELECT * FROM installations").fetchall()
        connection.close()
        return result

    def safe_error(self, operation, code=None):
        with self.assertRaises(BridgeError) as captured:
            operation()
        if code is not None:
            self.assertEqual(captured.exception.code, code)
        for private in (SECRET, ACCESS, REFRESH, SOURCE, self.proof):
            self.assertNotIn(private, str(captured.exception))
        self.assertIsNone(captured.exception.__cause__)

    def test_successful_handoff_one_time_deletes_tokens_and_hashes(self):
        provisioned, pending = self.ready()
        content = self.path.read_bytes()
        for transient in (provisioned["ticket"], pending["state"], pending["session"], self.proof, SECRET, SOURCE):
            self.assertNotIn(transient.encode(), content)
        self.assertIn(ACCESS.encode(), content)  # Short-lived private token storage disclosed.
        credentials = self.broker.claim(provisioned["installation_id"], self.proof)
        self.assertEqual(credentials["tokens"]["access_token"], ACCESS)
        self.assertEqual(credentials["tokens"]["refresh_token"], REFRESH)
        self.assertEqual({k: credentials[k] for k in ("tenant", "subdomain", "currency", "account_id")},
            {"tenant": "customer", "subdomain": "example", "currency": "RUB", "account_id": 99})
        self.assertEqual(credentials["client_id"], CLIENT)
        self.assertEqual(credentials["redirect_uri"], REDIRECT)
        self.assertNotIn("client_secret", credentials)
        self.assertEqual(self.rows(), [])
        self.assertNotIn(ACCESS.encode(), self.path.read_bytes())
        self.assertNotIn(REFRESH.encode(), self.path.read_bytes())
        self.safe_error(lambda: self.broker.claim(provisioned["installation_id"], self.proof), "oauth_invalid_claim")
        self.assertEqual([r[0] for r in self.transport.requests], ["POST", "GET"])
        self.assertEqual(self.transport.requests[1][1], "https://example.amocrm.ru/api/v4/account")
        sent = json.loads(self.transport.requests[0][3])
        self.assertEqual(sent["client_secret"], SECRET)

    def test_begin_official_url_hashes_single_use_ticket(self):
        provisioned, pending = self.pending()
        url = urlsplit(pending["authorization_url"])
        self.assertEqual((url.scheme, url.netloc, url.path), ("https", "www.amocrm.ru", "/oauth"))
        self.assertEqual(parse_qs(url.query), {"client_id": [CLIENT], "state": [pending["state"]], "mode": ["post_message"]})
        for value in (provisioned["ticket"], pending["state"], pending["session"], self.proof):
            self.assertNotIn(value.encode(), self.path.read_bytes())
        self.safe_error(lambda: self.broker.begin(provisioned["ticket"]), "oauth_invalid_ticket")
        self.assertEqual(self.transport.requests, [])

    def test_wrong_state_session_does_not_burn_legitimate_callback(self):
        provisioned, pending = self.pending()
        for state, session in [(secrets.token_urlsafe(32), pending["session"]),
                               (pending["state"], secrets.token_urlsafe(32))]:
            self.safe_error(lambda: self.broker.callback(state, session, "example.amocrm.ru", code="code"))
        self.assertEqual(self.transport.requests, [])
        self.broker.callback(pending["state"], pending["session"], "https://example.amocrm.ru", code="code")
        self.assertEqual(self.broker.claim(provisioned["installation_id"], self.proof)["account_id"], 99)

    def test_referer_platform_tampering_rejected_before_network(self):
        provisioned, pending = self.pending()
        referers = ["other.amocrm.ru", "https://example.amocrm.ru/", "http://example.amocrm.ru",
                    "https://example.amocrm.ru@evil.example", "https://example.amocrm.ru/path",
                    "example.amocrm.ru.evil.example", "https://example.amocrm.ru:443", ""]
        for referer in referers:
            self.safe_error(lambda: self.broker.callback(pending["state"], pending["session"], referer, code="code"))
        for platform in [None, "", "2", 1, True]:
            self.safe_error(lambda: self.broker.callback(pending["state"], pending["session"], "example.amocrm.ru", code="code", platform=platform))
        self.assertEqual(self.transport.requests, [])
        self.broker.callback(pending["state"], pending["session"], "example.amocrm.ru", code="code")
        self.assertEqual(self.broker.claim(provisioned["installation_id"], self.proof)["account_id"], 99)

    def test_callback_replay_never_posts_again(self):
        provisioned, pending = self.ready()
        self.safe_error(lambda: self.broker.callback(pending["state"], pending["session"], "example.amocrm.ru", code="code"))
        self.assertEqual(len(self.transport.requests), 2)
        self.assertEqual(self.broker.claim(provisioned["installation_id"], self.proof)["account_id"], 99)

    def test_denied_missing_referer_platform_burns_state_without_network(self):
        provisioned, pending = self.pending()
        self.safe_error(lambda: self.broker.callback(pending["state"], pending["session"], "", error="access_denied", platform=None),
                        "oauth_authorization_failed")
        self.safe_error(lambda: self.broker.callback(pending["state"], pending["session"], "example.amocrm.ru", code="code"))
        self.safe_error(lambda: self.broker.claim(provisioned["installation_id"], self.proof), "oauth_not_ready")
        self.assertEqual(self.transport.requests, [])

    def test_unknown_error_is_redacted(self):
        _, pending = self.pending()
        self.safe_error(lambda: self.broker.callback(pending["state"], pending["session"], "", error=SOURCE),
                        "oauth_authorization_failed")
        self.assertEqual(self.transport.requests, [])

    def test_wrong_proof_does_not_burn_correct_claim(self):
        provisioned, _ = self.ready()
        self.safe_error(lambda: self.broker.claim(provisioned["installation_id"], secrets.token_urlsafe(32)), "oauth_invalid_claim")
        self.assertIn(ACCESS.encode(), self.path.read_bytes())
        self.assertEqual(self.broker.claim(provisioned["installation_id"], self.proof)["tokens"]["access_token"], ACCESS)

    def test_restart_preserves_pending_and_ready(self):
        provisioned, pending = self.pending()
        restarted = self.new_broker()
        restarted.callback(pending["state"], pending["session"], "example.amocrm.ru", code="code")
        self.assertEqual(self.new_broker().claim(provisioned["installation_id"], self.proof)["account_id"], 99)

    def test_expiry_at_each_stage_no_delivery_and_tokens_erased(self):
        provisioned = self.provision()
        self.now += TTL_SECONDS
        self.safe_error(lambda: self.broker.begin(provisioned["ticket"]))
        self.assertEqual(self.rows(), [])
        _, pending = self.pending()
        self.now += TTL_SECONDS
        self.safe_error(lambda: self.broker.callback(pending["state"], pending["session"], "example.amocrm.ru", code="code"))
        self.assertEqual(self.rows(), [])
        provisioned, _ = self.ready()
        self.now += TTL_SECONDS
        self.safe_error(lambda: self.broker.claim(provisioned["installation_id"], self.proof))
        self.assertEqual(self.rows(), [])
        self.assertNotIn(ACCESS.encode(), self.path.read_bytes())

    def test_ambiguous_exchange_restart_and_replay_never_retry_post(self):
        self.transport.replies = [TimeoutError(SOURCE)]
        provisioned, pending = self.pending()
        self.safe_error(lambda: self.broker.callback(pending["state"], pending["session"], "example.amocrm.ru", code="code"),
                        "oauth_authorization_failed")
        restarted = self.new_broker()
        self.safe_error(lambda: restarted.callback(pending["state"], pending["session"], "example.amocrm.ru", code="code"))
        self.safe_error(lambda: restarted.claim(provisioned["installation_id"], self.proof), "oauth_not_ready")
        self.assertEqual(len(self.transport.requests), 1)
        self.assertNotIn(ACCESS.encode(), self.path.read_bytes())

    def test_account_invalid_ids_and_mismatch_do_not_store_tokens(self):
        for account in [{"id": True}, {"id": -1}, {"id": 0}, {"id": 1.5}, {"id": 2 ** 63},
                        {"id": 99, "subdomain": "other"}, {"id": "99"}]:
            transport = Transport([response({"access_token": ACCESS, "refresh_token": REFRESH}), response(account)])
            broker = self.new_broker(transport=transport)
            provisioned = broker.provision("example", "customer", "RUB", self.challenge)
            pending = broker.begin(provisioned["ticket"])
            self.safe_error(lambda: broker.callback(pending["state"], pending["session"], "example.amocrm.ru", code="code"))
            self.safe_error(lambda: broker.claim(provisioned["installation_id"], self.proof), "oauth_not_ready")
            self.assertNotIn(ACCESS.encode(), self.path.read_bytes())

    def test_network_holds_no_database_transaction(self):
        provisioned, pending = self.pending()
        def during_network():
            # BEGIN IMMEDIATE succeeds here only if callback released its lock.
            self.new_broker().provision("other", "other", "USD", self.challenge)
            return response({"access_token": ACCESS, "refresh_token": REFRESH})
        self.transport.replies[0] = during_network
        self.broker.callback(pending["state"], pending["session"], "example.amocrm.ru", code="code")
        self.assertEqual(self.broker.claim(provisioned["installation_id"], self.proof)["account_id"], 99)

    def test_concurrent_claim_exactly_once(self):
        provisioned, _ = self.ready()
        results, errors = [], []
        barrier = threading.Barrier(2)
        def claim():
            try:
                broker = self.new_broker()
                barrier.wait(2)
                results.append(broker.claim(provisioned["installation_id"], self.proof))
            except BridgeError as error:
                errors.append(error.code)
        threads = [threading.Thread(target=claim) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(3)
        self.assertFalse(any(thread.is_alive() for thread in threads))
        self.assertEqual(len(results), 1)
        self.assertEqual(errors, ["oauth_invalid_claim"])
        self.assertEqual(self.rows(), [])

    def test_readiness_is_non_consuming_across_restart_and_claim(self):
        provisioned = self.provision()
        installation = provisioned["installation_id"]
        original_rows = self.rows()
        for _ in range(2):
            self.assertEqual(self.broker.claim_status(installation, self.proof),
                             {"phase": "waiting", "expires_in": TTL_SECONDS})
        self.assertEqual(self.rows(), original_rows)
        pending = self.broker.begin(provisioned["ticket"])
        self.now += 10
        restarted = self.new_broker()
        self.assertEqual(restarted.claim_status(installation, self.proof),
                         {"phase": "waiting", "expires_in": TTL_SECONDS - 10})
        restarted.callback(pending["state"], pending["session"], "example.amocrm.ru", code="code")
        self.assertEqual(self.new_broker().claim_status(installation, self.proof)["phase"], "ready")
        self.assertEqual(self.broker.claim(installation, self.proof)["account_id"], 99)
        self.safe_error(lambda: self.broker.claim_status(installation, self.proof), "oauth_invalid_claim")
        self.assertEqual(len(self.transport.requests), 2)

    def test_readiness_wrong_proof_unknown_id_and_expiry_never_deliver(self):
        provisioned, _ = self.ready()
        installation = provisioned["installation_id"]
        original_rows = self.rows()
        self.safe_error(lambda: self.broker.claim_status(installation, secrets.token_urlsafe(32)), "oauth_invalid_claim")
        self.safe_error(lambda: self.broker.claim_status(secrets.token_urlsafe(32), self.proof), "oauth_invalid_claim")
        self.assertEqual(self.rows(), original_rows)
        self.assertEqual(self.broker.claim_status(installation, self.proof)["phase"], "ready")
        self.now += TTL_SECONDS
        self.safe_error(lambda: self.new_broker().claim_status(installation, self.proof), "oauth_invalid_claim")
        self.assertEqual(self.rows(), [])
        self.assertNotIn(ACCESS.encode(), self.path.read_bytes())

    def test_readiness_failed_after_denial_and_waiting_during_exchange(self):
        provisioned, pending = self.pending()
        self.safe_error(lambda: self.broker.callback(pending["state"], pending["session"], "", error="access_denied"))
        self.assertEqual(self.broker.claim_status(provisioned["installation_id"], self.proof)["phase"], "failed")
        provisioned, pending = self.pending()
        def during_exchange():
            self.assertEqual(self.new_broker().claim_status(provisioned["installation_id"], self.proof)["phase"], "waiting")
            return response({"access_token": ACCESS, "refresh_token": REFRESH})
        self.transport.replies[0] = during_exchange
        self.broker.callback(pending["state"], pending["session"], "example.amocrm.ru", code="code")
        self.assertEqual(self.broker.claim_status(provisioned["installation_id"], self.proof)["phase"], "ready")
        self.assertEqual(self.broker.claim(provisioned["installation_id"], self.proof)["account_id"], 99)

    def test_active_capacity_and_cleanup_bounded(self):
        with patch("machine_bridge.oauth.MAX_INSTALLATIONS", 2):
            self.provision()
            self.provision()
            self.safe_error(self.provision, "oauth_capacity_reached")
            self.assertEqual(len(self.rows()), 2)
            self.now += TTL_SECONDS
            self.assertEqual(self.broker.cleanup(), 2)
            self.assertEqual(self.rows(), [])
            self.provision()
            self.assertEqual(len(self.rows()), 1)

    def test_expiry_during_network_does_not_store_new_tokens(self):
        provisioned, pending = self.pending()
        def slow_account():
            self.now += TTL_SECONDS
            return response({"id": 99})
        self.transport.replies[1] = slow_account
        self.safe_error(lambda: self.broker.callback(pending["state"], pending["session"], "example.amocrm.ru", code="code"))
        self.assertEqual(self.rows(), [])
        self.safe_error(lambda: self.broker.claim(provisioned["installation_id"], self.proof))
        self.assertNotIn(ACCESS.encode(), self.path.read_bytes())

    def test_private_modes_and_no_secret_repr(self):
        observed_modes = []
        def inspect_journal():
            for file in self.path.parent.iterdir():
                observed_modes.append(file.stat().st_mode & 0o777)
            return response({"access_token": ACCESS, "refresh_token": REFRESH})
        self.transport.replies[0] = inspect_journal
        self.ready()
        self.assertEqual(self.path.parent.stat().st_mode & 0o777, 0o700)
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.assertTrue(all(mode == 0o600 for mode in observed_modes))
        self.assertNotIn(SECRET, repr(self.broker))
        self.assertNotIn(str(self.path), repr(self.broker))

    def test_invalid_provision_and_clock_are_safe(self):
        for values in [("https://example.amocrm.ru", "customer", "RUB", self.challenge),
                       ("example", "../tenant", "RUB", self.challenge),
                       ("example", "customer", "GBP", self.challenge),
                       ("example", "customer", "RUB", self.proof)]:
            self.safe_error(lambda: self.broker.provision(*values))
        for now in [float('nan'), float('inf'), -1, True]:
            self.now = now
            self.safe_error(self.provision, "oauth_invalid_clock")

    def test_symlink_database_and_journal_rejected(self):
        target = Path(self.temp.name) / "other.sqlite3"
        target.write_bytes(b'')
        linked = self.path.parent / "linked.sqlite3"
        linked.symlink_to(target)
        self.safe_error(lambda: OAuthBroker(linked, CLIENT, SECRET, REDIRECT), "oauth_storage_error")
        journal = Path(str(self.path) + "-journal")
        journal.symlink_to(target)
        self.safe_error(self.new_broker, "oauth_storage_error")


    def test_database_pins_public_app_configuration_on_restart_and_every_operation(self):
        provisioned, _ = self.ready()
        original_rows = self.rows()
        for client_id, redirect_uri in [("different-client", REDIRECT),
                                        (CLIENT, "https://other.example/callback")]:
            self.safe_error(lambda: OAuthBroker(self.path, client_id, SECRET, redirect_uri,
                transport=self.transport, clock=lambda: self.now), "oauth_configuration_mismatch")
            self.assertEqual(self.rows(), original_rows)
        # Secret rotation is permitted and never written into the DB metadata.
        rotated = OAuthBroker(self.path, CLIENT, "rotated-secret", REDIRECT,
            transport=self.transport, clock=lambda: self.now)
        self.assertNotIn(b"rotated-secret", self.path.read_bytes())
        # Simulate an existing process whose configuration no longer matches
        # the persistent binding. Every operation must check before data changes.
        rotated._client_id = "different-client"
        for operation in [rotated.cleanup,
                          lambda: rotated.claim(provisioned["installation_id"], self.proof),
                          lambda: rotated.provision("example", "other", "USD", self.challenge)]:
            self.safe_error(operation, "oauth_configuration_mismatch")
            self.assertEqual(self.rows(), original_rows)
        rotated._client_id = CLIENT
        self.assertEqual(rotated.claim(provisioned["installation_id"], self.proof)["account_id"], 99)

    def test_existing_loose_parent_rejected_without_chmod_or_created_database(self):
        shared = Path(self.temp.name) / "shared"
        shared.mkdir(mode=0o755)
        shared.chmod(0o755)
        db_path = shared / "oauth.sqlite3"
        self.safe_error(lambda: OAuthBroker(db_path, CLIENT, SECRET, REDIRECT), "oauth_storage_error")
        self.assertEqual(shared.stat().st_mode & 0o777, 0o755)
        self.assertFalse(db_path.exists())
        # Existing private directory remains supported without changing its mode.
        shared.chmod(0o700)
        OAuthBroker(db_path, CLIENT, SECRET, REDIRECT)
        self.assertEqual(shared.stat().st_mode & 0o777, 0o700)
        self.assertEqual(db_path.stat().st_mode & 0o777, 0o600)

    def test_legacy_nonempty_database_cannot_adopt_arbitrary_app_configuration(self):
        self.ready()
        original_rows = self.rows()
        connection = sqlite3.connect(self.path)
        try:
            connection.execute("DROP TABLE oauth_configuration")
            connection.commit()
        finally:
            connection.close()
        self.safe_error(lambda: OAuthBroker(self.path, "other-client", SECRET, REDIRECT,
            transport=self.transport, clock=lambda: self.now), "oauth_configuration_mismatch")
        self.assertEqual(self.rows(), original_rows)
        connection = sqlite3.connect(self.path)
        try:
            self.assertIsNone(connection.execute("SELECT 1 FROM sqlite_master "
                "WHERE name = 'oauth_configuration'").fetchone())
        finally:
            connection.close()

if __name__ == '__main__':
    unittest.main()
