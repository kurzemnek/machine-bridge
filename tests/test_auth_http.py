"""Real loopback HTTP exercise, with synthetic amoCRM upstream only."""

from contextlib import redirect_stderr, redirect_stdout
import hashlib
from http.client import HTTPConnection
from importlib.resources import files
import io
import json
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import threading
import unittest
from urllib.parse import parse_qs, urlencode, urlsplit

from machine_bridge.auth_http import COOKIE, make_server
from machine_bridge.analyst import Analyst
from machine_bridge.errors import BridgeError
from machine_bridge.oauth import OAuthBroker
from machine_bridge.private_files import read_private_json, write_private_json
from machine_bridge.worker import (
    claim_installation, create_invitation, installation_progress, sync_installed,
)

CALLBACK = "https://bridge.example/callback"
CANARY = "private-credential-canary"
TOKENS = {"access_token": "access-" + CANARY, "refresh_token": "refresh-" + CANARY,
          "expires_in": 86400}


def response(value, status=200):
    return status, {}, json.dumps(value).encode()


class HttpTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.calls = []
        def upstream(method, url, headers, body, timeout, maximum):
            self.calls.append((method, url))
            if method == "POST":
                return response(TOKENS)
            return response({"id": 99, "name": CANARY})
        self.broker = OAuthBroker(self.root / "auth" / "broker.sqlite3", "client-id", CANARY,
                                  CALLBACK, transport=upstream)
        self.server = make_server(self.broker, CALLBACK, port=0)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01})
        self.thread.start()
        self.addCleanup(self.stop)
        self.proof = secrets.token_urlsafe(32)

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(3)
        self.assertFalse(self.thread.is_alive())

    def request(self, method, path, body=None, *, headers=None):
        conn = HTTPConnection("127.0.0.1", self.server.server_port, timeout=3)
        try:
            conn.request(method, path, body=body, headers={"Host": "bridge.example", **(headers or {})})
            reply = conn.getresponse()
            return reply.status, dict(reply.getheaders()), reply.read()
        finally:
            conn.close()

    def provision(self):
        return self.broker.provision("example", "pilot", "RUB", hashlib.sha256(self.proof.encode()).hexdigest())

    def authorize(self, ticket):
        status, headers, body = self.request("GET", "/connect?" + urlencode({"ticket": ticket}))
        self.assertEqual(status, 302)
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertEqual(headers["Referrer-Policy"], "no-referrer")
        for flag in ["Secure", "HttpOnly", "SameSite=Lax", "Path=/"]:
            self.assertIn(flag, headers["Set-Cookie"])
        location = urlsplit(headers["Location"])
        self.assertEqual((location.scheme, location.netloc, location.path), ("https", "www.amocrm.ru", "/oauth"))
        state = parse_qs(location.query)["state"][0]
        cookie = headers["Set-Cookie"].split(";", 1)[0]
        query = urlencode({"state": state, "code": CANARY, "referer": "example.amocrm.ru", "platform": "1"})
        status, headers, body = self.request("GET", "/callback?" + query, headers={"Cookie": cookie})
        self.assertEqual(status, 200, body)
        self.assertNotIn(CANARY.encode(), body)
        self.assertIn("Max-Age=0", headers["Set-Cookie"])
        return cookie, query

    def test_real_http_roundtrip_claim_replay_and_no_access_logs(self):
        logs = io.StringIO()
        with redirect_stderr(logs), redirect_stdout(logs):
            installation = self.provision()
            cookie, query = self.authorize(installation["ticket"])
            self.assertEqual(self.request("GET", "/callback?" + query, headers={"Cookie": cookie})[0], 400)
            payload = json.dumps({"installation_id": installation["installation_id"], "proof": self.proof})
            status, headers, body = self.request("POST", "/claim", payload, headers={"Content-Type": "application/json"})
            self.assertEqual(status, 200, body)
            envelope = json.loads(body)
            self.assertEqual(envelope["account_id"], 99)
            self.assertNotIn("client_secret", envelope)
            self.assertEqual(envelope["tokens"]["access_token"], TOKENS["access_token"])
            self.assertEqual(headers["Cache-Control"], "no-store")
            self.assertEqual(self.request("POST", "/claim", payload, headers={"Content-Type": "application/json"})[0], 400)
        self.assertEqual(logs.getvalue(), "")
        self.assertEqual([method for method, _ in self.calls], ["POST", "GET"])

    def test_http_readiness_waiting_ready_and_claim_is_not_consumed(self):
        installation = self.provision()
        payload = json.dumps({"installation_id": installation["installation_id"], "proof": self.proof})
        for _ in range(2):
            status, headers, body = self.request("POST", "/claim-status", payload,
                headers={"Content-Type": "application/json"})
            self.assertEqual(status, 200)
            self.assertEqual(json.loads(body)["phase"], "waiting")
            self.assertEqual(set(json.loads(body)), {"phase", "expires_in"})
            self.assertEqual(headers["Cache-Control"], "no-store")
            self.assertNotIn(CANARY.encode(), body)
        self.assertEqual(self.calls, [])
        self.authorize(installation["ticket"])
        status, _, body = self.request("POST", "/claim-status", payload,
            headers={"Content-Type": "application/json"})
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["phase"], "ready")
        self.assertNotIn(CANARY.encode(), body)
        self.assertEqual(self.request("POST", "/claim", payload,
            headers={"Content-Type": "application/json"})[0], 200)
        self.assertEqual(self.request("POST", "/claim-status", payload,
            headers={"Content-Type": "application/json"})[0], 400)

    def test_readiness_rejects_proof_host_origin_duplicate_and_oversize_json(self):
        installation = self.provision()
        data = {"installation_id": installation["installation_id"], "proof": self.proof}
        for raw, headers in [
            (json.dumps(dict(data, proof=secrets.token_urlsafe(32))), {"Content-Type": "application/json"}),
            (json.dumps(data), {"Content-Type": "application/json", "Host": "attacker.example"}),
            (json.dumps(data), {"Content-Type": "application/json", "Origin": "https://attacker.example"}),
            (json.dumps(data), {"Content-Type": "text/plain"}),
            ('{"proof":"bad","proof":"' + self.proof + '","installation_id":"' + installation["installation_id"] + '"}',
             {"Content-Type": "application/json"}),
            ("x" * 33000, {"Content-Type": "application/json"}),
        ]:
            status, _, body = self.request("POST", "/claim-status", raw, headers=headers)
            self.assertEqual(status, 400)
            self.assertNotIn(self.proof.encode(), body)
            self.assertNotIn(CANARY.encode(), body)
        self.assertEqual(self.request("POST", "/claim-status", json.dumps(data),
            headers={"Content-Type": "application/json"})[0], 200)
        self.authorize(installation["ticket"])
        self.assertEqual(self.broker.claim(installation["installation_id"], self.proof)["account_id"], 99)

    def test_worker_polls_readiness_through_http_without_installing_or_claiming(self):
        invitation = self.root / "recipient" / "invitation.json"
        create_invitation(self.broker, "example", "pilot", "RUB", invitation)
        value = read_private_json(invitation)
        before = invitation.read_bytes()
        calls = []
        def network(method, url, headers, body, timeout, maximum):
            self.assertEqual((method, url), ("POST", "https://bridge.example/claim-status"))
            self.assertEqual(json.loads(body), {"installation_id": value["installation_id"], "proof": value["proof"]})
            calls.append(url)
            return self.request("POST", "/claim-status", body, headers={"Content-Type": "application/json"})
        self.assertEqual(installation_progress(invitation, transport=network)["phase"], "waiting")
        self.authorize(parse_qs(urlsplit(value["connect_url"]).query)["ticket"][0])
        for _ in range(2):
            self.assertEqual(installation_progress(invitation, transport=network)["phase"], "ready")
        self.assertEqual(invitation.read_bytes(), before)
        self.assertEqual(list(invitation.parent.iterdir()), [invitation])
        self.assertEqual(len(calls), 3)
        self.assertEqual(self.broker.claim(value["installation_id"], value["proof"])["account_id"], 99)

    def test_duplicate_state_cookie_missing_cookie_host_and_ssrf_rejected_before_upstream(self):
        installation = self.provision()
        status, headers, _ = self.request("GET", "/connect?ticket=" + installation["ticket"])
        self.assertEqual(status, 302)
        state = parse_qs(urlsplit(headers["Location"]).query)["state"][0]
        cookie = headers["Set-Cookie"].split(";", 1)[0]
        base = "/callback?" + urlencode({"state": state, "code": CANARY, "referer": "example.amocrm.ru", "platform": "1"})
        for path, request_headers in [
            (base, {}), (base, {"Cookie": cookie, "Host": "attacker.example"}),
            (base + "&state=" + state, {"Cookie": cookie}),
            (base.replace("example.amocrm.ru", "127.0.0.1"), {"Cookie": cookie}),
            (base, {"Cookie": cookie + "; " + cookie}),
            (base, {"Cookie": COOKIE + "=wrong; " + cookie.replace("=", " = ", 1)}),
            (base + "&platform=2", {"Cookie": cookie}),
        ]:
            with self.subTest(path=path, headers=request_headers):
                status, _, body = self.request("GET", path, headers=request_headers)
                self.assertEqual(status, 400)
                self.assertNotIn(CANARY.encode(), body)
        self.assertEqual(self.calls, [])

    def test_denied_callback_without_referer_and_platform_never_exchanges(self):
        installation = self.provision()
        _, headers, _ = self.request("GET", "/connect?ticket=" + installation["ticket"])
        state = parse_qs(urlsplit(headers["Location"]).query)["state"][0]
        cookie = headers["Set-Cookie"].split(";", 1)[0]
        query = urlencode({"state": state, "error": "access_denied"})
        status, _, body = self.request("GET", "/callback?" + query, headers={"Cookie": cookie})
        self.assertEqual(status, 400)
        self.assertNotIn(CANARY.encode(), body)
        self.assertEqual(self.calls, [])
        with self.assertRaises(BridgeError):
            self.broker.claim(installation["installation_id"], self.proof)

    def test_callback_client_id_is_bound_and_rejections_do_not_consume_authorization(self):
        installation = self.provision()
        _, headers, _ = self.request("GET", "/connect?ticket=" + installation["ticket"])
        state = parse_qs(urlsplit(headers["Location"]).query)["state"][0]
        cookie = headers["Set-Cookie"].split(";", 1)[0]
        base = "/callback?" + urlencode({"state": state, "code": CANARY,
            "referer": "example.amocrm.ru", "platform": "1"})
        for suffix in ("&client_id=foreign-client", "&client_id=",
                       "&client_id=client-id&client_id=client-id", "&unexpected=value"):
            with self.subTest(suffix=suffix):
                status, _, body = self.request("GET", base + suffix, headers={"Cookie": cookie})
                self.assertEqual(status, 400)
                self.assertNotIn(CANARY.encode(), body)
                self.assertEqual(self.calls, [])
                self.assertEqual(self.broker.claim_status(
                    installation["installation_id"], self.proof)["phase"], "waiting")
        path = base + "&client_id=client-id"
        status, _, body = self.request("GET", path, headers={"Cookie": cookie})
        self.assertEqual(status, 200, body)
        self.assertNotIn(CANARY.encode(), body)
        self.assertEqual(self.broker.claim_status(
            installation["installation_id"], self.proof)["phase"], "ready")
        self.assertEqual(self.request("GET", path, headers={"Cookie": cookie})[0], 400)
        self.assertEqual([method for method, _ in self.calls], ["POST", "GET"])

    def test_claim_rejects_browser_origin_duplicate_json_and_size(self):
        installation = self.provision()
        self.authorize(installation["ticket"])
        data = {"installation_id": installation["installation_id"], "proof": self.proof}
        for raw, headers in [
            (json.dumps(data), {"Content-Type": "text/plain"}),
            (json.dumps(data), {"Content-Type": "application/json", "Origin": "https://attacker.example"}),
            ('{"proof":"bad","proof":"' + self.proof + '","installation_id":"' + installation["installation_id"] + '"}',
             {"Content-Type": "application/json"}),
            ("x" * 33000, {"Content-Type": "application/json"}),
        ]:
            try:
                status = self.request("POST", "/claim", raw, headers=headers)[0]
            except ConnectionResetError:
                # The server rejects oversized bodies before reading them;
                # Linux may reset the socket while the client is still sending.
                self.assertGreater(len(raw), 32768)
            else:
                self.assertEqual(status, 400)
        # Rejected HTTP bodies did not burn the actual authorization.
        self.assertEqual(self.broker.claim(installation["installation_id"], self.proof)["account_id"], 99)

    def test_invitation_worker_direct_verification_and_pinned_sync(self):
        invitation = self.root / "recipient" / "invitation.json"
        result = create_invitation(self.broker, "example", "pilot", "RUB", invitation)
        self.assertNotIn("proof", result)
        invite = read_private_json(invitation)
        self.authorize(parse_qs(urlsplit(invite["connect_url"]).query)["ticket"][0])
        network_calls = []
        def worker_network(method, url, headers, body, timeout, maximum):
            network_calls.append((method, url))
            if method == "POST":
                self.assertEqual(url, "https://bridge.example/claim")
                return self.request("POST", "/claim", body, headers={"Content-Type": "application/json"})
            self.assertEqual(url, "https://example.amocrm.ru/api/v4/account")
            return response({"id": 99, "name": CANARY})
        state = self.root / "worker"
        result = claim_installation(invitation, state, transport=worker_network)
        self.assertTrue(result["installed"])
        private = state / "private" / "pilot"
        self.assertEqual(read_private_json(private / "worker.json")["account_id"], 99)
        self.assertNotIn("client_secret", (private / "worker.json").read_text())
        self.assertFalse((private / "claim-pending.json").exists())
        for path in [private / "worker.json", private / "tokens.json", invitation]:
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        fixture = json.loads(files("machine_bridge").joinpath("data/amocrm.synthetic.json").read_text())
        def crm(method, url, *args):
            self.assertEqual(method, "GET")
            if "/api/v4/account" in url:
                return response({"id": 99, "_embedded": {"datetime_settings": {"timezone": "UTC"}}})
            collection = "pipelines" if "/pipelines" in url else "leads"
            return response({"_page": 1, "_links": {}, "_embedded": {collection: fixture[collection]}})
        published = sync_installed(state, "pilot", transport=crm)
        self.assertEqual(published["deal_count"], 8)
        database = state / "analytics" / "pilot.sqlite3"
        answer = Analyst(database).query("SELECT COUNT(*) AS n, SUM(budget_minor) AS budget FROM deals")
        self.assertEqual(answer["rows"], [[8, 3335160]])
        before = database.read_bytes()
        self.assertNotIn(CANARY.encode(), before)
        def wrong_account(*args):
            url = args[1]
            if "/api/v4/account" in url:
                return response({"id": 100, "_embedded": {"datetime_settings": {"timezone": "UTC"}}})
            return 204, {}, b""
        with self.assertRaises(BridgeError) as error:
            sync_installed(state, "pilot", transport=wrong_account)
        self.assertEqual(error.exception.code, "installation_binding_mismatch")
        self.assertEqual(database.read_bytes(), before)


class WorkerFailureTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.invitation = self.root / "invitation.json"
        self.value = {"version": 1, "installation_id": secrets.token_urlsafe(32),
                      "proof": secrets.token_urlsafe(32), "subdomain": "example", "tenant": "pilot",
                      "currency": "RUB", "client_id": "client-id", "redirect_uri": CALLBACK,
                      "service_origin": "https://bridge.example"}
        write_private_json(self.invitation, self.value)

    def test_progress_validates_exact_reply_and_allows_safe_repeat_after_failure(self):
        before = self.invitation.read_bytes()
        variants = [
            {"phase": "ready", "expires_in": True}, {"phase": "ready", "expires_in": 901},
            {"phase": "ready", "expires_in": -1}, {"phase": "ready", "expires_in": 1.5},
            {"phase": "ready", "expires_in": "100"}, {"phase": "unknown", "expires_in": 10},
            {"phase": "ready"}, {"phase": "ready", "expires_in": 100, "tokens": TOKENS},
            {"phase": [], "expires_in": 100}, [], None,
        ]
        replies = [response(value) for value in variants] + [
            (200, {}, b'{"phase":"waiting","phase":"ready","expires_in":100}'),
            (200, {}, b'{"phase":"ready","expires_in":NaN}'),
            (200, {}, b'x' * 65537), response({"error": CANARY}, 400),
            (302, {"Location": "https://attacker.example"}, b''),
        ]
        for reply in replies:
            with self.assertRaises(BridgeError) as error:
                installation_progress(self.invitation, transport=lambda *args: reply)
            self.assertEqual(error.exception.code, "installation_progress_unavailable")
            self.assertNotIn(CANARY, str(error.exception))
        def timeout(*args):
            raise TimeoutError(CANARY)
        with self.assertRaises(BridgeError) as error:
            installation_progress(self.invitation, transport=timeout)
        self.assertEqual(error.exception.code, "installation_progress_unavailable")
        for phase in ("waiting", "ready", "failed"):
            self.assertEqual(installation_progress(self.invitation,
                transport=lambda *args: response({"phase": phase, "expires_in": 0})),
                {"phase": phase, "expires_in": 0})
        self.assertEqual(self.invitation.read_bytes(), before)
        self.assertEqual(list(self.root.iterdir()), [self.invitation])

    def test_progress_rejects_untrusted_invitation_before_network(self):
        def never(*args):
            self.fail("No network allowed for an invalid invitation")
        self.value["service_origin"] = "https://attacker.example"
        write_private_json(self.invitation, self.value)
        with self.assertRaises(BridgeError):
            installation_progress(self.invitation, transport=never)
        self.value["service_origin"] = "https://bridge.example"
        write_private_json(self.invitation, self.value)
        self.invitation.chmod(0o644)
        with self.assertRaises(BridgeError) as error:
            installation_progress(self.invitation, transport=never)
        self.assertEqual(error.exception.code, "private_file_invalid")

    def test_claim_refuses_demo_before_first_snapshot_without_consuming_invitation(self):
        from machine_bridge.runtime import initialize_runtime
        state = self.root / "demo runtime"
        initialize_runtime(state, "pilot", mode="demo")
        private = state / "private" / "pilot"
        before = {path: path.read_bytes() for path in private.iterdir() if path.is_file()}
        invitation_before = self.invitation.read_bytes()
        calls = []
        def never(*args):
            calls.append(args[0])
            self.fail("Demo claim must fail before network")
        with self.assertRaises(BridgeError) as error:
            claim_installation(self.invitation, state, transport=never)
        self.assertEqual(error.exception.code, "runtime_configuration_mismatch")
        self.assertEqual(calls, [])
        self.assertFalse((state / "analytics" / "pilot.sqlite3").exists())
        for name in ["claim-pending.json", "tokens.json", "worker.json", "tokens.json.lock"]:
            self.assertFalse((private / name).exists())
        self.assertTrue(all(path.read_bytes() == data for path, data in before.items()))
        self.assertEqual(self.invitation.read_bytes(), invitation_before)

    def test_claim_refuses_malformed_runtime_and_loose_existing_root_before_network(self):
        from machine_bridge.runtime import initialize_runtime
        state = self.root / "broken runtime"
        initialize_runtime(state, "pilot", mode="live")
        private = state / "private" / "pilot"
        broken = {"schema_version": 1, "tenant": "pilot", "mode": "live", "interval_seconds": True}
        write_private_json(private / "runtime.json", broken)
        before = (private / "runtime.json").read_bytes()
        calls = []
        def never(*args):
            calls.append(args[0])
            self.fail("Invalid runtime must fail before network")
        with self.assertRaises(BridgeError) as error:
            claim_installation(self.invitation, state, transport=never)
        self.assertEqual(error.exception.code, "runtime_configuration_invalid")
        self.assertEqual((private / "runtime.json").read_bytes(), before)
        for name in ["claim-pending.json", "tokens.json", "worker.json", "tokens.json.lock"]:
            self.assertFalse((private / name).exists())
        loose = self.root / "foreign loose root"
        loose.mkdir(mode=0o755)
        loose.chmod(0o755)
        with self.assertRaises(BridgeError) as error:
            claim_installation(self.invitation, loose, transport=never)
        self.assertEqual(error.exception.code, "runtime_configuration_invalid")
        self.assertEqual(loose.stat().st_mode & 0o777, 0o755)
        self.assertEqual(list(loose.iterdir()), [])
        self.assertEqual(calls, [])

    def test_claim_and_runtime_initialization_share_lock_without_mode_race(self):
        from machine_bridge.runtime import initialize_runtime
        state = self.root / "racing runtime"
        entered, release = threading.Event(), threading.Event()
        results, failures, calls = [], [], []
        metadata = {key: self.value[key] for key in ["subdomain", "tenant", "currency", "client_id", "redirect_uri"]}
        def network(method, *args):
            calls.append(method)
            if method == "POST":
                entered.set()
                if not release.wait(3):
                    raise TimeoutError
                return response({**metadata, "account_id": 99, "tokens": TOKENS})
            return response({"id": 99})
        def claim():
            try:
                results.append(claim_installation(self.invitation, state, transport=network))
            except Exception as error:
                failures.append(type(error).__name__)
        thread = threading.Thread(target=claim)
        thread.start()
        try:
            self.assertTrue(entered.wait(2))
            with self.assertRaises(BridgeError) as error:
                initialize_runtime(state, "pilot", mode="demo")
            self.assertEqual(error.exception.code, "runtime_busy")
            self.assertFalse((state / "private" / "pilot" / "runtime.json").exists())
        finally:
            release.set()
            thread.join(4)
        self.assertFalse(thread.is_alive())
        self.assertEqual(failures, [])
        self.assertEqual(len(results), 1)
        self.assertEqual(calls, ["POST", "GET"])
        # After a legacy claim succeeds, initialization can only adopt live.
        with self.assertRaises(BridgeError) as error:
            initialize_runtime(state, "pilot", mode="demo")
        self.assertEqual(error.exception.code, "runtime_configuration_mismatch")
        self.assertEqual(initialize_runtime(state, "pilot", mode="live")["mode"], "live")
        self.assertEqual(read_private_json(state / "private" / "pilot" / "worker.json")["account_id"], 99)

    def test_ambiguous_claim_not_replayed_after_restart(self):
        calls = []
        def timeout(*args):
            calls.append(args[0])
            raise TimeoutError(CANARY)
        for _ in range(2):
            with self.assertRaises(BridgeError) as error:
                claim_installation(self.invitation, self.root / "state", transport=timeout)
            self.assertEqual(error.exception.code, "installation_reauthorization_required")
            self.assertNotIn(CANARY, str(error.exception))
        self.assertEqual(calls, ["POST"])

    def test_envelope_mismatch_and_bad_account_never_install(self):
        metadata = {key: self.value[key] for key in ["subdomain", "tenant", "currency", "client_id", "redirect_uri"]}
        base = {**metadata, "account_id": 99, "tokens": TOKENS}
        variants = [dict(base, tenant="other"), dict(base, subdomain="other"),
                    dict(base, client_id="other"), dict(base, currency="USD"),
                    dict(base, redirect_uri="https://other.example/callback"),
                    dict(base, account_id=True), dict(base, account_id=100), base]
        for index, envelope in enumerate(variants):
            state = self.root / ("state" + str(index))
            def network(method, *args):
                return response(envelope if method == "POST" else {"id": 98})
            with self.assertRaises(BridgeError):
                claim_installation(self.invitation, state, transport=network)
            self.assertFalse((state / "private" / "pilot" / "tokens.json").exists())

    def test_untrusted_origin_and_permissive_invitation_rejected_without_network(self):
        def never(*args):
            self.fail("network must not be called")
        self.value["service_origin"] = "https://attacker.example"
        write_private_json(self.invitation, self.value)
        with self.assertRaises(BridgeError):
            claim_installation(self.invitation, self.root / "state", transport=never)
        self.invitation.chmod(0o644)
        with self.assertRaises(BridgeError) as error:
            claim_installation(self.invitation, self.root / "state", transport=never)
        self.assertEqual(error.exception.code, "private_file_invalid")

    def test_existing_account_pin_prevents_reauthorization_to_another_account(self):
        from machine_bridge.core import private_directory
        state = self.root / "state"
        private = private_directory(state, "pilot")
        installed = {key: self.value[key] for key in ["subdomain", "tenant", "currency", "client_id", "redirect_uri"]}
        write_private_json(private / "worker.json", {**installed, "account_id": 99})
        write_private_json(private / "tokens.json", {"access_token": "old-access", "refresh_token": "old-refresh"})
        before = (private / "tokens.json").read_bytes()
        calls = []
        def network(method, *args):
            calls.append(method)
            return response({**installed, "account_id": 100, "tokens": TOKENS})
        with self.assertRaises(BridgeError):
            claim_installation(self.invitation, state, transport=network)
        self.assertEqual(calls, ["POST"])
        self.assertEqual((private / "tokens.json").read_bytes(), before)
        self.assertEqual(read_private_json(private / "worker.json")["account_id"], 99)

    def test_private_json_rejects_duplicate_keys_and_nonfinite_values(self):
        for data in ['{"proof":"a","proof":"b"}', '{"value":NaN}']:
            self.invitation.write_text(data)
            with self.assertRaises(BridgeError):
                read_private_json(self.invitation)

    def test_cli_issues_private_invitation_without_echoing_its_keys(self):
        config = self.root / "auth" / "config.json"
        write_private_json(config, {"client_id": "client-id", "client_secret": CANARY, "redirect_uri": CALLBACK})
        output = self.root / "invites" / "pilot.json"
        result = subprocess.run([sys.executable, "-m", "machine_bridge", "auth-invite",
            "--config", str(config), "--database", str(config.parent / "broker.sqlite3"),
            "--subdomain", "example", "--tenant", "pilot", "--currency", "RUB", "--out", str(output)],
            capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)
        invitation = read_private_json(output)
        for value in [CANARY, invitation["proof"], invitation["connect_url"]]:
            self.assertNotIn(value, result.stdout + result.stderr)
        self.assertTrue(json.loads(result.stdout)["ok"])


if __name__ == "__main__":
    unittest.main()
