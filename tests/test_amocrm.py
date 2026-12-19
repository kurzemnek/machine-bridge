import json
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from decimal import Decimal

from machine_bridge.amocrm import (
    AmoClient, _NoRedirect, exchange_code, save_tokens,
)
from machine_bridge.errors import BridgeError


ORIGIN = "https://example.amocrm.ru"
CALLBACK = "https://bridge.example/callback"
SECRET = "private-source-secret"
ACCOUNT = {"id": 99, "name": SECRET, "_embedded": {
    "datetime_settings": {"timezone": "Europe/Moscow"}}}
PIPELINE = {"id": 1, "name": SECRET, "_embedded": {"statuses": [
    {"id": 10, "sort": 10, "name": SECRET},
    {"id": 142, "sort": 100, "name": SECRET},
    {"id": 143, "sort": 110, "name": SECRET}]}}
LEAD = {"id": 20, "pipeline_id": 1, "status_id": 10,
        "created_at": 1793491200, "updated_at": 1793491200,
        "closed_at": None, "price": 1.25, "name": SECRET,
        "custom_fields_values": [{"value": SECRET}]}


def response(value, status=200):
    return status, {}, json.dumps(value).encode()


def collection(name, items, page=1, next_page=None):
    links = {}
    if next_page is not None:
        path = "/api/v4/leads/pipelines" if name == "pipelines" else "/api/v4/leads"
        links["next"] = {"href": ORIGIN + path + "?page=" + str(next_page)}
    return {"_embedded": {name: items}, "_links": links, "_page": page}


class QueueTransport:
    def __init__(self, replies):
        self.replies = list(replies)
        self.requests = []

    def __call__(self, method, url, headers, body, timeout, max_body):
        self.requests.append((method, url, headers, body, timeout, max_body))
        result = self.replies.pop(0)
        if isinstance(result, Exception):
            raise result
        return result


class AmoTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = Path(self.temp.name) / "private" / "tokens.json"
        save_tokens(self.path, {"access_token": "access-old", "refresh_token": "refresh-old"})

    def client(self, transport, **kwargs):
        return AmoClient("example", "client-id", CALLBACK, self.path,
                         currency="RUB", transport=transport, **kwargs)

    def assert_safe_error(self, code, operation):
        with self.assertRaises(BridgeError) as captured:
            operation()
        self.assertEqual(captured.exception.code, code)
        self.assertNotIn(SECRET, str(captured.exception))
        self.assertIsNone(captured.exception.__cause__)

    def test_paginated_snapshot_preserves_decimal_and_whitelists(self):
        second = dict(LEAD, id=21)
        transport = QueueTransport([
            response(ACCOUNT), response(collection("pipelines", [PIPELINE], next_page=2)),
            response(collection("pipelines", [], page=2)),
            response(collection("leads", [LEAD], next_page=2)),
            response(collection("leads", [second], page=2)),
        ])
        result = self.client(transport).fetch_snapshot()
        self.assertTrue(result["complete"])
        self.assertEqual(len(result["leads"]), 2)
        self.assertEqual(result["leads"][0]["price"], Decimal("1.25"))
        self.assertNotIn(SECRET, repr(result))
        self.assertEqual(result["account"], {
            "id": 99, "currency": "RUB", "timezone": "Europe/Moscow"})
        self.assertTrue(transport.requests[0][1].endswith("?with=datetime_settings"))
        self.assertIn("page=2", transport.requests[-1][1])
        for _, url, headers, _, timeout, maximum in transport.requests:
            self.assertTrue(url.startswith(ORIGIN + "/api/"))
            self.assertEqual(headers["Authorization"], "Bearer access-old")
            self.assertLessEqual(timeout, 30)
            self.assertLessEqual(maximum, 8 * 1024 * 1024)

    def test_partial_failure_returns_no_snapshot_and_does_not_write_raw(self):
        transport = QueueTransport([
            response(ACCOUNT), response(collection("pipelines", [PIPELINE])),
            response(collection("leads", [LEAD], next_page=2)),
            response({"problem": SECRET}, 403),
        ])
        self.assert_safe_error("amo_http_error", self.client(transport).fetch_snapshot)
        files = list(Path(self.temp.name).rglob("*"))
        self.assertEqual([p.name for p in files if p.is_file()], ["tokens.json"])

    def test_refresh_pair_rotates_without_secret_and_survives_restart(self):
        transport = QueueTransport([
            response({"access_token": "access-new", "refresh_token": "refresh-new", "expires_in": 86400}),
            response(ACCOUNT), response(collection("pipelines", [])),
            (204, {}, b""),
        ])
        self.client(transport).refresh()
        method, url, headers, raw, _, _ = transport.requests[0]
        self.assertEqual((method, url), ("POST", ORIGIN + "/oauth2/access_token"))
        sent = json.loads(raw)
        self.assertEqual(sent, {"client_id": "client-id", "grant_type": "refresh_token",
                               "refresh_token": "refresh-old", "redirect_uri": CALLBACK})
        self.assertNotIn("client_secret", sent)
        stored = json.loads(self.path.read_text())
        self.assertEqual(stored["refresh_token"], "refresh-new")
        self.assertNotIn("refresh_pending", stored)
        self.assertGreater(stored["expires_at"], int(time.time()))
        self.client(transport).fetch_snapshot()
        self.assertEqual(transport.requests[1][2]["Authorization"], "Bearer access-new")
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.path.parent.stat().st_mode & 0o777, 0o700)

    def test_401_refreshes_once_and_retries_original_get(self):
        transport = QueueTransport([
            response({"problem": SECRET}, 401),
            response({"access_token": "access-new", "refresh_token": "refresh-new"}),
            response(ACCOUNT), response(collection("pipelines", [])), (204, {}, b""),
        ])
        self.assertTrue(self.client(transport).fetch_snapshot()["complete"])
        self.assertEqual([r[0] for r in transport.requests], ["GET", "POST", "GET", "GET", "GET"])
        self.assertEqual(transport.requests[2][2]["Authorization"], "Bearer access-new")

    def test_ambiguous_refresh_is_never_replayed_even_after_restart(self):
        transport = QueueTransport([TimeoutError(SECRET)])
        self.assert_safe_error("amo_reauthorization_required", self.client(transport).refresh)
        self.assertTrue(json.loads(self.path.read_text())["refresh_pending"])
        self.assert_safe_error("amo_reauthorization_required", self.client(transport).refresh)
        self.assertEqual(len(transport.requests), 1)

    def test_refresh_http_errors_redact_body_and_do_not_retry(self):
        for status in [400, 401, 429, 500, 302]:
            save_tokens(self.path, {"access_token": "access-old", "refresh_token": "refresh-old"})
            transport = QueueTransport([response({"problem": SECRET}, status)])
            self.assert_safe_error("amo_reauthorization_required", self.client(transport).refresh)
            self.assertEqual(len(transport.requests), 1)

    def test_concurrent_refresh_only_posts_once(self):
        entered, release = threading.Event(), threading.Event()
        calls = []
        failures = []
        def transport(method, url, headers, body, timeout, max_body):
            calls.append(method)
            entered.set()
            if not release.wait(2):
                raise TimeoutError
            return response({"access_token": "access-new", "refresh_token": "refresh-new"})
        def refresh():
            try:
                self.client(transport).refresh()
            except Exception as error:
                failures.append(type(error).__name__)
        first = threading.Thread(target=refresh)
        second = threading.Thread(target=refresh)
        first.start()
        self.assertTrue(entered.wait(1))
        second.start()
        time.sleep(0.1)
        release.set()
        first.join(2)
        second.join(2)
        self.assertFalse(first.is_alive() or second.is_alive())
        self.assertEqual(failures, [])
        self.assertEqual(calls, ["POST"])
        self.assertEqual(json.loads(self.path.read_text())["refresh_token"], "refresh-new")

    def test_external_next_url_never_requested(self):
        for next_url in ["https://attacker.example/api/v4/leads?page=2",
                         "https://example.amocrm.ru@attacker.example/api/v4/leads?page=2",
                         "http://example.amocrm.ru/api/v4/leads?page=2",
                         ORIGIN + "/oauth2/access_token?page=2",
                         ORIGIN + "/api/v4/leads?page=1"]:
            leads = collection("leads", [LEAD])
            leads["_links"]["next"] = {"href": next_url}
            transport = QueueTransport([response(ACCOUNT), response(collection("pipelines", [])), response(leads)])
            self.assert_safe_error("amo_invalid_pagination", self.client(transport).fetch_snapshot)
            self.assertEqual(len(transport.requests), 3)

    def test_redirects_and_domains_rejected(self):
        for domain in ["https://example.amocrm.ru", "foo/bar", "foo.bar", "foo@evil",
                       "foo:443", "-foo", "foo-", "foo\n", "FOO", ""]:
            with self.assertRaises(BridgeError):
                AmoClient(domain, "id", CALLBACK, self.path, currency="RUB")
        transport = QueueTransport([(302, {"Location": "https://attacker.example/"}, b"")])
        self.assert_safe_error("amo_redirect_rejected", self.client(transport).fetch_snapshot)
        self.assertEqual(len(transport.requests), 1)
        self.assertIsNone(_NoRedirect().redirect_request(None, None, 302, "", {}, "https://attacker.example/"))

    def test_get_retries_bounded(self):
        transport = QueueTransport([response({"problem": SECRET}, 429)] * 3)
        with patch("machine_bridge.amocrm.time.sleep"):
            self.assert_safe_error("amo_temporarily_unavailable", self.client(transport).fetch_snapshot)
        self.assertEqual(len(transport.requests), 3)
        transient = QueueTransport([response({}, 500), response(ACCOUNT),
                                   response(collection("pipelines", [])), (204, {}, b"")])
        with patch("machine_bridge.amocrm.time.sleep"):
            self.assertTrue(self.client(transient).fetch_snapshot()["complete"])

    def test_size_page_and_json_limits(self):
        huge = QueueTransport([(200, {}, b"x" * (8 * 1024 * 1024 + 1))])
        self.assert_safe_error("amo_response_too_large", self.client(huge).fetch_snapshot)
        malformed = QueueTransport([(200, {}, b'{"private":NaN}')])
        self.assert_safe_error("amo_invalid_response", self.client(malformed).fetch_snapshot)
        endless = QueueTransport([response(ACCOUNT), response(collection("pipelines", [])),
                                  response(collection("leads", [LEAD], next_page=2))])
        with patch("machine_bridge.amocrm.MAX_PAGES", 1):
            self.assert_safe_error("amo_page_limit", self.client(endless).fetch_snapshot)

    def test_currency_explicit_timezone_real_field(self):
        with self.assertRaises(BridgeError):
            AmoClient("example", "client", CALLBACK, self.path, currency="GBP")
        transport = QueueTransport([response(dict(ACCOUNT, _embedded={}))])
        self.assert_safe_error("amo_invalid_account", self.client(transport).fetch_snapshot)

    def test_exchange_code_is_trusted_only_and_no_retry(self):
        transport = QueueTransport([response({"access_token": "access-new",
                                             "refresh_token": "refresh-new", "expires_in": 86400})])
        tokens = exchange_code("example", "id", SECRET, CALLBACK, "code", transport=transport)
        self.assertEqual(tokens["refresh_token"], "refresh-new")
        self.assertEqual(json.loads(transport.requests[0][3])["client_secret"], SECRET)
        failed = QueueTransport([response({"private": SECRET}, 400)])
        self.assert_safe_error("amo_authorization_failed", lambda: exchange_code(
            "example", "id", SECRET, CALLBACK, "code", transport=failed))
        self.assertEqual(len(failed.requests), 1)

    def test_token_file_symlink_and_loose_mode_rejected(self):
        self.path.chmod(0o644)
        self.assert_safe_error("amo_token_storage_error", self.client(None).refresh)
        self.path.chmod(0o600)
        symlink = self.path.parent / "linked.json"
        symlink.symlink_to(self.path)
        self.assert_safe_error("amo_token_storage_error", lambda: save_tokens(symlink, {
            "access_token": "a", "refresh_token": "r"}))


if __name__ == "__main__":
    unittest.main()
