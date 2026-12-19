from __future__ import annotations

import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest

from machine_bridge.errors import BridgeError
from machine_bridge.hosted import HostedStore, parse_expires_at, parse_ttl
from machine_bridge.hosted_gateway import hosted_mcp_configuration
from machine_bridge.mcp_remote import read_token

ROOT = Path(__file__).resolve().parents[1]


class HostedStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.db_dir = self.base / "grants"
        self.db_dir.mkdir(mode=0o700)
        self.db_path = self.db_dir / "hosted.sqlite3"
        self.now = 1_800_000_000.0
        self.store = HostedStore(self.db_path, clock=lambda: self.now)

    def tearDown(self):
        self.tmp.cleanup()

    def test_ttl_and_expires_at_parsing(self):
        self.assertEqual(parse_ttl("60s"), 60)
        self.assertEqual(parse_ttl("30m"), 1800)
        self.assertEqual(parse_ttl("24h"), 86400)
        self.assertEqual(parse_ttl("7d"), 7 * 86400)
        self.assertEqual(parse_ttl("30D"), 30 * 86400)
        self.assertEqual(parse_ttl(3600), 3600)
        for bad in ("0s", "59s", "-5d", "10w", "99999d", "", True, 30, 1.5):
            with self.assertRaisesRegex(BridgeError, "^hosted_ttl_invalid$"):
                parse_ttl(bad)
        deadline = parse_expires_at("2027-02-01T00:00:00Z", now=self.now)
        self.assertGreater(deadline, self.now)
        for bad in ("2020-01-01T00:00:00Z", "not-a-date", "2027-02-01 00:00:00Z", self.now + 10):
            with self.assertRaisesRegex(BridgeError, "^hosted_expiry_invalid$"):
                parse_expires_at(bad, now=self.now)

    def test_create_authenticate_timer_expiry_extend_rotate_revoke(self):
        created = self.store.create_grant("client_a", ttl="1h", label="Trial client A")
        token = created["access_token"]
        grant_id = created["grant_id"]
        self.assertTrue(token.startswith("mbh_"))
        self.assertEqual(created["status"], "active")
        self.assertEqual(created["remaining_seconds"], 3600)
        self.assertTrue(self.store.is_tenant_active("client_a"))

        # Raw bearer token is never persisted in SQLite bytes.
        self.assertNotIn(token.encode("ascii"), self.db_path.read_bytes())
        self.assertEqual(stat.S_IMODE(self.db_path.stat().st_mode), 0o600)

        # Valid just before deadline.
        self.now += 3599
        authed = self.store.authenticate(token)
        self.assertEqual(authed["grant_id"], grant_id)
        self.assertEqual(authed["remaining_seconds"], 1)

        # Exact death at expires_at.
        self.now += 1
        with self.assertRaisesRegex(BridgeError, "^hosted_token_expired$"):
            self.store.authenticate(token)
        self.assertFalse(self.store.is_tenant_active("client_a"))
        self.assertEqual(self.store.inspect_grant(grant_id)["status"], "expired")
        self.assertEqual(self.store.inspect_grant(grant_id)["remaining_seconds"], 0)

        # Operator extends timer without changing the client's token.
        extended = self.store.extend_grant(grant_id, ttl="7d")
        self.assertEqual(extended["status"], "active")
        self.assertEqual(extended["remaining_seconds"], 7 * 86400)
        self.assertTrue(self.store.is_tenant_active("client_a"))
        self.assertEqual(self.store.authenticate(token)["grant_id"], grant_id)

        # Rotate kills old token immediately and activates new token.
        rotated = self.store.rotate_grant(grant_id, ttl="14d")
        new_token = rotated["access_token"]
        self.assertNotEqual(new_token, token)
        with self.assertRaisesRegex(BridgeError, "^hosted_token_invalid$"):
            self.store.authenticate(token)
        self.assertEqual(self.store.authenticate(new_token)["remaining_seconds"], 14 * 86400)

        # Revoke kills immediately and blocks extend/rotate permanently.
        revoked = self.store.revoke_grant(grant_id)
        self.assertEqual(revoked["status"], "revoked")
        self.assertFalse(self.store.is_tenant_active("client_a"))
        with self.assertRaisesRegex(BridgeError, "^hosted_token_revoked$"):
            self.store.authenticate(new_token)
        with self.assertRaisesRegex(BridgeError, "^hosted_grant_revoked$"):
            self.store.extend_grant(grant_id, ttl="1d")
        with self.assertRaisesRegex(BridgeError, "^hosted_grant_revoked$"):
            self.store.rotate_grant(grant_id, ttl="1d")

    def test_account_pinning_prevents_hijack_and_duplicate_binding(self):
        one = self.store.create_grant("tenant_one", ttl="2h", currency="RUB")
        two = self.store.create_grant("tenant_two", ttl="2h")

        # Wrong currency rejected before binding.
        with self.assertRaisesRegex(BridgeError, "^hosted_currency_mismatch$"):
            self.store.bind_account(one["access_token"], 12345, "alpha", "USD")

        # First valid bind permanently pins account_id and subdomain.
        bound = self.store.bind_account(one["access_token"], 12345, "alpha", "RUB")
        self.assertEqual(bound["account_id"], 12345)
        self.assertEqual(bound["subdomain"], "alpha")

        # Re-binding same account succeeds (e.g. re-authorization).
        self.assertEqual(self.store.bind_account(one["access_token"], 12345, "alpha", "RUB")["account_id"], 12345)

        # Different account or subdomain rejected.
        with self.assertRaisesRegex(BridgeError, "^hosted_account_mismatch$"):
            self.store.bind_account(one["access_token"], 99999, "beta", "RUB")
        with self.assertRaisesRegex(BridgeError, "^hosted_account_mismatch$"):
            self.store.bind_account(one["access_token"], 12345, "other", "RUB")

        # Second grant cannot steal already-bound active account_id.
        with self.assertRaisesRegex(BridgeError, "^hosted_grant_conflict$"):
            self.store.bind_account(two["access_token"], 12345, "alpha", "RUB")

        # Once first grant is revoked, another grant may claim that account cleanly.
        self.store.revoke_grant(one["grant_id"])
        rebound = self.store.bind_account(two["access_token"], 12345, "alpha", "RUB")
        self.assertEqual(rebound["tenant"], "tenant_two")

    def test_list_filtering_and_usage_tracking(self):
        a = self.store.create_grant("alpha", ttl="1h")
        b = self.store.create_grant("beta", ttl="10m")
        c = self.store.create_grant("gamma", ttl="1h")
        self.store.record_usage(a["grant_id"])
        self.store.record_usage(a["grant_id"])
        self.store.revoke_grant(c["grant_id"])
        self.now += 700

        self.assertEqual([g["tenant"] for g in self.store.list_grants(status="active")], ["alpha"])
        self.assertEqual([g["tenant"] for g in self.store.list_grants(status="expired")], ["beta"])
        self.assertEqual([g["tenant"] for g in self.store.list_grants(status="revoked")], ["gamma"])
        inspected = self.store.inspect_grant(a["grant_id"])
        self.assertEqual(inspected["query_count"], 2)
        self.assertNotIn("access_token", inspected)
        self.assertNotIn("token_hash", inspected)

    def test_cli_hosted_grant_and_config(self):
        env = {**os.environ, "PYTHONPATH": str(ROOT / "src")}

        def run(*args):
            proc = subprocess.run([sys.executable, "-m", "machine_bridge", *args],
                                  capture_output=True, text=True, env=env, check=True)
            return json.loads(proc.stdout)

        created = run("hosted-grant", "--hosted-db", str(self.db_path),
                      "create", "--tenant", "cli_client", "--ttl", "7d", "--label", "CLI test")
        self.assertTrue(created["access_token"].startswith("mbh_"))
        listed = run("hosted-grant", "--hosted-db", str(self.db_path), "list")
        self.assertEqual(len(listed["grants"]), 1)
        self.assertEqual(listed["grants"][0]["tenant"], "cli_client")
        self.assertNotIn("access_token", listed["grants"][0])

        extended = run("hosted-grant", "--hosted-db", str(self.db_path),
                       "extend", "--grant", created["grant_id"], "--ttl", "3d")
        self.assertGreater(extended["remaining_seconds"], 9 * 86400)

        revoked = run("hosted-grant", "--hosted-db", str(self.db_path),
                      "revoke", "--grant", created["grant_id"])
        self.assertEqual(revoked["status"], "revoked")

        cfg_http = hosted_mcp_configuration("https://amo.kurzemnek.ru", mode="http")
        self.assertEqual(cfg_http["mcpServers"]["machine-bridge-hosted"]["url"], "https://amo.kurzemnek.ru/mcp")
        cfg_stdio = run("hosted-config", "--url", "https://amo.kurzemnek.ru", "--mode", "stdio")
        self.assertEqual(cfg_stdio["mcpServers"]["machine-bridge-hosted"]["command"], "machine-bridge")

        # Verify read-only list/inspect and hosted-worker-sync work against a 0750/0640 DB without --group-readable.
        gdir = self.base / "g_cli"
        gdir.mkdir(mode=0o750)
        gdir.chmod(0o750)
        gdb = gdir / "hosted.sqlite3"
        gstate = self.base / "g_cli_state"
        gshare = self.base / "g_cli_share"
        gstate.mkdir(mode=0o700)
        gshare.mkdir(mode=0o750)
        gshare.chmod(0o750)
        gcreated = run("hosted-grant", "--hosted-db", str(gdb), "--group-readable",
                       "create", "--tenant", "grp_cli", "--ttl", "7d")
        gdb.chmod(0o440)
        gdir.chmod(0o550)
        try:
            glisted = run("hosted-grant", "--hosted-db", str(gdb), "list")
            self.assertEqual(len(glisted["grants"]), 1)
            ginspected = run("hosted-grant", "--hosted-db", str(gdb), "inspect", "--grant", gcreated["grant_id"])
            self.assertEqual(ginspected["tenant"], "grp_cli")
            gsync = run("hosted-worker-sync", "--hosted-db", str(gdb),
                        "--state", str(gstate), "--share", str(gshare), "--reader-group-readable")
            self.assertTrue(gsync["ok"])
            self.assertEqual(gsync["checked"], 0)
        finally:
            gdir.chmod(0o750)
            gdb.chmod(0o640)

    def test_read_token_enforces_private_permissions_and_rejects_symlinks(self):
        valid = "mbh_" + "A" * 43
        secret = self.base / "token"
        secret.write_text(valid + "\n", encoding="ascii")
        secret.chmod(0o644)
        with self.assertRaisesRegex(BridgeError, "^hosted_token_file_invalid$"):
            read_token(token_file=secret)
        secret.chmod(0o600)
        self.assertEqual(read_token(token_file=secret), valid)
        link = self.base / "token-link"
        link.symlink_to(secret)
        with self.assertRaisesRegex(BridgeError, "^hosted_token_file_invalid$"):
            read_token(token_file=link)


if __name__ == "__main__":
    unittest.main()
