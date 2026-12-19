"""Operator-hosted multi-tenant claim, sync and isolated analyst publication.

Each hosted tenant keeps its private CRM tokens and HMAC key inside state_root,
and publishes only a canonical, credential-free SQLite database into
share_root/<tenant>/analytics.sqlite3 for the remote analyst gateway.

Pending hosted OAuth proofs live exclusively inside OAuthBroker's private
database (broker.sqlite3) — never in hosted.sqlite3. Expired, revoked or
rotated grants are rejected fail-closed mid-OAuth and skipped by sync.
"""

from __future__ import annotations

from datetime import datetime, timezone
import os
from pathlib import Path
import threading

from .amocrm import _normalized_tokens, _refresh_lock, save_tokens
from .core import _tenant, analytics_path, private_directory
from .errors import BridgeError
from .hosted import HostedStore
from .private_files import write_private_json
from .runtime import (_configuration as runtime_configuration, _existing_private,
                      _has_foreign_markers, _lock as runtime_lock,
                      _parse as parse_runtime_iso, initialize_runtime, run_once,
                      runtime_status)
from .share import publish_share, verify_analytics
from .worker import _METADATA, _account_id, _installed, _metadata


def _pop_broker_pending_claim(broker, installation_id: str) -> dict | None:
    if type(installation_id) is not str or not 32 <= len(installation_id) <= 128:
        return None
    now = broker._now()
    with broker._transaction() as connection:
        present = connection.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='hosted_pending_claims'"
        ).fetchone()
        if present is None:
            return None
        row = connection.execute(
            "SELECT * FROM hosted_pending_claims WHERE installation_id = ? AND expires_at > ?",
            (installation_id, now),
        ).fetchone()
        if row is None:
            return None
        connection.execute(
            "DELETE FROM hosted_pending_claims WHERE installation_id = ?", (installation_id,)
        )
        return {
            "installation_id": row["installation_id"],
            "grant_id": row["grant_id"],
            "tenant": row["tenant"],
            "token_hash": row["token_hash"],
            "proof": row["proof"],
        }


class HostedRuntime:
    """Manages server-side hosted tenant provisioning, sync and publication."""

    def __init__(
        self,
        store: HostedStore,
        state_root: Path | str,
        share_root: Path | str,
        *,
        interval_seconds: int = 900,
        reader_group_readable: bool = False,
        transport=None,
    ):
        self.store = store
        self.state_root = Path(state_root).absolute()
        self.share_root = Path(share_root).absolute()
        self.interval_seconds = interval_seconds
        self.reader_group_readable = bool(reader_group_readable)
        self.transport = transport

    def _share_directory(self, tenant: str) -> Path:
        _tenant(tenant)
        dir_mode = 0o750 if self.reader_group_readable else 0o700
        self.share_root.mkdir(parents=True, exist_ok=True, mode=dir_mode)
        if self.reader_group_readable:
            os.chmod(self.share_root, dir_mode)
        directory = self.share_root / tenant
        directory.mkdir(exist_ok=True, mode=dir_mode)
        if self.reader_group_readable:
            os.chmod(directory, dir_mode)
        return directory

    def complete_oauth_callback(self, broker, installation_id: str) -> dict:
        """If installation belongs to a hosted grant, claim, sync and publish."""
        pending = _pop_broker_pending_claim(broker, installation_id)
        if pending is None:
            return {"hosted": False}

        tenant = pending["tenant"]
        grant_id = pending["grant_id"]
        expected_hash = pending["token_hash"]

        def burn_broker_installation():
            try:
                broker.claim(installation_id, pending["proof"])
            except BridgeError:
                pass

        # Fail-closed check before touching worker state: catches mid-OAuth revoke,
        # expiry, or token rotation and burns ready tokens from broker.sqlite3.
        try:
            self.store.verify_grant_active(grant_id, expected_token_hash=expected_hash)
        except BridgeError:
            burn_broker_installation()
            raise

        _existing_private(self.state_root, tenant)
        private = private_directory(self.state_root, tenant)
        token_path = private / "tokens.json"
        config_path = private / "worker.json"
        network = self.transport or broker._transport

        # Acquire runtime + refresh locks BEFORE claiming so lock contention
        # never destroys one-time OAuth tokens in broker.sqlite3.
        with runtime_lock(private):
            runtime = runtime_configuration(private, tenant)
            if (runtime is not None and runtime["mode"] != "live"
                    or _has_foreign_markers(private, "live")):
                burn_broker_installation()
                raise BridgeError("runtime_configuration_mismatch")
            with _refresh_lock(token_path):
                envelope = broker.claim(installation_id, pending["proof"])
                metadata = _metadata(envelope)
                if metadata["tenant"] != tenant:
                    raise BridgeError("installation_binding_mismatch")
                account_id = envelope["account_id"]
                if type(account_id) is not int or not 1 <= account_id < 2**63:
                    raise BridgeError("installation_account_unverified")
                tokens = _normalized_tokens(envelope["tokens"])
                if tokens.get("refresh_pending"):
                    raise BridgeError("installation_reauthorization_required")
                if _account_id(metadata["subdomain"], tokens, network) != account_id:
                    raise BridgeError("installation_account_unverified")
                existing = _installed(config_path) if config_path.exists() else None
                if existing and (
                    any(existing[key] != metadata[key] for key in _METADATA)
                    or existing["account_id"] != account_id
                ):
                    raise BridgeError("installation_binding_mismatch")
                # Re-verify grant is still active, unrevoked, unrotated and matching
                # currency right before persisting tokens to disk.
                self.store.mark_connected(
                    grant_id, account_id, metadata["subdomain"], metadata["currency"],
                    expected_token_hash=expected_hash,
                )
                write_private_json(config_path, {**metadata, "account_id": account_id})
                save_tokens(token_path, tokens)

        initialize_runtime(self.state_root, tenant, mode="live", interval_seconds=self.interval_seconds)

        status = run_once(self.state_root, tenant, transport=network)
        published = False
        if status["phase"] == "ready" and analytics_path(self.state_root, tenant).is_file():
            publish_share(
                self.state_root, tenant, self._share_directory(tenant),
                group_readable=self.reader_group_readable,
            )
            published = True

        return {
            "hosted": True,
            "grant_id": grant_id,
            "tenant": tenant,
            "phase": status["phase"],
            "deal_count": status["deal_count"],
            "snapshot_at": status["snapshot_at"],
            "published": published,
        }

    def _is_due(self, tenant: str) -> bool:
        try:
            st = runtime_status(self.state_root, tenant)
        except BridgeError:
            return True
        next_attempt = st.get("next_attempt")
        if next_attempt is None:
            return True
        try:
            due_at = parse_runtime_iso(next_attempt)
        except ValueError:
            return True
        now = datetime.fromtimestamp(int(self.store._now()), timezone.utc)
        return now >= due_at

    def sync_tenant(self, tenant: str, *, force: bool = True) -> dict:
        """Sync one hosted tenant only if its time-limited grant is active."""
        _tenant(tenant)
        grant = self.store.active_tenant_grant(tenant)
        if grant is None:
            return {"tenant": tenant, "skipped": True, "reason": "grant_inactive"}
        expected_currency = grant.get("currency")
        if not force and not self._is_due(tenant):
            return {"tenant": tenant, "skipped": True, "reason": "not_due"}
        now_dt = datetime.fromtimestamp(int(self.store._now()), timezone.utc)
        manual_import_mode = False
        try:
            status = run_once(self.state_root, tenant, transport=self.transport, now=now_dt)
        except BridgeError as exc:
            if exc.code != "runtime_manual_import_required":
                raise
            manual_import_mode = True
            status = runtime_status(self.state_root, tenant)
        if manual_import_mode and status["phase"] == "waiting_import":
            return {"tenant": tenant, "skipped": True, "reason": "waiting_import"}
        published = False
        db_file = analytics_path(self.state_root, tenant)
        if status["phase"] == "ready" and db_file.is_file():
            meta = verify_analytics(db_file)
            if expected_currency is not None and meta["currency"] != expected_currency:
                raise BridgeError("hosted_currency_mismatch")
            publish_share(
                self.state_root, tenant, self._share_directory(tenant),
                group_readable=self.reader_group_readable,
            )
            published = True
        return {
            "tenant": tenant,
            "skipped": False,
            "phase": status["phase"],
            "deal_count": status["deal_count"],
            "snapshot_at": status["snapshot_at"],
            "published": published,
        }

    def sync_all(self, *, respect_schedule: bool = False) -> dict:
        """Sync every connected active tenant; expired or revoked grants are skipped."""
        tenants = self.store.connected_tenants()
        results = []
        synced = 0
        skipped_inactive = 0
        skipped_not_due = 0
        failed = 0
        for item in tenants:
            tenant = item["tenant"]
            if item["status"] != "active":
                skipped_inactive += 1
                results.append({"tenant": tenant, "grant_id": item["grant_id"],
                                "skipped": True, "reason": item["status"]})
                continue
            try:
                outcome = self.sync_tenant(tenant, force=not respect_schedule)
                outcome["grant_id"] = item["grant_id"]
                results.append(outcome)
                if outcome.get("skipped"):
                    if outcome.get("reason") in {"not_due", "waiting_import"}:
                        skipped_not_due += 1
                    else:
                        skipped_inactive += 1
                elif outcome.get("phase") == "ready":
                    synced += 1
                else:
                    failed += 1
            except BridgeError as exc:
                failed += 1
                results.append({"tenant": tenant, "grant_id": item["grant_id"],
                                "skipped": False, "phase": "error", "error": exc.code})
            except Exception:
                failed += 1
                results.append({"tenant": tenant, "grant_id": item["grant_id"],
                                "skipped": False, "phase": "error", "error": "sync_failed"})
        return {
            "ok": True,
            "checked": len(tenants),
            "synced": synced,
            "skipped_inactive": skipped_inactive,
            "skipped_not_due": skipped_not_due,
            "failed": failed,
            "tenants": results,
        }

    def serve(self, *, stop_event: threading.Event | None = None, poll_seconds: int = 60) -> None:
        stop = stop_event or threading.Event()
        wait = max(5, int(poll_seconds))
        while not stop.is_set():
            try:
                self.sync_all(respect_schedule=True)
            except BridgeError:
                pass
            stop.wait(wait)
