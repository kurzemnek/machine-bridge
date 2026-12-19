"""Trusted installation and sync commands; never registered as analyst tools."""

import hashlib
import json
from pathlib import Path
import re
import secrets
from urllib.parse import urlencode, urlsplit

from .amocrm import (
    AmoClient, CURRENCIES, _configuration, _normalized_tokens, _origin,
    _refresh_lock, _request, _stdlib_transport, save_tokens,
)
from .core import analytics_path, ingest_snapshot, private_directory, _tenant
from .errors import BridgeError
from .private_files import read_private_json, write_private_json

_KEY = re.compile(r"[A-Za-z0-9_-]{32,128}\Z")
_METADATA = {"subdomain", "tenant", "currency", "client_id", "redirect_uri"}


def _metadata(value):
    if not isinstance(value, dict):
        raise BridgeError("installation_invalid")
    try:
        _origin(value["subdomain"])
        _tenant(value["tenant"])
        _configuration(value["client_id"], value["redirect_uri"])
        parsed = urlsplit(value["redirect_uri"])
        if parsed.path != "/callback" or parsed.query or value["currency"] not in CURRENCIES:
            raise ValueError
    except (KeyError, TypeError, ValueError):
        raise BridgeError("installation_invalid") from None
    return {key: value[key] for key in _METADATA}


def _origin_from_redirect(redirect_uri):
    parsed = urlsplit(redirect_uri)
    return "https://" + parsed.netloc


def create_invitation(broker, subdomain, tenant, currency, output: Path) -> dict:
    """Operator setup; output is a private one-time invitation, not an installer.

    This operator is already trusted with the shared application secret. The
    recipient needs this private file, not the authorization-service config.
    """
    metadata = _metadata({"subdomain": subdomain, "tenant": tenant, "currency": currency,
                          "client_id": broker.client_id, "redirect_uri": broker.redirect_uri})
    proof = secrets.token_urlsafe(32)
    registration = broker.provision(subdomain, tenant, currency,
                                   hashlib.sha256(proof.encode()).hexdigest())
    service = _origin_from_redirect(metadata["redirect_uri"])
    value = {**metadata, "version": 1, "installation_id": registration["installation_id"],
             "proof": proof, "service_origin": service,
             "connect_url": service + "/connect?" + urlencode({"ticket": registration["ticket"]})}
    write_private_json(output, value, replace=False)
    # Link/proof/token are deliberately not printed in routine CLI output.
    return {"ok": True, "invitation_file": str(output)}


def _invitation(path):
    value = read_private_json(path)
    metadata = _metadata(value)
    try:
        if (type(value["version"]) is not int or value["version"] != 1
                or not _KEY.fullmatch(value["installation_id"])
                or not _KEY.fullmatch(value["proof"])
                or value["service_origin"] != _origin_from_redirect(metadata["redirect_uri"])):
            raise ValueError
    except (KeyError, TypeError, ValueError):
        raise BridgeError("installation_invalid") from None
    return value, metadata


def _installed(path):
    value = read_private_json(path)
    metadata = _metadata(value)
    if (set(value) != _METADATA | {"account_id"} or type(value["account_id"]) is not int
            or not 1 <= value["account_id"] < 2**63):
        raise BridgeError("installation_invalid")
    return {**metadata, "account_id": value["account_id"]}


def _account_id(subdomain, tokens, transport):
    status, _, body = _request(transport, "GET", _origin(subdomain) + "/api/v4/account",
                              {"Authorization": "Bearer " + tokens["access_token"],
                               "Accept": "application/json"})
    try:
        if status != 200 or len(body) > 65536:
            raise ValueError
        value = json.loads(body)
        account_id = value["id"]
        if type(account_id) is not int or not 1 <= account_id < 2**63:
            raise ValueError
        return account_id
    except (ValueError, TypeError, KeyError, UnicodeError, RecursionError):
        raise BridgeError("installation_account_unverified") from None


def installation_progress(invitation: Path, *, transport=None) -> dict:
    """Check readiness without attempting or marking the one-time token claim."""
    value, _ = _invitation(invitation)
    network = transport or _stdlib_transport
    try:
        status, _, body = _request(network, "POST", value["service_origin"] + "/claim-status",
            {"Content-Type": "application/json", "Accept": "application/json"},
            json.dumps({"installation_id": value["installation_id"], "proof": value["proof"]}).encode())
        if status != 200 or len(body) > 65536:
            raise ValueError
        def unique_pairs(pairs):
            result = {}
            for key, item in pairs:
                if key in result:
                    raise ValueError
                result[key] = item
            return result
        def invalid_constant(value):
            raise ValueError
        result = json.loads(body, object_pairs_hook=unique_pairs, parse_constant=invalid_constant)
        if (not isinstance(result, dict) or set(result) != {"phase", "expires_in"}
                or type(result["phase"]) is not str
                or result["phase"] not in {"waiting", "ready", "failed"}
                or type(result["expires_in"]) is not int
                or not 0 <= result["expires_in"] <= 900):
            raise ValueError
        return result
    except (BridgeError, ValueError, TypeError, KeyError, UnicodeError, RecursionError):
        raise BridgeError("installation_progress_unavailable") from None


def claim_installation(invitation: Path, state: Path, *, transport=None) -> dict:
    """Claim once; an ambiguous claim requires a fresh invitation/authorization.

    Local state records the attempt before network. Never blindly replay a
    one-time handoff, and never overwrite a tenant with a different account.
    """
    value, metadata = _invitation(invitation)
    # runtime imports sync_installed from this module. Import its shared lock
    # dynamically here to avoid a module cycle and serialize with initialization.
    from .runtime import (_configuration as runtime_configuration,
                          _existing_private, _has_foreign_markers,
                          _lock as runtime_lock)
    _existing_private(state, metadata["tenant"])
    private = private_directory(state, metadata["tenant"])
    token_path, config_path = private / "tokens.json", private / "worker.json"
    marker_path = private / "claim-pending.json"
    network = transport or _stdlib_transport
    with runtime_lock(private):
        runtime = runtime_configuration(private, metadata["tenant"])
        if runtime is not None and runtime["mode"] != "live":
            raise BridgeError("runtime_configuration_mismatch")
        if _has_foreign_markers(private, "live"):
            raise BridgeError("installation_tenant_in_use")
        with _refresh_lock(token_path):
            existing = _installed(config_path) if config_path.exists() else None
            if existing and any(existing[key] != metadata[key] for key in _METADATA):
                raise BridgeError("installation_binding_mismatch")
            if not existing and (token_path.exists() or analytics_path(state, metadata["tenant"]).exists()):
                raise BridgeError("installation_tenant_in_use")
            if marker_path.exists():
                previous = read_private_json(marker_path)
                if previous.get("installation_id") == value["installation_id"]:
                    raise BridgeError("installation_reauthorization_required")
            write_private_json(marker_path, {"installation_id": value["installation_id"]})
            try:
                status, _, body = _request(network, "POST", value["service_origin"] + "/claim",
                    {"Content-Type": "application/json", "Accept": "application/json"},
                    json.dumps({"installation_id": value["installation_id"], "proof": value["proof"]}).encode())
                if status != 200 or len(body) > 65536:
                    raise ValueError
                envelope = json.loads(body)
                if not isinstance(envelope, dict) or set(envelope) != _METADATA | {"account_id", "tokens"}:
                    raise ValueError
                if any(envelope[key] != metadata[key] for key in _METADATA):
                    raise ValueError
                account_id = envelope["account_id"]
                if type(account_id) is not int or not 1 <= account_id < 2**63:
                    raise ValueError
                if existing and existing["account_id"] != account_id:
                    raise ValueError
                tokens = _normalized_tokens(envelope["tokens"])
                if tokens.get("refresh_pending"):
                    raise ValueError
                if _account_id(metadata["subdomain"], tokens, network) != account_id:
                    raise ValueError
                write_private_json(config_path, {**metadata, "account_id": account_id})
                save_tokens(token_path, tokens)
                marker_path.unlink()
            except (BridgeError, ValueError, TypeError, KeyError, UnicodeError, RecursionError, OSError):
                raise BridgeError("installation_reauthorization_required") from None
    return {"ok": True, "installed": True, "tenant": metadata["tenant"]}


def sync_installed(state: Path, tenant: str, *, transport=None):
    private = private_directory(state, tenant)
    value = _installed(private / "worker.json")
    if value["tenant"] != tenant:
        raise BridgeError("installation_binding_mismatch")
    client = AmoClient(value["subdomain"], value["client_id"], value["redirect_uri"],
                       private / "tokens.json", currency=value["currency"], transport=transport)
    snapshot = client.fetch_snapshot()
    if snapshot["account"]["id"] != value["account_id"]:
        raise BridgeError("installation_binding_mismatch")
    return ingest_snapshot(state, tenant, snapshot)
