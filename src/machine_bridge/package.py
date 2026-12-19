"""Strict, CRM-neutral complete snapshots for the manual data route.

Only opaque references and fixed enums are accepted. References and the source
scope remain in memory and are HMAC-pseudonymized by the shared publisher.
"""
from datetime import datetime, timezone
from pathlib import Path
import re

from .core import (
    MAX_INTEGER, MAX_LEADS, MAX_PIPELINES, MAX_STAGES_PER_PIPELINE,
    MIN_TIMESTAMP, MAX_TIMESTAMP, RUNTIME_MODES, _TIMEZONES, _UTC_TIME,
    _check_source_isolation, _publish_validated, _tenant, foreign_private_files,
)
from .errors import BridgeError

FORMAT = "machine-bridge.snapshot"
VERSION = 1
_OPAQUE = re.compile(r"[A-Za-z0-9_-]{1,128}\Z")
_ROOT_FIELDS = {"format", "version", "source", "complete", "snapshot_at", "scope",
                "currency", "timezone", "pipelines", "deals"}
_PIPELINE_FIELDS = {"id", "stages"}
_STAGE_FIELDS = {"id", "sort_order", "outcome"}
_DEAL_FIELDS = {"id", "pipeline_id", "stage_id", "created_at", "updated_at", "closed_at", "budget_minor"}


def _fail(code="package_invalid"):
    raise BridgeError(code)


def _object(value, fields):
    if type(value) is not dict or set(value) != fields:
        _fail()


def _opaque(value):
    if type(value) is not str or not _OPAQUE.fullmatch(value):
        _fail()
    return value


def _integer(value, *, minimum=0, maximum=MAX_INTEGER, code="package_invalid"):
    if type(value) is not int or not minimum <= value <= maximum:
        _fail(code)
    return value


def _timestamp(value):
    return _integer(value, minimum=MIN_TIMESTAMP, maximum=MAX_TIMESTAMP - 1, code="invalid_dates")


def _validated(package):
    _object(package, _ROOT_FIELDS)
    if package["format"] != FORMAT or package["source"] != "manual":
        _fail()
    if type(package["version"]) is not int:
        _fail()
    if package["version"] != VERSION:
        _fail("package_version_unsupported")
    if package["complete"] is not True:
        _fail("incomplete_snapshot")
    scope = _opaque(package["scope"])
    snapshot_at = package["snapshot_at"]
    if type(snapshot_at) is not str or not _UTC_TIME.fullmatch(snapshot_at):
        _fail("invalid_dates")
    bad_date = False
    try:
        parsed = datetime.strptime(snapshot_at, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
        _timestamp(int(parsed.timestamp()))
    except BridgeError:
        bad_date = True
    except (ValueError, OverflowError, OSError):
        bad_date = True
    if bad_date:
        _fail("invalid_dates")
    currency = package["currency"]
    if type(currency) is not str or currency not in {"RUB", "USD", "EUR"}:
        _fail("unsupported_currency")
    source_timezone = package["timezone"]
    if type(source_timezone) is not str or source_timezone not in _TIMEZONES:
        _fail("invalid_timezone")
    pipelines, deals = package["pipelines"], package["deals"]
    if (type(pipelines) is not list or type(deals) is not list):
        _fail()
    if len(pipelines) > MAX_PIPELINES or len(deals) > MAX_LEADS:
        _fail("snapshot_too_large")
    safe_pipelines, safe_stages, safe_deals = [], [], []
    seen_pipelines, seen_stages, seen_deals = set(), set(), set()
    for pipeline in pipelines:
        _object(pipeline, _PIPELINE_FIELDS)
        pipeline_id = _opaque(pipeline["id"])
        if pipeline_id in seen_pipelines:
            _fail("duplicate_id")
        seen_pipelines.add(pipeline_id)
        stages = pipeline["stages"]
        if type(stages) is not list or not 1 <= len(stages) <= MAX_STAGES_PER_PIPELINE:
            _fail()
        safe_pipelines.append(pipeline_id)
        for stage in stages:
            _object(stage, _STAGE_FIELDS)
            stage_id = _opaque(stage["id"])
            if (pipeline_id, stage_id) in seen_stages:
                _fail("duplicate_id")
            seen_stages.add((pipeline_id, stage_id))
            order = _integer(stage["sort_order"], maximum=1_000_000_000)
            outcome = stage["outcome"]
            if type(outcome) is not str or outcome not in {"open", "won", "lost"}:
                _fail()
            safe_stages.append((pipeline_id, stage_id, order, outcome))
    total_minor = 0
    for deal in deals:
        _object(deal, _DEAL_FIELDS)
        deal_id = _opaque(deal["id"])
        if deal_id in seen_deals:
            _fail("duplicate_id")
        seen_deals.add(deal_id)
        pipeline_id, stage_id = _opaque(deal["pipeline_id"]), _opaque(deal["stage_id"])
        if pipeline_id not in seen_pipelines or (pipeline_id, stage_id) not in seen_stages:
            _fail("broken_reference")
        created, updated = _timestamp(deal["created_at"]), _timestamp(deal["updated_at"])
        closed = None if deal["closed_at"] is None else _timestamp(deal["closed_at"])
        if updated < created or closed is not None and not created <= closed <= updated:
            _fail("invalid_dates")
        minor = _integer(deal["budget_minor"], code="invalid_money")
        total_minor += minor
        if total_minor > MAX_INTEGER:
            _fail("invalid_money")
        safe_deals.append((deal_id, pipeline_id, stage_id, created, updated, closed, minor))
    return {"source": "manual", "scope": scope, "currency": currency,
            "source_timezone": source_timezone, "snapshot_at": snapshot_at,
            "pipelines": safe_pipelines, "stages": safe_stages, "deals": safe_deals}


def validate_package(package) -> dict:
    """Validate entirely in memory; return no source references or source scope."""
    data = _validated(package)
    return {"format": FORMAT, "version": VERSION, "source": "manual",
            "currency": data["currency"], "snapshot_at": data["snapshot_at"],
            "pipeline_count": len(data["pipelines"]), "stage_count": len(data["stages"]),
            "deal_count": len(data["deals"])}


def ingest_package(root: Path, tenant: str, package) -> dict:
    """Publish through the same atomic, private-state path as the amoCRM adapter."""
    _tenant(tenant)
    validated = _validated(package)
    _check_source_isolation(
        root, tenant,
        forbidden_modes=tuple(RUNTIME_MODES - {"manual"}),
        forbidden_files=foreign_private_files("manual"),
    )
    return _publish_validated(root, tenant, validated)
