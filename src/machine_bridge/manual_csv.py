"""Bounded local CSV conversion. No source headers/values in output or errors.

Reference hashes use SHA256 with a versioned domain and length-framed UTF-8
kind, scope and source references. Pipeline/stage/deal domains differ. These
hashes support stable relations and are not a claim of irreversible anonymity;
the publisher adds its own private tenant/scope HMAC before analyst access.
"""
from datetime import datetime, timezone
import csv
import hashlib
import io
import re
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .errors import BridgeError

MAX_BYTES = 16 * 1024 * 1024
MAX_ROWS = 100_000
MAX_COLUMNS = 200
MAX_FIELD = 4096
MAX_INTEGER = (1 << 63) - 1
MIN_TIMESTAMP = 946684800
MAX_TIMESTAMP = 4133980800
_FIELDS = {"id", "pipeline", "stage", "created_at", "updated_at", "closed_at", "budget"}
_MAPPING = {"version", "delimiter", "scope", "currency", "timezone", "snapshot_at", "complete",
            "columns", "timestamp_format", "decimal_separator", "outcomes"}
_OPAQUE = re.compile(r"[A-Za-z0-9_-]{1,128}\Z")
_UNIX = re.compile(r"[0-9]{1,20}\Z")
_ISO = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|[+-][0-9]{2}:[0-9]{2})\Z")
_DMY = re.compile(r"[0-9]{2}\.[0-9]{2}\.[0-9]{4} [0-9]{2}:[0-9]{2}:[0-9]{2}\Z")
_UTC = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z\Z")


def _fail(code="csv_invalid"):
    raise BridgeError(code) from None


def _delimiter(value):
    if type(value) is not str or value not in (";", ",", "\t"):
        _fail("csv_mapping_invalid")
    return value


def _lexical(text, delimiter):
    """Reject malformed quoting and overlong fields before csv.reader allocates.

    csv.reader's strict mode alone still accepts a quote in an unquoted field.
    This additional bounded scan enforces that quotes begin at the field start.
    """
    state, length = "start", 0
    index = 0
    while index < len(text):
        char = text[index]
        if state == "quoted":
            if char == '"':
                state = "after_quote"
            else:
                length += 1
        elif state == "after_quote":
            if char == '"':
                length += 1
                state = "quoted"
            elif char == delimiter or char in "\r\n":
                state, length = "start", 0
            else:
                _fail()
        elif char == delimiter or char in "\r\n":
            state, length = "start", 0
        elif char == '"':
            if state != "start":
                _fail()
            state = "quoted"
        else:
            state = "plain"
            length += 1
        if length > MAX_FIELD:
            _fail("csv_too_large")
        index += 1
    if state == "quoted":
        _fail()


def _rows(raw, delimiter):
    delimiter = _delimiter(delimiter)
    if type(raw) is not bytes:
        _fail()
    if len(raw) > MAX_BYTES:
        _fail("csv_too_large")
    try:
        text = raw.decode("utf-8-sig", errors="strict")
    except UnicodeError:
        _fail()
    _lexical(text, delimiter)
    reader = csv.reader(io.StringIO(text, newline=""), delimiter=delimiter,
                        quotechar='"', doublequote=True, strict=True)
    try:
        header = next(reader)
        if len(header) > MAX_COLUMNS:
            _fail("csv_too_large")
        if (not header or len(set(header)) != len(header)
                or any(not cell or len(cell) > MAX_FIELD for cell in header)):
            _fail()
        yield header
        count = 0
        for row in reader:
            count += 1
            if count > MAX_ROWS:
                _fail("csv_too_large")
            if len(row) != len(header):
                _fail()
            if any(len(cell) > MAX_FIELD for cell in row):
                _fail("csv_too_large")
            yield row
    except (csv.Error, StopIteration, UnicodeError):
        _fail()


def inspect_csv(raw: bytes, delimiter=';') -> dict:
    rows = _rows(raw, delimiter)
    header = next(rows)
    count = sum(1 for _ in rows)
    return {"columns": [{"index": index, "label": "Колонка " + str(index + 1)}
                        for index in range(len(header))], "row_count": count}


def _reference(value, *, code="csv_mapping_invalid"):
    if type(value) is not str or not value.strip() or len(value) > MAX_FIELD:
        _fail(code)
    return value


def _mapping(mapping, width):
    if (type(mapping) is not dict or set(mapping) != _MAPPING
            or type(mapping["version"]) is not int or mapping["version"] != 1
            or mapping["complete"] is not True):
        _fail("csv_mapping_invalid")
    _delimiter(mapping["delimiter"])
    if (type(mapping["scope"]) is not str or not _OPAQUE.fullmatch(mapping["scope"])
            or type(mapping["currency"]) is not str or mapping["currency"] not in {"RUB", "USD", "EUR"}
            or type(mapping["timestamp_format"]) is not str
            or mapping["timestamp_format"] not in {"unix", "iso8601", "dmy"}
            or type(mapping["decimal_separator"]) is not str or mapping["decimal_separator"] not in {".", ","}):
        _fail("csv_mapping_invalid")
    try:
        if type(mapping["timezone"]) is not str or len(mapping["timezone"]) > 64:
            raise ValueError
        zone = ZoneInfo(mapping["timezone"])
    except (ValueError, UnicodeError, ZoneInfoNotFoundError):
        _fail("csv_mapping_invalid")
    columns = mapping["columns"]
    if type(columns) is not dict or set(columns) != _FIELDS:
        _fail("csv_mapping_invalid")
    for key, index in columns.items():
        if index is None and key == "closed_at":
            continue
        if type(index) is not int or not 0 <= index < width:
            _fail("csv_mapping_invalid")
    snapshot = mapping["snapshot_at"]
    if type(snapshot) is not str or not _UTC.fullmatch(snapshot):
        _fail("csv_invalid_dates")
    _timestamp(snapshot, "iso8601", zone)
    outcomes = mapping["outcomes"]
    if type(outcomes) is not list or len(outcomes) > MAX_ROWS:
        _fail("csv_mapping_invalid")
    table = {}
    for item in outcomes:
        if type(item) is not dict or set(item) != {"pipeline", "stage", "outcome", "sort_order"}:
            _fail("csv_mapping_invalid")
        pipeline = _reference(item["pipeline"])
        stage = _reference(item["stage"])
        if (type(item["outcome"]) is not str or item["outcome"] not in {"open", "won", "lost"}
                or type(item["sort_order"]) is not int or not 0 <= item["sort_order"] <= 1_000_000_000
                or (pipeline, stage) in table):
            _fail("csv_mapping_invalid")
        table[pipeline, stage] = (item["outcome"], item["sort_order"])
    return zone, columns, table


def _timestamp(value, kind, zone):
    try:
        if kind == "unix":
            if not _UNIX.fullmatch(value):
                raise ValueError
            result = int(value)
        elif kind == "iso8601":
            if not _ISO.fullmatch(value):
                raise ValueError
            if not value.endswith("Z") and (int(value[-5:-3]) > 23 or int(value[-2:]) > 59):
                raise ValueError
            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            if parsed.tzinfo is None or parsed.microsecond:
                raise ValueError
            result = int(parsed.timestamp())
        else:
            if not _DMY.fullmatch(value):
                raise ValueError
            naive = datetime.strptime(value, "%d.%m.%Y %H:%M:%S")
            possible = set()
            for fold in (0, 1):
                candidate = naive.replace(tzinfo=zone, fold=fold)
                utc = candidate.astimezone(timezone.utc)
                if utc.astimezone(zone).replace(tzinfo=None) == naive:
                    possible.add(int(utc.timestamp()))
            if len(possible) != 1:
                raise ValueError
            result = possible.pop()
        if not MIN_TIMESTAMP <= result < MAX_TIMESTAMP:
            raise ValueError
        return result
    except (ValueError, TypeError, OverflowError, OSError):
        _fail("csv_invalid_dates")


def _money(value, separator):
    if not re.fullmatch(r"[0-9]+(?:" + re.escape(separator) + r"[0-9]+)?", value):
        _fail("csv_invalid_money")
    parts = value.split(separator)
    whole = parts[0].lstrip("0") or "0"
    fraction = parts[1].rstrip("0") if len(parts) == 2 else ""
    if len(whole) > 17 or len(fraction) > 2:
        _fail("csv_invalid_money")
    result = int(whole) * 100 + int(fraction.ljust(2, "0"))
    if result > MAX_INTEGER:
        _fail("csv_invalid_money")
    return result


def _key(kind, scope, *values):
    digest = hashlib.sha256(b"machine-bridge.csv.ref.v1\0")
    for value in (kind, scope, *values):
        data = value.encode("utf-8")
        digest.update(len(data).to_bytes(8, "big"))
        digest.update(data)
    return digest.hexdigest()


def csv_to_package(raw: bytes, mapping: dict) -> dict:
    if type(mapping) is not dict or set(mapping) != _MAPPING:
        _fail("csv_mapping_invalid")
    rows = _rows(raw, mapping["delimiter"])
    header = next(rows)
    zone, columns, outcomes = _mapping(mapping, len(header))
    pipelines, deals, seen_ids = {}, [], set()
    scope = mapping["scope"]
    total_minor = 0
    for row in rows:
        reference = _reference(row[columns["id"]], code="csv_invalid")
        if reference in seen_ids:
            _fail()
        seen_ids.add(reference)
        pipeline = _reference(row[columns["pipeline"]], code="csv_invalid")
        stage = _reference(row[columns["stage"]], code="csv_invalid")
        outcome = outcomes.get((pipeline, stage))
        if outcome is None:
            _fail("csv_unknown_stage")
        pipeline_id, stage_id = _key("pipeline", scope, pipeline), _key("stage", scope, pipeline, stage)
        pipeline_stages = pipelines.setdefault(pipeline_id, {})
        if len(pipelines) > 100 or (stage_id not in pipeline_stages and len(pipeline_stages) >= 200):
            _fail("csv_too_large")
        pipeline_stages[stage_id] = {"id": stage_id, "outcome": outcome[0], "sort_order": outcome[1]}
        created = _timestamp(row[columns["created_at"]], mapping["timestamp_format"], zone)
        updated = _timestamp(row[columns["updated_at"]], mapping["timestamp_format"], zone)
        closed_value = row[columns["closed_at"]] if columns["closed_at"] is not None else ""
        closed = None if closed_value == "" else _timestamp(closed_value, mapping["timestamp_format"], zone)
        if updated < created or closed is not None and not created <= closed <= updated:
            _fail("csv_invalid_dates")
        minor = _money(row[columns["budget"]], mapping["decimal_separator"])
        total_minor += minor
        if total_minor > MAX_INTEGER:
            _fail("csv_invalid_money")
        deals.append({"id": _key("deal", scope, reference), "pipeline_id": pipeline_id, "stage_id": stage_id,
                      "created_at": created, "updated_at": updated, "closed_at": closed, "budget_minor": minor})
    result = {"format": "machine-bridge.snapshot", "version": 1, "source": "manual", "complete": True,
              "snapshot_at": mapping["snapshot_at"], "scope": scope, "currency": mapping["currency"],
              "timezone": mapping["timezone"], "pipelines": [{"id": key, "stages": sorted(value.values(),
                  key=lambda stage: (stage["sort_order"], stage["id"]))} for key, value in sorted(pipelines.items())],
              "deals": sorted(deals, key=lambda deal: deal["id"])}
    from .package import validate_package
    try:
        validate_package(result)
    except BridgeError as error:
        _fail({"invalid_dates": "csv_invalid_dates", "invalid_money": "csv_invalid_money",
               "snapshot_too_large": "csv_too_large"}.get(error.code, "csv_mapping_invalid"))
    return result
