"""Bounded read-only SQL over one preconfigured, published database."""

from __future__ import annotations

import json
import re
import sqlite3
import time
from pathlib import Path

from .errors import BridgeError

TABLES = {
    "pipelines": {
        "pipeline_key": "tenant-scoped pseudonymous string key",
        "pipeline_label": "generated label, never the CRM name",
    },
    "stages": {
        "stage_key": "tenant-scoped pseudonymous string key",
        "pipeline_key": "references pipelines.pipeline_key",
        "stage_label": "generated label, never the CRM name",
        "sort_order": "integer ordering within pipeline",
        "outcome": "open | won | lost",
    },
    "deals": {
        "deal_key": "tenant-scoped pseudonymous string key",
        "pipeline_key": "references pipelines.pipeline_key",
        "stage_key": "references stages.stage_key",
        "created_at": "Unix seconds UTC",
        "updated_at": "Unix seconds UTC",
        "closed_at": "Unix seconds UTC or NULL",
        "budget_minor": "integer minor units; 100 = 1 RUB/USD/EUR; NOT payment/revenue",
        "currency": "RUB | USD | EUR; never add unlike currencies",
    },
    "snapshot_info": {
        "schema_version": "analytics contract version",
        "source": "amocrm | bitrix24 | onec | getcourse | moysklad | retailcrm | yclients | megaplan | manual",
        "snapshot_at": "source snapshot timestamp, ISO 8601 UTC",
        "loaded_at": "successful publication timestamp, ISO 8601 UTC",
        "source_timezone": "IANA business timezone, use explicit period boundaries",
        "currency": "confirmed account budget currency",
        "deal_count": "deals in the published complete snapshot",
    },
}

RULES = [
    "Deal budget is not actual payment, revenue, or profit.",
    "A current stage is not a history of stage transitions.",
    "Use half-open time periods [start, end) with an explicit timezone.",
    "Group money by currency; conversion rates are not provided.",
    "No spend/payment source: do not infer ROAS, CAC, or profit.",
    "Use snapshot_at to disclose data freshness; failed sync does not refresh it.",
    "Keys and generated labels are pseudonymous, not a legal guarantee of anonymity.",
    "Integers above 9007199254740991 are encoded as decimal strings in tool responses.",
]

FUNCTIONS = frozenset({
    "count", "sum", "min", "max", "avg", "abs", "round", "coalesce", "ifnull",
    "nullif", "length", "lower", "upper", "substr", "substring", "trim", "ltrim",
    "rtrim", "replace", "like", "glob", "date", "datetime", "strftime", "julianday",
    "unixepoch", "cast", "iif", "if", "concat", "concat_ws",
})


def _safe_number(value):
    if isinstance(value, int) and abs(value) > 2**53 - 1:
        return str(value)
    return value


class Analyst:
    """The model can supply SQL, never database paths, tenants or credentials."""

    def __init__(self, database: Path, *, timeout_seconds: float = 1.0):
        self.database = Path(database).absolute()
        self.timeout_seconds = min(max(timeout_seconds, 0.01), 2.0)

    def schema(self) -> dict:
        return {"tables": TABLES, "rules": RULES, "capabilities": {
            "full_snapshots": True, "payments": False, "advertising_spend": False,
            "transition_history": False, "free_text": False,
        }, "snapshot": self.info()}

    @staticmethod
    def _authorize(action, arg1, arg2, database, trigger):
        if action in {sqlite3.SQLITE_SELECT, sqlite3.SQLITE_RECURSIVE}:
            return sqlite3.SQLITE_OK
        if action == sqlite3.SQLITE_READ:
            # SQLite's COUNT(*) fast path reports database=None and column="".
            # ATTACH/temp schema operations are denied independently.
            return (sqlite3.SQLITE_OK if database in {"main", None} and arg1 in TABLES
                    else sqlite3.SQLITE_DENY)
        if action == sqlite3.SQLITE_FUNCTION:
            return (sqlite3.SQLITE_OK if (arg2 or "").lower() in FUNCTIONS
                    else sqlite3.SQLITE_DENY)
        return sqlite3.SQLITE_DENY

    def _connect(self):
        if not self.database.is_file():
            raise BridgeError("snapshot_missing")
        try:
            con = sqlite3.connect(self.database.as_uri() + "?mode=ro", uri=True, timeout=1)
            con.execute("PRAGMA query_only=ON")
            con.execute("PRAGMA trusted_schema=OFF")
            if hasattr(con, "enable_load_extension"):
                con.enable_load_extension(False)
            con.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 65_536)
            con.setlimit(sqlite3.SQLITE_LIMIT_SQL_LENGTH, 20_000)
            con.setlimit(sqlite3.SQLITE_LIMIT_COLUMN, 32)
            con.setlimit(sqlite3.SQLITE_LIMIT_EXPR_DEPTH, 64)
            con.setlimit(sqlite3.SQLITE_LIMIT_COMPOUND_SELECT, 16)
            con.set_authorizer(self._authorize)
            deadline = time.monotonic() + self.timeout_seconds
            remaining = 1_000_000

            def stop():
                nonlocal remaining
                remaining -= 1000
                return int(remaining <= 0 or time.monotonic() >= deadline)

            con.set_progress_handler(stop, 1000)
            return con
        except (sqlite3.Error, OSError):
            if "con" in locals():
                con.close()
            raise BridgeError("snapshot_unavailable") from None

    def info(self) -> dict:
        try:
            with self._connect() as con:
                cursor = con.execute("SELECT * FROM snapshot_info")
                row = cursor.fetchone()
                if row is None:
                    raise BridgeError("snapshot_invalid")
                return dict(zip([c[0] for c in cursor.description], row))
        except sqlite3.Error:
            raise BridgeError("snapshot_invalid") from None
        finally:
            if "con" in locals():
                con.close()

    def query(self, sql: str, limit: int = 200) -> dict:
        try:
            size = len(sql.encode("utf-8")) if isinstance(sql, str) else 0
        except UnicodeError:
            raise BridgeError("query_invalid") from None
        if (not isinstance(sql, str) or size > 20_000
                or not re.match(r"\s*(SELECT|WITH)\b", sql, re.I)
                or type(limit) is not int or not 1 <= limit <= 200):
            raise BridgeError("query_invalid")
        try:
            with self._connect() as con:
                cursor = con.execute(sql)
                columns = [c[0] for c in cursor.description]
                rows = []
                size = len(json.dumps(columns, ensure_ascii=False).encode("utf-8"))
                truncated = False
                for raw in cursor:
                    if len(rows) >= limit:
                        truncated = True
                        break
                    row = [_safe_number(value) for value in raw]
                    size += len(json.dumps(row, ensure_ascii=False, allow_nan=False).encode("utf-8"))
                    if size > 65_536:
                        raise BridgeError("query_result_too_large")
                    rows.append(row)
                # Read freshness on the SAME snapshot/connection, even if a sync
                # publishes a new database while this SELECT is being evaluated.
                info_cursor = con.execute("SELECT * FROM snapshot_info")
                info_row = info_cursor.fetchone()
                if info_row is None:
                    raise BridgeError("snapshot_invalid")
                snapshot = dict(zip([c[0] for c in info_cursor.description], info_row))
                return {"columns": columns, "rows": rows, "row_count": len(rows),
                        "truncated": truncated, "snapshot": snapshot}
        except (sqlite3.Error, MemoryError, OverflowError, ValueError, TypeError):
            # No SQLite details: malformed queries can contain secrets or source text.
            raise BridgeError("query_rejected") from None
        finally:
            if "con" in locals():
                con.close()
