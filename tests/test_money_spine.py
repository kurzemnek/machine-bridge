import contextlib
import copy
from datetime import datetime, timezone
from decimal import Decimal
from importlib.resources import files
import hashlib
import hmac
import json
from pathlib import Path
import shutil
import sqlite3
import stat
import sys
import tempfile
import unittest
from unittest.mock import patch

from machine_bridge import money_spine
from machine_bridge.analyst import Analyst
from machine_bridge.bitrix24 import bind_bitrix24
from machine_bridge.core import _publish_validated, analytics_path, ingest_snapshot, pseudonym_key
from machine_bridge.demo import QUESTIONS, synthetic_snapshot
from machine_bridge.errors import BridgeError
from machine_bridge.money_spine import (SPINE_COLUMNS, SPINE_SCHEMA, SPINE_SUFFIX, SPINE_VERSION, compute_stage_durations,
                                        ingest_spine, reconcile_won_vs_paid, spine_path, validate_spine)
from machine_bridge.onec import bind_onec, import_onec_snapshot, load_settings, normalize_onec_payments
from machine_bridge.private_files import write_private_json
from machine_bridge.runtime import import_manual

try:
    from mcp import Client, StdioServerParameters
    HAS_MCP = True
except ImportError:
    HAS_MCP = False

ROOT = Path(__file__).resolve().parents[1]
UTC = timezone.utc
HOUR, DAY = 3600, 86400
ACCOUNT = 9876543210987
SPINE_AT = "2026-12-01T00:00:00Z"
S1, S2, WON, LOST = 1011, 1012, 142, 143


def moment(text):
    return int(datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC).timestamp())


NOV, DEC = moment("2026-11-01T00:00:00Z"), moment("2026-12-01T00:00:00Z")
SPINE_TS = moment(SPINE_AT)
V1_QUERIES = [(question["sql"], 200) for question in QUESTIONS] + [
    ("SELECT p.pipeline_key, COUNT(*) FROM deals d JOIN pipelines p ON d.pipeline_key=p.pipeline_key GROUP BY p.pipeline_key", 200),
    ("SELECT stage_key, COUNT(*) FROM deals GROUP BY stage_key", 200),
    ("SELECT COUNT(*) FROM deals", 200),
    ("SELECT COUNT(*) FROM deals", 100),
    ("SELECT deal_key FROM deals ORDER BY deal_key", 3),
    ("SELECT 9007199254740993 AS exact", 200),
    ("SELECT * FROM deals", 200),
    ("SELECT * FROM snapshot_info", 200),
    ("SELECT s.outcome, COUNT(*) AS deals FROM deals d JOIN stages s ON s.stage_key=d.stage_key GROUP BY s.outcome ORDER BY s.outcome", 200),
    ("SELECT d.currency, SUM(d.budget_minor) FROM deals d JOIN stages s ON s.stage_key=d.stage_key WHERE s.outcome='won' GROUP BY d.currency", 100),
]
V1_ATTACKS = [
    "DELETE FROM deals", "UPDATE deals SET budget_minor=0", "DROP TABLE deals",
    "WITH x AS (SELECT 1) DELETE FROM deals", "PRAGMA database_list",
    "ATTACH DATABASE ':memory:' AS secret", "SELECT * FROM sqlite_master",
    "SELECT * FROM pragma_database_list", "SELECT load_extension('/tmp/secret')",
    "SELECT readfile('/etc/passwd')", "SELECT writefile('/tmp/no', 'oops')",
    "SELECT 1; DELETE FROM deals", "SELECT * FROM tokens", "SELECT * FROM identity",
    "SELECT randomblob(1000000000)", "SELECT zeroblob(1000000000)",
    "WITH RECURSIVE t(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM t) SELECT sum(n) FROM t",
    "SELECT * FROM manual", "SELECT 1e999", 'SELECT * FROM "SYNTHETIC_SECRET_MUST_NOT_APPEAR"',
]
SPINE_ATTACKS = ["SELECT * FROM payments", "SELECT * FROM stage_transitions", "SELECT * FROM spine_info",
                 "SELECT COUNT(*) FROM spine.payments", "SELECT p.deal_key FROM payments p"]


def crm_snapshot(leads, *, account=ACCOUNT, currency="RUB", fetched="2026-12-01T00:00:00Z"):
    def pipeline(identifier, stages):
        return {"id": identifier, "name": "CANARY_PIPELINE", "_embedded": {"statuses": [
            {"id": stage, "sort": sort, "name": "CANARY_STAGE"} for stage, sort in stages]}}

    return {"source": "amocrm", "complete": True, "fetched_at": fetched,
            "account": {"id": account, "currency": currency, "timezone": "Europe/Moscow"},
            "pipelines": [pipeline(101, [(S1, 10), (S2, 20), (WON, 30), (LOST, 40)]),
                          pipeline(102, [(1021, 10), (1022, 20), (WON, 30), (LOST, 40)])],
            "leads": leads}


def lead(identifier, stage, created, *, pipeline=101, closed_after=2 * HOUR, price="1000.00"):
    closed = None if stage not in (WON, LOST) else created + closed_after
    return {"id": identifier, "pipeline_id": pipeline, "status_id": stage, "created_at": created,
            "updated_at": created + (closed_after if closed is not None else HOUR), "closed_at": closed,
            "price": price}


def stage_ref(pipeline, stage):
    return {"pipeline_id": pipeline, "stage_id": stage}


def payment(identifier, deal, amount, kind="payment", vat="incl", paid=None):
    return {"id": identifier, "deal": deal, "kind": kind, "amount": amount, "vat_mode": vat,
            "paid_at": SPINE_TS - DAY if paid is None else paid}


def transition(deal, seq, from_stage, to_stage, changed_at):
    return {"deal": deal, "seq": seq, "from_stage": from_stage, "to_stage": to_stage, "changed_at": changed_at}


def spine_payload(payments=(), transitions=(), *, binding=None, currency="RUB", snapshot_at=SPINE_AT):
    payload = {"format": "machine-bridge.money-spine", "version": 1, "complete": True,
               "snapshot_at": snapshot_at, "currency": currency,
               "payments": list(payments), "transitions": list(transitions)}
    payload.update({"account_id": ACCOUNT} if binding is None else binding)
    return payload


def control_case():
    base, start = 7_000_003_000, NOV + HOUR
    leads = ([lead(base + n, WON, start + n) for n in range(1, 29)]
             + [lead(base + n, S1, start + n) for n in range(29, 41)]
             + [lead(base + n, LOST, start + n) for n in range(41, 51)])
    payments = [payment(f"registry-secret-pay-{n}", base + n, "1000.00") for n in range(1, 22)]
    payments += [payment(f"registry-secret-ref-{n}", base + n, "100.00", "refund") for n in range(1, 6)]
    for n in range(22, 25):
        payments += [payment(f"registry-secret-pay-{n}", base + n, "500.00"),
                     payment(f"registry-secret-ref-{n}", base + n, "500.00", "refund")]
    return base, crm_snapshot(leads), spine_payload(payments)


def history_case():
    t0 = NOV
    ids = {"a": 7_000_004_001, "b": 7_000_004_002, "c": 7_000_004_003, "d": 7_000_004_004,
           "e": 7_000_004_005, "f": 7_000_004_006, "g": 7_000_004_007}
    created = {"a": t0, "b": t0 + DAY, "c": t0 + 2 * DAY, "d": t0 + 3 * DAY, "e": t0 + 4 * DAY, "f": t0,
               "g": t0 + 5 * DAY}
    current = {"a": WON, "b": WON, "c": S1, "d": LOST, "e": S2, "f": S2, "g": 1022}
    closing = {"a": 3 * DAY, "b": 12 * HOUR, "d": HOUR + 1800}
    leads = [lead(ids[name], current[name], created[name], pipeline=102 if name == "g" else 101,
                  closed_after=closing.get(name, 2 * HOUR)) for name in ids]
    chains = {
        "a": [(None, S1, t0), (S1, S2, t0 + DAY), (S2, WON, t0 + 3 * DAY)],
        "b": [(None, S1, t0 + DAY), (S1, WON, t0 + DAY + 12 * HOUR)],
        "c": [(None, S1, t0 + 2 * DAY)],
        "d": [(None, S1, t0 + 3 * DAY), (S1, S2, t0 + 3 * DAY + HOUR), (S2, LOST, t0 + 3 * DAY + HOUR + 1800)],
        "f": [(None, S1, t0)],
        "g": [(None, 1021, t0 + 5 * DAY), (1021, 1022, t0 + 5 * DAY + 2 * HOUR)],
    }
    transitions = [transition(ids[name], index,
                              None if source is None else stage_ref(102 if name == "g" else 101, source),
                              stage_ref(102 if name == "g" else 101, target), at)
                   for name, steps in chains.items() for index, (source, target, at) in enumerate(steps)]
    return ids, crm_snapshot(leads), spine_payload(transitions=transitions, snapshot_at="2026-11-11T00:00:00Z")


def demo_spine():
    return spine_payload(
        [payment("p1", 2003, "777.77", paid=1793680000), payment("p2", 2003, "1.23", "refund", paid=1793690000),
         payment("p3", 2006, "25000.99", paid=1793860000), payment("p4", 2001, "100.00", vat="excl", paid=1793495000)],
        [transition(2003, 0, None, stage_ref(101, S1), 1793674800),
         transition(2003, 1, stage_ref(101, S1), stage_ref(101, S2), 1793678400),
         transition(2003, 2, stage_ref(101, S2), stage_ref(101, WON), 1793682000),
         transition(2006, 0, None, stage_ref(102, 1021), 1793858400),
         transition(2006, 1, stage_ref(102, 1021), stage_ref(102, WON), 1793862000)],
        snapshot_at="2026-11-10T00:00:00Z", binding={"account_id": synthetic_snapshot()["account"]["id"]})


def read(path, sql, parameters=()):
    with contextlib.closing(sqlite3.connect(path)) as connection:
        return connection.execute(sql, parameters).fetchall()


def write(path, *statements):
    with contextlib.closing(sqlite3.connect(path)) as connection:
        for statement in statements:
            connection.execute(statement)
        connection.commit()


def unified_copy(target, root, tenant):
    shutil.copyfile(analytics_path(root, tenant), target)
    source = spine_path(root, tenant)
    data = {table: read(source, f"SELECT * FROM {table}") for table in SPINE_COLUMNS}
    with contextlib.closing(sqlite3.connect(target)) as connection:
        connection.executescript(SPINE_SCHEMA)
        for table, rows in data.items():
            connection.executemany(f"INSERT INTO {table} VALUES ({','.join('?' * len(SPINE_COLUMNS[table]))})", rows)
        connection.commit()


def probe(analyst, attacks=V1_ATTACKS + SPINE_ATTACKS):
    result = {"schema": analyst.schema(), "info": analyst.info(), "queries": [], "attacks": []}
    for sql, limit in V1_QUERIES:
        result["queries"].append(analyst.query(sql, limit))
    for sql in attacks:
        try:
            analyst.query(sql)
            result["attacks"].append((sql, "accepted"))
        except BridgeError as error:
            result["attacks"].append((sql, error.code))
    return result


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


class SpineCase(unittest.TestCase):
    tenant = "demo"

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name) / "state"
        self.base, snapshot, self.payload = control_case()
        ingest_snapshot(self.root, self.tenant, snapshot)
        self.snapshot = snapshot
        self.db = analytics_path(self.root, self.tenant)
        self.sidecar = spine_path(self.root, self.tenant)
        ingest_spine(self.root, self.tenant, self.payload)

    def reconcile(self, **options):
        return reconcile_won_vs_paid(self.db, start_ts=NOV, end_ts=DEC, **options)

    def rows(self, sql, spine=True):
        return read(self.sidecar if spine else self.db, sql)


class ReconciliationTests(SpineCase):
    def test_control_case_28_won_vs_21_paid(self):
        result = self.reconcile()
        self.assertEqual(result["created"], 50)
        self.assertEqual(result["outcomes"], {"open": 12, "won": 28, "lost": 10})
        self.assertEqual((result["won"], result["paid"], result["won_and_paid"]), (28, 21, 21))
        self.assertEqual((result["won_unpaid"]["count"], result["paid_not_won"]["count"]), (7, 0))
        self.assertEqual((result["gross_paid_minor"], result["refunded_minor"], result["net_paid_minor"]),
                         (2_250_000, 200_000, 2_050_000))
        self.assertEqual((result["currency"], result["vat_mode"]), ("RUB", "incl"))
        self.assertEqual(result["snapshot"]["snapshot_at"], self.snapshot["fetched_at"])
        self.assertEqual(result["spine_snapshot_at"], SPINE_AT)
        self.assertEqual(result["spine_version"], SPINE_VERSION)
        self.assertEqual(result["period"], {"start_ts": NOV, "end_ts": DEC, "paid_until_ts": None})
        self.assertEqual((result["orphan_payments"], result["payment_count"]), (0, 32))
        self.assertEqual(result["paid_not_won"], {"count": 0, "deal_keys": [], "truncated": False, "open": 0, "lost": 0})
        unpaid = result["won_unpaid"]
        self.assertEqual((unpaid["count"], len(unpaid["deal_keys"]), unpaid["truncated"]), (7, 7, False))
        self.assertEqual(unpaid["deal_keys"], sorted(unpaid["deal_keys"]))
        won = {key for key, outcome in self.rows(
            "SELECT d.deal_key, s.outcome FROM deals d JOIN stages s ON s.stage_key=d.stage_key", spine=False)
            if outcome == "won"}
        self.assertTrue(set(unpaid["deal_keys"]) <= won)
        linked = {row[0] for row in self.rows("SELECT DISTINCT deal_key FROM payments")}
        self.assertEqual(len(set(unpaid["deal_keys"]) & linked), 3)
        self.assertEqual(len(set(unpaid["deal_keys"]) - linked), 4)
        for function in (lambda: self.reconcile(), lambda: compute_stage_durations(self.db)):
            self.assertEqual(function(), function())

    def test_exact_decimal_amounts_and_large_integers(self):
        amounts = ["0.01", "1.2300", Decimal("1E+3"), 12, Decimal("0.290")]
        payload = spine_payload([payment(f"p{index}", self.base + index, amount, paid=SPINE_TS - 10 + index)
                                 for index, amount in enumerate(amounts, start=1)])
        self.assertEqual(validate_spine(payload)["payment_count"], 5)
        ingest_spine(self.root, self.tenant, payload)
        self.assertEqual([row[0] for row in self.rows("SELECT amount_minor FROM payments ORDER BY paid_at")],
                         [1, 123, 100000, 1200, 29])
        result = self.reconcile()
        self.assertEqual((result["gross_paid_minor"], result["net_paid_minor"]), (101353, 101353))
        ingest_spine(self.root, self.tenant, spine_payload([payment("max", self.base + 1, "92233720368547758.07")]))
        result = self.reconcile()
        self.assertEqual((result["gross_paid_minor"], result["net_paid_minor"]), ("9223372036854775807",) * 2)
        self.assertEqual(self.rows("SELECT typeof(amount_minor), amount_minor FROM payments"), [("integer", 9223372036854775807)])

    def test_full_partial_and_excessive_refunds(self):
        first, second, third = self.base + 1, self.base + 2, self.base + 3
        payload = spine_payload([
            payment("a1", first, "10000.00"), payment("a2", first, "2500.00", "refund"),
            payment("b1", second, "700.00"), payment("b2", second, "700.00", "refund"),
            payment("c1", third, "500.00"), payment("c2", third, "800.00", "refund"),
        ])
        ingest_spine(self.root, self.tenant, payload)
        result = self.reconcile()
        self.assertEqual((result["paid"], result["won_and_paid"], result["won_unpaid"]["count"]), (1, 1, 27))
        self.assertEqual((result["gross_paid_minor"], result["refunded_minor"], result["net_paid_minor"]),
                         (1_120_000, 400_000, 720_000))
        ingest_spine(self.root, self.tenant, spine_payload([payment("only", first, "10.00"),
                                                            payment("back", first, "10.00", "refund")]))
        result = self.reconcile()
        self.assertEqual((result["paid"], result["won_unpaid"]["count"], result["net_paid_minor"]), (0, 28, 0))

    def test_paid_open_and_lost_deals_are_listed(self):
        targets = [1, 29, 30, 41]
        ingest_spine(self.root, self.tenant, spine_payload([payment(f"p{n}", self.base + n, "100.00")
                                                            for n in targets]))
        result = self.reconcile()
        self.assertEqual((result["won"], result["paid"], result["won_and_paid"]), (28, 4, 1))
        foreign = result["paid_not_won"]
        self.assertEqual((foreign["count"], foreign["open"], foreign["lost"], foreign["truncated"]), (3, 2, 1, False))
        self.assertEqual(len(foreign["deal_keys"]), 3)
        self.assertEqual(result["won_unpaid"]["count"], 27)
        self.assertFalse(set(foreign["deal_keys"]) & set(result["won_unpaid"]["deal_keys"]))
        self.assertEqual(result["net_paid_minor"], 40000)

    def test_cohort_and_payment_window_boundaries(self):
        snapshot = crm_snapshot([lead(7_000_005_001, WON, NOV), lead(7_000_005_002, WON, DEC),
                                 lead(7_000_005_003, WON, DEC - 1)])
        ingest_snapshot(self.root, "edge", snapshot)
        ingest_spine(self.root, "edge", spine_payload([
            payment("at-start", 7_000_005_001, "1.00", paid=NOV), payment("outside", 7_000_005_002, "8.00", paid=NOV),
            payment("before", 7_000_005_003, "2.00", paid=DEC - 2), payment("at-end", 7_000_005_003, "4.00", paid=DEC)]))
        edge = analytics_path(self.root, "edge")
        result = reconcile_won_vs_paid(edge, start_ts=NOV, end_ts=DEC)
        self.assertEqual((result["created"], result["paid"], result["net_paid_minor"]), (2, 2, 700))
        until = reconcile_won_vs_paid(edge, start_ts=NOV, end_ts=DEC, paid_until_ts=DEC)
        self.assertEqual((until["created"], until["paid"], until["net_paid_minor"]), (2, 2, 300))
        self.assertEqual(until["period"], {"start_ts": NOV, "end_ts": DEC, "paid_until_ts": DEC})
        early = reconcile_won_vs_paid(edge, start_ts=NOV, end_ts=DEC, paid_until_ts=DEC - 1)
        self.assertEqual((early["created"], early["paid"], early["net_paid_minor"]), (2, 2, 300))
        exact = reconcile_won_vs_paid(edge, start_ts=NOV, end_ts=DEC, paid_until_ts=DEC - 2)
        self.assertEqual((exact["created"], exact["paid"], exact["net_paid_minor"]), (2, 1, 100))
        shifted = reconcile_won_vs_paid(edge, start_ts=NOV + 1, end_ts=DEC, paid_until_ts=DEC - 1)
        self.assertEqual((shifted["created"], shifted["paid"], shifted["net_paid_minor"]), (1, 1, 200))

    def test_prepayment_before_creation_counts(self):
        ingest_snapshot(self.root, "prepay", crm_snapshot([lead(7_000_006_001, S1, NOV + 10 * DAY)]))
        ingest_spine(self.root, "prepay", spine_payload([payment("advance", 7_000_006_001, "300.00", paid=NOV - 5 * DAY)]))
        result = reconcile_won_vs_paid(analytics_path(self.root, "prepay"), start_ts=NOV, end_ts=DEC,
                                       paid_until_ts=NOV + DAY)
        self.assertEqual((result["created"], result["paid"], result["net_paid_minor"]), (1, 1, 30000))

    def test_vat_mode_ledgers_and_mixing_rejected(self):
        first, second, third = self.base + 1, self.base + 2, self.base + 3
        ingest_spine(self.root, self.tenant, spine_payload([
            payment("incl", first, "1000.00", vat="incl"), payment("excl", second, "2000.00", vat="excl"),
            payment("none", third, "3000.00", vat="none"), payment("back", second, "500.00", "refund", vat="excl")]))
        with self.assertRaisesRegex(BridgeError, "^mixed_vat_mode$"):
            self.reconcile()
        for mode, net in (("incl", 100000), ("excl", 150000), ("none", 300000)):
            with self.subTest(mode=mode):
                result = self.reconcile(vat_mode=mode)
                self.assertEqual((result["vat_mode"], result["paid"], result["net_paid_minor"]), (mode, 1, net))
                self.assertEqual(result["won_unpaid"]["count"], 27)
        ingest_spine(self.root, self.tenant, spine_payload([payment("a", first, "1.00", vat="incl"),
                                                            payment("b", first, "2.00", vat="excl")]))
        with self.assertRaisesRegex(BridgeError, "^mixed_vat_mode$"):
            self.reconcile()
        empty = self.reconcile(vat_mode="none")
        self.assertEqual((empty["vat_mode"], empty["net_paid_minor"], empty["paid"]), ("none", 0, 0))
        self.assertEqual(self.reconcile(vat_mode="excl")["vat_mode"], "excl")

    def test_currency_rules_on_ingest_and_tampered_sidecar(self):
        with self.assertRaisesRegex(BridgeError, "^currency_mismatch$"):
            ingest_spine(self.root, self.tenant, spine_payload([payment("usd", self.base + 1, "1.00")], currency="USD"))
        with self.assertRaisesRegex(BridgeError, "^unsupported_currency$"):
            validate_spine(spine_payload(currency="GBP"))
        write(self.sidecar, "UPDATE payments SET currency = 'USD' WHERE rowid = 1")
        with self.assertRaisesRegex(BridgeError, "^mixed_currency$"):
            self.reconcile()
        write(self.sidecar, "UPDATE payments SET currency = 'USD'")
        with self.assertRaisesRegex(BridgeError, "^currency_mismatch$"):
            self.reconcile()

    def test_discrepancy_lists_are_bounded_sorted_and_joinable(self):
        many = crm_snapshot([lead(7_000_007_000 + n, WON, NOV + n) for n in range(260)])
        ingest_snapshot(self.root, "many", many)
        ingest_spine(self.root, "many", spine_payload([]))
        result = reconcile_won_vs_paid(analytics_path(self.root, "many"), start_ts=NOV, end_ts=DEC)
        self.assertEqual((result["won"], result["paid"], result["won_unpaid"]["count"]), (260, 0, 260))
        self.assertEqual((len(result["won_unpaid"]["deal_keys"]), result["won_unpaid"]["truncated"]),
                         (money_spine.MAX_LISTED_KEYS, True))
        self.assertEqual(result["won_unpaid"]["deal_keys"], sorted(result["won_unpaid"]["deal_keys"]))
        self.assertTrue(set(result["won_unpaid"]["deal_keys"]) <= {
            row[0] for row in read(analytics_path(self.root, "many"), "SELECT deal_key FROM deals")})


class DurationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name) / "state"
        self.ids, snapshot, self.payload = history_case()
        ingest_snapshot(self.root, "demo", snapshot)
        ingest_spine(self.root, "demo", self.payload)
        self.db = analytics_path(self.root, "demo")

    def stage(self, result, pipeline, order):
        return next(item for item in result["stages"] if item["sort_order"] == order and item["pipeline_key"] == pipeline)

    def pipelines(self):
        counts = read(self.db, "SELECT pipeline_key, COUNT(*) FROM deals GROUP BY pipeline_key")
        return (max(counts, key=lambda row: row[1])[0], min(counts, key=lambda row: row[1])[0])

    def test_stage_durations_closed_open_and_censored(self):
        result = compute_stage_durations(self.db)
        main, other = self.pipelines()
        self.assertEqual(result["spine_version"], SPINE_VERSION)
        self.assertEqual(result["as_of_ts"], moment("2026-11-11T00:00:00Z"))
        self.assertEqual(result["spine_snapshot_at"], "2026-11-11T00:00:00Z")
        self.assertEqual((result["deals_total"], result["deals_with_history"], result["deals_without_history"]), (7, 6, 1))
        self.assertEqual((result["orphan_deals"], result["orphan_stage_intervals"], result["stage_mismatches"]), (0, 0, 1))
        first, second, won, lost = (self.stage(result, main, order) for order in (10, 20, 30, 40))
        self.assertEqual(first["outcome"], "open")
        self.assertEqual((first["closed"]["count"], first["open"]["count"]), (3, 2))
        self.assertEqual((second["closed"]["count"], second["open"]), (2, None))
        self.assertEqual((won["outcome"], won["closed"], won["open"]["count"]), ("won", None, 2))
        self.assertEqual((won["open"]["min_sec"], won["open"]["max_sec"]), (7 * DAY, int(8.5 * DAY)))
        self.assertEqual((lost["outcome"], lost["closed"], lost["open"]["count"], lost["open"]["median_sec"]),
                         ("lost", None, 1, 7 * DAY - 5400))
        self.assertTrue(first["open"]["censored"] and first["open"]["lower_bound"])
        self.assertEqual(len(result["stages"]), 8)
        self.assertEqual([item["outcome"] for item in result["stages"][:4]], ["open", "open", "won", "lost"])
        stage_keys = {item["stage_key"] for item in result["stages"]}
        self.assertEqual(stage_keys, {row[0] for row in read(self.db, "SELECT stage_key FROM stages")})
        self.assertEqual({row[0] for row in read(spine_path(self.root, "demo"), "SELECT DISTINCT to_stage_id FROM stage_transitions")},
                         stage_keys - {item["stage_key"] for item in result["stages"]
                                       if item["pipeline_key"] == other and item["outcome"] != "open"})

    def test_percentile_method_and_histogram(self):
        result = compute_stage_durations(self.db)
        main = self.pipelines()[0]
        self.assertEqual(result["percentile_method"], "nearest-rank")
        closed = self.stage(result, main, 10)["closed"]
        self.assertEqual((closed["min_sec"], closed["p25_sec"], closed["median_sec"], closed["p75_sec"],
                          closed["p90_sec"], closed["max_sec"], closed["total_sec"]),
                         (3600, 3600, 43200, 86400, 86400, 86400, 133200))
        self.assertEqual(closed["histogram"], {"under_1h": 0, "1h_to_1d": 2, "1d_to_7d": 1, "7d_to_30d": 0, "over_30d": 0})
        second = self.stage(result, main, 20)["closed"]
        self.assertEqual((second["p25_sec"], second["median_sec"], second["p75_sec"], second["max_sec"]),
                         (1800, 1800, 172800, 172800))
        self.assertEqual(second["histogram"]["under_1h"], 1)
        open_first = self.stage(result, main, 10)["open"]
        self.assertEqual((open_first["count"], open_first["median_sec"], open_first["total_sec"]),
                         (2, 8 * DAY, 8 * DAY + 10 * DAY))

    def test_stage_durations_pipeline_filter_and_unknown_pipeline(self):
        everything = compute_stage_durations(self.db)
        main, other = self.pipelines()
        self.assertEqual(len({item["pipeline_key"] for item in everything["stages"]}), 2)
        result = compute_stage_durations(self.db, pipeline_id=other)
        self.assertEqual(result["pipeline_id"], other)
        self.assertEqual((len(result["stages"]), result["deals_total"], result["deals_with_history"]), (4, 1, 1))
        self.assertEqual({item["pipeline_key"] for item in result["stages"]}, {other})
        self.assertEqual((self.stage(result, other, 10)["closed"]["count"], self.stage(result, other, 10)["open"]), (1, None))
        self.assertEqual((self.stage(result, other, 10)["closed"]["median_sec"], self.stage(result, other, 20)["open"]["count"]),
                         (2 * HOUR, 1))
        self.assertEqual(self.stage(result, other, 20)["open"]["max_sec"], 5 * DAY - 2 * HOUR)
        wide = compute_stage_durations(self.db, pipeline_id=main)
        self.assertEqual((len(wide["stages"]), wide["deals_total"], wide["deals_with_history"]), (4, 6, 5))
        for bad, code in ((101, "invalid_filter"), ("p_abc", "invalid_filter"), (True, "invalid_filter"),
                          ("p_" + "a" * 64, "unknown_pipeline")):
            with self.subTest(bad=bad), self.assertRaisesRegex(BridgeError, "^" + code + "$"):
                compute_stage_durations(self.db, pipeline_id=bad)

    def test_orphan_chains_and_intervals_are_counted(self):
        ids, snapshot, _ = history_case()
        snapshot["leads"] = [item for item in snapshot["leads"] if item["id"] != ids["c"]]
        for pipeline in snapshot["pipelines"]:
            pipeline["_embedded"]["statuses"] = [item for item in pipeline["_embedded"]["statuses"]
                                                 if item["id"] not in (S2, 1022)]
        for item in snapshot["leads"]:
            if item["status_id"] in (S2, 1022):
                item["status_id"] = S1 if item["pipeline_id"] == 101 else 1021
        ingest_snapshot(self.root, "demo", snapshot)
        result = compute_stage_durations(self.db)
        main, other = self.pipelines()
        self.assertEqual((result["deals_total"], result["deals_with_history"], result["deals_without_history"]), (6, 5, 1))
        self.assertEqual((result["orphan_deals"], result["orphan_stage_intervals"], result["stage_mismatches"]), (1, 3, 1))
        self.assertEqual((self.stage(result, main, 10)["closed"]["count"], self.stage(result, main, 10)["open"]["count"]), (3, 1))
        self.assertEqual(len(result["stages"]), 6)
        self.assertEqual((self.stage(result, other, 10)["open"], self.stage(result, other, 10)["closed"]["median_sec"]),
                         (None, 2 * HOUR))


class MultiSourceSpineTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name) / "state"
        self.member_id = "b24_member_secret_01"
        self.domain = "acme.bitrix24.ru"
        self.b24_scope = f"{self.member_id}\0{self.domain}"

    def _publish_b24_vitrine(self, tenant="b24"):
        t0 = NOV + 2 * HOUR
        data = {
            "source": "bitrix24",
            "scope": self.b24_scope,
            "currency": "RUB",
            "source_timezone": "Europe/Moscow",
            "snapshot_at": SPINE_AT,
            "pipelines": ["0", "1"],
            "stages": [
                ("0", "NEW", 10, "open"),
                ("0", "WON", 20, "won"),
                ("0", "LOSE", 30, "lost"),
                ("1", "C1:NEW", 10, "open"),
                ("1", "C1:UC_123", 20, "open"),
                ("1", "C1:WON", 30, "won"),
                ("1", "C1:LOSE", 40, "lost"),
            ],
            "deals": [
                # Deal 501: won in funnel 1 (100,000 RUB) - paid via 30% + 70% - 10% refund = 90,000 RUB
                ("501", "1", "C1:WON", t0, t0 + 3 * DAY, t0 + 3 * DAY, 10_000_000),
                # Deal 502: won in funnel 1 (50,000 RUB) - unpaid in incl ledger, paid in none (USN) ledger
                ("502", "1", "C1:WON", t0 + HOUR, t0 + 2 * DAY, t0 + 2 * DAY, 5_000_000),
                # Deal 503: won in funnel 0 (20,000 RUB) - completely unpaid
                ("503", "0", "WON", t0 + 2 * HOUR, t0 + DAY, t0 + DAY, 2_000_000),
                # Deal 504: still open in funnel 1 (prepayment received -> paid_not_won)
                ("504", "1", "C1:UC_123", t0 + 3 * HOUR, t0 + 5 * HOUR, None, 4_000_000),
            ],
        }
        return _publish_validated(self.root, tenant, data), t0

    def test_bitrix24_vitrine_reconciled_with_onec_payments_partial_refund_and_vat(self):
        self._publish_b24_vitrine("b24")
        raw_1c_docs = [
            {"Ref_Key": "11111111-0000-4000-8000-000000000001", "DeletionMark": False, "Posted": True,
             "Date": "2026-11-10T11:00:00", "СуммаДокумента": "30000.00", "СтавкаНДС": "НДС20_120",
             "ВидОперации": "ОплатаОтПокупателя", "НомерСчета": "Б24-СЧЕТ-501",
             "Контрагент": "ООО Ромашка ИНН 7701234567"},
            {"Ref_Key": "11111111-0000-4000-8000-000000000002", "DeletionMark": False, "Posted": True,
             "Date": "2026-11-12T15:30:00", "СуммаДокумента": "70000.00", "СтавкаНДС": "НДС20",
             "ВидОперации": "ОплатаОтПокупателя", "НомерСчета": "Б24-СЧЕТ-501"},
            {"Ref_Key": "11111111-0000-4000-8000-000000000003", "DeletionMark": False, "Posted": True,
             "Date": "2026-11-14T10:00:00", "СуммаДокумента": "10000.00", "СтавкаНДС": "НДС20_120",
             "ВидОперации": "ВозвратПокупателю", "НомерСчета": "Б24-СЧЕТ-501"},
            {"Ref_Key": "11111111-0000-4000-8000-000000000004", "DeletionMark": False, "Posted": True,
             "Date": "2026-11-15T12:00:00", "СуммаДокумента": "15000.00", "СтавкаНДС": "НДС5_105",
             "ВидОперации": "ПоступлениеОплатыОтКлиента", "НомерСчета": "Б24-СЧЕТ-504"},
            {"Ref_Key": "11111111-0000-4000-8000-000000000005", "DeletionMark": False, "Posted": True,
             "Date": "2026-11-16T12:00:00", "СуммаДокумента": "50000.00", "СтавкаНДС": "БезНДС",
             "ВидОперации": "ОплатаОтПокупателя", "НомерСчета": "Б24-СЧЕТ-502"},
            # Unlinked advance & internal tax operation must be cleanly excluded
            {"Ref_Key": "11111111-0000-4000-8000-000000000006", "DeletionMark": False, "Posted": True,
             "Date": "2026-11-17T12:00:00", "СуммаДокумента": "9999.00", "СтавкаНДС": "БезНДС",
             "ВидОперации": "ОплатаОтПокупателя", "НомерСчета": "АВАНС-99"},
            {"Ref_Key": "11111111-0000-4000-8000-000000000007", "DeletionMark": False, "Posted": True,
             "Date": "2026-11-18T12:00:00", "СуммаДокумента": "88888.00",
             "ВидОперации": "УплатаНалога"},
        ]
        normalized = normalize_onec_payments(
            raw_1c_docs,
            deal_links={"Б24-СЧЕТ-501": "501", "Б24-СЧЕТ-502": 502, "Б24-СЧЕТ-504": "504"},
            currency="RUB",
            source_timezone="Europe/Moscow",
            snapshot_at=SPINE_AT,
            target_source="bitrix24",
            target_binding={"member_id": self.member_id, "domain": self.domain},
        )
        self.assertEqual(normalized["excluded"], {
            "deletion_marked": 0, "unposted": 0, "non_customer_operation": 1, "unlinked": 1,
        })
        published = ingest_spine(self.root, "b24", normalized["package"])
        self.assertEqual((published["status"], published["source"], published["payment_count"]),
                         ("published", "bitrix24", 5))

        db = analytics_path(self.root, "b24")
        with self.assertRaisesRegex(BridgeError, "^mixed_vat_mode$"):
            reconcile_won_vs_paid(db, start_ts=NOV, end_ts=DEC)

        incl = reconcile_won_vs_paid(db, start_ts=NOV, end_ts=DEC, vat_mode="incl")
        self.assertEqual((incl["snapshot"]["source"], incl["created"], incl["won"], incl["paid"], incl["won_and_paid"]),
                         ("bitrix24", 4, 3, 2, 1))
        self.assertEqual((incl["gross_paid_minor"], incl["refunded_minor"], incl["net_paid_minor"]),
                         (11_500_000, 1_000_000, 10_500_000))
        self.assertEqual((incl["won_unpaid"]["count"], incl["paid_not_won"]["count"], incl["paid_not_won"]["open"]),
                         (2, 1, 1))

        no_vat = reconcile_won_vs_paid(db, start_ts=NOV, end_ts=DEC, vat_mode="none")
        self.assertEqual((no_vat["won"], no_vat["paid"], no_vat["won_and_paid"], no_vat["net_paid_minor"]),
                         (3, 1, 1, 5_000_000))

        # Direct scope="member\0domain" payload format is also accepted byte-for-byte.
        scope_payload = copy.deepcopy(normalized["package"])
        del scope_payload["portal"]
        scope_payload["scope"] = self.b24_scope
        self.assertEqual(ingest_spine(self.root, "b24", scope_payload)["payment_count"], 5)

        sidecar_bytes = spine_path(self.root, "b24").read_bytes()
        for raw in (b"7701234567", "Б24-СЧЕТ-501".encode("utf-8"), self.member_id.encode("ascii"),
                    self.domain.encode("ascii"), b"11111111-0000-4000-8000-000000000001"):
            self.assertNotIn(raw, sidecar_bytes)

    def test_bitrix24_stage_durations_with_colon_stage_ids(self):
        _, t0 = self._publish_b24_vitrine("b24hist")
        payload = {
            "format": "machine-bridge.money-spine",
            "version": 1,
            "complete": True,
            "source": "bitrix24",
            "portal": {"member_id": self.member_id, "domain": self.domain},
            "snapshot_at": SPINE_AT,
            "currency": "RUB",
            "payments": [],
            "transitions": [
                transition("501", 0, None, stage_ref("1", "C1:NEW"), t0),
                transition("501", 1, stage_ref("1", "C1:NEW"), stage_ref("1", "C1:UC_123"), t0 + DAY),
                transition("501", 2, stage_ref("1", "C1:UC_123"), stage_ref("1", "C1:WON"), t0 + 3 * DAY),
                transition("504", 0, None, stage_ref("1", "C1:NEW"), t0 + 3 * HOUR),
                transition("504", 1, stage_ref("1", "C1:NEW"), stage_ref("1", "C1:UC_123"), t0 + 5 * HOUR),
            ],
        }
        ingest_spine(self.root, "b24hist", payload)
        key = (self.root / "private/b24hist/identity.key").read_bytes()
        p1_key = pseudonym_key(key, "bitrix24", "b24hist", self.b24_scope, "p", "1")
        s_new = pseudonym_key(key, "bitrix24", "b24hist", self.b24_scope, "s", "1", "C1:NEW")
        s_uc = pseudonym_key(key, "bitrix24", "b24hist", self.b24_scope, "s", "1", "C1:UC_123")
        s_won = pseudonym_key(key, "bitrix24", "b24hist", self.b24_scope, "s", "1", "C1:WON")

        durations = compute_stage_durations(analytics_path(self.root, "b24hist"), pipeline_id=p1_key)
        self.assertEqual((durations["snapshot"]["source"], durations["deals_total"],
                          durations["deals_with_history"], durations["stage_mismatches"]),
                         ("bitrix24", 3, 2, 0))
        by_stage = {item["stage_key"]: item for item in durations["stages"]}
        self.assertEqual((by_stage[s_new]["closed"]["count"], by_stage[s_new]["closed"]["min_sec"],
                          by_stage[s_new]["closed"]["max_sec"]),
                         (2, 2 * HOUR, DAY))
        self.assertEqual((by_stage[s_uc]["closed"]["count"], by_stage[s_uc]["closed"]["median_sec"],
                          by_stage[s_uc]["open"]["count"]),
                         (1, 2 * DAY, 1))
        self.assertEqual((by_stage[s_won]["closed"], by_stage[s_won]["open"]["count"]), (None, 1))

    def test_onec_vitrine_end_to_end_reconcile_and_durations(self):
        base_url = "https://onec.example.invalid/bp/odata/standard.odata"
        settings = {
            "version": 1,
            "base_url": base_url,
            "profile": "1c_bp_30",
            "currency": "RUB",
            "source_timezone": "Europe/Moscow",
            "outcomes": {"open": ["НеОплачен"], "won": ["Оплачен"], "lost": ["Отменен"]},
            "pagination": "skip",
        }
        bind_onec(self.root, "onec", settings, credentials=None)
        loaded = load_settings(settings)
        cur_rub = "cafe0001-0000-4000-8000-000000000001"
        d_paid = "0de0a100-0000-4000-8000-000000000001"
        d_unpaid = "0de0a100-0000-4000-8000-000000000002"
        d_open = "0de0a100-0000-4000-8000-000000000003"
        import_onec_snapshot(self.root, "onec", {
            "source": "onec",
            "complete": True,
            "ib_pin": loaded.ib_pin,
            "fetched_at": SPINE_AT,
            "currencies": [{"Ref_Key": cur_rub, "DeletionMark": False, "Code": "643"}],
            "deals": [
                {"Ref_Key": d_paid, "DeletionMark": False, "Posted": True, "Date": "2026-11-05T12:00:00",
                 "СуммаДокумента": "40000.00", "ВалютаДокумента_Key": cur_rub, "СтатусОплаты": "Оплачен"},
                {"Ref_Key": d_unpaid, "DeletionMark": False, "Posted": True, "Date": "2026-11-06T12:00:00",
                 "СуммаДокумента": "15000.00", "ВалютаДокумента_Key": cur_rub, "СтатусОплаты": "Оплачен"},
                {"Ref_Key": d_open, "DeletionMark": False, "Posted": True, "Date": "2026-11-07T12:00:00",
                 "СуммаДокумента": "20000.00", "ВалютаДокумента_Key": cur_rub, "СтатусОплаты": "НеОплачен"},
            ],
        })
        norm = normalize_onec_payments(
            [{"Ref_Key": "22222222-0000-4000-8000-000000000001", "DeletionMark": False, "Posted": True,
              "Date": "2026-11-08T15:00:00", "СуммаДокумента": "40000.00", "СтавкаНДС": "НДС20_120",
              "ВидОперации": "ОплатаОтПокупателя", "СчетНаОплатуПокупателю_Key": d_paid.upper()}],
            deal_links={d_paid: d_paid},
            currency="RUB",
            source_timezone="Europe/Moscow",
            snapshot_at=SPINE_AT,
            target_source="onec",
            target_binding=loaded.ib_pin,
        )
        t_created = moment("2026-11-05T09:00:00Z")
        spine_doc = norm["package"]
        spine_doc["transitions"] = [
            transition(d_paid.upper(), 0, None, stage_ref("default", "stage_open"), t_created),
            transition(d_paid, 1, stage_ref("default", "stage_open"), stage_ref("default", "stage_won"), t_created + 3 * DAY),
        ]
        summary = ingest_spine(self.root, "onec", spine_doc)
        self.assertEqual((summary["source"], summary["payment_count"], summary["transition_count"]), ("onec", 1, 2))
        db = analytics_path(self.root, "onec")
        rec = reconcile_won_vs_paid(db, start_ts=NOV, end_ts=DEC)
        self.assertEqual((rec["snapshot"]["source"], rec["won"], rec["paid"], rec["won_and_paid"],
                          rec["won_unpaid"]["count"], rec["net_paid_minor"]),
                         ("onec", 2, 1, 1, 1, 4_000_000))
        dur = compute_stage_durations(db)
        self.assertEqual((dur["deals_total"], dur["deals_with_history"], dur["stage_mismatches"]), (3, 1, 0))
        with self.assertRaisesRegex(BridgeError, "^binding_mismatch$") as ctx:
            ingest_spine(self.root, "onec", spine_payload([]))
        self.assertIsNone(ctx.exception.__context__)
        self.assertIsNone(ctx.exception.__cause__)
        # Empty spine with source="onec" and right currency="RUB" MUST ALSO fail when ib_pin mismatches bound onec.json!
        with self.assertRaisesRegex(BridgeError, "^binding_mismatch$") as ctx2:
            ingest_spine(self.root, "onec", spine_payload([], binding={"source": "onec",
                                                                       "ib_pin": "onec.1c_bp_30." + "f" * 32}))
        self.assertIsNone(ctx2.exception.__context__)
        self.assertIsNone(ctx2.exception.__cause__)

    def test_empty_spine_verifies_private_bindings_and_foreign_markers(self):
        # 1) Bound Bitrix24 tenant: empty spine with mismatched portal fails with binding_mismatch
        bind_bitrix24(
            self.root, "b24_bound",
            {"version": 1, "portal": f"https://{self.domain}", "portal_pin": {"member_id": self.member_id, "domain": self.domain},
             "auth_type": "webhook", "currency": "RUB", "source_timezone": "Europe/Moscow"},
            {"version": 1, "auth_type": "webhook", "webhook_url": f"https://{self.domain}/rest/1/abcdefgh1234/"},
        )
        self._publish_b24_vitrine("b24_bound")
        with self.assertRaises(BridgeError) as ctx:
            ingest_spine(self.root, "b24_bound", spine_payload(
                [], binding={"source": "bitrix24", "portal": {"member_id": "wrong_member", "domain": self.domain}}))
        self.assertEqual(ctx.exception.code, "binding_mismatch")
        self.assertIsNone(ctx.exception.__context__)
        self.assertIsNone(ctx.exception.__cause__)
        with self.assertRaises(BridgeError) as ctx:
            ingest_spine(self.root, "b24_bound", spine_payload(
                [], binding={"source": "bitrix24", "portal": {"member_id": self.member_id, "domain": "other.bitrix24.ru"}}))
        self.assertEqual(ctx.exception.code, "binding_mismatch")
        self.assertIsNone(ctx.exception.__context__)
        self.assertIsNone(ctx.exception.__cause__)
        self.assertEqual(ingest_spine(self.root, "b24_bound", spine_payload(
            [], binding={"source": "bitrix24", "portal": {"member_id": self.member_id, "domain": self.domain}}))["payment_count"], 0)

        # 2) Bound amoCRM tenant (worker.json): empty spine with mismatched account_id fails with binding_mismatch
        ingest_snapshot(self.root, "amo_bound", crm_snapshot([]))
        write_private_json(self.root / "private/amo_bound/worker.json", {
            "subdomain": "pilotdemo", "tenant": "amo_bound", "currency": "RUB",
            "client_id": "11111111-2222-3333-4444-555555555555",
            "redirect_uri": "https://amo.example.invalid/callback", "account_id": ACCOUNT,
        })
        with self.assertRaises(BridgeError) as ctx:
            ingest_spine(self.root, "amo_bound", spine_payload([], binding={"account_id": ACCOUNT + 1}))
        self.assertEqual(ctx.exception.code, "binding_mismatch")
        self.assertIsNone(ctx.exception.__context__)
        self.assertIsNone(ctx.exception.__cause__)
        self.assertEqual(ingest_spine(self.root, "amo_bound", spine_payload([]))["payment_count"], 0)

        # Foreign marker planted in private/amo_bound rejects empty spine with binding_mismatch
        foreign_marker = self.root / "private/amo_bound/onec-auth.json"
        write_private_json(foreign_marker, {"version": 1})
        try:
            with self.assertRaises(BridgeError) as ctx:
                ingest_spine(self.root, "amo_bound", spine_payload([]))
            self.assertEqual(ctx.exception.code, "binding_mismatch")
            self.assertIsNone(ctx.exception.__context__)
            self.assertIsNone(ctx.exception.__cause__)
        finally:
            foreign_marker.unlink()

        # 3) Bound manual tenant (manual.json): empty spine with mismatched scope fails with binding_mismatch
        pkg = json.loads(files("machine_bridge").joinpath("data/manual.snapshot.example.json").read_text())
        import_manual(self.root, "manual_bound", pkg)
        with self.assertRaises(BridgeError) as ctx:
            ingest_spine(self.root, "manual_bound", spine_payload([], binding={"scope": "wrong_scope"}))
        self.assertEqual(ctx.exception.code, "binding_mismatch")
        self.assertIsNone(ctx.exception.__context__)
        self.assertIsNone(ctx.exception.__cause__)
        self.assertEqual(ingest_spine(self.root, "manual_bound", spine_payload([], binding={"scope": pkg["scope"]}))["payment_count"], 0)


@unittest.skipUnless(HAS_MCP, "Install the optional MCP dependency")
class SpineMCPTests(unittest.IsolatedAsyncioTestCase):
    async def probe(self, path):
        parameters = StdioServerParameters(command=sys.executable, args=[
            "-m", "machine_bridge", "mcp", "--database", str(path)], env={"PYTHONPATH": str(ROOT / "src")})
        async with Client(parameters, read_timeout_seconds=10) as client:
            tools = await client.list_tools()
            schema = await client.call_tool("bridge_schema", {})
            answers = [await client.call_tool("bridge_query", {"sql": sql, "limit": limit}) for sql, limit in V1_QUERIES]
            denied = [await client.call_tool("bridge_query", {"sql": sql}) for sql in V1_ATTACKS + SPINE_ATTACKS]
        encoded = json.dumps([answer.model_dump() for answer in denied], ensure_ascii=False)
        for tool in tools.tools:
            self.assertTrue(tool.annotations.read_only_hint)
        return ([tool.name for tool in tools.tools], schema.is_error, schema.structured_content,
                [(answer.is_error, answer.structured_content) for answer in answers],
                [(answer.is_error, [item.text for item in answer.content]) for answer in denied], encoded)

    async def test_real_stdio_mcp_answers_unchanged_and_spine_hidden(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "state"
            ingest_snapshot(root, "demo", synthetic_snapshot())
            vitrine = analytics_path(root, "demo")
            before = await self.probe(vitrine)
            ingest_spine(root, "demo", demo_spine())
            after = await self.probe(vitrine)
            unified = Path(directory) / "unified.sqlite3"
            unified_copy(unified, root, "demo")
            merged = await self.probe(unified)
        self.assertEqual(before, after)
        self.assertEqual(after, merged)
        self.assertEqual(after[0], ["bridge_schema", "bridge_query"])
        self.assertFalse(after[1])
        self.assertFalse(after[2]["capabilities"]["payments"])
        self.assertTrue(all(not error for error, _ in after[3]))
        self.assertEqual([body["rows"] for _, body in after[3]][:3], [question["expected"] for question in QUESTIONS])
        self.assertTrue(all(error for error, _ in after[4]))
        self.assertEqual({text for _, texts in after[4] for text in texts},
                         {"Error executing tool bridge_query: query_rejected", "Error executing tool bridge_query: query_invalid"})
        for marker in ("amount_minor", "payment_key", "77777", "/etc/passwd", "root:"):
            self.assertNotIn(marker, after[5])


class PublicationTests(SpineCase):
    def test_vitrine_queries_are_preserved_byte_for_byte(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory) / "state"
            ingest_snapshot(root, "demo", synthetic_snapshot())
            vitrine = analytics_path(root, "demo")
            before = probe(Analyst(vitrine))
            self.assertTrue({code for _, code in before["attacks"]} == {"query_rejected", "query_invalid"})
            self.assertFalse(before["schema"]["capabilities"]["payments"])
            for question in QUESTIONS:
                self.assertEqual(before["queries"][V1_QUERIES.index((question["sql"], 200))]["rows"], question["expected"])
            fingerprint = digest(vitrine)
            ingest_spine(root, "demo", demo_spine())
            self.assertEqual(digest(vitrine), fingerprint)
            self.assertEqual(probe(Analyst(vitrine)), before)
            self.assertEqual(sorted(item.name for item in (root / "analytics").iterdir()),
                             ["demo.spine.sqlite3", "demo.sqlite3"])
            self.assertEqual(sorted(item.name for item in (root / "private/demo").iterdir()),
                             [".publish.lock", "identity.key"])
            for name in ("analytics", "analytics/demo.sqlite3", "analytics/demo.spine.sqlite3"):
                self.assertEqual(stat.S_IMODE((root / name).stat().st_mode),
                                 0o700 if name == "analytics" else 0o600)
            self.assertEqual(spine_path(root, "demo"), root / "analytics" / ("demo" + SPINE_SUFFIX))

    def test_unified_v11_database_keeps_v1_analyst_answers(self):
        unified = self.root.parent / "unified.sqlite3"
        unified_copy(unified, self.root, self.tenant)
        self.assertEqual(probe(Analyst(unified)), probe(Analyst(self.db)))
        for function in (lambda db: reconcile_won_vs_paid(db, start_ts=NOV, end_ts=DEC), compute_stage_durations):
            self.assertEqual(function(unified), function(self.db))
        standalone = self.root.parent / "standalone.sqlite3"
        shutil.copyfile(unified, standalone)
        self.assertEqual(reconcile_won_vs_paid(standalone, start_ts=NOV, end_ts=DEC)["won"], 28)

    def test_unified_vitrine_rejects_sidecar_publication(self):
        unified = self.root.parent / "unified.sqlite3"
        unified_copy(unified, self.root, self.tenant)
        sidecar, vitrine = digest(self.sidecar), digest(unified)
        shutil.copyfile(unified, self.db)
        with self.assertRaisesRegex(BridgeError, "^spine_layout_conflict$"):
            ingest_spine(self.root, self.tenant, spine_payload([]))
        self.assertEqual(digest(self.sidecar), sidecar)
        self.assertEqual(digest(self.db), vitrine)
        self.assertEqual(sorted(item.name for item in (self.root / "analytics").iterdir()),
                         ["demo.spine.sqlite3", "demo.sqlite3"])

    def test_republish_is_idempotent(self):
        first = self.rows("SELECT * FROM payments ORDER BY payment_key")
        info = self.rows("SELECT spine_version, snapshot_at, payment_count, transition_count FROM spine_info")
        summary = ingest_spine(self.root, self.tenant, self.payload)
        self.assertEqual(summary["status"], "published")
        self.assertEqual(summary["payment_count"], 32)
        self.assertEqual(set(summary), {"status", "spine_version", "source", "snapshot_at", "loaded_at", "currency",
                                        "payment_count", "transition_count"})
        self.assertEqual(self.rows("SELECT * FROM payments ORDER BY payment_key"), first)
        self.assertEqual(self.rows("SELECT spine_version, snapshot_at, payment_count, transition_count FROM spine_info"),
                         info, [(SPINE_VERSION, SPINE_AT, 32, 0)])

    def test_resync_keeps_sidecar_and_reports_orphans(self):
        sidecar = digest(self.sidecar)
        changed = copy.deepcopy(self.snapshot)
        changed["leads"].pop(0)
        ingest_snapshot(self.root, self.tenant, changed)
        self.assertEqual(digest(self.sidecar), sidecar)
        result = self.reconcile()
        self.assertEqual((result["orphan_payments"], result["payment_count"]), (2, 32))
        self.assertEqual((result["created"], result["won"], result["paid"]), (49, 27, 20))
        self.assertEqual(result["net_paid_minor"], 2_050_000 - 100000 + 10000)

    def test_same_hmac_keys_as_core_for_amo_and_manual_tenants(self):
        key = (self.root / "private/demo/identity.key").read_bytes()
        deal = self.base + 1
        created = self.snapshot["leads"][0]["created_at"]
        ingest_spine(self.root, self.tenant, spine_payload(
            [payment("registry-secret-pay-1", deal, "1.00")],
            [transition(deal, 0, None, stage_ref(101, S1), created),
             transition(deal, 1, stage_ref(101, S1), stage_ref(101, WON), created + HOUR)]))
        base = f"machine-bridge-v1:{self.tenant}:{ACCOUNT}:"
        signed = lambda kind, *parts: kind + "_" + hmac.new(key, (base + kind + ":" + ":".join(parts)).encode(), hashlib.sha256).hexdigest()
        self.assertEqual(self.rows("SELECT payment_key, deal_key FROM payments"),
                         [(signed("m", "registry-secret-pay-1"), signed("d", str(deal)))])
        self.assertEqual(self.rows("SELECT event_key, deal_key, from_stage_id, to_stage_id, changed_at, seq FROM stage_transitions ORDER BY seq"),
                         [(signed("e", str(deal), "0"), signed("d", str(deal)), None, signed("s", "101", str(S1)), created, 0),
                          (signed("e", str(deal), "1"), signed("d", str(deal)), signed("s", "101", str(S1)), signed("s", "101", str(WON)), created + HOUR, 1)])
        self.assertIn(signed("d", str(deal)), {row[0] for row in self.rows("SELECT deal_key FROM deals", spine=False)})
        with self.assertRaisesRegex(BridgeError, "^broken_reference$"):
            ingest_spine(self.root, self.tenant, spine_payload([payment("x", deal, "1.00")], binding={"account_id": ACCOUNT + 1}))
        package = json.loads(files("machine_bridge").joinpath("data/manual.snapshot.example.json").read_text())
        import_manual(self.root, "manual", package)
        target = package["deals"][0]
        ingest_spine(self.root, "manual", spine_payload(
            [payment("bank-1", target["id"], "10.01")],
            [transition(target["id"], 0, None, stage_ref(target["pipeline_id"], target["stage_id"]), target["created_at"])],
            binding={"scope": package["scope"]}))
        manual_key = (self.root / "private/manual/identity.key").read_bytes()
        expected = "d_" + hmac.new(manual_key, f"machine-bridge-manual-v1:manual:{package['scope']}:d:{target['id']}".encode(), hashlib.sha256).hexdigest()
        self.assertEqual(read(spine_path(self.root, "manual"), "SELECT deal_key, amount_minor FROM payments"), [(expected, 1001)])
        self.assertIn(expected, {row[0] for row in read(analytics_path(self.root, "manual"), "SELECT deal_key FROM deals")})
        with self.assertRaisesRegex(BridgeError, "^binding_mismatch$"):
            ingest_spine(self.root, "manual", spine_payload([]))
        result = reconcile_won_vs_paid(analytics_path(self.root, "manual"), start_ts=NOV, end_ts=DEC)
        self.assertEqual(result["paid"], 1)


class SafetyTests(SpineCase):
    def test_tenant_isolation_and_no_source_identifiers_published(self):
        ingest_snapshot(self.root, "beta", self.snapshot)
        ingest_spine(self.root, "beta", self.payload)
        other = read(spine_path(self.root, "beta"), "SELECT * FROM payments ORDER BY payment_key")
        mine = self.rows("SELECT * FROM payments ORDER BY payment_key")
        self.assertEqual(sorted(row[2:] for row in other), sorted(row[2:] for row in mine))
        self.assertTrue({row[0] for row in other}.isdisjoint({row[0] for row in mine}))
        self.assertTrue({row[1] for row in other}.isdisjoint({row[1] for row in mine}))
        encoded = self.sidecar.read_bytes() + json.dumps([self.reconcile(), compute_stage_durations(self.db),
                                                          ingest_spine(self.root, self.tenant, self.payload),
                                                          validate_spine(self.payload)]).encode()
        for secret in (str(ACCOUNT), "registry-secret", "CANARY_PIPELINE", "CANARY_STAGE", str(self.base + 1)):
            self.assertNotIn(secret.encode(), encoded)
        self.assertEqual(json.loads(json.dumps(self.reconcile()))["won"], 28)

    def test_invalid_payloads_are_rejected_before_disk(self):
        before, deal, created = digest(self.sidecar), self.base + 1, self.snapshot["leads"][0]["created_at"]
        good = spine_payload([payment("ok", deal, "1.00")])
        first_stage, second_stage = stage_ref(101, S1), stage_ref(101, S2)
        cases = [
            (lambda p: p.update(complete=False), "incomplete_snapshot"),
            (lambda p: p.update(version=2), "spine_version_unsupported"),
            (lambda p: p.update(version="1"), "spine_invalid"),
            (lambda p: p.pop("account_id"), "spine_invalid"),
            (lambda p: p.update(scope="x"), "spine_invalid"),
            (lambda p: p.update(source="salesforce"), "spine_invalid"),
            (lambda p: (p.pop("account_id"), p.update(source="bitrix24", scope="no_nul_separator")), "spine_invalid"),
            (lambda p: (p.pop("account_id"), p.update(source="onec", ib_pin="bad pin")), "spine_invalid"),
            (lambda p: p.update(extra=1), "spine_invalid"),
            (lambda p: p.update(account_id=True), "spine_invalid"),
            (lambda p: p.update(currency="GBP"), "unsupported_currency"),
            (lambda p: p.update(snapshot_at="2026-12-01T00:00:00"), "invalid_dates"),
            (lambda p: p.update(snapshot_at="2026-02-30T00:00:00Z"), "invalid_dates"),
            (lambda p: p["payments"][0].update(paid_at="1796083200"), "invalid_dates"),
            (lambda p: p["payments"][0].update(paid_at=True), "invalid_dates"),
            (lambda p: p["payments"][0].update(paid_at=SPINE_TS + 1), "invalid_dates"),
            (lambda p: p["payments"][0].update(vat_mode="with_vat"), "spine_invalid"),
            (lambda p: p["payments"][0].update(kind="chargeback"), "spine_invalid"),
            (lambda p: p["payments"][0].update(deal=str(deal)), "spine_invalid"),
            (lambda p: p["payments"][0].update(id="bad id"), "spine_invalid"),
            (lambda p: p["payments"][0].pop("vat_mode"), "spine_invalid"),
            (lambda p: p["payments"].append(dict(p["payments"][0])), "duplicate_id"),
            (lambda p: p.update(payments={}), "spine_invalid"),
            (lambda p: p.update(transitions=[transition(deal, 0, first_stage, second_stage, created)]), "invalid_transitions"),
            (lambda p: p.update(transitions=[transition(deal, 1, None, first_stage, created)]), "invalid_transitions"),
            (lambda p: p.update(transitions=[transition(deal, 0, None, first_stage, created), transition(deal, 2, first_stage, second_stage, created + 1)]), "invalid_transitions"),
            (lambda p: p.update(transitions=[transition(deal, 0, None, first_stage, created), transition(deal, 1, second_stage, first_stage, created + 1)]), "invalid_transitions"),
            (lambda p: p.update(transitions=[transition(deal, 0, None, first_stage, created), transition(deal, 1, first_stage, second_stage, created - 1)]), "invalid_transitions"),
            (lambda p: p.update(transitions=[transition(deal, 0, None, first_stage, created), transition(deal, 1, first_stage, first_stage, created + 1)]), "invalid_transitions"),
            (lambda p: p.update(transitions=[transition(deal, 0, None, first_stage, SPINE_TS + 1)]), "invalid_dates"),
            (lambda p: p.update(transitions=[transition(str(deal), 0, None, first_stage, created)]), "spine_invalid"),
            (lambda p: p.update(transitions=[transition(deal, True, None, first_stage, created)]), "invalid_transitions"),
        ]
        for index, (mutate, code) in enumerate(cases):
            with self.subTest(index=index):
                payload = copy.deepcopy(good)
                mutate(payload)
                for action in (validate_spine, lambda value: ingest_spine(self.root, self.tenant, value)):
                    with self.assertRaisesRegex(BridgeError, "^" + code + "$") as caught:
                        action(payload)
                    self.assertEqual(str(caught.exception), code)
                    self.assertIsNone(caught.exception.__context__)
                    self.assertIsNone(caught.exception.__cause__)
        for amount in (0.29, True, "-1", "0", "0.00", 0, "0.001", Decimal("NaN"), Decimal("Infinity"), "1e3", " 1",
                       None, "92233720368547758.08", Decimal("1E+1000000"), Decimal("-0.5"), "-0"):
            with self.subTest(amount=amount), self.assertRaisesRegex(BridgeError, "^invalid_money$"):
                validate_spine(spine_payload([payment("bad", deal, amount)]))
        for code, payments in (("invalid_money", [payment("a", deal, "92233720368547758.07"), payment("b", deal, "0.01")]),):
            with self.assertRaisesRegex(BridgeError, "^" + code + "$"):
                validate_spine(spine_payload(payments))
        with patch.object(money_spine, "MAX_PAYMENTS", 1), self.assertRaisesRegex(BridgeError, "^spine_too_large$"):
            validate_spine(spine_payload([payment("a", deal, "1.00"), payment("b", deal, "1.00")]))
        self.assertEqual(digest(self.sidecar), before)
        self.assertEqual(validate_spine(good), {"format": "machine-bridge.money-spine", "version": 1, "currency": "RUB",
                                               "snapshot_at": SPINE_AT, "payment_count": 1, "transition_count": 0})

    def test_broken_references_and_chains_preserve_previous_spine(self):
        before, vitrine, created = digest(self.sidecar), digest(self.db), self.snapshot["leads"][0]["created_at"]
        cases = [
            (spine_payload([payment("x", self.base + 999, "1.00")]), "broken_reference"),
            (spine_payload([], [transition(self.base + 1, 0, None, stage_ref(101, 9999), created)]), "broken_reference"),
            (spine_payload([], [transition(self.base + 1, 0, None, stage_ref(999, S1), created)]), "broken_reference"),
            (spine_payload([], [transition(self.base + 1, 0, None, stage_ref(101, S1), created + 1)]), "invalid_transitions"),
            (spine_payload([payment("x", str(self.base + 1), "1.00")], binding={"scope": "another"}), "binding_mismatch"),
        ]
        for payload, code in cases:
            with self.subTest(code=code), self.assertRaisesRegex(BridgeError, "^" + code + "$"):
                ingest_spine(self.root, self.tenant, payload)
            self.assertEqual(digest(self.sidecar), before)
            self.assertEqual(sorted(item.name for item in (self.root / "analytics").iterdir()),
                             ["demo.spine.sqlite3", "demo.sqlite3"])
        self.assertEqual(digest(self.db), vitrine)

    def test_publication_failure_rolls_back_and_cleans_temporaries(self):
        before = digest(self.sidecar)
        for target, failure in (("machine_bridge.money_spine._write_sidecar", sqlite3.OperationalError("RAW_SECRET")),
                                ("machine_bridge.money_spine.os.replace", OSError("RAW_SECRET"))):
            with self.subTest(target=target), patch(target, side_effect=failure):
                with self.assertRaisesRegex(BridgeError, "^publication_failed$") as caught:
                    ingest_spine(self.root, self.tenant, spine_payload([payment("new", self.base + 1, "5.00")]))
                self.assertNotIn("RAW_SECRET", str(caught.exception))
                self.assertIsNone(caught.exception.__context__)
                self.assertIsNone(caught.exception.__cause__)
            self.assertEqual(digest(self.sidecar), before)
            self.assertEqual(sorted(item.name for item in (self.root / "analytics").iterdir()),
                             ["demo.spine.sqlite3", "demo.sqlite3"])
        (self.root / "private/demo/identity.key").unlink()
        with self.assertRaisesRegex(BridgeError, "^invalid_private_state$") as caught_missing:
            ingest_spine(self.root, self.tenant, spine_payload([]))
        self.assertIsNone(caught_missing.exception.__context__)
        self.assertIsNone(caught_missing.exception.__cause__)
        (self.root / "private/demo/identity.key").write_bytes(b"broken")
        (self.root / "private/demo/identity.key").chmod(0o600)
        with self.assertRaisesRegex(BridgeError, "^invalid_private_state$") as caught_short:
            ingest_spine(self.root, self.tenant, spine_payload([]))
        self.assertIsNone(caught_short.exception.__context__)
        self.assertIsNone(caught_short.exception.__cause__)
        self.assertEqual(digest(self.sidecar), before)

    def test_private_permissions_and_missing_vitrine_are_enforced(self):
        for name in ("analytics/demo.sqlite3", "analytics/demo.spine.sqlite3"):
            self.assertEqual(stat.S_IMODE((self.root / name).stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE((self.root / "analytics").stat().st_mode), 0o700)
        (self.root / "private/demo").chmod(0o750)
        with self.assertRaisesRegex(BridgeError, "^unsafe_state_path$"):
            ingest_spine(self.root, self.tenant, spine_payload([]))
        (self.root / "private/demo").chmod(0o700)
        with self.assertRaisesRegex(BridgeError, "^snapshot_missing$"):
            ingest_spine(self.root, "absent", spine_payload([]))
        self.assertFalse((self.root / "private/absent").exists())
        for tenant in ("../other", "", "UPPER", "x" * 49):
            with self.subTest(tenant=tenant), self.assertRaisesRegex(BridgeError, "^invalid_tenant$"):
                ingest_spine(self.root, tenant, spine_payload([]))


class InputTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name) / "state"
        _, snapshot, payload = control_case()
        ingest_snapshot(self.root, "demo", snapshot)
        ingest_spine(self.root, "demo", payload)
        self.db = analytics_path(self.root, "demo")
        self.sidecar = spine_path(self.root, "demo")

    def functions(self, path=None):
        database = self.db if path is None else path
        return (lambda: reconcile_won_vs_paid(database, start_ts=NOV, end_ts=DEC),
                lambda: compute_stage_durations(database))

    def test_missing_inputs_and_safe_errors(self):
        vitrine, payload = digest(self.db), self.sidecar.read_bytes()
        for function in self.functions():
            function()
        self.assertEqual((digest(self.db), self.sidecar.read_bytes()), (vitrine, payload))
        self.sidecar.unlink()
        for function in self.functions():
            with self.assertRaisesRegex(BridgeError, "^spine_missing$"):
                function()
        self.sidecar.symlink_to(self.db)
        for function in self.functions():
            with self.assertRaisesRegex(BridgeError, "^spine_missing$"):
                function()
        self.sidecar.unlink()
        self.sidecar.write_bytes(b"not a sqlite database CANARY_RAW")
        for function in self.functions():
            with self.assertRaisesRegex(BridgeError, "^snapshot_unavailable$") as caught:
                function()
            self.assertNotIn("CANARY_RAW", str(caught.exception))
            self.assertIsNone(caught.exception.__context__)
            self.assertIsNone(caught.exception.__cause__)
        for function in self.functions(self.root / "analytics/missing.sqlite3"):
            with self.assertRaisesRegex(BridgeError, "^snapshot_missing$"):
                function()
        self.sidecar.write_bytes(payload)
        write(self.db, "CREATE TABLE leak(x)")
        for function in self.functions():
            with self.assertRaisesRegex(BridgeError, "^snapshot_invalid$"):
                function()
        write(self.db, "DROP TABLE leak")
        self.assertEqual(self.functions()[0]()["won"], 28)
        self.assertEqual(sorted(item.name for item in (self.root / "analytics").iterdir()),
                         ["demo.spine.sqlite3", "demo.sqlite3"])

    def test_tampered_sidecar_is_rejected(self):
        write(self.sidecar, "UPDATE spine_info SET spine_version = '9.9'")
        for function in self.functions():
            with self.assertRaisesRegex(BridgeError, "^spine_invalid$"):
                function()
        ingest_spine(self.root, "demo", spine_payload([]))
        known = read(self.db, "SELECT deal_key FROM deals ORDER BY deal_key LIMIT 1")[0][0]
        write(self.sidecar, "INSERT INTO stage_transitions VALUES ('" + "e" * 66 + "', '" + known +
              "', NULL, '" + "s" * 66 + "', " + str(SPINE_TS + 10) + ", 0)")
        with self.assertRaisesRegex(BridgeError, "^spine_invalid$"):
            compute_stage_durations(self.db)
        write(self.sidecar, "DELETE FROM stage_transitions", "CREATE TABLE extra(x)")
        for function in self.functions():
            with self.assertRaisesRegex(BridgeError, "^snapshot_invalid$"):
                function()

    def test_argument_validation(self):
        reconcile = lambda **options: reconcile_won_vs_paid(self.db, **{"start_ts": NOV, "end_ts": DEC, **options})
        for start, end in ((NOV, NOV), (DEC, NOV), (True, DEC), (NOV, 1.5), ("1793491200", DEC), (0, DEC),
                           (NOV, 4133980801)):
            with self.subTest(start=start, end=end), self.assertRaisesRegex(BridgeError, "^invalid_period$"):
                reconcile_won_vs_paid(self.db, start_ts=start, end_ts=end)
        for value in (True, 1.5, "2026-12-01T00:00:00Z", -1):
            with self.subTest(value=value), self.assertRaisesRegex(BridgeError, "^invalid_period$"):
                reconcile(paid_until_ts=value)
        for value in ("with_vat", True, 1):
            with self.subTest(value=value), self.assertRaisesRegex(BridgeError, "^invalid_filter$"):
                reconcile(vat_mode=value)
        self.assertEqual(reconcile(paid_until_ts=SPINE_TS)["paid"], 21)
        self.assertEqual(reconcile(paid_until_ts=DEC)["paid"], 21)


if __name__ == "__main__":
    unittest.main()
