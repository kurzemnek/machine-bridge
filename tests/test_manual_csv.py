import csv
import io
import json
import unittest
from unittest.mock import patch

from machine_bridge.errors import BridgeError
from machine_bridge.manual_csv import csv_to_package, inspect_csv
from machine_bridge.package import validate_package

CANARY = "synthetic-private-person@example.test"
PIPELINE = "Воронка " + CANARY
STAGE = "Этап " + CANARY
HEADERS = ["ID " + CANARY, "Воронка", "Этап", "Создано", "Изменено", "Закрыто", "Бюджет", "Ненужное поле"]
CREATED = 1793491200
UPDATED = 1793577600
BASE = ["lead-private-unique", PIPELINE, STAGE, str(CREATED), str(UPDATED), "", "1250.50", CANARY]


def raw_csv(rows=None, *, delimiter=";", bom=False, headers=None):
    output = io.StringIO(newline="")
    writer = csv.writer(output, delimiter=delimiter, lineterminator="\r\n")
    writer.writerow(HEADERS if headers is None else headers)
    writer.writerows([BASE] if rows is None else rows)
    return output.getvalue().encode("utf-8-sig" if bom else "utf-8")


def mapping(**updates):
    value = {"version": 1, "delimiter": ";", "scope": "manual-example", "currency": "RUB",
             "timezone": "Europe/Moscow", "snapshot_at": "2026-11-07T12:00:00Z", "complete": True,
             "columns": {"id": 0, "pipeline": 1, "stage": 2, "created_at": 3,
                         "updated_at": 4, "closed_at": 5, "budget": 6},
             "timestamp_format": "unix", "decimal_separator": ".",
             "outcomes": [{"pipeline": PIPELINE, "stage": STAGE, "outcome": "open", "sort_order": 10}]}
    value.update(updates)
    return value


class ManualCSVTests(unittest.TestCase):
    def safe_error(self, operation, code=None):
        with self.assertRaises(BridgeError) as caught:
            operation()
        if code is not None:
            self.assertEqual(caught.exception.code, code)
        self.assertNotIn(CANARY, str(caught.exception))
        self.assertNotIn(PIPELINE, str(caught.exception))
        self.assertIsNone(caught.exception.__cause__)

    def test_bom_utf8_inspect_has_only_generic_columns_no_source_values(self):
        summary = inspect_csv(raw_csv(bom=True))
        self.assertEqual(summary, {"columns": [{"index": i, "label": "Колонка " + str(i + 1)}
                                              for i in range(8)], "row_count": 1})
        self.assertNotIn(CANARY, json.dumps(summary, ensure_ascii=False))
        for column in summary["columns"]:
            self.assertEqual(set(column), {"index", "label"})
        self.assertEqual(inspect_csv(raw_csv(rows=[]))["row_count"], 0)

    def test_package_references_hashed_exact_money_and_unused_fields_removed(self):
        package = csv_to_package(raw_csv(bom=True), mapping())
        self.assertEqual(validate_package(package)["deal_count"], 1)
        self.assertNotIn(CANARY, json.dumps(package, ensure_ascii=False))
        self.assertNotIn("lead-private-unique", json.dumps(package))
        self.assertEqual(package["deals"][0]["budget_minor"], 125050)
        self.assertEqual(package["deals"][0]["closed_at"], None)
        for key in (package["deals"][0]["id"], package["deals"][0]["pipeline_id"], package["deals"][0]["stage_id"]):
            self.assertRegex(key, r"^[0-9a-f]{64}$")
        self.assertEqual(package["pipelines"][0]["id"], package["deals"][0]["pipeline_id"])
        self.assertEqual(package["pipelines"][0]["stages"][0]["id"], package["deals"][0]["stage_id"])
        self.assertNotEqual(package["deals"][0]["id"], package["deals"][0]["pipeline_id"])

    def test_explicit_delimiters_and_decimal_comma(self):
        for delimiter in (";", ",", "\t"):
            row = list(BASE)
            row[6] = "1000000,01000"
            package = csv_to_package(raw_csv([row], delimiter=delimiter),
                                     mapping(delimiter=delimiter, decimal_separator=","))
            self.assertEqual(package["deals"][0]["budget_minor"], 100000001)
            self.assertEqual(inspect_csv(raw_csv([row], delimiter=delimiter), delimiter)["row_count"], 1)
        self.safe_error(lambda: inspect_csv(raw_csv(), "auto"), "csv_mapping_invalid")
        self.safe_error(lambda: csv_to_package(raw_csv(delimiter=","), mapping()))

    def test_precise_money_bounds_trailing_zeroes_and_no_rounding(self):
        for value, minor in [("0", 0), ("0001.200000", 120), ("0.01", 1),
                             ("92233720368547758.0700", (1 << 63) - 1)]:
            row = list(BASE)
            row[6] = value
            self.assertEqual(csv_to_package(raw_csv([row]), mapping())["deals"][0]["budget_minor"], minor)
        for value in ["-1", "+1", "1e3", "=SUM(1)", "1 000.50", "1,000.50", "1.001", "NaN", "inf",
                      "92233720368547758.08", " 1.20", "1.20 ", "", ".50", "1.", "9" * 100]:
            row = list(BASE)
            row[6] = value
            self.safe_error(lambda: csv_to_package(raw_csv([row]), mapping()), "csv_invalid_money")
        one, two = list(BASE), list(BASE)
        one[6], two[0], two[6] = "92233720368547758.07", "second", "0.01"
        self.safe_error(lambda: csv_to_package(raw_csv([one, two]), mapping()), "csv_invalid_money")

    def test_dates_iso_offset_and_dmy_are_explicit_and_exact(self):
        iso = list(BASE)
        iso[3:6] = ["2026-11-01T03:00:00+03:00", "2026-11-02T00:00:00Z", "2026-11-01T05:00:00+03:00"]
        package = csv_to_package(raw_csv([iso]), mapping(timestamp_format="iso8601"))
        self.assertEqual(package["deals"][0]["created_at"], CREATED)
        self.assertEqual(package["deals"][0]["closed_at"], CREATED + 2 * 3600)
        local = list(BASE)
        local[3:6] = ["01.11.2026 03:00:00", "02.11.2026 03:00:00", "01.11.2026 05:00:00"]
        local_result = csv_to_package(raw_csv([local]), mapping(timestamp_format="dmy"))
        self.assertEqual(local_result["deals"][0]["created_at"], CREATED)
        self.assertEqual(local_result["deals"][0]["closed_at"], CREATED + 2 * 3600)
        without_closed = mapping()
        without_closed["columns"]["closed_at"] = None
        row = list(BASE)
        row[5] = CANARY  # Explicitly unused closed column must not be parsed or copied.
        self.assertIsNone(csv_to_package(raw_csv([row]), without_closed)["deals"][0]["closed_at"])

    def test_dst_ambiguous_nonexistent_and_invalid_dates_rejected(self):
        for local in ["29.03.2026 02:30:00", "25.10.2026 02:30:00"]:
            row = list(BASE)
            row[3], row[4] = local, "01.11.2026 12:00:00"
            self.safe_error(lambda: csv_to_package(raw_csv([row]), mapping(
                timestamp_format="dmy", timezone="Europe/Berlin")), "csv_invalid_dates")
        for format_name, values in [
            ("unix", ["-1", "1793491200.0", "1e9", "true", "", "946684799", "4133980800"]),
            ("iso8601", ["2026-11-01T00:00:00", "2026-11-01", "2026-11-01T00:00:00.000001Z",
                         "2026-11-01T00:00:00+03:99", "2026-02-30T00:00:00Z"]),
            ("dmy", ["1.11.2026 00:00:00", "31.02.2026 00:00:00", "2026-11-01T00:00:00Z"]),
        ]:
            for value in values:
                row = list(BASE)
                row[3], row[4] = value, value
                self.safe_error(lambda: csv_to_package(raw_csv([row]), mapping(timestamp_format=format_name)), "csv_invalid_dates")
        row = list(BASE)
        row[4] = str(CREATED - 1)
        self.safe_error(lambda: csv_to_package(raw_csv([row]), mapping()), "csv_invalid_dates")
        row = list(BASE)
        row[5] = str(UPDATED + 1)
        self.safe_error(lambda: csv_to_package(raw_csv([row]), mapping()), "csv_invalid_dates")

    def test_ref_stability_under_row_order_and_scope_and_length_framing(self):
        one, two = list(BASE), list(BASE)
        one[0], one[1], one[2] = "record-one", "ab", "c"
        two[0], two[1], two[2] = "record-two", "a", "bc"
        outcomes = [{"pipeline": "ab", "stage": "c", "outcome": "won", "sort_order": 2},
                    {"pipeline": "a", "stage": "bc", "outcome": "lost", "sort_order": 1}]
        first = csv_to_package(raw_csv([one, two]), mapping(outcomes=outcomes))
        reverse = csv_to_package(raw_csv([two, one]), mapping(outcomes=list(reversed(outcomes))))
        self.assertEqual(first, reverse)
        self.assertNotEqual(first["deals"][0]["stage_id"], first["deals"][1]["stage_id"])
        changed = csv_to_package(raw_csv([one, two]), mapping(outcomes=outcomes, scope="another-scope"))
        self.assertNotEqual({d["id"] for d in first["deals"]}, {d["id"] for d in changed["deals"]})

    def test_explicit_complete_stage_mapping_never_guesses_builtin_statuses(self):
        row = list(BASE)
        row[2] = "142"
        self.safe_error(lambda: csv_to_package(raw_csv([row]), mapping()), "csv_unknown_stage")
        explicit = [{"pipeline": PIPELINE, "stage": "142", "outcome": "open", "sort_order": 1}]
        result = csv_to_package(raw_csv([row]), mapping(outcomes=explicit))
        self.assertEqual(result["pipelines"][0]["stages"][0]["outcome"], "open")
        for extra in [mapping()["outcomes"][0], dict(mapping()["outcomes"][0], outcome="won")]:
            duplicated = mapping(outcomes=[mapping()["outcomes"][0], extra])
            self.safe_error(lambda: csv_to_package(raw_csv(), duplicated), "csv_mapping_invalid")
        for field in (0, 1, 2):
            empty = list(BASE)
            empty[field] = " "
            self.safe_error(lambda: csv_to_package(raw_csv([empty]), mapping()), "csv_invalid")
        self.safe_error(lambda: csv_to_package(raw_csv([BASE, BASE]), mapping()), "csv_invalid")

    def test_malformed_csv_duplicate_ragged_and_malicious_headers_safe(self):
        for raw in [b'', b'\xff', b'a;a\n1;2\n', b'a;b\n1\n', b'a;b\n1;2;3\n',
                    b'a;b\n"unclosed;value', b'a;b\nunquoted"value;2\n', b'a;b\n"closed"oops;2\n']:
            self.safe_error(lambda: inspect_csv(raw), "csv_invalid")
        headers = list(HEADERS)
        headers[0] = '<img src=x onerror="' + CANARY + '">\n' + CANARY
        summary = inspect_csv(raw_csv(headers=headers))
        self.assertNotIn(CANARY, json.dumps(summary))
        package = csv_to_package(raw_csv(headers=headers), mapping())
        self.assertNotIn(CANARY, json.dumps(package))
        self.safe_error(lambda: inspect_csv(raw_csv(rows=[BASE[:-1]])), "csv_invalid")

    def test_bounded_bytes_rows_fields_and_columns(self):
        with patch("machine_bridge.manual_csv.MAX_BYTES", 10):
            self.safe_error(lambda: inspect_csv(raw_csv()), "csv_too_large")
        with patch("machine_bridge.manual_csv.MAX_ROWS", 1):
            self.safe_error(lambda: inspect_csv(raw_csv([BASE, BASE])), "csv_too_large")
        with patch("machine_bridge.manual_csv.MAX_COLUMNS", 7):
            self.safe_error(lambda: inspect_csv(raw_csv()), "csv_too_large")
        row = list(BASE)
        row[7] = "x" * 4097
        self.safe_error(lambda: inspect_csv(raw_csv([row])), "csv_too_large")
        row[7] = '"' * 4097
        self.safe_error(lambda: csv_to_package(raw_csv([row]), mapping()), "csv_too_large")

    def test_mapping_exact_keys_indexes_types_and_metadata(self):
        variants = [mapping(version=True), mapping(version=2), mapping(complete=False),
                    mapping(delimiter="|"), mapping(currency="GBP"), mapping(scope="../private"),
                    mapping(timezone="/etc/passwd"), mapping(timezone="Europe/" + CANARY),
                    mapping(timestamp_format="auto"), mapping(decimal_separator="auto"),
                    mapping(outcomes=[]), mapping(snapshot_at="2026-11-07T12:00:00+00:00")]
        unknown = mapping()
        unknown["untrusted"] = CANARY
        variants.append(unknown)
        missing = mapping()
        del missing["columns"]
        variants.append(missing)
        for index in [True, -1, 100, "0", None]:
            bad = mapping()
            bad["columns"]["id"] = index
            variants.append(bad)
        bad = mapping()
        bad["columns"]["unknown"] = 7
        variants.append(bad)
        for item in [dict(mapping()["outcomes"][0], sort_order=True),
                     dict(mapping()["outcomes"][0], sort_order=-1),
                     dict(mapping()["outcomes"][0], outcome="success"),
                     dict(mapping()["outcomes"][0], other=CANARY)]:
            variants.append(mapping(outcomes=[item]))
        for value in variants:
            self.safe_error(lambda: csv_to_package(raw_csv(), value))

    def test_final_package_validator_is_called_and_safe_error_preserved(self):
        with patch("machine_bridge.package.validate_package", wraps=validate_package) as validator:
            result = csv_to_package(raw_csv(), mapping())
            validator.assert_called_once_with(result)
        with patch("machine_bridge.package.validate_package", side_effect=BridgeError("invalid_dates")):
            self.safe_error(lambda: csv_to_package(raw_csv(), mapping()), "csv_invalid_dates")


if __name__ == '__main__':
    unittest.main()
