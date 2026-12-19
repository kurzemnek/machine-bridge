#!/usr/bin/env python3
"""Independent stdlib-only producer for one fully known synthetic source.

Run from any directory: python3 examples/developer_producer.py > package.json
Validate and import the output with the public bridge CLI. This fixture is not
a live CRM adapter; complete=True applies only to its three-record scope.
"""

from datetime import datetime, timezone
from decimal import Decimal
import json
import re
import sys


# These extras deliberately model fields that must never enter the package.
# All values, including names and URLs, are invented and contain no secrets.
SYNTHETIC_SOURCE = {
    "scope": "synthetic-service-team",
    "snapshot_at": "2026-11-07T09:00:00Z",
    "all_pages_received": True,
    "currency": "RUB",
    "timezone": "Europe/Moscow",
    "display_name": "DEV_CANARY_SOURCE_LABEL_8ec3",
    "pipelines": [
        {
            "key": "service",
            "display_name": "DEV_CANARY_PIPELINE_LABEL_8ec3",
            "stages": [
                {"key": "new", "position": 10, "outcome": "open", "label": "DEV_CANARY_STAGE_LABEL_8ec3"},
                {"key": "accepted", "position": 20, "outcome": "won"},
                {"key": "declined", "position": 30, "outcome": "lost"},
            ],
        }
    ],
    "records": [
        {
            "key": "request_a", "pipeline": "service", "stage": "accepted",
            "created": "2026-11-01T10:00:00+03:00",
            "updated": "2026-11-04T11:00:00+03:00",
            "closed": "2026-11-04T10:30:00+03:00", "budget": "1250.50",
            "customer_name": "DEV_CANARY_PERSON_8ec3",
            "email": "DEV_CANARY_EMAIL_8ec3@example.invalid",
        },
        {
            "key": "request_b", "pipeline": "service", "stage": "new",
            "created": "2026-11-02T12:00:00+03:00",
            "updated": "2026-11-06T14:00:00+03:00",
            "closed": None, "budget": "42.00",
            "url": "https://example.invalid/DEV_CANARY_URL_8ec3",
        },
        {
            "key": "request_c", "pipeline": "service", "stage": "declined",
            "created": "2026-11-03T09:00:00+03:00",
            "updated": "2026-11-05T16:00:00+03:00",
            "closed": "2026-11-05T15:00:00+03:00", "budget": "15.20",
            "notes": "DEV_CANARY_NOTES_8ec3",
        },
    ],
}


def money_minor(value):
    """Accept exact nonnegative decimal strings with at most two places."""
    if not isinstance(value, str) or re.fullmatch(r"[0-9]+(?:\.[0-9]{1,2})?", value) is None:
        raise ValueError("producer_invalid_money")
    minor = Decimal(value) * 100
    if minor > 9223372036854775807:
        raise ValueError("producer_money_overflow")
    return int(minor)


def unix_seconds(value):
    if value is None:
        return None
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None or parsed.microsecond:
        raise ValueError("producer_invalid_date")
    delta = parsed.astimezone(timezone.utc) - datetime(1970, 1, 1, tzinfo=timezone.utc)
    return delta.days * 86400 + delta.seconds


def build_package(source):
    if source["all_pages_received"] is not True:
        raise ValueError("producer_incomplete_scope")
    # Construct every contract field explicitly; never merge raw source dicts.
    return {
        "format": "machine-bridge.snapshot",
        "version": 1,
        "source": "manual",
        "complete": True,
        "snapshot_at": source["snapshot_at"],
        "scope": source["scope"],
        "currency": source["currency"],
        "timezone": source["timezone"],
        "pipelines": [
            {
                "id": pipeline["key"],
                "stages": [
                    {"id": stage["key"], "sort_order": stage["position"], "outcome": stage["outcome"]}
                    for stage in pipeline["stages"]
                ],
            }
            for pipeline in source["pipelines"]
        ],
        "deals": [
            {
                "id": record["key"],
                "pipeline_id": record["pipeline"],
                "stage_id": record["stage"],
                "created_at": unix_seconds(record["created"]),
                "updated_at": unix_seconds(record["updated"]),
                "closed_at": unix_seconds(record["closed"]),
                "budget_minor": money_minor(record["budget"]),
            }
            for record in source["records"]
        ],
    }


def main():
    try:
        package = build_package(SYNTHETIC_SOURCE)
    except (KeyError, TypeError, ValueError, ArithmeticError):
        print("producer_invalid_source", file=sys.stderr)
        return 1
    json.dump(package, sys.stdout, ensure_ascii=True, indent=2)
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
