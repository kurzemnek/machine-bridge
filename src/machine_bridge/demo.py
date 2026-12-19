"""Known-answer synthetic demonstration; does not contact amoCRM or an LLM."""

import json
from decimal import Decimal
from importlib.resources import files
from pathlib import Path

from .analyst import Analyst
from .core import analytics_path, ingest_snapshot

QUESTIONS = [
    {
        "question": "Сколько сделок создано в ноябре 2026 года (UTC)?",
        "sql": "SELECT COUNT(*) AS created_deals FROM deals WHERE created_at >= unixepoch('2026-11-01T00:00:00Z') AND created_at < unixepoch('2026-12-01T00:00:00Z')",
        "expected": [[8]],
    },
    {
        "question": "Как эти сделки распределены по текущему исходу?",
        "sql": "SELECT s.outcome, COUNT(*) AS deals FROM deals d JOIN stages s ON s.stage_key=d.stage_key WHERE d.created_at >= unixepoch('2026-11-01T00:00:00Z') AND d.created_at < unixepoch('2026-12-01T00:00:00Z') GROUP BY s.outcome ORDER BY s.outcome",
        "expected": [["lost", 2], ["open", 3], ["won", 3]],
    },
    {
        "question": "Какова сумма бюджетов успешно закрытых в ноябре сделок по валютам?",
        "sql": "SELECT d.currency, SUM(d.budget_minor) AS won_budget_minor FROM deals d JOIN stages s ON s.stage_key=d.stage_key WHERE s.outcome='won' AND d.closed_at >= unixepoch('2026-11-01T00:00:00Z') AND d.closed_at < unixepoch('2026-12-01T00:00:00Z') GROUP BY d.currency ORDER BY d.currency",
        "expected": [["RUB", 3000100]],
    },
]


def synthetic_snapshot() -> dict:
    return json.loads(files("machine_bridge").joinpath("data/amocrm.synthetic.json").read_text(),
                      parse_float=Decimal)


def run_demo(root: Path) -> dict:
    publication = ingest_snapshot(root, "demo", synthetic_snapshot())
    analyst = Analyst(analytics_path(root, "demo"))
    answers = []
    for question in QUESTIONS:
        result = analyst.query(question["sql"])
        answers.append({**question, "result": result, "passed": result["rows"] == question["expected"]})
    return {"product": "Машинный мост", "mode": "synthetic-local-pilot",
            "publication": publication, "passed": all(q["passed"] for q in answers),
            "questions": answers, "limits": analyst.schema()["rules"]}
