# Machine Bridge (`Машинный мост`) — Zero-PII Self-Hosted MCP Gateway for CRM & 1C ERP

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](./LICENSE)
[![Glama MCP Score](https://glama.ai/mcp/servers/kurzemnek/machine-bridge/badges/score.svg)](https://glama.ai/mcp/servers/kurzemnek/machine-bridge)
[![Bitrix24.Market](https://img.shields.io/badge/Bitrix24.Market-kurzemnek.machinebridge-2fc6f6)](https://www.bitrix24.ru/apps/app/kurzemnek.machinebridge/)
[![Canonical Docs](https://img.shields.io/badge/Docs-kurzemnek.ru%2Ftools%2Fbridge-4338ca)](https://kurzemnek.ru/tools/bridge)

**Machine Bridge (`v0.8.0`)** is a deterministic, self-hosted data minimization processor and read-only **Model Context Protocol (MCP)** server that connects **8 CRM, ERP, retail, and EdTech platforms** to AI analysts (**Claude Desktop, Claude Code, Cursor, Codex, and any MCP client**) strictly on your own infrastructure (**Docker / Linux**) — **without exposing customer names, phone numbers, emails, tax IDs, or chat logs to cloud LLMs (152-FZ / GDPR privacy-by-design)**.

- **Product hub & interactive architecture workbench:** [https://kurzemnek.ru/tools/bridge](https://kurzemnek.ru/tools/bridge)
- **Official Bitrix24.Market app (`kurzemnek.machinebridge`):** [https://www.bitrix24.ru/apps/app/kurzemnek.machinebridge/](https://www.bitrix24.ru/apps/app/kurzemnek.machinebridge/)
- **Methodology (Machine-Readable Marketing v2.0):** [https://kurzemnek.ru/method](https://kurzemnek.ru/method)
- **Author:** Valery Kurzemnek — [https://kurzemnek.ru](https://kurzemnek.ru)

---

## Supported Native Connectors (8 Systems + CSV/JSON)

| Platform | Native Module | Protocol & Read-Only Scope | Documentation |
|---|---|---|---|
| **Bitrix24** (`Битрикс24`) | `machine_bridge.bitrix24` | REST / OAuth 2.0 / Inbound Webhook (`crm` read-only, keyset pagination, stage history) | [kurzemnek.ru/tools/bridge/bitrix24](https://kurzemnek.ru/tools/bridge/bitrix24) |
| **amoCRM** | `machine_bridge.amocrm` | REST API v4 / OAuth 2.0 (deals & pipelines read-only) | [kurzemnek.ru/tools/bridge/amocrm](https://kurzemnek.ru/tools/bridge/amocrm) |
| **1C:Enterprise** (`1С:БП 3.0, УТ 11, УНФ, CRM`) | `machine_bridge.onec` | Standard OData v3 read-only (orders, bank/cash payments, refunds) | [kurzemnek.ru/tools/bridge/1c](https://kurzemnek.ru/tools/bridge/1c) |
| **MoySklad** (`МойСклад`) | `machine_bridge.moysklad` | JSON API `remap/1.2` (`customerorder`, `paymentin`, `cashin`) | [kurzemnek.ru/tools/bridge/moysklad](https://kurzemnek.ru/tools/bridge/moysklad) |
| **RetailCRM** | `machine_bridge.retailcrm` | REST API v5 (`X-API-KEY` read-only orders, sites & payment statuses) | [kurzemnek.ru/tools/bridge/retailcrm](https://kurzemnek.ru/tools/bridge/retailcrm) |
| **YCLIENTS** | `machine_bridge.yclients` | REST API (`records`, attendance outcomes & paid visits) | [kurzemnek.ru/tools/bridge/yclients](https://kurzemnek.ru/tools/bridge/yclients) |
| **Megaplan** (`Мегаплан`) | `machine_bridge.megaplan` | REST API v3 (`/api/v3/dealProgram`, `/api/v3/deal`) | [kurzemnek.ru/tools/bridge/megaplan](https://kurzemnek.ru/tools/bridge/megaplan) |
| **GetCourse** | `machine_bridge.getcourse` | Export API (`<=90 req/2h` single-flight guard, orders & installment payments) | [kurzemnek.ru/tools/bridge/getcourse](https://kurzemnek.ru/tools/bridge/getcourse) |

---

## Security & Financial Accuracy Guarantees

1. **Zero PII in Analytics (`152-FZ`):** Only allowlisted numeric, timestamp, and stage-outcome fields are read in RAM. Customer names, phones, emails, INN/tax IDs, deal titles, free-text comments, and custom fields (`UF_CRM_*`) are discarded before SQLite publication.
2. **Tenant-Scoped HMAC Pseudonymization:** Internal CRM record IDs are replaced with deterministic `HMAC-SHA256` pseudonymous keys using a local `0600` secret salt stored outside the analyst's reach.
3. **Hardware-Isolated Read-Only MCP (`PRAGMA query_only = ON`):** The MCP server exposes only `bridge_schema` and restricted `SELECT`-only `bridge_query` over the published SQLite snapshot. Credentials, OAuth tokens, and tenant configuration are never accessible to MCP tool calls.
4. **Money Spine v1.1 (`INT64` Minor Units):** Every monetary amount is parsed via exact `Decimal` into integer minor units (kopeks/cents) with explicit currency codes — reconciling "closed-won in CRM" against actual settled bank/cash payments and refunds in 1C/ERP down to the kopek.

---

## Quick Start

```bash
# 1. Install package with official MCP SDK support
pip install -e ".[mcp]"

# 2. Generate a synthetic demo analytics database & run self-verification
machine-bridge demo --state ./.bridge-demo
machine-bridge doctor --state ./.bridge-demo

# 3. Start stdio MCP server over the read-only published SQLite database
machine-bridge mcp --database ./.bridge-demo/analytics/demo.sqlite3
```

### MCP Client Configuration (`Claude Desktop` / `Cursor` / `Codex`)

```json
{
  "mcpServers": {
    "machine-bridge": {
      "command": "machine-bridge",
      "args": [
        "mcp",
        "--database",
        "/var/lib/machine-bridge/analytics/b24_prod.sqlite3"
      ]
    }
  }
}
```

### Run the 460-Test Adversarial Suite

```bash
PYTHONPATH=src python3 -W error::ResourceWarning -m unittest discover -s tests
```

### Online Inspection on Glama MCP Directory

You can inspect **Machine Bridge** on [Glama MCP Directory](https://glama.ai/mcp/servers/kurzemnek/machine-bridge) to:
- browse the server's read-only schema and query tools (`bridge_schema`, `bridge_query`) and check its quality score;
- test the server online over its synthetic demo SQLite snapshot using [MCP Inspector](https://glama.ai/mcp/inspector).

---

## Русская документация и правовой канон

- **Обзор и все 8 инструкций подключения:** [https://kurzemnek.ru/tools/bridge](https://kurzemnek.ru/tools/bridge)
- **Лицензионное соглашение (EULA):** [https://kurzemnek.ru/tools/bridge/eula](https://kurzemnek.ru/tools/bridge/eula)
- **Политика конфиденциальности (152-ФЗ):** [https://kurzemnek.ru/tools/bridge/privacy](https://kurzemnek.ru/tools/bridge/privacy)
- **Лицензия исходного кода:** [MIT](./LICENSE) © Валерий Курземнек ([kurzemnek.ru](https://kurzemnek.ru))
