# Machine Bridge (`kurzemnek/machine-bridge`) — Zero-PII Self-Hosted SQLite & MCP Gateway for CRM & 1C ERP

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](https://github.com/kurzemnek/machine-bridge/blob/main/LICENSE)
[![Version](https://img.shields.io/badge/version-0.8.0-2563eb.svg)](https://github.com/kurzemnek/machine-bridge/releases)
[![Bitrix24.Market](https://img.shields.io/badge/Bitrix24.Market-kurzemnek.machinebridge-2fc6f6)](https://www.bitrix24.ru/apps/app/kurzemnek.machinebridge/)
[![Docs](https://img.shields.io/badge/Docs-kurzemnek.ru%2Ftools%2Fbridge-4338ca)](https://kurzemnek.ru/tools/bridge)

**Machine Bridge (`v0.8.0`)** is an open-source (MIT), deterministic, **self-hosted data minimization gateway** and read-only **Model Context Protocol (MCP)** server. It connects **8 CRM, ERP, retail, and EdTech platforms** to AI analysts (**Claude Desktop, Claude Code, Cursor, Codex, and any stdio/SSE MCP client**) strictly inside your own infrastructure — **without exposing customer names, phone numbers, emails, tax IDs (INN), or free-text deal comments to cloud LLMs (`152-FZ` / `GDPR` privacy-by-design)**.

---

## Canonical Links & Documentation

- **Product Hub & Architecture Workbench:** [https://kurzemnek.ru/tools/bridge](https://kurzemnek.ru/tools/bridge)
- **Methodology (Machine-Readable Marketing v2.0):** [https://kurzemnek.ru/method](https://kurzemnek.ru/method)
- **Engineering Proof, Verification & Receipts:** [https://kurzemnek.ru/proof](https://kurzemnek.ru/proof)
- **Companion Self-Hosted Messenger Funnel Stack (FreeFunnel):** [https://kurzemnek.ru/tools/freefunnel](https://kurzemnek.ru/tools/freefunnel)
- **Official Bitrix24.Market App (`kurzemnek.machinebridge`):** [https://www.bitrix24.ru/apps/app/kurzemnek.machinebridge/](https://www.bitrix24.ru/apps/app/kurzemnek.machinebridge/)
- **Source Code & 460-Test Adversarial Suite (MIT):** [https://github.com/kurzemnek/machine-bridge](https://github.com/kurzemnek/machine-bridge)
- **PyPI Package (`machine-bridge`):** [https://pypi.org/project/machine-bridge/](https://pypi.org/project/machine-bridge/)

---

## Supported Tags

- `0.8.0`, `0.8`, `latest` — Official `python:3.12-slim` image with `machine-bridge[mcp]==0.8.0` and a pre-built read-only synthetic demo SQLite snapshot (`/app/demo.sqlite3`, mode `0444`) for zero-credential MCP inspection.

---

## Quick Start with Docker

### 1. Instant Read-Only MCP Demo (Zero Credentials Required)

```bash
docker pull kurzemnek/machine-bridge:0.8.0

# Inspect the built-in synthetic analytics database over stdio MCP
docker run --rm -i kurzemnek/machine-bridge:0.8.0
```

### 2. Run Over Your Local Published Zero-PII SQLite Snapshot

Mount **only** the read-only published analytics snapshot (`:ro`) into the MCP container — OAuth credentials and HMAC tenant salts remain isolated on the host:

```bash
docker run --rm -i \
  --read-only \
  --network none \
  -v /var/lib/machine-bridge/analytics/prod.sqlite3:/data/prod.sqlite3:ro \
  kurzemnek/machine-bridge:0.8.0 \
  --database /data/prod.sqlite3
```

### 3. Claude Desktop / Cursor / Claude Code (`mcpServers` Config)

```json
{
  "mcpServers": {
    "machine-bridge": {
      "command": "docker",
      "args": [
        "run",
        "--rm",
        "-i",
        "--read-only",
        "--network",
        "none",
        "-v",
        "/var/lib/machine-bridge/analytics/prod.sqlite3:/data/prod.sqlite3:ro",
        "kurzemnek/machine-bridge:0.8.0",
        "--database",
        "/data/prod.sqlite3"
      ]
    }
  }
}
```

### 4. Run CLI Commands (`doctor`, `demo`, `spine-reconcile`)

```bash
docker run --rm --entrypoint machine-bridge \
  -v /var/lib/machine-bridge:/state \
  kurzemnek/machine-bridge:0.8.0 \
  doctor --state /state
```

---

## Supported Native Connectors (8 Systems + CSV/JSON)

| Platform | Module | Read-Only Integration Scope | Guide |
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

1. **Zero PII in Analytics (`152-FZ`):** Only allowlisted numeric, timestamp, and stage-outcome fields are retained in RAM. Customer names, phones, emails, INN/tax IDs, deal titles, free-text comments, and arbitrary `UF_CRM_*` fields are discarded before SQLite publication.
2. **Tenant-Scoped HMAC Pseudonymization:** Internal CRM entity IDs are transformed into deterministic `HMAC-SHA256` pseudonymous keys using a local `0600` secret salt stored outside the analyst's container mount.
3. **Hardware-Isolated Read-Only MCP (`PRAGMA query_only = ON`):** Exposes strictly `bridge_schema` and restricted `SELECT`-only `bridge_query` over the published SQLite snapshot. Can run with `--read-only --network none`.
4. **Money Spine v1.1 (`INT64` Minor Units):** Parses all monetary amounts via exact `Decimal` into integer minor units (kopeks/cents) with explicit currency codes — reconciling CRM "closed-won" deals against actual settled 1C/ERP bank/cash payments and refunds down to the kopek.

---

## Legal & Author

- **EULA:** [https://kurzemnek.ru/tools/bridge/eula](https://kurzemnek.ru/tools/bridge/eula)
- **Privacy Policy (152-FZ Self-Hosted Architecture):** [https://kurzemnek.ru/tools/bridge/privacy](https://kurzemnek.ru/tools/bridge/privacy)
- **License:** MIT © Valery Kurzemnek ([https://kurzemnek.ru](https://kurzemnek.ru), `v@kurzemnek.ru`)
