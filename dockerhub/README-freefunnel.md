# FreeFunnel (`kurzemnek/freefunnel`) — Open-Source Self-Hosted Messenger Funnels for Telegram & MAX with MCP

[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](https://github.com/kurzemnek/freefunnel/blob/main/LICENSE)
[![Version](https://img.shields.io/badge/version-1.3.0-2563eb.svg)](https://github.com/kurzemnek/freefunnel/releases)
[![MCP Ready](https://img.shields.io/badge/MCP-45%2B%20Tools%20%2B%20FlowSpec-7c3aed.svg)](https://kurzemnek.ru/tools/freefunnel)
[![Docs](https://img.shields.io/badge/Docs-kurzemnek.ru%2Ftools%2Ffreefunnel-4338ca)](https://kurzemnek.ru/tools/freefunnel)

**FreeFunnel (`v1.3.0`, MIT)** is an open-source, **self-hosted messenger funnel and marketing automation platform** for **Telegram** and **MAX** without per-subscriber SaaS fees. Built on PostgreSQL/TimescaleDB, Redis/BullMQ, Next.js, and S3/RustFS (forked from MIT-licensed [ChatbotX Community Edition](https://github.com/ChatbotXIO/ChatbotX) with enterprise modules removed), FreeFunnel adds native **MAX Bot API** support, isolated **Telegram SOCKS5h proxy** routing, **`/p/{slug}` mini-landing pages** with end-to-end `yclid` / Yandex Metrica offline conversion attribution, **webinar calendar slot compression**, signed payment webhooks, and a **45+ tool MCP server (`FlowSpec`)** for Claude Code, Cursor, and Codex.

---

## Canonical Links & Architecture

- **Product Hub & Interactive Documentation:** [https://kurzemnek.ru/tools/freefunnel](https://kurzemnek.ru/tools/freefunnel)
- **Methodology (Machine-Readable Marketing v2.0):** [https://kurzemnek.ru/method](https://kurzemnek.ru/method)
- **Engineering Proof, Verification & Benchmarks:** [https://kurzemnek.ru/proof](https://kurzemnek.ru/proof)
- **Companion Zero-PII CRM/1C SQLite MCP Gateway (Machine Bridge):** [https://kurzemnek.ru/tools/bridge](https://kurzemnek.ru/tools/bridge)
- **Source Code & 1-Command Installer (MIT):** [https://github.com/kurzemnek/freefunnel](https://github.com/kurzemnek/freefunnel)

---

## Supported Tags

All FreeFunnel runtime services are published under `kurzemnek/freefunnel` for fast prebuilt deployment via `deploy/freefunnel/compose.yml`:

- `1.3.0`, `latest` — **Builder & Web UI / API** (`apps/builder/docker/Dockerfile`, also handles `migrate` and `seed` maintenance profiles)
- `1.3.0-worker`, `worker` — **BullMQ Funnel & Broadcast Worker** (`apps/worker/docker/Dockerfile`, Telegram SOCKS5h + MAX + webinar timers)
- `1.3.0-realtime`, `realtime` — **WebSocket Live Inbox Server** (`apps/realtime/docker/Dockerfile`)
- `1.3.0-mcp-server`, `mcp-server` — **MCP Server (`FlowSpec` + 45+ automation tools)** (`apps/mcp-server/docker/Dockerfile`)
- `1.3.0-javascript-executor`, `javascript-executor` — **Sandboxed JS Node Executor** (`apps/javascript-executor/docker/Dockerfile`, `read_only`, `cap_drop: ALL`)

---

## Quick Start (Self-Hosted Deployment)

Minimum recommended VPS: **Ubuntu 22.04 / 24.04 LTS**, **2 vCPU**, **4 GB RAM**, **25 GB NVMe**. Zero license fees, unlimited subscribers, bots, and broadcasts.

### 1. Deploy Full Stack with Prebuilt Docker Hub Images

```bash
git clone https://github.com/kurzemnek/freefunnel.git
cd freefunnel

export BUILDER_IMAGE=kurzemnek/freefunnel:1.3.0
export WORKER_IMAGE=kurzemnek/freefunnel:1.3.0-worker
export REALTIME_IMAGE=kurzemnek/freefunnel:1.3.0-realtime
export MCP_SERVER_IMAGE=kurzemnek/freefunnel:1.3.0-mcp-server
export EXECUTOR_IMAGE=kurzemnek/freefunnel:1.3.0-javascript-executor

# Generate isolated secrets (.env), run migrations, and launch stack
bash deploy/freefunnel/install.sh
```

### 2. Pull Individual Images Directly

```bash
docker pull kurzemnek/freefunnel:1.3.0
docker pull kurzemnek/freefunnel:1.3.0-worker
docker pull kurzemnek/freefunnel:1.3.0-realtime
docker pull kurzemnek/freefunnel:1.3.0-mcp-server
docker pull kurzemnek/freefunnel:1.3.0-javascript-executor
```

---

## Key Capabilities Built for Real-World Revenue Attribution

1. **End-to-End Ad Attribution (`/p/{slug}` Mini-Landings -> Payment -> Yandex Metrica):** Captures full `utm_*`, `yclid`, and `_ym_uid` cookies in PostgreSQL *before* redirecting to Telegram or MAX (bypassing Telegram's 64-byte `start` payload limit), supports 50/50 sticky A/B splits, and pushes verified offline payment conversions back to Yandex Metrica.
2. **Parallel Telegram (`SOCKS5h`) + MAX Messenger Execution:** Applies `TELEGRAM_API_PROXY_URL=socks5h://...` strictly to outbound Telegram Bot API calls and media uploads while keeping MAX (`platform-api.max.ru`), payment webhooks, and Russian CRM integrations on direct low-latency routing.
3. **Webinar Calendar with Automatic Warmup Compression:** Schedules reminders (`-60m`, `-15m`, `Start`, `+5m`) within daytime delivery windows and atomically reschedules queued BullMQ jobs when an event slot changes.
4. **Declarative AI Funnel Authoring via MCP (`FlowSpec`):** Connects Claude Code, Cursor, or Codex to the built-in MCP server (`:3333/mcp/sse`) to compile, validate, and publish multi-step funnels without breaking React Flow canvas coordinates.
5. **Signed Payment & CRM Webhooks:** Built-in cryptographic signature verification for YooKassa, Prodamus, T-Kassa, Robokassa, and GetCourse, plus lead/payment sync with Bitrix24 and amoCRM (pairs cleanly with [Machine Bridge](https://kurzemnek.ru/tools/bridge) for Zero-PII SQLite reconciliation).
6. **Honest Delivery Semantics:** Separates verifiable API acceptance (`sent`), blocks (`403 Forbidden`), and tracked link/button clicks (`clicked`) from unverifiable open claims (`delivery: "unknown"`).

---

## Security Posture

- Hardened containers with `no-new-privileges:true`, internal network isolation for the sandboxed `javascript-executor` (`cap_drop: [ALL]`, `read_only: true`, memory & PID limits), and `127.0.0.1` loopback binding behind Caddy/Nginx TLS.
- **100% Self-Hosted On-Premise:** Subscriber databases, bot tokens, and webhook secrets never leave your server.

---

## License & Author

- **License:** MIT (upstream core © AhaChat LLC / ChatbotX Community Edition; FreeFunnel extensions © Valery Kurzemnek)
- **Author:** Valery Kurzemnek — [https://kurzemnek.ru](https://kurzemnek.ru) (`v@kurzemnek.ru`)
