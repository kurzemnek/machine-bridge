# Машинный мост 0.8.0 — размещение на наших ресурсах по токену с таймером

## Архитектура и разделение прав

Используются **два системных пользователя** и одна общая группа чтения `machine-bridge-reader`:

| Процесс | Пользователь | Группа | Доступ на диск |
|---|---|---|---|
| `machine-bridge-hosted-auth.service` (`auth-serve`, `:8767`) | `machine-bridge-hosted` | `machine-bridge-reader` | RW `broker/` (`0700`/`0600`), `state/` (`0700`/`0600`), `grants/` (`0750`/`0640`), `share/` (`0750`/`0640`) |
| `machine-bridge-hosted-worker.service` (`hosted-worker-run`) | `machine-bridge-hosted` | `machine-bridge-reader` | RO `grants/`, RW `state/` и `share/` |
| `machine-bridge-hosted-gateway.service` (`hosted-serve`, `:8769`) | `machine-bridge-hosted-reader` | `machine-bridge-reader` | **Только RO** `grants/hosted.sqlite3` и `share/<tenant>/analytics.sqlite3`; `broker/`, `state/` и `/etc/machine-bridge-hosted` физически закрыты (`InaccessiblePaths` + `0700`) |

- В `hosted.sqlite3` хранятся **только** `SHA-256` токенов, UTC-таймеры `expires_at`, `revoked_at` и привязки аккаунтов — никаких OAuth-секретов и proof.
- Все одноразовые OAuth `proof` живут только в `broker/broker.sqlite3`, к которому у шлюза доступа нет.
- Шлюз `hosted-serve` открывает `hosted.sqlite3` строго в режиме SQLite `?mode=ro` (`PRAGMA query_only=ON`), без блокировок записи.

## Подготовка каталогов на сервере

```bash
groupadd --system machine-bridge-reader
useradd --system --no-create-home --gid machine-bridge-reader machine-bridge-hosted
useradd --system --no-create-home --gid machine-bridge-reader machine-bridge-hosted-reader

install -d -m 0700 -o machine-bridge-hosted -g machine-bridge-reader /etc/machine-bridge-hosted
install -d -m 0700 -o machine-bridge-hosted -g machine-bridge-reader /var/lib/machine-bridge-hosted/broker
install -d -m 0700 -o machine-bridge-hosted -g machine-bridge-reader /var/lib/machine-bridge-hosted/state
install -d -m 0750 -o machine-bridge-hosted -g machine-bridge-reader /var/lib/machine-bridge-hosted/grants
install -d -m 0750 -o machine-bridge-hosted -g machine-bridge-reader /var/lib/machine-bridge-hosted/share
```

## Команды оператора

Выполнять от имени `machine-bridge-hosted` с флагом `--group-readable`:

```bash
# Выдать клиенту токен на 30 дней
sudo -u machine-bridge-hosted python3 -I /opt/machine-bridge/releases/0.8.0/machine-bridge.pyz \
  hosted-grant --hosted-db /var/lib/machine-bridge-hosted/grants/hosted.sqlite3 --group-readable \
  create --tenant client_acme --ttl 30d --label "Acme 30d"

# Продлить таймер на 30 дней без смены токена у клиента
sudo -u machine-bridge-hosted python3 -I /opt/machine-bridge/releases/0.8.0/machine-bridge.pyz \
  hosted-grant --hosted-db /var/lib/machine-bridge-hosted/grants/hosted.sqlite3 --group-readable \
  extend --grant hg_... --ttl 30d

# Перевыпустить токен (старый сразу умирает, незавершённый OAuth аннулируется)
sudo -u machine-bridge-hosted python3 -I /opt/machine-bridge/releases/0.8.0/machine-bridge.pyz \
  hosted-grant --hosted-db /var/lib/machine-bridge-hosted/grants/hosted.sqlite3 --group-readable \
  rotate --grant hg_... --ttl 30d

# Мгновенно отозвать токен
sudo -u machine-bridge-hosted python3 -I /opt/machine-bridge/releases/0.8.0/machine-bridge.pyz \
  hosted-grant --hosted-db /var/lib/machine-bridge-hosted/grants/hosted.sqlite3 --group-readable \
  revoke --grant hg_...

# Список всех токенов и остаток времени
sudo -u machine-bridge-hosted python3 -I /opt/machine-bridge/releases/0.8.0/machine-bridge.pyz \
  hosted-grant --hosted-db /var/lib/machine-bridge-hosted/grants/hosted.sqlite3 list
```

## Подключение AI-аналитика клиента

**Вариант A (Streamable HTTP MCP — Codex / Cursor / современные клиенты):**

```json
{
  "mcpServers": {
    "machine-bridge-hosted": {
      "type": "http",
      "url": "https://amo.kurzemnek.ru/mcp",
      "headers": {
        "Authorization": "Bearer ${BRIDGE_HOSTED_TOKEN}"
      }
    }
  }
}
```

**Вариант B (stdio MCP-прокси для клиентов без HTTP MCP):**

```bash
machine-bridge mcp-remote --url https://amo.kurzemnek.ru --token-file ~/.config/machine-bridge/token
```
