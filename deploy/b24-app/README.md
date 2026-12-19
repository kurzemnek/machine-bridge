# Bitrix24 Marketplace HTTPS Application Handler (`kurzemnek.machinebridge`)

Изолированный loopback-обработчик (`machine_bridge.b24_app`) для тиражного приложения **«Машинный мост»** в Маркетплейсе Битрикс24. Работает исключительно на стандартной библиотеке Python за TLS reverse proxy Nginx (`https://amo.kurzemnek.ru`).

## Маршруты

| Маршрут | Методы | Назначение |
|---|---|---|
| `/b24/health` | `GET` | JSON-проверка готовности (`{"ok": true, "app_code": "kurzemnek.machinebridge", "version": "0.8.0"}`) |
| `/b24/install` | `GET`, `POST` | Страница установки Битрикс24 с безопасным вызовом `BX24.init(() => BX24.installFinish())` и корректным `200` вне iframe |
| `/b24/handler` | `GET`, `POST` | Основной iframe-экран приложения в Битрикс24 (режимы «На своих ресурсах» и «На наших ресурсах» по токену `mbh_...`) |
| `/b24/settings` | `GET`, `POST` | Экран настроек приложения в Битрикс24 |
| `/b24/oauth-callback` | `GET` | Приёмник OAuth-перенаправления Битрикс24 (валидирует `code`, `domain`, `member_id`, `state`, не выводит `code` в HTML) |
| `/b24/probe` | `POST` | Опциональная read-only проверка `app.info.json` (JSON, 5 с таймаут, без редиректов/прокси, не сохраняет и не логирует `AUTH_ID`) |

## Гарантии безопасности

- **Без логов секретов:** `log_message`, `log_error` и `handle_error` заглушены; `StandardOutput=null` и `StandardError=null` в systemd; `access_log off` в Nginx. `AUTH_ID`, `REFRESH_ID`, `APP_SID`, OAuth `code` и `client_secret` никогда не попадают в HTML, JSON, заголовки, логи и исключения (`__context__ is None`).
- **Строгий `Host` и размер тела:** принимается только `amo.kurzemnek.ru` (или настроенный в `public_origin` / `allowed_hosts`). Тело POST ограничено `32 KiB` (`413 Payload Too Large` при превышении), `Transfer-Encoding` отклоняется.
- **Защита от XSS и кликджекинга:** `DOMAIN` проверяется строгим FQDN-регулярным выражением, `member_id` — строгим алфавитно-цифровым форматом, весь вывод экранируется `html.escape`. На всех ответах выставляется строгий `Content-Security-Policy` с `frame-ancestors` только для официальных доменов `*.bitrix24.{ru,by,kz,com,tech}`.
- **Приватная конфигурация `0600`:** загружается через `read_private_json` (`O_NOFOLLOW`, регулярный файл, права `0600`, запрет дубликатов ключей и `NaN`).

## Файл конфигурации `/etc/machine-bridge-auth/b24-app.json`

Создайте файл от имени `root` с владельцем `machine-bridge-auth:machine-bridge-auth` и правами `0600`:

```bash
install -m 0600 -o machine-bridge-auth -g machine-bridge-auth /dev/null /etc/machine-bridge-auth/b24-app.json
```

Пример содержимого (значения `client_id` и `client_secret` из партнёрского кабинета Битрикс24):

```json
{
  "app_code": "kurzemnek.machinebridge",
  "client_id": "app.REPLACE_ME",
  "client_secret": "REPLACE_ME",
  "public_origin": "https://amo.kurzemnek.ru"
}
```

## Установка systemd-юнита и Nginx

> **Примечание о порте `8769`:** по умолчанию обработчик слушает `127.0.0.1:8769`. Если на том же сервере уже запущен `machine-bridge-hosted-gateway.service` на `127.0.0.1:8769`, выделите одному из сервисов отдельный loopback-порт (флаг `--port` в юните и соответствующий `proxy_pass` в Nginx).

1. Установите пакет `machine-bridge` в изолированное окружение `/opt/machine-bridge/venv` (или обновите путь в `ExecStart`):
   ```bash
   python3 -m venv /opt/machine-bridge/venv
   /opt/machine-bridge/venv/bin/pip install --no-deps /opt/machine-bridge
   ```
2. Установите и включите сервис:
   ```bash
   install -m 0644 deploy/b24-app/machine-bridge-b24-app.service /etc/systemd/system/machine-bridge-b24-app.service
   systemctl daemon-reload
   systemctl enable --now machine-bridge-b24-app.service
   systemctl status machine-bridge-b24-app.service --no-pager
   ```
3. Подключите маршруты в Nginx (`amo.kurzemnek.ru`):
   ```bash
   install -m 0644 deploy/b24-app/b24-nginx-locations.conf /etc/nginx/snippets/machine-bridge-b24-locations.conf
   # Внутри server {} блока amo.kurzemnek.ru добавьте:
   #   include /etc/nginx/snippets/machine-bridge-b24-locations.conf;
   nginx -t && systemctl reload nginx
   ```

## Проверка после запуска

```bash
# Локальная проверка loopback-сервера (с обязательным заголовком Host):
curl -sS -H 'Host: amo.kurzemnek.ru' http://127.0.0.1:8769/b24/health

# Проверка через HTTPS на публичном домене:
curl -sS -i https://amo.kurzemnek.ru/b24/health
curl -sS -D - -o /dev/null https://amo.kurzemnek.ru/b24/install
```

Для запуска из исходников в локальной разработке:

```bash
PYTHONPATH=src .venv/bin/python -m machine_bridge.b24_app --host 127.0.0.1 --port 8769 --allow-loopback-host
```
