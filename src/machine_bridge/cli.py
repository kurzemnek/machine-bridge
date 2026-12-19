"""Operator CLI. Credentials/import/sync are never exposed as analyst tools."""

from __future__ import annotations

import argparse
import json
import os
import stat
import sys
from decimal import Decimal
from pathlib import Path

from .errors import BridgeError

MAX_INPUT = 16 * 1024 * 1024


def _read_bytes(path: Path) -> bytes:
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(descriptor, "rb") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise BridgeError("input_invalid")
            data = stream.read(MAX_INPUT + 1)
        if len(data) > MAX_INPUT:
            raise BridgeError("input_too_large")
        return data
    except OSError:
        raise BridgeError("input_invalid") from None


def _read_json(path: Path) -> dict:
    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError
            result[key] = value
        return result
    def invalid(_):
        raise ValueError
    try:
        result = json.loads(_read_bytes(path), parse_float=Decimal,
                            object_pairs_hook=pairs, parse_constant=invalid)
        if not isinstance(result, dict):
            raise BridgeError("input_invalid")
        return result
    except (ValueError, UnicodeError, RecursionError):
        raise BridgeError("input_invalid") from None


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="machine-bridge", description="Машинный мост — локальный пилот")
    commands = parser.add_subparsers(dest="command", required=True)
    demo = commands.add_parser("demo", help="Прогнать синтетический пример и три контрольных запроса")
    demo.add_argument("--state", type=Path, default=Path(".bridge-state"))
    ingest = commands.add_parser("import", help="Импортировать полный снимок согласованного формата")
    ingest.add_argument("--state", type=Path, required=True)
    ingest.add_argument("--tenant", required=True)
    ingest.add_argument("--file", type=Path, required=True)
    commands.add_parser("package-schema", help="Машиночитаемая схема ручного пакета v1")
    backup = commands.add_parser("backup-create", help="Приватная копия одной установки без OAuth-токенов")
    backup.add_argument("--state", type=Path, required=True)
    backup.add_argument("--tenant", required=True)
    backup.add_argument("--out", type=Path, required=True)
    restore = commands.add_parser("backup-restore", help="Восстановить в новый каталог; live потребует повторного входа")
    restore.add_argument("--file", type=Path, required=True)
    restore.add_argument("--state", type=Path, required=True)
    restore.add_argument("--tenant")
    restore.add_argument(
        "--mode",
        choices=["demo", "manual", "live", "bitrix24", "onec",
                 "getcourse", "moysklad", "retailcrm", "yclients", "megaplan"],
    )
    share = commands.add_parser("share-publish", help="Опубликовать отдельную БД для изолированного аналитика")
    share.add_argument("--state", type=Path, required=True)
    share.add_argument("--tenant", required=True)
    share.add_argument("--destination", type=Path, required=True)
    cloud = commands.add_parser("cloud-serve", help="Контейнер обработчика из комплекта своих ресурсов")
    cloud.add_argument("--state", type=Path, required=True)
    cloud.add_argument("--tenant", required=True)
    cloud.add_argument("--mode", choices=["demo", "manual", "live"], required=True)
    cloud.add_argument("--share", type=Path, required=True)
    cloud.add_argument("--client-config", type=Path, required=True)
    cloud.add_argument("--panel-port", type=int, default=8766)
    cloud.add_argument("--interval", type=int, default=900)
    cloud.add_argument("--auth-origin")
    for name in ("package-validate", "package-import", "csv-inspect", "csv-import"):
        command = commands.add_parser(name, help={
            "package-validate": "Проверить нейтральный пакет без публикации",
            "package-import": "Проверить и опубликовать полный ручной пакет",
            "csv-inspect": "Проверить CSV без вывода исходных значений",
            "csv-import": "Загрузить CSV по явной карте колонок и этапов",
        }[name])
        command.add_argument("--file", type=Path, required=True)
        if name in {"package-import", "csv-import"}:
            command.add_argument("--state", type=Path, required=True)
            command.add_argument("--tenant", required=True)
        if name == "csv-import":
            command.add_argument("--mapping", type=Path, required=True)
        if name == "csv-inspect":
            command.add_argument("--delimiter", choices=[";", ",", "\t"], default=";")
    query = commands.add_parser("query", help="Операторская проверка разрешённого SELECT")
    query.add_argument("--database", type=Path, required=True)
    query.add_argument("--sql", required=True)
    schema = commands.add_parser("schema", help="Схема и свежесть опубликованной витрины")
    schema.add_argument("--database", type=Path, required=True)
    mcp = commands.add_parser("mcp", help="Запустить stdio MCP только над выбранной витриной")
    mcp.add_argument("--database", type=Path, required=True)
    mcp_remote = commands.add_parser("mcp-remote", help="Запустить stdio MCP-прокси к удалённому hosted-шлюзу по токену")
    mcp_remote.add_argument("--url", required=True)
    mcp_remote.add_argument("--token-file", type=Path)
    hgrant = commands.add_parser("hosted-grant", help="Оператор: управление временными токенами доступа к hosted-серверу")
    hgrant.add_argument("--hosted-db", type=Path, required=True)
    hgrant.add_argument("--group-readable", action="store_true",
                        help="Разрешить чтение БД грантов группе изолированного reader-сервиса (0640)")
    hgrant_sub = hgrant.add_subparsers(dest="grant_action", required=True)
    hg_create = hgrant_sub.add_parser("create", help="Выпустить токен с таймером смерти")
    hg_create.add_argument("--tenant", required=True)
    hg_create.add_argument("--ttl", help="Срок жизни токена, например 30m, 24h, 7d, 30d")
    hg_create.add_argument("--expires-at", help="Точный UTC-дедлайн YYYY-MM-DDTHH:MM:SSZ")
    hg_create.add_argument("--account-id", type=int)
    hg_create.add_argument("--subdomain")
    hg_create.add_argument("--currency", choices=["RUB", "USD", "EUR"])
    hg_create.add_argument("--label", default="")
    hg_create.add_argument("--max-qpm", type=int, default=60)
    hg_list = hgrant_sub.add_parser("list", help="Список всех грантов и оставшегося времени")
    hg_list.add_argument("--status", choices=["active", "expired", "revoked"])
    hg_inspect = hgrant_sub.add_parser("inspect", help="Статус одного гранта")
    hg_inspect.add_argument("--grant", required=True)
    hg_extend = hgrant_sub.add_parser("extend", help="Продлить таймер токена без смены ключа")
    hg_extend.add_argument("--grant", required=True)
    hg_extend.add_argument("--ttl")
    hg_extend.add_argument("--expires-at")
    hg_rotate = hgrant_sub.add_parser("rotate", help="Перевыпустить токен (старый сразу умирает)")
    hg_rotate.add_argument("--grant", required=True)
    hg_rotate.add_argument("--ttl")
    hg_rotate.add_argument("--expires-at")
    hg_revoke = hgrant_sub.add_parser("revoke", help="Мгновенно отозвать токен")
    hg_revoke.add_argument("--grant", required=True)
    hg_connect = hgrant_sub.add_parser("connect", help="Активировать грант для привязанного источника (Битрикс24, 1С, manual)")
    hg_connect.add_argument("--grant", required=True)
    hg_connect.add_argument("--currency", choices=["RUB", "USD", "EUR"])
    hserve = commands.add_parser("hosted-serve", help="Запустить HTTPS/loopback шлюз аналитика и MCP по токенам")
    hserve.add_argument("--hosted-db", type=Path, required=True)
    hserve.add_argument("--share", type=Path, required=True)
    hserve.add_argument("--host", required=True, help="Ожидаемый HTTP Host за TLS proxy (например amo.kurzemnek.ru)")
    hserve.add_argument("--port", type=int, default=8769)
    for name, help_text in [
        ("hosted-worker-sync", "Один проход синхронизации активных hosted-клиентов (истёкшие пропускаются)"),
        ("hosted-worker-run", "Постоянный цикл синхронизации активных hosted-клиентов"),
    ]:
        hw = commands.add_parser(name, help=help_text)
        hw.add_argument("--hosted-db", type=Path, required=True)
        hw.add_argument("--state", type=Path, required=True)
        hw.add_argument("--share", type=Path, required=True)
        hw.add_argument("--interval", type=int, default=900)
        hw.add_argument("--reader-group-readable", action="store_true",
                        help="Публиковать share/<tenant>/analytics.sqlite3 с правами 0640 для отдельного reader")
        if name == "hosted-worker-run":
            hw.add_argument("--poll", type=int, default=60)
    hcfg = commands.add_parser("hosted-config", help="Сгенерировать MCP-конфиг клиента для подключения по токену")
    hcfg.add_argument("--url", required=True)
    hcfg.add_argument("--mode", choices=["http", "stdio"], default="http")
    hcfg.add_argument("--token-file")
    tokens = commands.add_parser("install-test-tokens", help="Только разработчик: сохранить токены тестовой интеграции из приватного файла")
    tokens.add_argument("--state", type=Path, required=True)
    tokens.add_argument("--tenant", required=True)
    tokens.add_argument("--file", type=Path, required=True)
    sync = commands.add_parser("sync", help="Загрузить полный снимок amoCRM через API")
    sync.add_argument("--state", type=Path, required=True)
    sync.add_argument("--tenant", required=True)
    sync.add_argument("--subdomain", required=True)
    sync.add_argument("--client-id", required=True)
    sync.add_argument("--redirect-uri", required=True)
    sync.add_argument("--currency", choices=["RUB", "USD", "EUR"], required=True)
    for name, help_text in [
        ("auth-serve", "Локальный OAuth-сервис за будущим HTTPS proxy"),
        ("auth-invite", "Оператор: выпустить приватное одноразовое приглашение"),
    ]:
        command = commands.add_parser(name, help=help_text)
        command.add_argument("--config", type=Path, required=True)
        command.add_argument("--database", type=Path, required=True)
        if name == "auth-serve":
            command.add_argument("--port", type=int, default=8765)
            command.add_argument("--pairing-policy", type=Path)
            command.add_argument("--hosted-db", type=Path)
            command.add_argument("--hosted-state", type=Path)
            command.add_argument("--hosted-share", type=Path)
            command.add_argument("--hosted-interval", type=int, default=900)
            command.add_argument("--hosted-group-readable", action="store_true")
        else:
            command.add_argument("--subdomain", required=True)
            command.add_argument("--tenant", required=True)
            command.add_argument("--currency", choices=["RUB", "USD", "EUR"], required=True)
            command.add_argument("--out", type=Path, required=True)
    claim = commands.add_parser("auth-claim", help="Обработчик: получить доступ по приватному приглашению")
    claim.add_argument("--invitation", type=Path, required=True)
    claim.add_argument("--state", type=Path, required=True)
    installed = commands.add_parser("sync-installed", help="Обновить витрину по проверенной привязке amoCRM")
    installed.add_argument("--state", type=Path, required=True)
    installed.add_argument("--tenant", required=True)
    setup = commands.add_parser("setup", help="Открыть приватную локальную панель подключения")
    setup.add_argument("--state", type=Path, default=Path(".bridge-client"))
    setup.add_argument("--tenant")
    setup.add_argument("--mode", choices=["demo", "live", "manual"], default="demo")
    setup.add_argument("--interval", type=int, default=900)
    setup.add_argument("--auth-origin")
    setup.add_argument("--port", type=int, default=8766)
    setup.add_argument("--open-browser", action="store_true")
    for name, help_text in [
        ("worker-init", "Настроить регулярное обновление выбранной витрины"),
        ("worker-status", "Показать статус обновления без исходных данных"),
        ("worker-sync", "Выполнить одну проверяемую загрузку"),
        ("worker-run", "Запустить обновление в переднем плане, без журналов запросов"),
    ]:
        command = commands.add_parser(name, help=help_text)
        command.add_argument("--state", type=Path, required=True)
        command.add_argument("--tenant", required=True)
        if name == "worker-init":
            command.add_argument(
                "--mode",
                choices=["demo", "live", "manual", "bitrix24", "onec",
                         "getcourse", "moysklad", "retailcrm", "yclients", "megaplan"],
                required=True,
            )
            command.add_argument("--interval", type=int, default=900)
    b24_bind = commands.add_parser("b24-bind", help="Привязать портал Битрикс24 (вебхук или OAuth 2.0)")
    b24_bind.add_argument("--state", type=Path, required=True)
    b24_bind.add_argument("--tenant", required=True)
    b24_bind.add_argument("--settings", type=Path, required=True)
    b24_bind.add_argument("--credentials", type=Path, required=True)
    b24_bind.add_argument("--update", action="store_true")
    b24_sync = commands.add_parser("b24-sync", help="Загрузить полный проверенный снимок Битрикс24")
    b24_sync.add_argument("--state", type=Path, required=True)
    b24_sync.add_argument("--tenant", required=True)
    b24_imp = commands.add_parser("b24-import", help="Опубликовать полный проверенный снимок Битрикс24 из файла")
    b24_imp.add_argument("--state", type=Path, required=True)
    b24_imp.add_argument("--tenant", required=True)
    b24_imp.add_argument("--file", type=Path, required=True)
    commands.add_parser("onec-presets", help="Показать встроенные профили метаданных конфигураций 1С")
    onec_bind = commands.add_parser("onec-bind", help="Привязать информационную базу 1С (OData v3 или файловый экспорт)")
    onec_bind.add_argument("--state", type=Path, required=True)
    onec_bind.add_argument("--tenant", required=True)
    onec_bind.add_argument("--settings", type=Path, required=True)
    onec_bind.add_argument("--credentials", type=Path)
    onec_bind.add_argument("--update", action="store_true")
    onec_sync = commands.add_parser("onec-sync", help="Загрузить полный снимок 1С через стандартный OData v3")
    onec_sync.add_argument("--state", type=Path, required=True)
    onec_sync.add_argument("--tenant", required=True)
    onec_imp = commands.add_parser("onec-import", help="Импортировать регламентную файловую выгрузку 1С")
    onec_imp.add_argument("--state", type=Path, required=True)
    onec_imp.add_argument("--tenant", required=True)
    onec_imp.add_argument("--file", type=Path, required=True)
    onec_pay = commands.add_parser("onec-payments-normalize", help="Преобразовать платежи и возвраты 1С в пакет Money Spine v1.1 без ПДн")
    onec_pay.add_argument("--file", type=Path, required=True)
    onec_pay.add_argument("--links", type=Path, required=True)
    onec_pay.add_argument("--currencies", type=Path,
                          help="Необязательная карта валют {Ref_Key: Code} или выгрузка Catalog_Валюты")
    onec_pay.add_argument("--currency", choices=["RUB", "USD", "EUR"], required=True)
    onec_pay.add_argument("--timezone", required=True)
    onec_pay.add_argument("--snapshot-at", required=True)
    onec_pay.add_argument(
        "--target-source",
        choices=["amocrm", "bitrix24", "onec", "getcourse", "moysklad",
                 "retailcrm", "yclients", "megaplan", "manual"],
        required=True,
    )
    onec_pay.add_argument("--target-binding", required=True, help="ID аккаунта, scope, ib_pin или member_id:domain")
    for prefix, label, optional_creds in [
        ("gc", "GetCourse (Export API или файловый/вебхук экспорт)", True),
        ("ms", "МойСклад (JSON API remap/1.2)", False),
        ("rcrm", "RetailCRM (REST API v5)", False),
        ("yc", "YCLIENTS (REST API v1/v2)", False),
        ("mp", "Мегаплан (REST API v3)", False),
    ]:
        p_bind = commands.add_parser(f"{prefix}-bind", help=f"Привязать источник {label}")
        p_bind.add_argument("--state", type=Path, required=True)
        p_bind.add_argument("--tenant", required=True)
        p_bind.add_argument("--settings", type=Path, required=True)
        p_bind.add_argument("--credentials", type=Path, required=not optional_creds)
        p_bind.add_argument("--update", action="store_true")
        p_sync = commands.add_parser(f"{prefix}-sync", help=f"Загрузить полный проверенный снимок {label}")
        p_sync.add_argument("--state", type=Path, required=True)
        p_sync.add_argument("--tenant", required=True)
        p_imp = commands.add_parser(f"{prefix}-import", help=f"Опубликовать полный снимок {label} из файла")
        p_imp.add_argument("--state", type=Path, required=True)
        p_imp.add_argument("--tenant", required=True)
        p_imp.add_argument("--file", type=Path, required=True)
    spine_imp = commands.add_parser("spine-import", help="Опубликовать Money Spine v1.1 (реальные оплаты и переходы этапов)")
    spine_imp.add_argument("--state", type=Path, required=True)
    spine_imp.add_argument("--tenant", required=True)
    spine_imp.add_argument("--file", type=Path, required=True)
    spine_rec = commands.add_parser("spine-reconcile", help="Сверка выигранных сделок CRM с фактическими оплатами и возвратами")
    spine_rec.add_argument("--database", type=Path, required=True)
    spine_rec.add_argument("--vat-mode", choices=["excl", "incl", "none"])
    spine_dur = commands.add_parser("spine-durations", help="Медиана и распределение времени сделок на этапах")
    spine_dur.add_argument("--database", type=Path, required=True)
    spine_dur.add_argument("--pipeline")
    doc = commands.add_parser("doctor", help="Безопасная read-only диагностика установки, прав и схемы без утечки данных")
    doc.add_argument("--state", type=Path, required=True)
    doc.add_argument("--hosted-db", type=Path)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        from .analyst import Analyst
        from .core import analytics_path, ingest_snapshot, private_directory
        if args.command == "demo":
            from .demo import run_demo
            result = run_demo(args.state)
            code = 0 if result["passed"] else 1
        elif args.command == "backup-create":
            from .backup import backup_tenant
            result = backup_tenant(args.state, args.tenant, args.out)
            code = 0
        elif args.command == "backup-restore":
            from .backup import restore_tenant
            result = restore_tenant(args.file, args.state, expected_tenant=args.tenant, expected_mode=args.mode)
            code = 0
        elif args.command == "share-publish":
            from .share import publish_share
            result = publish_share(args.state, args.tenant, args.destination)
            code = 0
        elif args.command == "cloud-serve":
            from .cloud import serve_cloud
            serve_cloud(args.state, args.tenant, mode=args.mode, share=args.share, client_config=args.client_config,
                        panel_port=args.panel_port, interval_seconds=args.interval, auth_origin=args.auth_origin)
            return 0
        elif args.command == "import":
            result = ingest_snapshot(args.state, args.tenant, _read_json(args.file))
            code = 0
        elif args.command == "package-schema":
            from importlib.resources import files
            result = json.loads(files("machine_bridge").joinpath("data/manual-snapshot-v1.schema.json").read_text())
            code = 0
        elif args.command in {"package-validate", "package-import", "csv-inspect", "csv-import"}:
            from .package import validate_package
            from .runtime import import_manual
            from .manual_csv import inspect_csv, csv_to_package
            if args.command == "csv-inspect":
                result = inspect_csv(_read_bytes(args.file), delimiter=args.delimiter)
            else:
                package = (csv_to_package(_read_bytes(args.file), _read_json(args.mapping))
                           if args.command == "csv-import" else _read_json(args.file))
                result = (validate_package(package) if args.command == "package-validate"
                          else import_manual(args.state, args.tenant, package))
            code = 0
        elif args.command == "query":
            result = Analyst(args.database).query(args.sql)
            code = 0
        elif args.command == "schema":
            result = Analyst(args.database).schema()
            code = 0
        elif args.command == "mcp":
            from .mcp_server import serve
            serve(args.database)
            return 0
        elif args.command == "mcp-remote":
            from .mcp_remote import serve_remote
            serve_remote(args.url, token_file=args.token_file)
            return 0
        elif args.command == "hosted-grant":
            from .hosted import HostedStore
            store = HostedStore(
                args.hosted_db,
                read_only=(args.grant_action in {"list", "inspect"}),
                group_readable=args.group_readable,
            )
            if args.grant_action == "create":
                result = store.create_grant(
                    args.tenant, ttl=args.ttl, expires_at=args.expires_at,
                    account_id=args.account_id, subdomain=args.subdomain,
                    currency=args.currency, label=args.label,
                    max_queries_per_minute=args.max_qpm,
                )
            elif args.grant_action == "list":
                result = {"ok": True, "grants": store.list_grants(status=args.status)}
            elif args.grant_action == "inspect":
                result = store.inspect_grant(args.grant)
            elif args.grant_action == "extend":
                result = store.extend_grant(args.grant, ttl=args.ttl, expires_at=args.expires_at)
            elif args.grant_action == "rotate":
                result = store.rotate_grant(args.grant, ttl=args.ttl, expires_at=args.expires_at)
            elif args.grant_action == "connect":
                result = store.connect_grant(args.grant, currency=args.currency)
            else:
                result = store.revoke_grant(args.grant)
            code = 0
        elif args.command == "hosted-serve":
            from .hosted import HostedStore
            from .hosted_gateway import make_hosted_gateway
            store = HostedStore(args.hosted_db, read_only=True)
            server = make_hosted_gateway(store, args.share, args.host, port=args.port)
            try:
                server.serve_forever(poll_interval=0.5)
            except KeyboardInterrupt:
                pass
            finally:
                server.server_close()
            return 0
        elif args.command in {"hosted-worker-sync", "hosted-worker-run"}:
            from .hosted import HostedStore
            from .hosted_runtime import HostedRuntime
            store = HostedStore(args.hosted_db, read_only=True)
            runtime = HostedRuntime(
                store, args.state, args.share,
                interval_seconds=args.interval,
                reader_group_readable=args.reader_group_readable,
            )
            if args.command == "hosted-worker-sync":
                result = runtime.sync_all()
                code = 0 if result["failed"] == 0 else 2
            else:
                try:
                    runtime.serve(poll_seconds=args.poll)
                except KeyboardInterrupt:
                    pass
                return 0
        elif args.command == "hosted-config":
            from .hosted_gateway import hosted_mcp_configuration
            result = hosted_mcp_configuration(args.url, mode=args.mode, token_file=args.token_file)
            code = 0
        elif args.command in {"auth-invite", "auth-serve"}:
            from .oauth import OAuthBroker
            from .private_files import read_private_json
            config = read_private_json(args.config)
            if set(config) != {"client_id", "client_secret", "redirect_uri"}:
                raise BridgeError("oauth_configuration_invalid")
            broker = OAuthBroker(args.database, **config)
            if args.command == "auth-invite":
                from .worker import create_invitation
                result = create_invitation(broker, args.subdomain, args.tenant, args.currency, args.out)
                code = 0
            else:
                from .auth_http import make_server
                pairing = None
                hosted_store = None
                hosted_runtime = None
                hosted_flags = (args.hosted_db, args.hosted_state, args.hosted_share)
                if any(flag is not None for flag in hosted_flags):
                    if not all(flag is not None for flag in hosted_flags):
                        raise BridgeError("hosted_configuration_invalid")
                    from .hosted import HostedStore
                    from .hosted_runtime import HostedRuntime
                    hosted_store = HostedStore(args.hosted_db, group_readable=args.hosted_group_readable)
                    hosted_runtime = HostedRuntime(
                        hosted_store, args.hosted_state, args.hosted_share,
                        interval_seconds=args.hosted_interval,
                        reader_group_readable=args.hosted_group_readable,
                    )
                if args.pairing_policy is not None or hosted_store is not None:
                    from .pairing import PairingService
                    accounts = {}
                    if args.pairing_policy is not None:
                        policy = read_private_json(args.pairing_policy)
                        if set(policy) != {"accounts"}:
                            raise BridgeError("pairing_policy_invalid")
                        accounts = policy["accounts"]
                    pairing = PairingService(broker, accounts, hosted_store=hosted_store)
                server = make_server(
                    broker, config["redirect_uri"], port=args.port,
                    pairing=pairing, hosted_runtime=hosted_runtime,
                )
                try:
                    server.serve_forever(poll_interval=0.5)
                except KeyboardInterrupt:
                    pass
                finally:
                    server.server_close()
                return 0
        elif args.command == "auth-claim":
            from .worker import claim_installation
            result = claim_installation(args.invitation, args.state)
            code = 0
        elif args.command == "sync-installed":
            from .worker import sync_installed
            result = sync_installed(args.state, args.tenant)
            code = 0
        elif args.command == "setup":
            from .setup_web import serve_setup
            serve_setup(args.state, args.tenant or ("demo" if args.mode == "demo" else "pilot"),
                        mode=args.mode, interval_seconds=args.interval,
                        auth_origin=args.auth_origin, port=args.port, open_browser=args.open_browser)
            return 0
        elif args.command.startswith("worker-"):
            from .runtime import initialize_runtime, runtime_status, run_once, serve_worker
            if args.command == "worker-init":
                result = initialize_runtime(args.state, args.tenant, mode=args.mode, interval_seconds=args.interval)
            elif args.command == "worker-status":
                result = runtime_status(args.state, args.tenant)
            elif args.command == "worker-sync":
                result = run_once(args.state, args.tenant)
            else:
                try:
                    serve_worker(args.state, args.tenant)
                except KeyboardInterrupt:
                    pass
                return 0
            code = 2 if result["phase"] in {"error", "unconfigured"} else 0
        elif args.command == "b24-bind":
            from .bitrix24 import bind_bitrix24
            result = bind_bitrix24(args.state, args.tenant, _read_json(args.settings),
                                   _read_json(args.credentials), update=args.update)
            code = 0
        elif args.command == "b24-sync":
            from .bitrix24 import sync_bitrix24
            result = sync_bitrix24(args.state, args.tenant)
            code = 0
        elif args.command == "b24-import":
            from .bitrix24 import publish_snapshot
            result = publish_snapshot(args.state, args.tenant, _read_json(args.file))
            code = 0
        elif args.command == "onec-presets":
            from .onec import PRESETS
            result = {"ok": True, "presets": PRESETS}
            code = 0
        elif args.command == "onec-bind":
            from .onec import bind_onec
            creds = _read_json(args.credentials) if args.credentials is not None else None
            result = bind_onec(args.state, args.tenant, _read_json(args.settings), creds, update=args.update)
            code = 0
        elif args.command == "onec-sync":
            from .onec import sync_onec
            result = sync_onec(args.state, args.tenant)
            code = 0
        elif args.command == "onec-import":
            from .runtime import import_onec_runtime
            result = import_onec_runtime(args.state, args.tenant, _read_json(args.file))
            code = 0
        elif args.command == "onec-payments-normalize":
            from .onec import normalize_onec_payments
            raw_payload = _read_json(args.file)
            docs = raw_payload.get("documents", raw_payload.get("value"))
            if not isinstance(docs, list):
                raise BridgeError("input_invalid")
            currencies_map = None
            raw_currencies = None
            if args.currencies is not None:
                c_doc = _read_json(args.currencies)
                raw_currencies = c_doc.get("currencies", c_doc.get("value", c_doc))
            elif "currencies" in raw_payload:
                raw_currencies = raw_payload["currencies"]
            if raw_currencies is not None:
                if isinstance(raw_currencies, dict):
                    if not all(isinstance(k, str) and isinstance(v, str)
                               for k, v in raw_currencies.items()):
                        raise BridgeError("input_invalid")
                    currencies_map = dict(raw_currencies)
                elif isinstance(raw_currencies, list):
                    currencies_map = {}
                    for entry in raw_currencies:
                        if not isinstance(entry, dict):
                            raise BridgeError("input_invalid")
                        if entry.get("DeletionMark") is True:
                            continue
                        ref = entry.get("Ref_Key", entry.get("id"))
                        code_val = entry.get("Code", entry.get("КодВалюты", entry.get("code")))
                        if not isinstance(ref, str) or not isinstance(code_val, str):
                            raise BridgeError("input_invalid")
                        currencies_map[ref] = code_val
                else:
                    raise BridgeError("input_invalid")
            target_binding: str | int | dict = args.target_binding
            if args.target_source == "amocrm":
                if not args.target_binding.isdigit():
                    raise BridgeError("input_invalid")
                target_binding = int(args.target_binding)
            elif args.target_source == "bitrix24" and ":" in args.target_binding:
                member_id, domain = args.target_binding.split(":", 1)
                target_binding = {"member_id": member_id, "domain": domain}
            result = normalize_onec_payments(
                docs, deal_links=_read_json(args.links), currency=args.currency,
                source_timezone=args.timezone, snapshot_at=args.snapshot_at,
                target_source=args.target_source, target_binding=target_binding,
                currencies=currencies_map,
            )
            code = 0
        elif args.command in {"gc-bind", "gc-sync", "gc-import"}:
            from .getcourse import bind_getcourse, sync_getcourse
            from .runtime import import_getcourse_runtime
            if args.command == "gc-bind":
                creds = _read_json(args.credentials) if args.credentials is not None else None
                result = bind_getcourse(args.state, args.tenant, _read_json(args.settings), creds, update=args.update)
            elif args.command == "gc-sync":
                result = sync_getcourse(args.state, args.tenant)
            else:
                result = import_getcourse_runtime(args.state, args.tenant, _read_json(args.file))
            code = 0
        elif args.command in {"ms-bind", "ms-sync", "ms-import"}:
            from .moysklad import bind_moysklad, publish_snapshot as ms_publish, sync_moysklad
            if args.command == "ms-bind":
                result = bind_moysklad(args.state, args.tenant, _read_json(args.settings),
                                       _read_json(args.credentials), update=args.update)
            elif args.command == "ms-sync":
                result = sync_moysklad(args.state, args.tenant)
            else:
                result = ms_publish(args.state, args.tenant, _read_json(args.file))
            code = 0
        elif args.command in {"rcrm-bind", "rcrm-sync", "rcrm-import"}:
            from .retailcrm import bind_retailcrm, publish_snapshot as rcrm_publish, sync_retailcrm
            if args.command == "rcrm-bind":
                result = bind_retailcrm(args.state, args.tenant, _read_json(args.settings),
                                        _read_json(args.credentials), update=args.update)
            elif args.command == "rcrm-sync":
                result = sync_retailcrm(args.state, args.tenant)
            else:
                result = rcrm_publish(args.state, args.tenant, _read_json(args.file))
            code = 0
        elif args.command in {"yc-bind", "yc-sync", "yc-import"}:
            from .yclients import bind_yclients, publish_snapshot as yc_publish, sync_yclients
            if args.command == "yc-bind":
                result = bind_yclients(args.state, args.tenant, _read_json(args.settings),
                                       _read_json(args.credentials), update=args.update)
            elif args.command == "yc-sync":
                result = sync_yclients(args.state, args.tenant)
            else:
                result = yc_publish(args.state, args.tenant, _read_json(args.file))
            code = 0
        elif args.command in {"mp-bind", "mp-sync", "mp-import"}:
            from .megaplan import bind_megaplan, publish_snapshot as mp_publish, sync_megaplan
            if args.command == "mp-bind":
                result = bind_megaplan(args.state, args.tenant, _read_json(args.settings),
                                       _read_json(args.credentials), update=args.update)
            elif args.command == "mp-sync":
                result = sync_megaplan(args.state, args.tenant)
            else:
                result = mp_publish(args.state, args.tenant, _read_json(args.file))
            code = 0
        elif args.command == "spine-import":
            from .money_spine import ingest_spine
            result = ingest_spine(args.state, args.tenant, _read_json(args.file))
            code = 0
        elif args.command == "spine-reconcile":
            from .money_spine import reconcile_won_vs_paid
            result = reconcile_won_vs_paid(args.database, vat_mode=args.vat_mode)
            code = 0
        elif args.command == "spine-durations":
            from .money_spine import compute_stage_durations
            result = compute_stage_durations(args.database, pipeline_id=args.pipeline)
            code = 0
        elif args.command == "doctor":
            from .doctor import run_doctor
            result = run_doctor(args.state, hosted_db=args.hosted_db)
            code = 0 if result["ok"] else 2
        elif args.command in {"sync", "install-test-tokens"}:
            from .amocrm import AmoClient, save_tokens
            from .runtime import (_configuration as runtime_configuration,
                                  _existing_private, _has_foreign_markers,
                                  _lock as runtime_lock)
            # analytics_path validates tenant before any credential path is built.
            analytics_path(args.state, args.tenant)
            _existing_private(args.state, args.tenant)
            private = private_directory(args.state, args.tenant)
            with runtime_lock(private):
                runtime_cfg = runtime_configuration(private, args.tenant)
                if (runtime_cfg is not None and runtime_cfg["mode"] != "live"
                        or _has_foreign_markers(private, "live")):
                    raise BridgeError("installation_tenant_in_use")
                token_path = private / "tokens.json"
                if args.command == "install-test-tokens":
                    save_tokens(token_path, _read_json(args.file))
                    result = {"ok": True, "tokens_installed": True}
                else:
                    client = AmoClient(args.subdomain, args.client_id, args.redirect_uri,
                                       token_path, currency=args.currency)
                    result = ingest_snapshot(args.state, args.tenant, client.fetch_snapshot())
            code = 0
        else:
            raise BridgeError("command_invalid")
        print(json.dumps(result, ensure_ascii=False, indent=2, allow_nan=False))
        return code
    except BridgeError as exc:
        print(json.dumps({"ok": False, "error": exc.code}), file=sys.stderr)
        return 2
    except (OSError, ValueError, TypeError):
        print('{"ok":false,"error":"operation_failed"}', file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
