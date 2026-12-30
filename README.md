# Registration Backend — регистрация и JWT

## Назначение проекта

Предоставляет регистрацию и вход для приложений, которым нужна единая учётная запись и проверяемый токен.

## Функциональность

Регистрация, вход по email и паролю, чтение текущего профиля и отправка служебных сообщений Kafka.

## Архитектура

`main.py` принимает запросы FastAPI. `db_provider.py` и SQLAlchemy обращаются к PostgreSQL, `my_token.py` выпускает и проверяет JWT, `kafkaproducer.py` пишет служебные сообщения в `multi-partition`.

### С чего начать чтение кода

- [`main.py`](main.py)
- [`my_token.py`](my_token.py)
- [`tests.py`](tests.py)

[Граф связей Graphify](graphify-out/graph.html) · [Отчёт Graphify](graphify-out/GRAPH_REPORT.md)

Для поиска по графу из корня репозитория выполните `graphify god-nodes --top 5` или `graphify query "имя функции или модуля"`.

## Технологический стек

Python 3.11, FastAPI, Pydantic, bcrypt, python-jose, SQLAlchemy, asyncpg, PostgreSQL, Alembic, Confluent Kafka, Docker Compose, TestClient.

## Технические решения

Пароли хешируются bcrypt. Токен содержит `sub`, срок задаётся настройками. Схема БД обновляется стартовым скриптом.

## Запуск проекта

Задайте `DATABASE_URL` как хост и порт PostgreSQL, а также `DATABASE_DRIVER` и параметры `POSTGRES_*`, `JWT_SECRET_KEY`, `ALGORITHM`, `ACCESS_TOKEN_EXPIRE_MINUTES`, `KAFKA_BOOTSTRAP_SERVERS` и согласуйте Kafka-настройки с `settings.py`. Подключите Kafka и сеть `saas_network`. Запустите `docker compose up --build`. Хост-порт 8007 проброшен на 8001. Миграции выполняет `entry.sh`.

## Примеры API

`GET /`, `POST /register` с полями username, email, password, `POST /login` с email и password, `GET /me` с Bearer JWT.

```bash
curl -i http://localhost:8007/
```

Следующий запрос предназначен для тестового окружения с подготовленными данными.

```bash
curl -i http://localhost:8007/login \
  -H 'Content-Type: application/json' \
  -d '{"email":"demo@example.test","password":"replace-with-test-password"}'
```

## Тестирование

Команда `python -m pytest tests.py` запускает TestClient-проверки корня, регистрации и входа. Установите pytest и httpx для TestClient. В доступном локальном окружении сборка тестов остановилась из-за отсутствия httpx. Используйте отдельную PostgreSQL и Kafka. Проверка входа ожидает старую форму ответа, тогда как обработчик возвращает структуру LoginResponse.

## Ограничения и дальнейшее развитие

Нужны независимые тестовые данные, негативные сценарии JWT и согласованный формат событий регистрации.

## Мой вклад

TODO — описать свою роль, реализованные компоненты и принятые технические решения.

[Технический обзор проекта](PROJECT_REVIEW.md)

## Identity v4 • isolated target
Use requirements-v4.txt and a new database. Set IDENTITY_DSN to an asyncpg DSN using a private socket. Run alembic upgrade head. Run accounts.backfill(connection) in report mode first. Review row IDs privately. Only after resolving collisions run backfill(connection, apply=True). Never infer verification. Reject incomplete backfill at registration. No migration of live data authorized.

Run identity_api:app via uvicorn with --no-access-log --no-proxy-headers and verified TLS. SIGNING_FILE contains a private RSA key available only here. DELIVERY_KEY is a separate Fernet key. Publish a new public JWK via VERIFY_JWKS before switching SIGNING_KID. Keep previous public keys for cache TTL plus access TTL and clock skew. Distribute emergency REVOKED_KIDS to all resource servers and restart. Missing fresh keys must block sensitive requests.

Hosted authorization uses /oauth/authorize and /login. Confidential clients use form grants at /oauth/token. Client secret hashes, expiration, revocation and individual audience and scope policies are provisioned in clients. Browser passwords stay at Identity. The v4 target excludes old direct POST /login. POST /register is a pending-only alias. Do not mount the historical main:app beside this target. No production admin until step-up. One-time grants, 8-hour sessions, 5-minute access, 2-minute machine and delegated tokens. Refresh reuse revokes the family. Unknown refresh result requires re-login.

Test-only workers delivery.py (Mailpit, STARTTLS, synthetic addresses) and outbox_v4.py (identity.events.v1). SMTP ambiguity stays UNKNOWN. After investigation, request a fresh token. Never replay a possibly sent message blindly. No billing permission follows registration. No external delivery. See docs/openapi-v4.json and test_identity.py. Use only disposable identity_test with BILLING_TEST=yes. Restore a verified backup to roll back schema changes.

### Completing v4 registration

Send username and email to POST /api/v2/identity/register or /register.
For older clients the optional password field is accepted and discarded.
Open the emailed /confirm/verify link on Identity and choose a new password
(12–256 characters). POST /api/v2/identity/email/verify requires token and
new_password together. Token-only clients must migrate before rollout.
GET does not activate users. Use /api/v2/identity/email/resend for an existing
pending registration. Verification replaces any older pending hash and revokes
sessions in the same transaction. IDs and both login identifiers stay intact.
Review previously activated accounts separately if exposure is suspected.
