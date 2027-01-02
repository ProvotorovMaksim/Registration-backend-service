# Registration backend · Platform v4

Both main:app and identity_api:app expose only Identity v4. Legacy password
login and shared-secret JWT endpoints have been retired. The container runs
HTTPS using signing.pem, tls.crt and tls.key in IDENTITY_KEYS_DIR. Set
IDENTITY_DSN for the intended database. Apply migrations separately after a
verified backup. Startup does not change the schema. Existing PostgreSQL
volumes retain their authentication configuration and require a separate
access review before reuse. Only RS256 access tokens with a known signing
key, matching audience and required scopes are accepted.

## Identity v4 • isolated target
Use requirements-v4.txt and a new database. Set IDENTITY_DSN to an asyncpg DSN using a private socket. Run alembic upgrade head. Run accounts.backfill(connection) in report mode first. Review row IDs privately. Only after resolving collisions run backfill(connection, apply=True). Never infer verification. Reject incomplete backfill at registration. No migration of live data authorized.

Run identity_api:app via uvicorn with --no-access-log --no-proxy-headers and verified TLS. SIGNING_FILE contains a private RSA key available only here. DELIVERY_KEY is a separate Fernet key. Publish a new public JWK via VERIFY_JWKS before switching SIGNING_KID. Keep previous public keys for cache TTL plus access TTL and clock skew. Distribute emergency REVOKED_KIDS to all resource servers and restart. Missing fresh keys must block sensitive requests.

Hosted authorization uses /oauth/authorize and /login. Confidential clients use form grants at /oauth/token. Client secret hashes, expiration, revocation and individual audience and scope policies are provisioned in clients. Browser passwords stay at Identity. The v4 target excludes old direct POST /login. POST /register is a pending-only alias. The main:app import now resolves to this same target. No production admin until step-up. One-time grants, 8-hour sessions, 5-minute access, 2-minute machine and delegated tokens. Refresh reuse revokes the family. Unknown refresh result requires re-login.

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


## Мой вклад

TODO — описать свою роль, реализованные компоненты и принятые технические решения.

[Технический обзор проекта](PROJECT_REVIEW.md)
