"""Durable WebAuthn credentials and one-use administrative ceremonies."""
from alembic import op

revision = "identity_webauthn"
down_revision = "identity_roles"


def upgrade():
    op.execute("""
    create table identity_webauthn_credentials(
        credential_id bytea primary key,
        uid int not null references users(id) on delete cascade,
        credential_public_key bytea not null,
        sign_count bigint not null default 0,
        rp_id text not null,
        created_at timestamptz not null default now(),
        revoked_at timestamptz
    )
    """)
    op.execute("""
    create table identity_webauthn_challenges(
        challenge_id uuid primary key,
        uid int not null references users(id) on delete cascade,
        purpose text not null check (purpose in ('registration','step_up')),
        operation text not null,
        resource text not null,
        params_sha256 text not null check (params_sha256 ~ '^[0-9a-f]{64}$'),
        challenge bytea not null unique,
        rp_id text not null,
        origin text not null,
        expires_at timestamptz not null,
        used_at timestamptz,
        created_at timestamptz not null default now()
    )
    """)
    op.execute("""
    create table identity_step_up_confirmations(
        confirmation_id uuid primary key,
        uid int not null references users(id) on delete cascade,
        operation text not null,
        resource text not null,
        params_sha256 text not null check (params_sha256 ~ '^[0-9a-f]{64}$'),
        credential_id bytea not null references identity_webauthn_credentials(credential_id),
        expires_at timestamptz not null,
        consumed_at timestamptz,
        created_at timestamptz not null default now()
    )
    """)
    op.create_index(
        "identity_webauthn_challenges_active",
        "identity_webauthn_challenges",
        ["uid", "purpose", "expires_at"],
        unique=False,
    )
    op.create_index(
        "identity_step_up_confirmations_active",
        "identity_step_up_confirmations",
        ["uid", "expires_at"],
        unique=False,
    )


def downgrade():
    raise RuntimeError("WebAuthn evidence is retained")
