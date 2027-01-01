"""Bounded administrative grants and audit evidence for Control Center."""
from alembic import op

revision = "identity_admin"
down_revision = "identity_delivery"


def upgrade():
    op.execute("""
    create table admin_grants(
        grant_id uuid primary key,
        operator_id int not null references users(id),
        token_jti text not null unique,
        capability text not null,
        operation text not null,
        resource text not null default '',
        params_sha256 text not null,
        approval_ref text not null,
        expires_at timestamptz not null,
        revoked_at timestamptz,
        used_at timestamptz,
        created_at timestamptz not null default now(),
        check (length(approval_ref) between 1 and 256),
        check (params_sha256 ~ '^[0-9a-f]{64}$')
    )
    """)
    op.execute("""
    create table admin_audit(
        id bigserial primary key,
        actor text not null,
        action text not null,
        grant_id uuid references admin_grants(grant_id),
        subject_id int,
        outcome text not null,
        details jsonb not null default '{}'::jsonb,
        created_at timestamptz not null default now()
    )
    """)
    op.create_index("admin_audit_created_at", "admin_audit", ["created_at"], unique=False)


def downgrade():
    raise RuntimeError("Administrative audit evidence is retained")
