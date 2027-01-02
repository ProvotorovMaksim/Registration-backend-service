"""One-time out-of-band bootstrap for the first administrative passkey."""
from alembic import op

revision = "identity_webauthn_bootstrap"
down_revision = "identity_webauthn_session"


def upgrade():
    op.execute("""
    create table identity_webauthn_bootstrap(
        bootstrap_id uuid primary key,
        uid int not null references users(id) on delete cascade,
        token_hash bytea not null unique,
        expires_at timestamptz not null,
        used_at timestamptz,
        created_at timestamptz not null default now()
    )
    """)
    op.execute("alter table identity_webauthn_challenges add constraint identity_webauthn_challenge_bootstrap_fk foreign key (bootstrap_id) references identity_webauthn_bootstrap(bootstrap_id)")
    op.execute("alter table identity_webauthn_challenges add constraint identity_webauthn_challenge_binding_ck check ((session_id is not null and bootstrap_id is null) or (session_id is null and bootstrap_id is not null))")


def downgrade():
    raise RuntimeError("Bootstrap credentials are security history")
