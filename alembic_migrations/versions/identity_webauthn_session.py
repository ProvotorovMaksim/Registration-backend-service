"""Bind WebAuthn ceremonies to the browser session or trusted bootstrap."""
from alembic import op

revision = "identity_webauthn_session"
down_revision = "identity_webauthn"


def upgrade():
    op.execute("alter table identity_webauthn_challenges add column session_id uuid references sessions(sid)")
    op.execute("alter table identity_webauthn_challenges add column bootstrap_id uuid")
    op.execute("create index identity_webauthn_challenge_session on identity_webauthn_challenges(session_id) where session_id is not null")


def downgrade():
    raise RuntimeError("WebAuthn session binding is security history")
