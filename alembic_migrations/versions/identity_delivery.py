from alembic import op

revision = "identity_delivery"
down_revision = "identity_session"


def upgrade():
    op.execute(
        "alter table challenges add column delivery_state text not null default 'NEW', add column claimed_at timestamptz"
    )


def downgrade():
    raise RuntimeError("Preserve ambiguous delivery evidence")
