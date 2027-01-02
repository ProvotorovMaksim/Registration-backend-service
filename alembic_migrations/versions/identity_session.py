from alembic import op

revision = "identity_session"
down_revision = "identity_expand"


def upgrade():
    op.execute("alter table sessions add column cookie_hash bytea unique")


def downgrade():
    op.execute("update sessions set revoked=true")
    op.execute("alter table sessions drop column cookie_hash")
