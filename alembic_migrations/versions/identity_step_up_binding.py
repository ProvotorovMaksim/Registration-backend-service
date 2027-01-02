"""Bind administrative confirmations to the issuing session and role."""
from alembic import op

revision = "identity_step_up_binding"
down_revision = "identity_webauthn_bootstrap"


def upgrade():
    # Existing rows are retained as historical evidence.  Runtime code rejects
    # a legacy confirmation without these bindings, so it cannot authorize a
    # new grant after this migration.
    op.execute(
        "alter table identity_step_up_confirmations "
        "add column session_id uuid references sessions(sid)"
    )
    op.execute(
        "alter table identity_step_up_confirmations "
        "add column required_role text check (required_role in ('Owner','Finance'))"
    )
    op.execute(
        "create index identity_step_up_confirmations_session "
        "on identity_step_up_confirmations(session_id)"
    )
    op.execute(
        "alter table identity_webauthn_challenges "
        "add column required_role text check (required_role in ('Owner','Finance'))"
    )


def downgrade():
    raise RuntimeError("Administrative confirmation bindings are security history")
