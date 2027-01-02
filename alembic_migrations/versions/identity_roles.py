"""Durable user roles bound to immutable user ids."""
from alembic import op

revision = "identity_roles"
down_revision = "identity_admin"


def upgrade():
    op.execute("""
    create table identity_user_roles(
        uid int not null references users(id) on delete cascade,
        role text not null check (role in ('Owner','Finance','Support','Viewer')),
        assigned_by int references users(id),
        assigned_at timestamptz not null default now(),
        revoked_at timestamptz,
        primary key (uid, role)
    )
    """)
    op.execute("""
    create unique index identity_user_roles_active
      on identity_user_roles(uid, role) where revoked_at is null
    """)


def downgrade():
    raise RuntimeError("Role history is retained")
