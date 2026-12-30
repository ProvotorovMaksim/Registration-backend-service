from alembic import op

revision = "identity_expand"
down_revision = "1c348f8ff28a"


def upgrade():
    for statement in """
ALTER TABLE users ADD COLUMN username_norm text UNIQUE, ADD COLUMN email_norm text UNIQUE, ADD COLUMN email_verified_at timestamptz, ADD COLUMN status text NOT NULL DEFAULT 'PENDING_EMAIL' CHECK(status IN ('PENDING_EMAIL','ACTIVE','DISABLED')), ADD COLUMN auth_version bigint NOT NULL DEFAULT 1, ADD COLUMN updated_at timestamptz NOT NULL DEFAULT now(), ADD CHECK(status!='ACTIVE' OR email_verified_at IS NOT NULL);
CREATE TABLE challenges (digest bytea PRIMARY KEY, uid integer REFERENCES users NOT NULL, purpose text NOT NULL, expires timestamptz NOT NULL, used_at timestamptz, ciphertext bytea, UNIQUE(uid,purpose));
CREATE TABLE identity_outbox(event_id uuid PRIMARY KEY, uid integer UNIQUE NOT NULL REFERENCES users, occurred_at timestamptz NOT NULL DEFAULT now(), published_at timestamptz, lease uuid, retry_at timestamptz DEFAULT now(), attempts int DEFAULT 0);
CREATE TABLE sessions (sid uuid PRIMARY KEY, uid integer NOT NULL REFERENCES users, client text, expires timestamptz NOT NULL, revoked boolean DEFAULT false);
CREATE TABLE grants (digest bytea PRIMARY KEY, sid uuid REFERENCES sessions NOT NULL, kind text NOT NULL, expires timestamptz NOT NULL, used boolean NOT NULL DEFAULT false, redirect text, challenge text);
CREATE TABLE clients(client text NOT NULL, secret_hash bytea PRIMARY KEY, expires timestamptz NOT NULL, revoked boolean DEFAULT false, policy jsonb NOT NULL);
CREATE TABLE audit(client text NOT NULL, uid int NOT NULL, purpose text NOT NULL, at timestamptz DEFAULT now());
CREATE TABLE limits(bucket bytea PRIMARY KEY, until_at timestamptz NOT NULL, hits int NOT NULL)
""".split(";"):
        op.execute(statement.strip())


def downgrade():
    raise RuntimeError("Forward-only migration. Restore verified backup.")
