"""The environment of each Argo CD application (annotation periskope.io/environment) and its installer report (sync status, health,
last operation), and what keeps the delivered artifacts: the immutability and audit log of Harbor projects and Nexus repositories."""
from alembic import op

revision = "0017"
down_revision = "0016"


def upgrade() -> None:
    op.execute("""
ALTER TABLE deployments ADD COLUMN env text, ADD COLUMN sync_status text, ADD COLUMN health text, ADD COLUMN phase text;

-- One row per Harbor project or Nexus repository that holds deliverables: are its versions immutable, and is each push in its log.
CREATE TABLE registry_policies (
    kind text NOT NULL CHECK (kind IN ('harbor', 'nexus')),
    host text NOT NULL,
    name text NOT NULL,
    immutable boolean NOT NULL,
    audit boolean,
    detail text NOT NULL,
    checked_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (kind, host, name)
);
""")


def downgrade() -> None:
    op.execute("DROP TABLE registry_policies; ALTER TABLE deployments DROP COLUMN env, DROP COLUMN sync_status, DROP COLUMN health, DROP COLUMN phase")
