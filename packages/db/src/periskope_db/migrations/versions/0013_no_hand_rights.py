"""Rights are GitLab's only (Developer and above see, Maintainer and above launch): the hand-granted rights table, never written, goes."""
from alembic import op

revision = "0013"
down_revision = "0012"


def upgrade() -> None:
    op.execute("DROP TABLE permissions")


def downgrade() -> None:
    op.execute("""
CREATE TABLE permissions (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    subject text NOT NULL,
    instance text REFERENCES gitlab_instances(slug),
    scope_kind text NOT NULL CHECK (scope_kind IN ('all', 'namespace', 'project')),
    scope_value text,
    role text NOT NULL CHECK (role IN ('viewer', 'maintainer', 'admin'))
);
CREATE INDEX permissions_subject ON permissions (subject);
""")
