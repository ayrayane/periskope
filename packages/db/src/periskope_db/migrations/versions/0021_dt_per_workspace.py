"""Each workspace has its own Dependency-Track: what is read from one is kept under its workspace, so that the sync of one never
removes another's. The rows read so far came from the global Dependency-Track, that of PERISKOPE_DT_INSTANCE; without it, they
are read again at the next sync (findings follow by cascade)."""
import os

import sqlalchemy as sa
from alembic import op

revision = "0021"
down_revision = "0020"
TABLES = ("dt_collections", "dt_projects", "dt_sources")


def upgrade() -> None:
    slug = os.environ.get("PERISKOPE_DT_INSTANCE", "")
    for t in TABLES:
        op.execute(f"ALTER TABLE {t} ADD COLUMN instance text")
        if slug:
            op.execute(sa.text(f"UPDATE {t} SET instance = :slug").bindparams(slug=slug))
        else:
            op.execute(f"DELETE FROM {t}")
        op.execute(f"ALTER TABLE {t} ALTER COLUMN instance SET NOT NULL")
    op.execute("CREATE INDEX dt_projects_instance ON dt_projects (instance); CREATE INDEX dt_collections_instance ON dt_collections (instance)")
    op.execute("ALTER TABLE dt_sources DROP CONSTRAINT dt_sources_pkey, ADD PRIMARY KEY (instance, name)")


def downgrade() -> None:
    op.execute("DELETE FROM dt_sources a USING dt_sources b WHERE a.name = b.name AND a.instance > b.instance")
    op.execute("ALTER TABLE dt_sources DROP CONSTRAINT dt_sources_pkey, ADD PRIMARY KEY (name)")
    op.execute("DROP INDEX dt_projects_instance; DROP INDEX dt_collections_instance")
    for t in TABLES:
        op.execute(f"ALTER TABLE {t} DROP COLUMN instance")
