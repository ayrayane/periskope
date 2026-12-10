"""Each run records the fingerprint of the check catalogue its score was computed on; runs before this release stay NULL, read as
« unknown », never as the current catalogue."""
from alembic import op

revision = "0020"
down_revision = "0019"


def upgrade() -> None:
    op.execute("ALTER TABLE runs ADD COLUMN catalog_version text")


def downgrade() -> None:
    op.execute("ALTER TABLE runs DROP COLUMN catalog_version")
