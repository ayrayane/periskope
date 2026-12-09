"""A decision may retain one source's CVSS vector when the sources disagree (« Retenir la source »): the vector that source gave
becomes the finding's base in the projects it covers, then the environment profile and the policy apply as usual."""
from alembic import op

revision = "0015"
down_revision = "0014"


def upgrade() -> None:
    op.execute("""
ALTER TABLE cert_decisions DROP CONSTRAINT cert_decisions_direction_check;
ALTER TABLE cert_decisions ADD CONSTRAINT cert_decisions_direction_check CHECK (direction IN ('lower', 'raise', 'not_affected', 'confirm', 'source'));
ALTER TABLE cert_decisions ADD COLUMN source text;
ALTER TABLE cert_decisions ADD CONSTRAINT cert_decisions_source_check CHECK ((direction = 'source') = (source IS NOT NULL));
""")


def downgrade() -> None:
    op.execute("""
DELETE FROM cert_decisions WHERE direction = 'source';
ALTER TABLE cert_decisions DROP CONSTRAINT cert_decisions_source_check;
ALTER TABLE cert_decisions DROP COLUMN source;
ALTER TABLE cert_decisions DROP CONSTRAINT cert_decisions_direction_check;
ALTER TABLE cert_decisions ADD CONSTRAINT cert_decisions_direction_check CHECK (direction IN ('lower', 'raise', 'not_affected', 'confirm'));
""")
