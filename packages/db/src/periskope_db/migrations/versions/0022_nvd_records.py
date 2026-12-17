"""The NVD record of each CVE Dependency-Track finds, read from DT's own NVD mirror: the CVE sheet shows its description, weaknesses,
dates and references without Internet."""
from alembic import op

revision = "0022"
down_revision = "0021"


def upgrade() -> None:
    op.execute("""
CREATE TABLE vuln_nvd (
    key text PRIMARY KEY,
    record jsonb,
    fetched_at timestamptz NOT NULL DEFAULT now(),
    error text
);
""")


def downgrade() -> None:
    op.execute("DROP TABLE vuln_nvd")
