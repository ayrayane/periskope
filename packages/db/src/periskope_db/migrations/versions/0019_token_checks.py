"""Whether each instance's tokens are accepted, not merely mounted: the collector asks GitLab (and SonarQube) at start and at
each sync, the administration shows it, and the scheduler alerts once while one is refused."""
from alembic import op

revision = "0019"
down_revision = "0018"


def upgrade() -> None:
    op.execute("""
ALTER TABLE gitlab_instances ADD COLUMN token_state text, ADD COLUMN token_checked_at timestamptz,
    ADD COLUMN sonar_token_state text, ADD COLUMN sonar_token_checked_at timestamptz;
""")


def downgrade() -> None:
    op.execute("""
ALTER TABLE gitlab_instances DROP COLUMN token_state, DROP COLUMN token_checked_at, DROP COLUMN sonar_token_state, DROP COLUMN sonar_token_checked_at;
""")
