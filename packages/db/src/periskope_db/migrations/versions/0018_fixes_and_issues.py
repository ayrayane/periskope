"""What fixes a CVE and who is on it. Each DT finding keeps its component's latest release and its GHSA ids; the OSV records of those ids,
read from Vulnerability-Lookup, give the fixed version of each package line; and the GitLab issue opened from Periskope to fix a CVE
in a project is remembered, so the next person sees it instead of opening a second one."""
from alembic import op

revision = "0018"
down_revision = "0017"


def upgrade() -> None:
    op.execute("""
ALTER TABLE dt_findings ADD COLUMN latest_version text, ADD COLUMN ghsa text[];
CREATE TABLE vuln_osv (
    id text PRIMARY KEY,
    affected jsonb,
    fetched_at timestamptz NOT NULL DEFAULT now(),
    error text
);
CREATE TABLE cve_issues (
    project_id bigint NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    key text NOT NULL,
    iid integer NOT NULL,
    url text NOT NULL,
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, key)
);
""")


def downgrade() -> None:
    op.execute("DROP TABLE cve_issues; DROP TABLE vuln_osv; ALTER TABLE dt_findings DROP COLUMN latest_version, DROP COLUMN ghsa")
