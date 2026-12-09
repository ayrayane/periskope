"""What runs and how it got there: the deployment journal read from Argo CD (revision, image digests, date, actor) and the cosign
signature of each deployed digest, verified by Periskope itself with the organisation's public keys."""
from alembic import op

revision = "0016"
down_revision = "0015"


def upgrade() -> None:
    op.execute("""
-- One row per Argo CD application and history entry: the GitOps revision deployed, the images it ran, when and by whom.
CREATE TABLE deployments (
    app text NOT NULL,
    history_id bigint NOT NULL,
    project_id bigint REFERENCES projects(id) ON DELETE SET NULL,
    revision text,
    -- The images it runs, each {ref, image, digest, pinned}: pinned when the reference itself names the digest (immutable),
    -- else the digest its tag pointed to when Periskope read it.
    images jsonb NOT NULL DEFAULT '[]',
    deployed_at timestamptz,
    actor text,
    automated boolean NOT NULL DEFAULT false,
    -- The application's current entry: what runs now.
    current boolean NOT NULL DEFAULT false,
    seen_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (app, history_id)
);
CREATE INDEX deployments_project ON deployments (project_id) WHERE current;

-- The cosign signature of an image digest, verified once (a digest never changes): valid, and with which key, or why not.
CREATE TABLE oci_signatures (
    image text NOT NULL,
    digest text NOT NULL,
    verified boolean NOT NULL,
    key_id text,
    detail text NOT NULL,
    checked_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (image, digest)
);
""")


def downgrade() -> None:
    op.execute("DROP TABLE oci_signatures; DROP TABLE deployments")
