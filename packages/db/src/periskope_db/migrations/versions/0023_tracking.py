"""Following CVEs through. The ledger says why one left it (corrected, or still in the version that runs and declared an accepted risk or not
concerned: only the first is a fix), since when it has its urgency, and when Periskope first saw it; it keeps its title and severity, so that
the register reads after the CVE is gone and the lists count lines instead of judging every finding again. A GitLab issue opened from
Periskope says where it stands and who holds it. Every version that runs keeps its list of components, so that « where do we use this one? »
has an answer before any CVE names it."""
from alembic import op

revision = "0023"
down_revision = "0022"


def upgrade() -> None:
    op.execute("""
ALTER TABLE vuln_ledger ADD COLUMN fixed boolean NOT NULL DEFAULT true, ADD COLUMN response_at timestamptz, ADD COLUMN seen_at timestamptz,
    ADD COLUMN title text, ADD COLUMN severity text, ADD COLUMN kev boolean NOT NULL DEFAULT false, ADD COLUMN contested boolean NOT NULL DEFAULT false;
UPDATE vuln_ledger l SET title = f.value->>'title', severity = f.value->>'severity', kev = coalesce((f.value->>'kev')::boolean, false) OR EXISTS (SELECT 1 FROM vuln_kev k WHERE k.cve = l.key),
    contested = coalesce((f.value->>'contested')::boolean, false)
FROM project_status s, jsonb_array_elements(s.vuln_findings) f WHERE l.closed_at IS NULL AND s.project_id = l.project_id AND f.value->>'key' = l.key;
UPDATE vuln_ledger l SET fixed = false WHERE closed_at IS NOT NULL AND (project_id, key) IN (
    SELECT b.project_id, f.key FROM dt_findings f JOIN dt_projects b ON b.uuid = f.project WHERE b.active AND f.state IS DISTINCT FROM 'RESOLVED'
    AND (f.state IN ('NOT_AFFECTED', 'FALSE_POSITIVE') OR f.suppressed OR f.response IN ('WILL_NOT_FIX', 'CAN_NOT_FIX')));
-- When each row was first written is not known: Periskope was following at the first closure it saw, at the latest.
UPDATE vuln_ledger SET seen_at = coalesce((SELECT min(closed_at) FROM vuln_ledger), now()), response_at = opened_at;
ALTER TABLE vuln_ledger ALTER COLUMN seen_at SET DEFAULT now(), ALTER COLUMN seen_at SET NOT NULL;

-- A project's CVEs by severity, counted when they are written (DT sync, analysis) instead of at each of the many reads.
ALTER TABLE dt_state ADD COLUMN vulns jsonb;
UPDATE dt_state d SET vulns = s.vulns FROM project_status s WHERE s.project_id = d.project_id;
CREATE OR REPLACE VIEW project_status AS
SELECT s.project_id, s.score, s.coverage, s.last_run_id, s.last_success_at, s.last_error, s.next_due_at, s.fingerprint, s.by_dimension, s.statuses,
    CASE WHEN d.project_id IS NULL THEN s.vulns ELSE d.vulns END AS vulns, coalesce(m.findings, s.vuln_findings) AS vuln_findings, d.bricks AS dt
FROM project_state s
LEFT JOIN dt_state d ON d.project_id = s.project_id
LEFT JOIN LATERAL (
    SELECT d.findings || coalesce((SELECT jsonb_agg(x) FROM jsonb_array_elements(s.vuln_findings) x
        WHERE x->>'type' NOT IN ('dependency_scanning', 'container_scanning', 'cluster_image_scanning')), '[]'::jsonb) AS findings
    WHERE d.findings IS NOT NULL) m ON true;

-- As GitLab last gave it (collector, every hour): opened or closed, its assignees' logins, how many merge requests are tied to it.
-- read_at without a state: the service token does not see this confidential issue.
ALTER TABLE cve_issues ADD COLUMN state text, ADD COLUMN assignees text[] NOT NULL DEFAULT '{}', ADD COLUMN mrs integer NOT NULL DEFAULT 0, ADD COLUMN read_at timestamptz;

-- Every component seen, once, and those each version that runs is made of, by id (a thousand versions of five hundred components: two
-- megabytes). Apart from dt_projects, whose rows are written again every hour.
CREATE TABLE dt_components (id integer GENERATED ALWAYS AS IDENTITY PRIMARY KEY, ref text NOT NULL UNIQUE, name text NOT NULL, version text NOT NULL);
CREATE TABLE dt_parts (project text PRIMARY KEY REFERENCES dt_projects(uuid) ON DELETE CASCADE, components integer[] NOT NULL);
CREATE INDEX dt_parts_components ON dt_parts USING gin (components);

-- The same answers as 0014's, written without a subquery so that PostgreSQL puts it in the query that calls it: called apart for each of two
-- hundred thousand findings, it took most of the time of every list.
CREATE OR REPLACE FUNCTION ssvc(exploited boolean, epss real, threshold real, severity text, vector text, exposed boolean, ransomware boolean) RETURNS text
LANGUAGE sql IMMUTABLE AS $$
SELECT CASE
    WHEN exploited AND ransomware THEN 'immediate'
    WHEN exploited THEN CASE WHEN exposed THEN 'immediate' ELSE 'out_of_cycle' END
    WHEN severity IN ('info', 'unknown') THEN 'deferred'
    WHEN exposed IS NOT TRUE THEN CASE WHEN epss >= threshold THEN 'scheduled' ELSE 'deferred' END
    WHEN severity = 'critical' OR (vector ~ '(^|[/(])AV:N(/|$)' AND vector ~ '/AC:L(/|$)' AND vector ~ '/PR:N(/|$)' AND vector ~ '/UI:N(/|$)')
        THEN CASE WHEN epss >= threshold THEN 'immediate' ELSE 'out_of_cycle' END
    ELSE CASE WHEN epss >= threshold THEN 'out_of_cycle' ELSE 'scheduled' END
END
$$;
""")


def downgrade() -> None:
    op.execute("""
DROP TABLE dt_parts;
DROP TABLE dt_components;
ALTER TABLE cve_issues DROP COLUMN state, DROP COLUMN assignees, DROP COLUMN mrs, DROP COLUMN read_at;
CREATE OR REPLACE VIEW project_status AS
SELECT s.project_id, s.score, s.coverage, s.last_run_id, s.last_success_at, s.last_error, s.next_due_at, s.fingerprint, s.by_dimension, s.statuses,
    CASE WHEN m.findings IS NULL THEN s.vulns ELSE vuln_counts(m.findings) END AS vulns, coalesce(m.findings, s.vuln_findings) AS vuln_findings, d.bricks AS dt
FROM project_state s
LEFT JOIN dt_state d ON d.project_id = s.project_id
LEFT JOIN LATERAL (
    SELECT d.findings || coalesce((SELECT jsonb_agg(x) FROM jsonb_array_elements(s.vuln_findings) x
        WHERE x->>'type' NOT IN ('dependency_scanning', 'container_scanning', 'cluster_image_scanning')), '[]'::jsonb) AS findings
    WHERE d.findings IS NOT NULL) m ON true;
ALTER TABLE dt_state DROP COLUMN vulns;
ALTER TABLE vuln_ledger DROP COLUMN fixed, DROP COLUMN response_at, DROP COLUMN seen_at, DROP COLUMN title, DROP COLUMN severity, DROP COLUMN kev, DROP COLUMN contested;
""")
