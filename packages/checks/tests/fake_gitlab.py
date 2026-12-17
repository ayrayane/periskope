"""A GitLab answering from a dict of recorded responses, and a project where every check passes."""
from __future__ import annotations

import copy
import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
from periskope_checks.context import Context
from periskope_clients.gitlab import GitLab
from periskope_clients.sonar import SonarQube

NOW = datetime(2026, 10, 28, 12, tzinfo=UTC)


def job(n: int, name: str, stage: str, executor: str = "kubernetes") -> dict[str, Any]:
    """A job of the last pipelines as GitLab's GraphQL gives it, its artifacts kept two years."""
    return {"id": f"gid://gitlab/Ci::Build/{n}", "name": name, "status": "SUCCESS", "finishedAt": "2026-10-27T01:08:00Z", "failureMessage": None,
            "stage": {"name": stage}, "runnerManager": {"executorName": executor}, "pipeline_at": "2026-10-27T01:00:00Z",
            "artifacts": {"nodes": [{"name": "artifacts.zip", "fileType": "ARCHIVE", "expireAt": "2028-10-27T01:08:00Z"}]}}


def junit(j: dict[str, Any]) -> dict[str, Any]:
    j["artifacts"]["nodes"].append({"name": "junit.xml.gz", "fileType": "JUNIT", "expireAt": "2028-10-27T01:08:00Z"})
    return j


def antivirus(scope: str) -> dict[str, Any]:
    return {"outil": "clamav", "version": "1.4.1", "base": "daily 27450", "base_date": "2026-10-26T22:00:00+00:00", "date": "2026-10-27T01:05:00+00:00",
            "portee": scope, "fichiers": 812, "infectes": 0, "detections": []}


def good() -> dict[str, Any]:
    """Responses for a project that passes every check (shapes as GitLab returns them)."""
    mr = lambda branch, author, bot=False, approver="bob", auto=True: {
        "createdAt": "2026-10-20T10:00:00Z", "mergedAt": "2026-10-22T10:00:00Z", "sourceBranch": branch,
        "author": {"username": author, "bot": bot}, "mergeUser": {"username": author, "bot": bot},
        "autoMergeEnabled": auto, "mergeWhenPipelineSucceeds": False,
        "labels": {"nodes": []}, "approvedBy": {"nodes": [{"username": approver}]},
    }
    return {
        "project": {
            "id": "gid://gitlab/Project/7", "archived": False, "visibility": "internal", "topics": ["criticite-c2"],
            "lastActivityAt": "2026-10-27T10:00:00Z", "onlyAllowMergeIfPipelineSucceeds": True, "secretPushProtectionEnabled": True,
            "repository": {"empty": False, "rootRef": "main", "commit": {"sha": "abc123"}},
            "complianceFrameworks": {"nodes": []},
            "branchRules": {"nodes": [{"name": "main", "isDefault": True, "branchProtection": {
                "allowForcePush": False, "pushAccessLevels": {"nodes": [{"accessLevel": 0}]}, "mergeAccessLevels": {"nodes": [{"accessLevel": 40}]}},
                "approvalRules": {"nodes": [{"approvalsRequired": 1}]}}]},
            "ciVariables": {"nodes": [{"key": "DEPLOY_TOKEN", "masked": True, "hidden": False, "variableType": "ENV_VAR"}]},
            "pipelineSchedules": {"nodes": [{"active": True, "cron": "0 2 * * *", "ref": "main"}]},
            "projectMembers": {"nodes": [
                {"accessLevel": {"integerValue": 50}, "user": {"username": "alice", "bot": False}},
                {"accessLevel": {"integerValue": 30}, "user": {"username": "bob", "bot": False}},
                {"accessLevel": {"integerValue": 30}, "user": {"username": "carol", "bot": False}}]},
            "mergeRequests": {"nodes": [mr("renovate/lodash-4.x", "renovate-bot", bot=True), mr("feat/login", "carol")]},
            "pipelines": {"nodes": [{
                "status": "SUCCESS", "createdAt": "2026-10-27T01:00:00Z", "finishedAt": "2026-10-27T01:10:00Z",
                "jobArtifacts": [{"fileType": t} for t in ("SAST", "DAST", "DEPENDENCY_SCANNING", "CYCLONEDX", "JUNIT", "SECRET_DETECTION")],
                "testReportSummary": {"total": {"count": 42}, "testSuites": {"nodes": [{"name": "unit", "totalCount": 30}, {"name": "integration", "totalCount": 12}]}}}]},
            "vulnerabilities": {"nodes": [{"reportType": "SAST", "severity": "LOW", "title": "Weak hash", "detectedAt": "2099-01-01T00:00:00Z", "identifiers": [{"externalType": "cwe", "externalId": "328"}]},
                                            {"reportType": "DEPENDENCY_SCANNING", "severity": "CRITICAL", "title": "Log4Shell in log4j-core", "detectedAt": "2021-12-10T00:00:00Z", "identifiers": [{"externalType": "cve", "externalId": "CVE-2021-44228"}]}]},
            "vulnerabilitySeveritiesCount": {"critical": 1, "high": 2, "medium": 0, "low": 1, "info": 0, "unknown": 0},
        },
        "approvals": {"approvals_before_merge": 1, "merge_requests_author_approval": False, "reset_approvals_on_push": True},
        "access_tokens": [{"name": "release-bot", "expires_at": "2027-01-01"}],
        "lint": {"valid": True, "errors": [], "merged_yaml": json.dumps({
            "include": [{"template": "Jobs/SAST.gitlab-ci.yml"}],
            "semgrep-sast": {"script": ["semgrep"]}, "secret_detection": {"script": ["gitleaks"]},
            "container_scanning": {"script": ["trivy image"]}, "hadolint": {"image": "hadolint/hadolint", "script": ["hadolint Dockerfile"]},
            "vulture": {"script": ["vulture src"]}, "test": {"script": ["pytest"]}})},
        # Jobs that ran in the last pipelines; None when they cannot be read, "cut" when a pipeline had more jobs than were read.
        "ran": ["semgrep-sast", "secret_detection", "container_scanning", "hadolint", "vulture", "test"], "cut": False,
        # What Periskope stores about the project: its bricks in the Dependency-Track aggregates linked to an environment and its vulnerability ledger.
        "tracking": {"dt": True, "followed": True, "bricks": [
            {"tree": "CMS · prod", "env": "prod", "version": "1.2", "running": True, "by_tag": False, "sbom": True},
            {"tree": "CMS · test", "env": "test", "version": "1.2", "running": False, "by_tag": False, "sbom": True}],
            "argocd": True,
            "deployments": [{"app": "team-app-prod", "revision": "9f2c" * 10, "deployed_at": datetime(2026, 10, 27, 8, tzinfo=UTC), "actor": "auto-sync",
                             "automated": True, "entries": 12, "env": "prod", "sync_status": "Synced", "health": "Healthy", "phase": "Succeeded",
                             "tested": ["sha256:" + "c" * 64],
                             "images": [{"ref": "registry.test/team/app@sha256:" + "c" * 64, "image": "registry.test/team/app", "digest": "sha256:" + "c" * 64, "pinned": True}],
                             "signatures": [{"image": "registry.test/team/app", "digest": "sha256:" + "c" * 64, "verified": True, "key_id": "cosign.pub",
                                             "detail": "signature cosign valide (clé cosign.pub)"}]}],
            "storage": [{"kind": "harbor", "host": "registry.test", "name": "team", "immutable": True, "audit": True, "detail": "toutes les versions immuables"}],
            "ledger": [{"response": "out_of_cycle", "opened_at": datetime(2026, 10, 1, tzinfo=UTC), "closed_at": datetime(2026, 10, 20, tzinfo=UTC), "deadline_at": datetime(2026, 10, 31, tzinfo=UTC)},
                       {"response": "scheduled", "opened_at": datetime(2026, 10, 1, tzinfo=UTC), "closed_at": None, "deadline_at": datetime(2026, 12, 30, tzinfo=UTC)}]},
        "tree": [{"path": p, "type": "blob"} for p in (
            ".gitignore", ".pre-commit-config.yaml", "SECURITY.md", "CODEOWNERS", "Dockerfile", "pyproject.toml", "uv.lock",
            "tests/test_auth.py", "tests/integration/test_access_control.py", "src/app.py")],
        "sonar": {
            "measures": {"component": {"measures": [
                {"metric": "ncloc", "value": "12000"}, {"metric": "vulnerabilities", "value": "2"}, {"metric": "security_hotspots", "value": "4"},
                {"metric": "security_hotspots_reviewed", "value": "100.0"}, {"metric": "duplicated_lines_density", "value": "2.1"}]}},
            "analyses": {"analyses": [{"key": "AY-1", "date": "2026-10-27T01:20:00+0000"}]},
            "gate": {"qualityGate": {"name": "Plateforme"}},
            "gate_detail": {"conditions": [{"metric": "new_security_rating", "op": "GT", "error": "1"}]},
            "treated": {"total": 3},
        },
        # Supply chain: jobs of the last pipelines (stage, executor, artifacts), the reports in their artifacts, commit signatures,
        # the group's security attestation.
        "supply": {"branch": [
            job(1, "build-image", "build"), junit(job(2, "test", "test")), job(3, "antivirus-dependances", "test"), job(4, "detonation", "test")],
            "tags": [job(5, "build-image", "build"), job(6, "antivirus-livrables", "deliver")]},
        "artifact_files": {
            "3/periskope/antivirus-dependances.json": antivirus("dependances"), "6/periskope/antivirus-livrables.json": antivirus("livrables"),
            "4/periskope/detonation.json": {"outil": "detonation 1.0", "date": "2026-10-27T01:06:00+00:00", "isolation": {"runtime": "gvisor", "reseau": "aucun"},
                                            "binaires": [{"fichier": "lib/native.so", "sha256": "ab" * 32, "execute": True, "verdict": "sain"}], "verdict": "sain"}},
        "commits": [{"id": f"{i:x}" * 40, "title": f"commit {i}", "author_name": "carol"} for i in (1, 2, 3)],
        "signatures": {f"{i:x}" * 40: "VERIFIED" for i in (1, 2, 3)},
        # The group's security project, for any group the project is under (the integration tests' projects live in other groups): the approved
        # organisation (alice, the Owner, holds a role), the annual review, the incident register. None: no such project.
        "security": {
            "files": {"organisation.yaml": "responsable: { nom: Alice, fonction: RSSI délégué, compte: alice }\nperimetre: groupe team\n"
                                           "roles:\n  - { fonction: correspondant sécurité, nom: Bob, compte: bob }\n"
                                           "approuve_par: { nom: Dana, fonction: directrice technique }\ndate: 2026-09-01\nreference: PSSI-ORG-2026-04\n",
                      "revue-annuelle.yaml": "annee: 2026\ndate: 2026-06-15\napprouve_par: { fonction: RSSI }\nzones_a_risque:\n  - { zone: portail public }\nreference: REV-2026\n"},
            "incidents": [
                {"iid": 4, "title": "Hameçonnage ciblé", "state": "closed", "createdAt": "2026-10-02T09:00:00Z", "closedAt": "2026-10-04T09:00:00Z",
                 "severity": "HIGH", "description": "Signalé par l'accueil.\n\n## Analyse\nCause : lien dans un faux courriel RH.", "labels": {"nodes": []}},
                {"iid": 3, "title": "Néant T3", "state": "closed", "createdAt": "2026-09-30T09:00:00Z", "closedAt": "2026-09-30T09:00:00Z",
                 "severity": "UNKNOWN", "description": "", "labels": {"nodes": [{"title": "incident::neant"}]}}]},
        # Merged MRs and the jobs of their own pipeline.
        "mr_pipelines": [{"iid": 12, "author": {"bot": False}, "headPipeline": {"source": "merge_request_event", "jobs": {"nodes": [{"name": "semgrep-sast", "status": "SUCCESS"}]}}},
                         {"iid": 11, "author": {"bot": True}, "headPipeline": None}],
        # The independent rebuild report the security project's « reconstruction » job left for this project.
        "rebuild": {"date": "2026-10-20T10:00:00+00:00", "tag": "v1.2", "projet_reconstructeur": "team/securite", "runner": "bac-a-sable",
                    "artefacts": [{"nom": "app", "officiel": "sha256:" + "c" * 64, "reconstruit": "sha256:" + "c" * 64, "identique": True}]},
        "blobs": {
            "SECURITY.md": "Security fixes are released within 30 days.",
            "CODEOWNERS": "[Security]\n/auth/ @appsec-team",
            "Dockerfile": "FROM python:3.12-slim AS build\nFROM build\n",
            ".pre-commit-config.yaml": "repos:\n- repo: https://github.com/gitleaks/gitleaks\n",
        },
    }


def transport(data: dict[str, Any]) -> httpx.MockTransport:
    def handle(request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/api/graphql":
            body = json.loads(request.content)
            query = body["query"]
            if '/securite"' in query:
                sec = data.get("security")
                found = {alias: {"repository": {"blobs": {"nodes": [{"path": k, "rawTextBlob": v} for k, v in sec["files"].items()]}},
                                 "issues": None if sec["incidents"] is None else {"nodes": sec["incidents"]}}
                         for alias in re.findall(r'(g\d+): project\(fullPath: "[^"]+/securite"\)', query)} if sec else {}
                return httpx.Response(200, json={"data": found})
            if "headPipeline" in query:
                mrs = data.get("mr_pipelines")
                return httpx.Response(200, json={"data": {"project": None if mrs is None else {"mergeRequests": {"nodes": mrs}}}})
            if "...supply" in query:
                s = data.get("supply")
                pipe = lambda jobs: {"nodes": [{"createdAt": "2026-10-27T01:00:00Z", "jobs": {"nodes": jobs}}]}
                return httpx.Response(200, json={"data": {"project": {"branch": pipe(s["branch"]), "tags": pipe(s["tags"])} if s else None}})
            if re.search(r'c\d+: commit\(ref: "', query):
                if data.get("signatures") is None:
                    return httpx.Response(200, json={"data": {"project": None}})
                repo = {alias: {"sha": sha, "signature": {"verificationStatus": data["signatures"][sha]} if data["signatures"].get(sha) else None}
                        for alias, sha in re.findall(r'(c\d+): commit\(ref: "([0-9a-f]+)"\)', query)}
                return httpx.Response(200, json={"data": {"project": {"repository": repo}}})
            if "blobs(" in body["query"]:
                if data["blobs"] is None:  # files unreadable: GitLab returns no project
                    return httpx.Response(200, json={"data": {"project": None}})
                wanted = body["variables"]["paths"]
                # Every asked path that exists at the commit, as GitLab answers: its content, or "" when the test gives none.
                files = {i["path"]: "" for i in data.get("tree") or [] if i["type"] == "blob"} | data["blobs"]
                blobs = [{"path": p, "rawSize": len(t), "rawTextBlob": t} for p, t in files.items() if p in wanted]
                return httpx.Response(200, json={"data": {"project": {"repository": {"blobs": {"nodes": blobs}}}}})
            if "scanExecutionPolicies" in query:
                pol = data.get("policies")
                return httpx.Response(200, json={"data": {"project": None if pol is None else {k: {"nodes": pol.get(k, [])} for k in ("scan", "pipeline", "approval")}}})
            if "...ran" in body["query"]:
                ran = data["ran"] is not None and {"nodes": [{"jobs": {"nodes": [{"name": n} if isinstance(n, str) else n for n in data["ran"]], "pageInfo": {"hasNextPage": data["cut"]}}}]}
                return httpx.Response(200, json={"data": {"project": {"any": ran, "branch": ran, "tags": ran} if ran else None}})
            if "jobArtifacts" in body["query"] and data.get("artifacts_down"):  # a monorepo's thousands of artifacts: GitLab gives up
                return httpx.Response(504, json={"message": "timeout"})
            return httpx.Response(200, json={"data": {"project": data["project"]}})
        if path.endswith("/repository/tree") and data.get("tree") is not None:
            # Keyset pages of per_page entries, the next one named by a Link header, as GitLab does.
            start, size = int(request.url.params.get("page_token") or 0), int(request.url.params.get("per_page") or 20)
            more = start + size < len(data["tree"])
            link = {"link": f'<{request.url.copy_merge_params({"page_token": start + size})}>; rel="next"'} if more else {}
            return httpx.Response(200, json=data["tree"][start:start + size], headers=link)
        if path.endswith("/jobs/artifacts/main/raw/periskope/reconstruction/team__app.json"):
            return httpx.Response(200, json=data["rebuild"]) if data.get("rebuild") else httpx.Response(404, json={"message": "404 Not Found"})
        if (m := re.search(r"/jobs/(\d+)/artifacts/(.+)$", path)):
            f = (data.get("artifact_files") or {}).get(f"{m[1]}/{m[2]}")
            return httpx.Response(200, json=f) if f is not None else httpx.Response(404, json={"message": "404 Not Found"})
        routes = {"/repository/commits": "commits", "/approvals": "approvals", "/access_tokens": "access_tokens", "/ci/lint": "lint", "/repository/tree": "tree"}
        key = next((v for k, v in routes.items() if path.endswith(k)), None)
        if key is None or data.get(key) is None:
            return httpx.Response(403, json={"message": "403 Forbidden"})
        return httpx.Response(200, json=data[key])
    return httpx.MockTransport(handle)


def sonar_transport(data: dict[str, Any]) -> httpx.MockTransport:
    routes = {"/api/measures/component": "measures", "/api/project_analyses/search": "analyses", "/api/qualitygates/get_by_project": "gate",
              "/api/qualitygates/show": "gate_detail", "/api/issues/search": "treated"}

    def handle(request: httpx.Request) -> httpx.Response:
        body = (data.get("sonar") or {}).get(routes.get(request.url.path, ""))
        return httpx.Response(404, json={"errors": [{"msg": "not found"}]}) if body is None else httpx.Response(200, json=body)
    return httpx.MockTransport(handle)


def context(data: dict[str, Any], tmp: Path, enterprise: bool = True, sonar: bool = True, stores: frozenset[str] = frozenset()) -> Context:
    token = tmp / "token"
    token.write_text("glpat-test")
    data = copy.deepcopy(data)
    gl = GitLab("https://gitlab.test", token, transport=transport(data))
    sq = SonarQube("https://sonar.test", token, transport=sonar_transport(data)) if sonar else None
    return Context(gl, "team/app", 7, "main", "abc123", enterprise=enterprise, sonar=sq, sonar_key="team_app", tracking=data["tracking"], now=NOW,
                   stores=stores)
