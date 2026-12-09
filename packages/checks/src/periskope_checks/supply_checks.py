"""Supply chain: what proves the code, the build, the tests and the delivery can be trusted. Each check reads a fact, never the presence
of a job that claims it: GitLab's verification of each commit's signature, the runner that really ran each job, the reports the
antivirus and the sandbox left in the artifacts (read and judged), Argo CD's journal and the signature of the digest that runs,
verified by Periskope. The organisation's attestation is a document, not a fact: a hint."""
from __future__ import annotations

import re
from datetime import date, datetime, timedelta
from typing import Any

import yaml
from periskope_core.models import Outcome
from periskope_core.settings import env

from periskope_checks.context import ATTESTATION_FILE, ATTESTATION_PROJECT, Context
from periskope_checks.registry import Depends, check

VERIFIED = {"VERIFIED", "VERIFIED_SYSTEM", "VERIFIED_CA"}
# Kubernetes: one new pod per job, gone after it. Executors that may be ephemeral depending on their configuration (max_use_count = 1).
EPHEMERAL, DEPENDS = {"kubernetes"}, {"docker-autoscaler", "instance", "docker+machine", "docker-windows+machine"}
BUILD = re.compile(r"build|packag|compil|image|construc|assembl", re.IGNORECASE)
TEST = re.compile(r"test|verif|qualit|integr|e2e", re.IGNORECASE)
# The reports the platform's evidence components leave (ci/preuves): job name, file inside its artifacts.
REPORTS = {"dependances": ("antivirus-dependances", "periskope/antivirus-dependances.json"),
           "livrables": ("antivirus-livrables", "periskope/antivirus-livrables.json"),
           "detonation": ("detonation", "periskope/detonation.json")}
FRESH_DAYS = 30
ARCHIVE_DAYS = 365
SIGNATURES_DAYS = 2
ATTESTATION_DAYS = 365


def ts(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value) if value else None


@check("gitlab.signed_commits", Depends.COMMIT, "Signer chaque commit (GPG, SSH ou X.509) avec une clé enregistrée dans GitLab, et activer « Reject unsigned commits ».")
async def signed_commits(ctx: Context) -> Outcome:
    commits = await ctx.commit_signatures()
    if commits is None:
        return Outcome.unknown("signatures des commits illisibles")
    if not commits:
        return Outcome.not_applicable("aucun commit sur la branche")
    bad = [c for c in commits if c["status"] not in VERIFIED]
    statuses = {c["sha"][:8]: (c["status"] or "non signé").lower() for c in commits}
    if bad:
        return Outcome.fail(f"{len(bad)} des {len(commits)} derniers commits sans signature vérifiée par GitLab", commits=statuses)
    return Outcome.ok(f"les {len(commits)} derniers commits portent une signature vérifiée par GitLab", commits=statuses)


async def isolated(ctx: Context, stage: re.Pattern[str], what: str) -> Outcome:
    """One sensor, two steps: every job of the step ran on a runner that starts a new pod for each job."""
    jobs = await ctx.supply_jobs()
    if jobs is None:
        return Outcome.unknown("jobs des derniers pipelines illisibles")
    mine = [j for j in jobs["branch"] + jobs["tags"] if stage.search((j.get("stage") or {}).get("name") or "")]
    if not mine:
        return Outcome.not_applicable(f"aucun job à l'étape de {what} dans les derniers pipelines")
    executors = {j["name"]: ((j.get("runnerManager") or {}).get("executorName") or None) for j in mine}
    unread = [n for n, e in executors.items() if e is None]
    persistent = {n: e for n, e in executors.items() if e and e not in EPHEMERAL | DEPENDS}
    maybe = {n: e for n, e in executors.items() if e in DEPENDS}
    if persistent:
        return Outcome.fail(f"{len(persistent)} job(s) de {what} sur un exécuteur réutilisé d'un job à l'autre ({', '.join(sorted(set(persistent.values())))})",
                            executors=executors)
    if unread:
        return Outcome.unknown(f"exécuteur illisible pour {len(unread)} job(s) de {what} (droits du jeton sur les runners)", executors=executors)
    if maybe:
        return Outcome.unknown(f"exécuteur {', '.join(sorted(set(maybe.values())))} : éphémère seulement avec max_use_count = 1, à confirmer", executors=executors)
    return Outcome.ok(f"les {len(executors)} jobs de {what} ont tourné chacun dans un pod Kubernetes neuf", executors=executors)


@check("gitlab.ephemeral_build", Depends.LIVE, "Faire tourner les jobs de construction sur un runner Kubernetes (un pod neuf par job), jamais sur un runner shell ou docker partagé.")
async def ephemeral_build(ctx: Context) -> Outcome:
    return await isolated(ctx, BUILD, "construction")


@check("gitlab.ephemeral_test", Depends.LIVE, "Faire tourner les jobs de test sur un runner Kubernetes (un pod neuf par job), jamais sur un runner shell ou docker partagé.")
async def ephemeral_test(ctx: Context) -> Outcome:
    return await isolated(ctx, TEST, "test")


async def report(ctx: Context, kind: str) -> tuple[dict[str, Any] | None, dict[str, Any] | None, Outcome | None]:
    """The last report of that kind, the job that left it, or why there is none to judge."""
    jobs = await ctx.supply_jobs()
    if jobs is None:
        return None, None, Outcome.unknown("jobs des derniers pipelines illisibles")
    name, path = REPORTS[kind]
    # Deliverables are built for a release: tag pipelines first, the branch's when the project has no tags.
    order = jobs["tags"] + jobs["branch"] if kind == "livrables" else jobs["branch"]
    job = next((j for j in order if j["status"] == "SUCCESS" and re.search(rf"(^|[:/ ]){re.escape(name)}$", j["name"])), None)
    if job is None:
        return None, None, Outcome.fail(f"aucun job « {name} » réussi dans les derniers pipelines : aucun rapport à lire")
    data = await ctx.artifact_file(job["id"], path)
    if not isinstance(data, dict):
        return None, job, Outcome.fail(f"le job « {job['name']} » n'a pas laissé {path} dans ses artefacts")
    return data, job, None


def archived(job: dict[str, Any]) -> str | None:
    """Why the job's artifacts are not archived (kept a year or more), or None."""
    archive = [a for a in (job.get("artifacts") or {}).get("nodes") or [] if a.get("fileType") == "ARCHIVE"]
    if not archive:
        return "le rapport n'est pas dans une archive d'artefacts"
    ends, done = ts(archive[0].get("expireAt")), ts(job.get("finishedAt"))
    if ends and done and ends - done < timedelta(days=ARCHIVE_DAYS):
        return f"rapport conservé {(ends - done).days} jours seulement (expire_in d'au moins 1 an attendu)"
    return None


def age(ctx: Context, value: Any) -> int | None:
    try:
        return (ctx.now - datetime.fromisoformat(str(value))).days
    except ValueError:
        return None


async def antivirus(ctx: Context, scope: str, what: str) -> Outcome:
    data, job, why = await report(ctx, scope)
    if why:
        return why
    evidence = {k: data.get(k) for k in ("outil", "version", "base", "base_date", "date", "portee", "fichiers", "infectes")} | {"job": job["name"]}
    if data.get("portee") != scope:
        return Outcome.fail(f"le rapport porte sur « {data.get('portee')} », pas sur {what}", **evidence)
    if not isinstance(data.get("fichiers"), int) or data["fichiers"] <= 0:
        return Outcome.fail(f"aucun fichier analysé sur {what}", **evidence)
    if data.get("infectes") != 0:
        return Outcome.fail(f"{data.get('infectes')} fichier(s) détecté(s) sur {what}", detections=(data.get("detections") or [])[:20], **evidence)
    scanned, base = age(ctx, data.get("date")), age(ctx, data.get("base_date"))
    if scanned is None or scanned > FRESH_DAYS:
        return Outcome.fail(f"dernière analyse il y a plus de {FRESH_DAYS} jours", **evidence)
    if base is None or base - scanned > SIGNATURES_DAYS:
        return Outcome.fail(f"base de signatures vieille de plus de {SIGNATURES_DAYS} jours au moment de l'analyse", **evidence)
    if why := archived(job):
        return Outcome.fail(why, **evidence)
    return Outcome.ok(f"{data['fichiers']} fichiers de {what} analysés par {data.get('outil', 'ClamAV')}, aucune détection, rapport archivé", **evidence)


@check("ci.antivirus_dependencies", Depends.LIVE, "Inclure le composant antivirus-dependances (ClamAV sur les binaires des dépendances) et garder son rapport un an.")
async def antivirus_dependencies(ctx: Context) -> Outcome:
    return await antivirus(ctx, "dependances", "les binaires des dépendances")


@check("ci.antivirus_deliverables", Depends.LIVE, "Inclure le composant antivirus-livrables (ClamAV sur les artefacts livrés, dans le pipeline de tag) et garder son rapport un an.")
async def antivirus_deliverables(ctx: Context) -> Outcome:
    return await antivirus(ctx, "livrables", "les artefacts livrés")


@check("ci.sandbox_detonation", Depends.LIVE, "Inclure le composant detonation : exécuter les binaires des dépendances dans un pod isolé sans réseau et garder sa trace un an.")
async def sandbox_detonation(ctx: Context) -> Outcome:
    data, job, why = await report(ctx, "detonation")
    if why:
        return why
    binaries = data.get("binaires") or []
    isolation = data.get("isolation") or {}
    evidence = {"outil": data.get("outil"), "date": data.get("date"), "isolation": isolation, "binaires": len(binaries), "verdict": data.get("verdict"), "job": job["name"]}
    if not binaries:
        return Outcome.fail("aucun binaire exécuté dans le bac à sable", **evidence)
    if isolation.get("reseau") != "aucun" or not isolation.get("runtime"):
        return Outcome.fail("isolation non attestée : runtime de bac à sable et réseau « aucun » attendus", **evidence)
    if not all(b.get("execute") for b in binaries):
        return Outcome.fail(f"{sum(1 for b in binaries if not b.get('execute'))} binaire(s) listé(s) mais non exécuté(s)", **evidence)
    suspects = [b for b in binaries if b.get("verdict") != "sain"]
    if suspects or data.get("verdict") != "sain":
        return Outcome.fail(f"{len(suspects)} binaire(s) au comportement suspect", suspects=[{"fichier": b.get("fichier"), "verdict": b.get("verdict")} for b in suspects[:20]], **evidence)
    scanned = age(ctx, data.get("date"))
    if scanned is None or scanned > FRESH_DAYS:
        return Outcome.fail(f"dernière détonation il y a plus de {FRESH_DAYS} jours", **evidence)
    if why := archived(job):
        return Outcome.fail(why, **evidence)
    return Outcome.ok(f"{len(binaries)} binaires exécutés en bac à sable ({isolation['runtime']}, sans réseau), aucun comportement suspect", **evidence)


async def deployments(ctx: Context) -> tuple[list[dict[str, Any]] | None, Outcome | None]:
    t = ctx.tracking or {}
    if not t.get("argocd"):
        return None, Outcome.unknown("Argo CD n'est pas relié à cette instance : rien ne dit ce qui est déployé")
    if not t.get("deployments"):
        # Not annotated is no way out: a project known to run in prod (a delivered version, or its topic) must have its application.
        prod = any(b.get("running") and b.get("env") == "prod" for b in t.get("bricks") or []) or "prod" in ((await ctx.project()) or {}).get("topics", [])
        if prod:
            return None, Outcome.fail("en production (Dependency-Track ou topic prod), mais aucune application Argo CD rattachée : annotation periskope.io/project manquante ?")
        return None, Outcome.not_applicable("aucune application Argo CD ne déploie ce projet")
    return t["deployments"], None


@check("deploy.signature_verified", Depends.LIVE, "Signer chaque image avec cosign (clé de l'organisation) et la déployer par digest : Periskope vérifie la signature du digest qui tourne.")
async def signature_verified(ctx: Context) -> Outcome:
    apps, why = await deployments(ctx)
    if why:
        return why
    sigs = [s | {"app": a["app"]} for a in apps for s in a["signatures"]]
    if not sigs:
        return Outcome.unknown("images déployées inconnues")
    bad = [s for s in sigs if not s["verified"]]
    evidence = {"images": [{k: s.get(k) for k in ("app", "image", "digest", "verified", "key_id", "detail")} for s in sigs[:30]]}
    if bad:
        return Outcome.fail(f"{len(bad)} image(s) déployée(s) sans signature valide : {bad[0]['detail']}", **evidence)
    return Outcome.ok(f"signature cosign vérifiée par Periskope sur les {len(sigs)} digest(s) déployé(s)", **evidence)


@check("deploy.gitops_journal", Depends.LIVE, "Déployer par Argo CD depuis le dépôt GitOps, les images épinglées par digest (image@sha256:…).")
async def gitops_journal(ctx: Context) -> Outcome:
    apps, why = await deployments(ctx)
    if why:
        return why
    gaps, journal = [], []
    for a in apps:
        unpinned = [i["ref"] for i in a["images"] if not i.get("pinned")]
        journal.append({"app": a["app"], "env": a.get("env"), "installation": [a.get("phase"), a.get("sync_status"), a.get("health")], "revision": a["revision"], "digests": [i.get("digest") for i in a["images"]],
                        "date": a["deployed_at"].isoformat() if a.get("deployed_at") else None, "acteur": a["actor"], "entrees": a["entries"]})
        if not a["revision"]:
            gaps.append(f"{a['app']} : révision inconnue")
        if not a["deployed_at"]:
            gaps.append(f"{a['app']} : date inconnue")
        if not a["actor"]:
            gaps.append(f"{a['app']} : acteur inconnu")
        if unpinned:
            gaps.append(f"{a['app']} : déployée par tag ({unpinned[0]}), le journal ne nomme pas de digest")
        # The installer's report: Argo CD applied it (last operation succeeded), it matches Git (synced) and it runs (healthy).
        if (a.get("sync_status"), a.get("health"), a.get("phase") or "Succeeded") != ("Synced", "Healthy", "Succeeded"):
            gaps.append(f"{a['app']} : installation {a.get('phase') or '?'}, {a.get('sync_status') or '?'}, {a.get('health') or '?'}")
    if gaps:
        return Outcome.fail("; ".join(gaps[:3]), journal=journal)
    return Outcome.ok(f"{len(apps)} application(s) : révision, digest, date, acteur et installation réussie au journal Argo CD", journal=journal)


REQUIRED = ("responsable", "perimetre", "roles", "approuve_par", "date", "reference")


@check("org.security_attestation", Depends.LIVE,
       f"Publier l'organisation de la sécurité approuvée dans {ATTESTATION_PROJECT}/{ATTESTATION_FILE} du groupe : responsable, périmètre, rôles, approbation datée, référence du dossier.")
async def security_attestation(ctx: Context) -> Outcome:
    found = await ctx.attestation()
    if found is None:
        return Outcome.fail(f"aucune attestation {ATTESTATION_PROJECT}/{ATTESTATION_FILE} dans les groupes au-dessus du projet")
    group, text = found
    try:
        doc = yaml.safe_load(text) or {}
    except yaml.YAMLError:
        return Outcome.fail(f"{group}/{ATTESTATION_PROJECT}/{ATTESTATION_FILE} illisible (YAML)")
    if not isinstance(doc, dict) or (missing := [k for k in REQUIRED if not doc.get(k)]):
        return Outcome.fail(f"attestation de {group} incomplète : {', '.join(missing) if isinstance(doc, dict) else 'format'}")
    signed = doc["date"] if isinstance(doc["date"], date) else None
    if signed is None:
        try:
            signed = date.fromisoformat(str(doc["date"]))
        except ValueError:
            return Outcome.fail(f"attestation de {group} : date illisible")
    # Functions, not names: the evidence is kept with the run.
    evidence = {"groupe": group, "date": signed.isoformat(), "perimetre": doc["perimetre"], "reference": doc["reference"],
                "responsable": (doc["responsable"] or {}).get("fonction") if isinstance(doc["responsable"], dict) else None,
                "approuve_par": (doc["approuve_par"] or {}).get("fonction") if isinstance(doc["approuve_par"], dict) else None,
                "roles": [r.get("fonction") for r in doc["roles"] if isinstance(r, dict)] if isinstance(doc["roles"], list) else []}
    if (ctx.now.date() - signed).days > ATTESTATION_DAYS:
        return Outcome.fail(f"attestation de {group} approuvée le {signed:%d/%m/%Y} : plus d'un an, à renouveler", **evidence)
    return Outcome.ok(f"organisation attestée par {group} le {signed:%d/%m/%Y} ({doc['reference']}) : un indice, le dossier approuvé fait foi", **evidence)


@check("gitlab.tests_archived", Depends.LIVE, "Garder les rapports de tests (artifacts:reports:junit) du pipeline de tag au moins un an : expire_in: 1 year, ou never.")
async def tests_archived(ctx: Context) -> Outcome:
    jobs = await ctx.supply_jobs()
    if jobs is None:
        return Outcome.unknown("jobs des derniers pipelines illisibles")
    junit = lambda j: [a for a in (j.get("artifacts") or {}).get("nodes") or [] if a.get("fileType") == "JUNIT"]
    # The campaign of a delivered version is the tag pipeline's; the branch's when the project has no tags.
    job = next((j for j in jobs["tags"] + jobs["branch"] if junit(j)), None)
    if job is None:
        return Outcome.fail("aucun rapport de tests JUnit dans les derniers pipelines : rien à archiver")
    ends, done = ts(junit(job)[0].get("expireAt")), ts(job.get("finishedAt"))
    evidence = {"job": job["name"], "pipeline": "tag" if job in jobs["tags"] else "branche", "expire": junit(job)[0].get("expireAt")}
    if ends and done and ends - done < timedelta(days=ARCHIVE_DAYS):
        return Outcome.fail(f"campagne de tests gardée {(ends - done).days} jours seulement (au moins un an attendu)", **evidence)
    return Outcome.ok("campagne de tests archivée : " + ("sans expiration" if ends is None else f"jusqu'au {ends:%d/%m/%Y}"), **evidence)


URL = re.compile(r"https?://([A-Za-z0-9.-]+(?::\d+)?)")
XML_URL = re.compile(r"<url>\s*https?://([A-Za-z0-9.-]+(?::\d+)?)")
# Gradle's shortcuts name public repositories without a URL.
GRADLE = {"mavenCentral()": "repo.maven.apache.org", "google()": "dl.google.com", "jcenter()": "jcenter.bintray.com", "gradlePluginPortal()": "plugins.gradle.org"}


def image_host(ref: str) -> str | None:
    ref = ref.strip().split()[0] if ref.strip() else ""
    if not ref or ref == "scratch" or "$" in ref:
        return None
    first = ref.split("/", 1)[0]
    return first if "/" in ref and ("." in first or ":" in first or first == "localhost") else "docker.io"


def sources(files: dict[str, str], ci: dict[str, Any] | None) -> dict[str, str]:
    """Each host something is fetched from, with the first file that names it."""
    found: dict[str, str] = {}
    for path, text in files.items():
        name = path.rsplit("/", 1)[-1]
        hosts: list[str] = []
        if name.endswith(".xml"):
            hosts = XML_URL.findall(text)
        elif re.match(r"(Docker|Container)file", name):
            stages = set()
            for m in re.finditer(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?", text, re.IGNORECASE | re.MULTILINE):
                if m[1].lower() not in stages and (h := image_host(m[1])):
                    hosts.append(h)
                if m[2]:
                    stages.add(m[2].lower())
        elif re.search(r"package-lock\.json|yarn\.lock|pnpm-lock\.yaml|uv\.lock|poetry\.lock|Pipfile\.lock|requirements|\.npmrc|\.yarnrc|pip\.conf|\.gradle", name):
            hosts = URL.findall(text) + [h for k, h in GRADLE.items() if ".gradle" in name and k in text]
        for h in hosts:
            found.setdefault(h.lower(), path)
    for name, job in (ci or {}).items():
        image = job.get("image") if isinstance(job, dict) else None
        image = image.get("name") if isinstance(image, dict) else image
        if isinstance(image, str) and (h := image_host(image)):
            found.setdefault(h.lower(), f".gitlab-ci.yml ({name})")
    return found


@check("repo.allowed_sources", Depends.COMMIT, "Tirer dépendances, images de base et images de CI des seuls miroirs autorisés (Nexus, Harbor) : lock files, FROM et image: compris.")
async def allowed_sources(ctx: Context) -> Outcome:
    # The organisation's own Harbor and Nexus are sources by construction; supply.allowedSources only adds to them.
    nexus = env("NEXUS_URL", "").split("://", 1)[-1].split("/", 1)[0]
    allowed = sorted({h.strip().lower() for h in [*env("ALLOWED_SOURCES", "").split(","), *env("HARBOR_HOSTS", "").split(","), nexus] if h.strip()})
    if not allowed:
        return Outcome.unknown("ni Harbor ni Nexus connus (signing.harborHosts, signing.nexusUrl), ni source autorisée en plus (supply.allowedSources)")
    files, ci = await ctx.blobs(), await ctx.ci_jobs()
    if files is None:
        return Outcome.unknown("fichiers du dépôt illisibles")
    found = sources(files, ci)
    if not found:
        return Outcome.not_applicable("aucune dépendance, image de base ni image de CI déclarée")
    ok = lambda h: any(h == a or h.endswith("." + a) for a in allowed)
    outside = {h: f for h, f in found.items() if not ok(h)}
    if outside:
        return Outcome.fail(f"{len(outside)} source(s) hors liste autorisée, dont {next(iter(outside))}", hors_liste=dict(list(outside.items())[:20]), autorisees=allowed)
    return Outcome.ok(f"{len(found)} source(s), toutes autorisées ({', '.join(sorted(found))})", sources=dict(list(found.items())[:20]))


SAST_JOB = re.compile(r"sast|semgrep|sonar|codeql|bandit|spotbugs|gosec|brakeman|njsscan|phpcs-security|flawfinder", re.IGNORECASE)


@check("gitlab.sast_incremental", Depends.LIVE, "Lancer l'analyse statique dans le pipeline de chaque MR, et une quality gate SonarQube sur le nouveau code (conditions new_…).")
async def sast_incremental(ctx: Context) -> Outcome:
    mrs = await ctx.mr_pipelines()
    if mrs is None:
        return Outcome.unknown("merge requests illisibles")
    human = [m for m in mrs if not (m.get("author") or {}).get("bot")]
    if not human:
        return Outcome.not_applicable("aucune MR humaine fusionnée sur 90 jours")
    analysed = [m for m in human if any(SAST_JOB.search(j["name"]) for j in (((m.get("headPipeline") or {}).get("jobs") or {}).get("nodes") or []))]
    evidence = {"mr": len(human), "analysees": len(analysed), "sans_analyse": [m["iid"] for m in human if m not in analysed][:20]}
    if len(analysed) < len(human):
        return Outcome.fail(f"{len(human) - len(analysed)} des {len(human)} MR fusionnées sans analyse statique dans leur pipeline", **evidence)
    if ctx.sonar is not None and ctx.sonar_key:
        conditions = await ctx.sonar_gate()
        if conditions is not None and not any(str(c.get("metric", "")).startswith("new_") for c in conditions):
            return Outcome.fail("la quality gate SonarQube ne juge pas le nouveau code (aucune condition new_…)", **evidence)
    return Outcome.ok(f"les {len(human)} MR fusionnées ont eu leur analyse statique avant le merge", **evidence)


@check("deploy.immutable_storage", Depends.LIVE, "Rendre immuables les versions livrées : règle d'immuabilité ** sur ** dans Harbor, politique ALLOW_ONCE sur les dépôts Maven de release de Nexus.")
async def immutable_storage(ctx: Context) -> Outcome:
    t = ctx.tracking or {}
    stores = t.get("storage") or []
    tree = await ctx.tree()
    jars = bool(tree and any(re.search(r"(^|/)(pom\.xml|build\.gradle(\.kts)?)$", p) for p in tree.paths))
    relevant = [x for x in stores if x["kind"] == "harbor" or (x["kind"] == "nexus" and jars)]
    if not relevant:
        if not stores and not t.get("deployments"):
            return Outcome.unknown("Harbor et Nexus non reliés, ou rien de déployé connu : conservation non mesurée")
        return Outcome.not_applicable("aucun registre Harbor ni dépôt Nexus ne garde les livrables de ce projet")
    evidence = {"registres": [{k: x[k] for k in ("kind", "host", "name", "immutable", "audit", "detail")} for x in relevant]}
    mutable = [f"{x['kind']} {x['name']}" for x in relevant if not x["immutable"]]
    unlogged = [f"{x['kind']} {x['name']}" for x in relevant if x["audit"] is False]
    if mutable:
        return Outcome.fail(f"versions remplaçables dans {', '.join(mutable)}", **evidence)
    if unlogged:
        return Outcome.fail(f"push d'un livrable absent du journal de {', '.join(unlogged)}", **evidence)
    unread = [x["name"] for x in relevant if x["audit"] is None]
    return Outcome.ok("versions livrées immuables" + (f" (journal non vérifiable : {', '.join(unread)})" if unread else ", chaque push au journal"), **evidence)


REBUILD_DAYS = 90


@check("ci.reproducible_build", Depends.LIVE,
       f"Faire reconstruire chaque version livrée par le job « reconstruction » du projet {ATTESTATION_PROJECT} du groupe (ci/preuves/reconstruction.yml) : mêmes digests attendus.")
async def reproducible_build(ctx: Context) -> Outcome:
    report = await ctx.rebuild_report()
    if not isinstance(report, dict):
        return Outcome.fail(f"aucun rapport de reconstruction indépendante dans le projet {ATTESTATION_PROJECT} du groupe")
    artefacts = report.get("artefacts") or []
    evidence = {k: report.get(k) for k in ("date", "tag", "projet_reconstructeur", "runner")} | {"artefacts": artefacts[:20]}
    if not artefacts:
        return Outcome.fail("rapport de reconstruction sans artefact comparé", **evidence)
    # Contradictory: rebuilt by another project than the one that built it, so not by its own pipeline and runners.
    if report.get("projet_reconstructeur") in (None, "", ctx.path):
        return Outcome.fail("reconstruction faite par le projet lui-même : pas une démonstration indépendante", **evidence)
    differ = [a.get("nom") for a in artefacts if not a.get("officiel") or a.get("officiel") != a.get("reconstruit")]
    if differ:
        return Outcome.fail(f"{len(differ)} artefact(s) reconstruit(s) avec un autre digest : {', '.join(map(str, differ[:3]))}", **evidence)
    rebuilt = age(ctx, report.get("date"))
    if rebuilt is None or rebuilt > REBUILD_DAYS:
        return Outcome.fail(f"dernière reconstruction il y a plus de {REBUILD_DAYS} jours", **evidence)
    return Outcome.ok(f"version {report.get('tag')} reconstruite à l'identique par {report['projet_reconstructeur']} ({len(artefacts)} artefact(s))", **evidence)


@check("deploy.same_digest", Depends.LIVE, "Annoter les applications Argo CD periskope.io/environment (test, prod) et promouvoir en prod le digest validé en test.")
async def same_digest(ctx: Context) -> Outcome:
    apps, why = await deployments(ctx)
    if why:
        return why
    prod = [a for a in apps if a.get("env") == "prod"]
    if not prod:
        return Outcome.unknown("aucune application de prod annotée periskope.io/environment") if not any(a.get("env") for a in apps) \
            else Outcome.not_applicable("aucune application de prod pour ce projet")
    untested = [(a["app"], i.get("digest")) for a in prod for i in a["images"] if i.get("digest") not in (a.get("tested") or [])]
    evidence = {"prod": [{"app": a["app"], "digests": [i.get("digest") for i in a["images"]], "testes": a.get("tested")} for a in prod]}
    if untested:
        return Outcome.fail(f"{len(untested)} digest(s) en prod jamais déployé(s) en test avant : {untested[0][0]}", **evidence)
    return Outcome.ok(f"chaque digest en prod a d'abord tourné en test ({sum(len(a['images']) for a in prod)} image(s))", **evidence)
