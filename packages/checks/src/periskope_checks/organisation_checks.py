"""The organisation, read where it leaves facts: who holds a privileged GitLab role against the roles the approved organisation names,
the incident register (GitLab incidents of the group's security project) and their analyses, the annual review (a document: a hint),
and the vulnerability indicators held to their targets instead of written in prose."""
from __future__ import annotations

import re
from datetime import date, timedelta
from typing import Any

import yaml
from periskope_core.models import Outcome

from periskope_checks.context import ATTESTATION_PROJECT, REVIEW_FILE, Context, TeamYaml
from periskope_checks.registry import Depends, check
from periskope_checks.supply_checks import ts

# A privileged GitLab role: Maintainer (40) and Owner (50).
PRIVILEGED = 40
# A period with no incident is declared as such: an incident labelled incident::neant, qualified like any other.
NONE_LABEL = "incident::neant"
FED_DAYS = 100
ANALYSIS = re.compile(r"^#{1,3}\s*analyse", re.IGNORECASE | re.MULTILINE)
REVIEW_DAYS = 400
KPI_DAYS, ON_TIME, CRITICAL_DAYS = 90, 0.9, 7


def accounts(doc: dict[str, Any]) -> set[str]:
    """GitLab logins the attestation gives a role to: the security officer and each role holder (field compte)."""
    people = [doc.get("responsable")] + (doc.get("roles") if isinstance(doc.get("roles"), list) else [])
    return {str(p["compte"]).lstrip("@").lower() for p in people if isinstance(p, dict) and p.get("compte")}


@check("gitlab.role_attribution", Depends.LIVE,
       f"Nommer chaque Maintainer et Owner du projet (compte GitLab) dans les rôles de {ATTESTATION_PROJECT}/organisation.yaml, ou lui retirer ce rôle.")
async def role_attribution(ctx: Context) -> Outcome:
    project = await ctx.project()
    members = (project or {}).get("projectMembers")
    if members is None:
        return Outcome.unknown("membres du projet illisibles")
    privileged = sorted({m["user"]["username"].lower() for m in members.get("nodes") or []
                         if m.get("user") and not m["user"].get("bot") and (m.get("accessLevel") or {}).get("integerValue", 0) >= PRIVILEGED})
    if not privileged:
        return Outcome.not_applicable("aucun compte Maintainer ou Owner humain sur le projet")
    found = await ctx.attestation()
    if found is None:
        return Outcome.fail(f"{len(privileged)} compte(s) à privilèges, et aucune organisation approuvée qui leur attribue un rôle", privilegies=privileged)
    try:
        doc = yaml.load(found[1], TeamYaml) or {}
    except yaml.YAMLError:
        return Outcome.fail(f"organisation de {found[0]} illisible (YAML)")
    declared = accounts(doc) if isinstance(doc, dict) else set()
    loose = [u for u in privileged if u not in declared]
    if loose:
        return Outcome.fail(f"{len(loose)} compte(s) Maintainer ou Owner sans rôle dans l'organisation de {found[0]}", sans_role=loose, privilegies=privileged)
    return Outcome.ok(f"les {len(privileged)} comptes à privilèges ont un rôle dans l'organisation de {found[0]}", privilegies=privileged)


def entries(sec: dict[str, Any]) -> list[dict[str, Any]]:
    return sec.get("incidents") or []


def none_period(i: dict[str, Any]) -> bool:
    return NONE_LABEL in {l["title"].lower() for l in (i.get("labels") or {}).get("nodes") or []}


@check("org.incident_register", Depends.LIVE,
       f"Déclarer chaque incident signalé (hameçonnage, fuite, perte…) en incident GitLab dans le projet {ATTESTATION_PROJECT} du groupe, avec sa sévérité ;"
       f" une période sans incident se déclare par un incident étiqueté {NONE_LABEL}.")
async def incident_register(ctx: Context) -> Outcome:
    sec = await ctx.security_project()
    if sec is None:
        return Outcome.fail(f"aucun projet {ATTESTATION_PROJECT} dans les groupes au-dessus du projet : pas de registre des incidents")
    if sec["incidents"] is None:
        return Outcome.unknown(f"incidents de {sec['group']}/{ATTESTATION_PROJECT} illisibles")
    items = entries(sec)
    evidence = {"registre": f"{sec['group']}/{ATTESTATION_PROJECT}", "entrees": len(items), "neant": sum(1 for i in items if none_period(i))}
    if not items:
        return Outcome.fail("registre vide depuis un an : ni incident ni période déclarée sans incident", **evidence)
    newest = max(ts(i["createdAt"]) for i in items)
    if (ctx.now - newest).days > FED_DAYS:
        return Outcome.fail(f"dernière entrée il y a {(ctx.now - newest).days} jours : le registre n'est plus alimenté", **evidence)
    unqualified = [i["iid"] for i in items if not none_period(i) and (i.get("severity") or "UNKNOWN") == "UNKNOWN"]
    if unqualified:
        return Outcome.fail(f"{len(unqualified)} incident(s) sans sévérité", non_qualifies=unqualified[:20], **evidence)
    return Outcome.ok(f"{len(items)} entrée(s) au registre sur un an, toutes qualifiées, la dernière il y a {(ctx.now - newest).days} jours", **evidence)


@check("org.incident_analysis", Depends.LIVE, "Clore chaque incident avec sa section « ## Analyse » : cause, impact, actions, zones à risque touchées.")
async def incident_analysis(ctx: Context) -> Outcome:
    sec = await ctx.security_project()
    if sec is None or sec["incidents"] is None:
        return Outcome.unknown("registre des incidents absent ou illisible")
    closed = [i for i in entries(sec) if not none_period(i) and i.get("state") == "closed"]
    if not closed:
        return Outcome.not_applicable("aucun incident clos sur un an")
    missing = [i["iid"] for i in closed if not ANALYSIS.search(i.get("description") or "")]
    if missing:
        return Outcome.fail(f"{len(missing)} des {len(closed)} incidents clos sans analyse", sans_analyse=missing[:20])
    return Outcome.ok(f"les {len(closed)} incidents clos portent leur analyse")


@check("org.annual_review", Depends.LIVE,
       f"Publier la revue annuelle approuvée dans {ATTESTATION_PROJECT}/{REVIEW_FILE} : date, approbateur, cartographie des zones à risque, référence du rapport.")
async def annual_review(ctx: Context) -> Outcome:
    sec = await ctx.security_project()
    text = (sec or {}).get("files", {}).get(REVIEW_FILE)
    if not text:
        return Outcome.fail(f"aucune revue annuelle {ATTESTATION_PROJECT}/{REVIEW_FILE} dans les groupes au-dessus du projet")
    try:
        doc = yaml.load(text, TeamYaml) or {}
        signed = doc["date"] if isinstance(doc.get("date"), date) else date.fromisoformat(str(doc.get("date")))
    except (yaml.YAMLError, ValueError, AttributeError):
        return Outcome.fail(f"revue annuelle de {sec['group']} illisible (YAML, date)")
    zones = doc.get("zones_a_risque") if isinstance(doc.get("zones_a_risque"), list) else []
    evidence = {"groupe": sec["group"], "date": signed.isoformat(), "zones": len(zones), "reference": doc.get("reference")}
    if not zones or not doc.get("reference") or not doc.get("approuve_par"):
        return Outcome.fail("revue annuelle incomplète : zones à risque, approbateur et référence attendus", **evidence)
    if (ctx.now.date() - signed).days > REVIEW_DAYS:
        return Outcome.fail(f"dernière revue le {signed:%d/%m/%Y} : plus d'un an", **evidence)
    return Outcome.ok(f"revue du {signed:%d/%m/%Y}, {len(zones)} zone(s) à risque : un indice, le rapport approuvé fait foi", **evidence)


@check("ledger.kpi_targets", Depends.LIVE, f"Corriger dans les délais au moins {int(ON_TIME * 100)} % des CVE à traiter en Immédiat ou Hors cycle, et les Immédiat en {CRITICAL_DAYS} jours en moyenne.")
async def kpi_targets(ctx: Context) -> Outcome:
    t = ctx.tracking or {}
    if not t.get("followed"):
        return Outcome.unknown("vulnérabilités du projet non suivies")
    since = ctx.now - timedelta(days=KPI_DAYS)
    fixed = [x for x in t.get("ledger") or [] if x["closed_at"] and x["closed_at"] >= since and x["response"] in ("immediate", "out_of_cycle")]
    if not fixed:
        return Outcome.not_applicable(f"aucune CVE Immédiat ou Hors cycle corrigée sur {KPI_DAYS} jours")
    on_time = sum(1 for x in fixed if x["deadline_at"] and x["closed_at"] <= x["deadline_at"])
    critical = [(x["closed_at"] - x["opened_at"]).days for x in fixed if x["response"] == "immediate"]
    mean = sum(critical) / len(critical) if critical else None
    evidence = {"corrigees": len(fixed), "dans_les_delais": on_time, "moyenne_immediat_jours": round(mean, 1) if mean is not None else None}
    if on_time / len(fixed) < ON_TIME:
        return Outcome.fail(f"{on_time} sur {len(fixed)} corrigées dans les délais ({round(100 * on_time / len(fixed))} %, cible {int(ON_TIME * 100)} %)", **evidence)
    if mean is not None and mean > CRITICAL_DAYS:
        return Outcome.fail(f"Immédiat corrigées en {mean:.1f} jours en moyenne (cible {CRITICAL_DAYS})", **evidence)
    return Outcome.ok(f"{on_time} sur {len(fixed)} corrigées dans les délais sur {KPI_DAYS} jours", **evidence)
