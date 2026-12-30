// Committee report of a scope: everything on one printable page, saved as PDF from the browser's print dialog.
import { useQuery } from "@tanstack/react-query";
import { Link, useSearchParams } from "react-router-dom";
import { api, DEMO, Indicators, meQuery, ProjectRow, Summary, tenantLabel, Tracking } from "../api";
import { ENVS, scopeQuery, HeatmapCard, TrendCard } from "../components/Pilot";
import { useScopeData } from "../components/GroupNav";
import { DtNotice } from "../components/Dtrack";
import { Flow, Teams, useTracking } from "../components/Tracking";
import { Freshness, NotFound, QueryError, Skeleton, when } from "../components/status";
import { dimension, practice } from "../labels";
import { NOT_MEASURED, urgent } from "../components/Vulns";

async function allProjects(qs: string): Promise<ProjectRow[]> {
  const out: ProjectRow[] = [];
  let cursor = "";
  // shortcut: stops at 5 000 projects; beyond that the CSV export is the right tool.
  for (let page = 0; page < 25; page++) {
    const r = await api<{ items: ProjectRow[]; next_cursor: string | null }>(`/projects?limit=200&sort=score${qs ? `&${qs}` : ""}${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ""}`);
    out.push(...r.items);
    if (!r.next_cursor) break;
    cursor = r.next_cursor;
  }
  return out;
}

export default function Report() {
  const me = useQuery(meQuery);
  const [params] = useSearchParams();
  const instance = params.get("instance") ?? undefined, namespace = params.get("namespace") ?? undefined, env = params.get("env") ?? undefined;
  const qs = scopeQuery(instance, namespace, env);
  const { instances } = useScopeData();
  const inst = instances.find((i) => i.slug === instance);
  const summary = useQuery({ queryKey: ["projects-summary", qs], queryFn: () => api<Summary>(`/projects/summary?${qs}`) });
  const projects = useQuery({ queryKey: ["report-projects", qs], queryFn: () => allProjects(qs) });
  const indicators = useQuery({ queryKey: ["indicators", qs], queryFn: () => api<Indicators>(`/indicators?${qs}${qs ? "&" : ""}months=6`) });
  const tracking = useTracking(qs);
  const follow = (inst: string, ns?: string) => `/vulnerabilites?${new URLSearchParams(Object.entries({ vue: "suivi", instance: inst, namespace: ns, env }).filter(([, v]) => v) as [string, string][])}`;
  const s = summary.data;
  const scope = (namespace ? `Groupe ${namespace} · ${inst?.name ?? instance}` : inst ? inst.name : instance ?? tenantLabel(me.data))
    + (env ? ` · Environnement : ${ENVS.find(([k]) => k === env)?.[1] ?? env}` : "");
  const today = new Intl.DateTimeFormat("fr-FR", { dateStyle: "long", timeStyle: "short" }).format(new Date());

  if (instance && instances.length && !inst) return <NotFound why={`Aucun workspace « ${instance} » dans votre périmètre.`} />;
  if (summary.isError) return <QueryError q={summary} />;
  if (!s) return <Skeleton lines={8} label="Préparation du rapport…" />;
  const weakest = Object.entries(s.dimensions).sort((a, b) => a[1] - b[1])[0];
  const pct = (n: number) => (s.total ? Math.round((100 * n) / s.total) : 0);
  return (
    <article className="report" aria-labelledby="report-title">
      {!DEMO && <div className="report-actions no-print">
        <button type="button" className="btn-ink" onClick={() => window.print()}>Imprimer ou enregistrer en PDF</button>
        <span className="muted small">Dans la fenêtre d'impression, choisissez « Enregistrer au format PDF ».</span>
      </div>}
      <header className="report-head banner">
        <p className="report-eyebrow">Rapport DevSecOps · référentiel OWASP DSOMM 5.0.2</p>
        <h1 id="report-title" tabIndex={-1}>{scope}</h1>
        <p className="muted">Établi par Periskope le {today}, à partir des dernières analyses de la branche de référence de chaque projet.</p>
      </header>

      <p className="report-summary">
        {s.score == null ? "Aucun projet n'a encore été analysé." : <>Score moyen de <b>{Math.round(s.score)}/100</b> sur {s.measured} projet{s.measured > 1 ? "s" : ""} mesuré{s.measured > 1 ? "s" : ""}, {s.below_target} sous leur niveau cible.</>}
        {weakest && <> Dimension la plus faible : <b>{dimension(weakest[0])}</b> ({Math.round(weakest[1])}/100).</>}
        {s.gaps[0] && <> Pratique la plus souvent manquante : <b>{practice(s.gaps[0].activity)}</b>, absente ou partielle dans {s.gaps[0].missing} projet{s.gaps[0].missing > 1 ? "s" : ""} sur {s.gaps[0].measured}.</>}
      </p>
      <section className="report-kpis" aria-label="Chiffres clés">
        <div><b className={s.score == null ? "" : `t-${s.score >= 75 ? "pass" : s.score >= 50 ? "amber" : "fail"}`}>{s.score == null ? "—" : Math.round(s.score)}</b><span>score moyen sur 100</span></div>
        <div><b>{s.total}</b><span>projets, dont {s.measured} mesurés</span></div>
        <div><b>{s.coverage == null ? "—" : `${Math.round(s.coverage)} %`}</b><span>couverture moyenne (part des pratiques que Periskope a pu vérifier)</span></div>
        <div><b className="t-amber">{s.below_target}</b><span>sous leur niveau cible</span></div>
        <div><b>{s.failed}</b><span>en échec (source injoignable)</span></div>
      </section>

      <DtNotice />
      {indicators.isError && <QueryError q={indicators} />}
      {indicators.isLoading ? <Skeleton lines={6} label="Chargement des indicateurs…" /> : indicators.data && indicators.data.months.length > 0 && <Kpis i={indicators.data} open={s.vulns} t={tracking.data} />}
      {indicators.data && <Flow months={indicators.data.months} />}
      {tracking.isError ? <QueryError q={tracking} /> : !!tracking.data?.rows.length && <Teams t={tracking.data} instance={instance} namespace={namespace} url={follow} />}

      <section className="report-block">
        <h2>Répartition des scores</h2>
        <table aria-label="Répartition des scores" className="report-table">
          <thead><tr><th scope="col">Tranche</th><th scope="col">Projets</th><th scope="col">Part</th></tr></thead>
          <tbody>
            <tr><td>75 et plus</td><td>{s.high}</td><td>{pct(s.high)} %</td></tr>
            <tr><td>50 à 74</td><td>{s.mid}</td><td>{pct(s.mid)} %</td></tr>
            <tr><td>Moins de 50</td><td>{s.low}</td><td>{pct(s.low)} %</td></tr>
            <tr><td>Non mesurés (jamais analysés ou en échec)</td><td>{s.unmeasured}</td><td>{pct(s.unmeasured)} %</td></tr>
          </tbody>
        </table>
      </section>

      <section className="report-block">
        <h2>Vulnérabilités ouvertes</h2>
        {!s.vulns ? <p>{NOT_MEASURED}</p> : (
          <>
            <p>{s.vulns.total} vulnérabilité{s.vulns.total > 1 ? "s" : ""} ouverte{s.vulns.total > 1 ? "s" : ""} sur la branche de référence des {s.vulns.projects} projet{s.vulns.projects > 1 ? "s" : ""} dont les vulnérabilités sont connues (GitLab Ultimate ou Dependency-Track), sur {s.total}.</p>
            <table aria-label="Vulnérabilités ouvertes par sévérité" className="report-table">
              <thead><tr><th scope="col">Sévérité</th><th scope="col">Vulnérabilités</th></tr></thead>
              <tbody>
                <tr><td>Critiques</td><td>{s.vulns.critical}</td></tr>
                <tr><td>Hautes</td><td>{s.vulns.high}</td></tr>
                <tr><td>Moyennes</td><td>{s.vulns.medium}</td></tr>
                <tr><td>Basses</td><td>{s.vulns.low}</td></tr>
                <tr><td>Autres</td><td>{s.vulns.info + s.vulns.unknown}</td></tr>
              </tbody>
            </table>
            {s.vulns.exposed.length > 0 && (
              <table aria-label="Projets les plus exposés" className="report-table">
                <thead><tr><th scope="col">Projets les plus exposés</th><th scope="col">Workspace</th><th scope="col">Critiques et hautes</th></tr></thead>
                <tbody>{s.vulns.exposed.map((e) => <tr key={`${e.instance}/${e.path}`}><td>{e.path}</td><td>{instances.find((i) => i.slug === e.instance)?.name ?? e.instance}</td><td>{urgent(e.vulns)}</td></tr>)}</tbody>
              </table>
            )}
          </>
        )}
      </section>

      <section className="report-block">
        <h2>Score moyen par dimension</h2>
        <table aria-label="Score moyen par dimension" className="report-table">
          <thead><tr><th scope="col">Dimension DSOMM</th><th scope="col">Score moyen</th></tr></thead>
          <tbody>{Object.entries(s.dimensions).sort().map(([d, v]) => <tr key={d}><td title={d}>{dimension(d)}</td><td>{Math.round(v)}/100</td></tr>)}</tbody>
        </table>
      </section>

      <section className="report-block">
        <h2>Pratiques les plus souvent absentes ou partielles</h2>
        {s.gaps.length === 0 ? <p>Aucune.</p> : (
          <table aria-label="Pratiques les plus souvent absentes ou partielles" className="report-table">
            <thead><tr><th scope="col">Pratique</th><th scope="col">Niveau</th><th scope="col">Projets concernés</th></tr></thead>
            <tbody>{s.gaps.slice(0, 5).map((g) => <tr key={g.activity}><td title={g.activity}>{practice(g.activity)}</td><td>{g.level}</td><td>{g.missing} sur {g.measured} ({Math.round((100 * g.missing) / Math.max(1, g.measured))} %)</td></tr>)}</tbody>
          </table>
        )}
      </section>

      <div className="report-two"><TrendCard instance={instance} namespace={namespace} env={env} /></div>
      <HeatmapCard instance={instance} namespace={namespace} env={env} instances={instances} />

      <section className="report-block">
        <h2>Projets du périmètre</h2>
        {projects.isError ? <QueryError q={projects} /> : !projects.data ? <Skeleton lines={4} label="Chargement des projets…" /> : (
          <table aria-label="Projets du périmètre" className="report-table">
            <thead><tr><th scope="col">Projet</th><th scope="col">Workspace</th><th scope="col">Score</th><th scope="col">Couverture</th><th scope="col">Dernière analyse réussie</th><th scope="col">État</th></tr></thead>
            <tbody>
              {projects.data.map((p) => (
                <tr key={p.id}>
                  <td>{p.last_run_id ? <Link to={`/r/${p.last_run_id}`}>{p.path}</Link> : p.path}</td>
                  <td>{instances.find((i) => i.slug === p.instance)?.name ?? p.instance}</td>
                  <td>{p.score == null ? "—" : `${Math.round(p.score)}/100`}</td>
                  <td>{p.coverage == null ? "—" : `${Math.round(p.coverage)} %`}</td>
                  <td>{when(p.last_success_at)}</td>
                  <td>{p.last_error ? `En échec : ${p.last_error}` : p.score == null ? "Jamais analysé" : <Freshness at={p.last_success_at} />}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        <p className="muted small">Le détail des preuves de chaque projet, pratique par pratique, est dans « Exporter les preuves (CSV) », sur le tableau de bord.</p>
      </section>
    </article>
  );
}

const MONTH = new Intl.DateTimeFormat("fr-FR", { month: "long", year: "numeric" });
const days = (d: number | null | undefined) => (d == null ? "—" : `${Math.round(d)} j`);

/** The indicators for management (D11): the deadlines held, real speed, the debt, who is on it, SBOM trust, accepted risks. The same figures as
 *  « Suivi », over the same days; the month by month is in the table. */
function Kpis({ i, open, t }: { i: Indicators; open: Summary["vulns"]; t?: Tracking }) {
  // The cyber cell's decisions in force on the reader's projects: the policy overruled in context, counted so they can be audited.
  const cert = useQuery({ queryKey: ["cert-summary"], queryFn: () => api<{ active: Partial<Record<"lower" | "raise" | "not_affected" | "confirm" | "source", number>> }>("/cert/summary") });
  const decided = cert.data?.active ?? {};
  const onTime = (m: Indicators["months"][number]) => (m.immediate_fixed ? `${Math.round((100 * m.immediate_on_time) / m.immediate_fixed)} %` : "—");
  const x = t?.total, rate = x?.due ? x.on_time / x.due : null, moved = x && t.followed_a_month ? x.overdue - x.overdue_before : null;
  const alone = x ? x.stages.none + x.stages.open + x.stages.closed : 0;
  return (
    <section className="report-block">
      <h2>Indicateurs de suivi des vulnérabilités</h2>
      <p>Cibles proposées : 90 % des CVE corrigées dans les délais, celles en Immédiat en 7 jours en moyenne, stock hors délai en baisse chaque mois,
        100 % des briques en prod avec un SBOM, aucune exception expirée. Une CVE est corrigée quand elle ne reste dans aucune version en service.</p>
      <section className="report-kpis" aria-label="Indicateurs de suivi">
        <div><b className={rate == null ? "" : rate >= 0.9 ? "t-pass" : "t-fail"}>{rate == null ? "—" : `${Math.round(100 * rate)} %`}</b>
          <span>des CVE corrigées à temps en 90 jours{x?.due ? ` : ${x.on_time} sur ${x.due}, celles encore ouvertes hors délai comprises` : ""}</span></div>
        {open && <div><b className={open.overdue.immediate ? "t-fail" : "t-pass"}>{open.by_response.immediate ?? 0}</b>
          <span>CVE Immédiat encore ouvertes aujourd'hui, dont {open.overdue.immediate ?? 0} hors délai</span></div>}
        <div><b className={x?.immediate_fixed && x.immediate_days / x.immediate_fixed > 7 ? "t-fail" : ""}>{days(x?.immediate_fixed ? x.immediate_days / x.immediate_fixed : null)}</b><span>délai moyen de correction d'une CVE Immédiat, sur 90 jours</span></div>
        <div><b className={moved ? (moved > 0 ? "t-fail" : "t-pass") : ""}>{x?.overdue ?? "—"}</b><span>CVE ouvertes hors délai{moved == null ? "" : ` (${moved ? `${moved > 0 ? "+" : "−"}${Math.abs(moved)} en 30 jours` : "stable en 30 jours"})`}</span></div>
        <div><b className={alone ? "t-fail" : ""}>{x ? alone : "—"}</b><span>urgente{alone > 1 ? "s" : ""} ou en retard sans responsable</span></div>
        <div><b className={!i.sbom?.bricks ? "" : i.sbom.with_sbom < i.sbom.bricks ? "t-fail" : "t-pass"}>{i.sbom?.bricks ? `${Math.round((100 * i.sbom.with_sbom) / i.sbom.bricks)} %` : "—"}</b>
          <span>briques en prod avec un SBOM{!i.sbom ? " (Dependency-Track non configuré)" : !i.sbom.bricks ? " (aucune brique connue de Dependency-Track)" : ` (${i.sbom.with_sbom} sur ${i.sbom.bricks})`}</span></div>
        <div><b className={i.exceptions?.expired ? "t-fail" : ""}>{i.exceptions ? i.exceptions.expired : "—"}</b><span>exceptions expirées, sur {i.exceptions ? i.exceptions.active + i.exceptions.expired : 0} acceptées</span></div>
        {(() => {
          const n = (k: keyof typeof decided) => decided[k] ?? 0;
          const total = n("lower") + n("not_affected") + n("raise") + n("source") + n("confirm");
          const s = (x: number) => (x > 1 ? "s" : "");
          // Only the kinds that occur: « 0 hausse, 0 confirmation » is noise.
          const kinds = ([["lower", "baisse", "baisses"], ["not_affected", "non concernée", "non concernées"], ["raise", "hausse", "hausses"],
            ["source", "source retenue", "sources retenues"], ["confirm", "confirmation", "confirmations"]] as const)
            .filter(([k]) => n(k)).map(([k, one, many]) => `${n(k)} ${n(k) > 1 ? many : one}`);
          return <div><b>{total}</b><span>décision{s(total)} de la cellule cyber en vigueur{kinds.length ? ` (${kinds.join(", ")})` : ""}</span></div>;
        })()}
      </section>
      <table aria-label="Indicateurs de suivi par mois" className="report-table">
        <thead><tr><th scope="col">Mois</th><th scope="col">Immédiat corrigées dans les délais</th><th scope="col">Délai moyen (Immédiat / Hors cycle / Planifié)</th><th scope="col">Stock hors délai en fin de mois</th></tr></thead>
        <tbody>
          {i.months.map((m) => (
            <tr key={m.month}><td>{MONTH.format(new Date(m.month))}</td><td>{onTime(m)}{m.immediate_fixed ? ` (${m.immediate_on_time}/${m.immediate_fixed})` : ""}</td>
              <td>{days(m.days.immediate)} / {days(m.days.out_of_cycle)} / {days(m.days.scheduled)}</td><td>{m.overdue_stock}</td></tr>
          ))}
        </tbody>
      </table>
    </section>
  );
}
