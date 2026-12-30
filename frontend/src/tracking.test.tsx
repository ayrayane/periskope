import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { useState } from "react";
import { MemoryRouter, useLocation } from "react-router-dom";
import { afterEach, expect, test, vi } from "vitest";
import type { ComponentUse, DtTree, DtWork, Stage, Summary, Tracking, TrackingFigures } from "./api";
import ComponentSearch from "./components/ComponentSearch";
import { Versions } from "./components/Dtrack";
import { Teams, TrackingView } from "./components/Tracking";

vi.mock("./auth", () => ({ SIGNED_OUT: "periskope:signed-out", userManager: async () => ({ getUser: async () => ({ access_token: "t" }) }) }));

const DAY = 86_400_000, ago = (d: number) => new Date(Date.now() - d * DAY).toISOString();
const NONE: Record<Stage, number> = { none: 0, open: 0, taken: 0, mr: 0, closed: 0, unread: 0 };
const FIGURES: TrackingFigures = { open: 40, immediate: 3, overdue: 5, oldest: ago(94), open_before: 46, overdue_before: 2, opened: 10, fixed: 13, due: 20, on_time: 15, immediate_fixed: 4, immediate_days: 22,
  stages: { ...NONE, none: 2, open: 1, taken: 1, mr: 1, closed: 1, unread: 1 } };
const TRACKING: Tracking = { level: "group", since: ago(200), followed_a_month: true, total: FIGURES, row_count: 2,
  rows: [{ key: "apps", ...FIGURES, overdue: 4 }, { key: "", ...FIGURES, overdue: 1, oldest: ago(3), open: 60 }] };
const month = (m: string, opened: number, fixed: number, late: number) => ({ month: m, opened, fixed, open_stock: 40, overdue_stock: late, immediate_fixed: 0, immediate_on_time: 0, days: {} });
const MONTHS = [month("2026-11-01", 12, 7, 2), month("2026-12-01", 10, 13, 5)];
const urgent = (key: string, stage: Stage, issue: object | null = null) => ({ instance: "gl", path: `apps/${key.toLowerCase()}`, key, title: `faille ${key}`, response: "immediate", opened_at: ago(30), deadline_at: ago(23), stage, issue, can_issue: true });

const asked: string[] = [];
function answers(over: Record<string, unknown> = {}) {
  vi.stubGlobal("matchMedia", () => ({ matches: true }));
  vi.stubGlobal("fetch", async (url: string) => {
    asked.push(url);
    const body = Object.entries({ "/tracking/urgent": { items: [urgent("CVE-1", "none"), urgent("CVE-2", "closed", { iid: 12, url: "https://gitlab.test/12", state: "closed", assignees: ["carol"], mrs: 0 })], next_offset: null },
      "/tracking": TRACKING, "/indicators": { months: MONTHS, sbom: null, exceptions: null }, "/instances": [{ slug: "gl", name: "GitLab Test", url: "https://gitlab.test" }], ...over }).find(([k]) => url.startsWith(`/api/v1${k}`))?.[1];
    return { ok: true, status: 200, json: async () => body ?? [] };
  });
}
const Address = () => <output data-testid="adresse">{useLocation().search}</output>;
const show = (view: React.ReactNode) => render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}><MemoryRouter initialEntries={["/vulnerabilites?vue=suivi&instance=gl"]}>{view}<Address /></MemoryRouter></QueryClientProvider>);
const suivi = (summary?: object, dt?: object) => show(<TrackingView qs="instance=gl" instance="gl" summary={summary as Summary} dt={dt as DtWork} />);
afterEach(() => { cleanup(); asked.length = 0; vi.unstubAllGlobals(); });

test("the month in one sentence, and the four figures with what they are measured on", async () => {
  answers(); suivi();
  // 46 a month ago, 10 more, 13 corrected, 40 left: three left the lists without being corrected.
  const said = (await screen.findByText(/En 30 jours/)).textContent;
  expect(said).toContain("10 CVE sont arrivées et 13 ont été corrigées, 3 écartées (risque accepté ou non concerné). Il en reste 40 ouvertes, 6 de moins.");
  const figures = within(screen.getByRole("group", { name: "Chiffres clés du suivi" }));
  expect(figures.getByText("+3 en 30 jours, la plus ancienne depuis 94 j")).toBeTruthy();
  expect(figures.getByText("corrigées en 6 jours en moyenne, sur 90 jours")).toBeTruthy();
  expect(figures.getByText("15 sur 20 en 90 jours, cible 90 %")).toBeTruthy();
  // Nobody: no issue, an issue nobody holds, one closed too early. Not the one GitLab does not show.
  expect(figures.getByText("Urgentes sans responsable").closest("button")!.textContent).toContain("4Urgentes sans responsablesur 7");
  expect(figures.getByText("Hors délai").closest("a")!.getAttribute("href")).toBe("/vulnerabilites?vue=cve&retard=1&instance=gl");
});

test("before a month of follow-up, no move is claimed", async () => {
  answers({ "/tracking": { ...TRACKING, since: ago(4), followed_a_month: false } }); suivi();
  expect((await screen.findByText(/Suivi commencé le/)).textContent).toContain("les évolutions se liront après un mois");
  expect(screen.queryByText(/en 30 jours, la plus/)).toBeNull();
  cleanup();
  answers({ "/tracking": { ...TRACKING, since: null, rows: [], row_count: 0 }, "/indicators": { months: [MONTHS[1]], sbom: null, exceptions: null } }); suivi();
  expect(await screen.findByText("Aucune CVE n'a encore été suivie dans ce périmètre.")).toBeTruthy();
  expect(screen.queryByText("À relancer")).toBeNull();
});

test("who is on each urgent CVE, and the filter that keeps those nobody holds", async () => {
  answers(); suivi();
  const lines = within(await screen.findByRole("table", { name: "À relancer" }));
  const row = (key: string) => within(lines.getByRole("link", { name: key }).closest("tr")!);
  expect(row("CVE-1").getByText("Personne")).toBeTruthy();
  expect(row("CVE-1").getByRole("button", { name: /Créer l'issue/ })).toBeTruthy();
  expect(row("CVE-2").getByText("Issue fermée trop tôt")).toBeTruthy();
  expect(row("CVE-2").getByText("@carol")).toBeTruthy();
  expect(row("CVE-2").getByRole("link", { name: /Issue #12/ }).getAttribute("href")).toBe("https://gitlab.test/12");
  fireEvent.click(screen.getByText("Urgentes sans responsable").closest("button")!);
  await waitFor(() => expect(asked.some((u) => u.includes("/tracking/urgent?instance=gl&who=nobody"))).toBe(true));
  expect(screen.getByTestId("adresse").textContent).toContain("qui=nobody");
});

test("what the figures do not see is said beside them", async () => {
  answers(); suivi({ total: 10, vuln_coverage: { reporting: 5, clean: 2, blind: 2, unmeasured: 1 } }, { configured: true, no_sbom: [{}], expired_exceptions: 2, stale_sources: [{ name: "NVD" }] });
  const notice = (await screen.findByText("Ce que ces chiffres ne voient pas :")).parentElement!;
  expect(notice.textContent).toBe("Ce que ces chiffres ne voient pas : 3 projets sur 10 dont les CVE ne sont pas connues, 1 brique livrée sans SBOM, 2 risques acceptés dont la date est passée, NVD plus à jour depuis deux jours.");
  cleanup();
  answers(); suivi({ total: 10, vuln_coverage: { reporting: 8, clean: 2, blind: 0, unmeasured: 0 } }, { configured: true, no_sbom: [], expired_exceptions: 0, stale_sources: [] });
  await screen.findByText(/En 30 jours/);
  expect(screen.queryByText("Ce que ces chiffres ne voient pas :")).toBeNull();
});

test("team by team: the latest first, sorted on demand, one level down on a click", async () => {
  answers();
  show(<Teams t={TRACKING} instance="gl" namespace="team" url={(i, n) => `/x?i=${i}&n=${n}`} />);
  const names = () => screen.getAllByRole("row").slice(1).map((r) => r.querySelector("td")!.textContent);
  expect(names()).toEqual(["apps", "Projets du groupe"]);
  expect(screen.getByRole("link", { name: "apps" }).getAttribute("href")).toBe("/x?i=gl&n=team/apps");
  // The oldest delay, as a duration: 94 days before 3.
  fireEvent.click(screen.getByRole("button", { name: /Plus gros retard/ }));
  expect(names()).toEqual(["Projets du groupe", "apps"]);
  fireEvent.click(screen.getByRole("button", { name: /Ouvertes/ }));
  expect(names()).toEqual(["apps", "Projets du groupe"]);
});

const USE: ComponentUse = { read: 87, blind: 2, projects: 1, count: 1, items: [{ name: "org.apache.logging.log4j:log4j-core", version: "2.14.1", cves: 4, places: 1, projects: [{ instance: "gl", path: "apps/web", brick: "apps/web", version: "1.2", trees: "CMS 5.2.0" }] }] };
function Search() { const [find, setFind] = useState("log4j"); return <ComponentSearch qs={new URLSearchParams()} asked={find} find={find} setFind={setFind} />; }

test("a component is used, is not, or nobody knows: three answers, never confused", async () => {
  answers({ "/dt/components": USE }); show(<Search />);
  expect((await screen.findByText(/est utilisé dans/)).parentElement!.textContent).toBe("Oui « log4j » est utilisé dans 1 projet, 1 version de composant.");
  expect(screen.getByRole("link", { name: "web" }).getAttribute("href")).toBe("/p/gl/apps/web?vue=vulnerabilites");
  // An absence elsewhere proves nothing about the projects without an SBOM.
  expect(screen.getByText("2 projets sans SBOM lu :")).toBeTruthy();
  cleanup();
  answers({ "/dt/components": { ...USE, blind: 0, projects: 0, count: 0, items: [] } }); show(<Search />);
  expect((await screen.findByText(/Aucune des 87 versions/)).parentElement!.textContent).toBe("Non Aucune des 87 versions en service lues ne contient « log4j ».");
  cleanup();
  answers({ "/dt/components": { read: 0, blind: 9, projects: 0, count: 0, items: [] } }); show(<Search />);
  expect(await screen.findByText("On ne sait pas")).toBeTruthy();
});

test("a version is ready, is not and says why, or cannot be told from the bricks in sight", async () => {
  const tree = (name: string, over: Partial<DtTree>): DtTree => ({ uuid: name, name, env: "prod", active: true, synced_at: ago(0), bricks: 3, open: 2, immediate: 0, overdue: 0, expired: 0, no_sbom: 0, partial: false, ...over });
  answers({ "/dt/versions": [tree("CMS 1", {}), tree("CMS 2", { immediate: 1, no_sbom: 2 }), tree("CMS 3", { partial: true }), tree("CMS 4", { active: false })] });
  show(<Versions qs={new URLSearchParams()} />);
  await screen.findByText("CMS 1");
  const said = (name: string) => screen.getByRole("button", { name }).closest("tr")!.querySelectorAll("td")[1].textContent;
  expect(said("CMS 1")).toBe("Prête");
  expect(said("CMS 2")).toBe("À régler avant de livrer1 CVE à corriger tout de suite2 briques sans SBOM");
  expect(said("CMS 3")).toContain("Rien à régler ici");
  expect(said("CMS 3")).not.toContain("Prête");
  expect(said("CMS 4")).toBe("ne tourne plus");
});
