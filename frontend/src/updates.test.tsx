import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { useState } from "react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, expect, test, vi } from "vitest";
import type { DtQuickWin } from "./api";
import { UpdatesView } from "./components/Updates";
import catalog from "./demo/catalog.json";
import { practice, why } from "./labels";

vi.mock("./auth", () => ({ SIGNED_OUT: "periskope:signed-out", userManager: async () => ({ getUser: async () => ({ access_token: "t" }) }) }));

const RECIPE = { merge_request: "git switch -c correctif/log4j-core-2.17.1", tools: [
  { tool: "Maven", hint: "pom.xml", who: "mvn dependency:tree", cases: [{ when: "Vous la déclarez", file: "Terminal", code: "mvn versions:use-dep-version" }] },
  { tool: "Gradle", hint: "build.gradle", who: "./gradlew dependencyInsight", cases: [{ when: "Vous la déclarez", file: "build.gradle", code: "implementation" }] }] };
const project = (path: string, issue: { iid: number; url: string } | null = null) => ({ instance: "gl", path, brick: path, key: "CVE-2021-44228", response: "immediate", deadline_at: null, issue, can_issue: true });
const win = (over: object) => {
  const w = { component: "org.apache.logging.log4j:log4j-core", version: "2.14.1", latest: null, target: "2.17.1", beyond: null, major: false, cves: 1, exploited: 1, critical: 1, high: 0, fixed: 1, no_fix: 0,
  response: "immediate", deadline_at: null, recipe: RECIPE, keys: [{ key: "CVE-2021-44228", severity: "critical", exploited: true, fix: "fixed", fixed_in: "2.15.0", gone: true }], projects: [project("team/app")], ...over } as DtQuickWin;
  return { ...w, project_count: w.project_count ?? w.projects.length };
};
const LODASH = win({ component: "lodash", version: "4.17.20", target: null, recipe: null, no_fix: 1, keys: [{ key: "CVE-2099-1", severity: "high", exploited: false, fix: "no_fix", fixed_in: null, gone: false }], projects: [project("team/web")] });

function View() {
  const [find, setFind] = useState("");
  return <UpdatesView qs={new URLSearchParams()} read find={find} setFind={setFind} />;
}
const sent: [string, string][] = [];
function page(wins: DtQuickWin[]) {
  let list = wins;
  vi.stubGlobal("fetch", async (url: string, init: RequestInit = {}) => {
    sent.push([init.method ?? "GET", url]);
    if (init.method === "POST") { list = wins.map((w) => ({ ...w, projects: w.projects.map((p) => ({ ...p, issue: { iid: 7, url: "https://gitlab.test/7" } })) })); return { ok: true, status: 200, json: async () => ({ iid: 7, url: "https://gitlab.test/7", existing: false }) }; }
    return { ok: true, status: 200, json: async () => (url.includes("quickwins") ? list : []) };
  });
  render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}><MemoryRouter><View /></MemoryRouter></QueryClientProvider>);
}
afterEach(() => { cleanup(); sent.length = 0; localStorage.clear(); vi.unstubAllGlobals(); });

test("from the list to the commands in one click, with the tool remembered", async () => {
  page([win({})]);
  expect(await screen.findByRole("heading", { name: "1 mise à jour, 1 CVE en moins" })).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: /Comment corriger/ }));
  expect(screen.getByText("mvn versions:use-dep-version")).toBeTruthy();
  expect(screen.getByText(/correctif\/log4j-core-2\.17\.1/)).toBeTruthy();
  fireEvent.click(screen.getByLabelText("Gradle"));
  expect(screen.getByText("implementation")).toBeTruthy();
  cleanup();
  page([win({})]);
  fireEvent.click(await screen.findByRole("button", { name: /Comment corriger/ }));
  expect(screen.getByText("implementation")).toBeTruthy();
});

test("a Go module keeps its major version in its name", async () => {
  page([win({ component: "github.com/acme/tool/v2", version: "v2.0.0", target: "v2.1.0" })]);
  expect(await screen.findByText("tool/v2")).toBeTruthy();
});

test("a version that leaves some CVEs says which one fixes them", async () => {
  page([win({ target: "5.3.32", beyond: "6.0.17", keys: [...win({}).keys, { key: "CVE-2016-1000027", severity: "critical", exploited: false, fix: "fixed", fixed_in: "6.0.0", gone: false }] })]);
  expect(await screen.findByText("demande la 6.0.17")).toBeTruthy();
  expect(screen.getByRole("heading", { name: "1 mise à jour, 1 CVE en moins" })).toBeTruthy(); // not two: one stays
});

test("the copied list has a box per project, each with its own deadline", async () => {
  const text = vi.fn(async () => {});
  vi.stubGlobal("navigator", { clipboard: { writeText: text } });
  vi.stubGlobal("isSecureContext", true);
  page([win({ projects: [{ ...project("team/a"), deadline_at: "2020-01-31T12:00:00Z" }, { ...project("team/b"), deadline_at: "2099-01-31T12:00:00Z" }], project_count: 60 })]);
  fireEvent.click(await screen.findByRole("button", { name: "Copier en liste de tâches" }));
  await waitFor(() => expect(text).toHaveBeenCalledWith(
    "- [ ] log4j-core 2.14.1 → 2.17.1 (CVE-2021-44228)\n  - [ ] team/a, échue le 31/01/2020\n  - [ ] team/b, avant le 31/01/2099\n  - et 58 autres projets"));
});

test("no fix published: what to do meanwhile, never a command", async () => {
  page([LODASH]);
  fireEvent.click(await screen.findByRole("button", { name: /Que faire/ }));
  expect(screen.getByText(/Aucun correctif publié pour lodash/)).toBeTruthy();
  expect(screen.queryByText("Terminal")).toBeNull();
});

test("an issue opened from here takes the focus, and the list says who is on it", async () => {
  page([win({})]);
  fireEvent.click(await screen.findByRole("button", { name: /Comment corriger/ }));
  fireEvent.click(screen.getByRole("button", { name: /Créer l'issue/ }));
  const link = await screen.findByRole("link", { name: /Issue #7/ });
  await waitFor(() => expect(document.activeElement).toBe(link));
  expect(sent.find(([m]) => m === "POST")?.[1]).toContain("/projects/gl/team/app/cve/CVE-2021-44228/issue");
  expect(await screen.findByText("· issue #7")).toBeTruthy();
});

test("the missing issues open in one go, once confirmed, and never for a project that has one", async () => {
  page([win({ projects: [project("team/a"), project("team/b", { iid: 3, url: "https://gitlab.test/3" }), project("team/c")] })]);
  fireEvent.click(await screen.findByRole("button", { name: /Comment corriger/ }));
  const all = screen.getByRole("button", { name: "Créer les 2 issues manquantes" });
  const confirm = vi.spyOn(window, "confirm").mockReturnValueOnce(false).mockReturnValue(true);
  fireEvent.click(all);
  expect(sent.filter(([m]) => m === "POST")).toEqual([]);
  fireEvent.click(all);
  await waitFor(() => expect(sent.filter(([m]) => m === "POST").map(([, u]) => u.match(/projects\/gl\/(.+)\/cve/)![1])).toEqual(["team/a", "team/c"]));
  confirm.mockRestore();
});

test("the search keeps the lines of a dependency, a CVE or a project", async () => {
  page([win({}), LODASH]);
  const table = await screen.findByRole("table");
  fireEvent.change(screen.getByRole("searchbox"), { target: { value: "team/web" } });
  expect(within(table).getByText("lodash")).toBeTruthy();
  expect(within(table).queryByText("log4j-core")).toBeNull();
  fireEvent.change(screen.getByRole("searchbox"), { target: { value: "rien" } });
  expect(screen.getByText(/Aucune mise à jour ne correspond à « rien »/)).toBeTruthy();
});

test("every practice says what it protects from", () => {
  for (const a of catalog.activities) expect(why(a.name), practice(a.name)).toMatch(/[.…]$/);
});
