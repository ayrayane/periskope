import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, expect, test, vi } from "vitest";
import Admin from "./pages/Admin";

vi.mock("./auth", () => ({ SIGNED_OUT: "periskope:signed-out", userManager: async () => ({ getUser: async () => ({ access_token: "t" }) }) }));

const BEFORE = "2026-12-12T08:00:00Z";
const instance = (checked: string, gitlab: string, sonar: string, collector = true) => ({
  slug: "gl", name: "GitLab Toulon", url: "https://gl", enterprise: true, space_dormant: false, last_sync_at: null, tracked: 3, excluded: 0,
  oldest_overdue: null, queued: 0, collector: collector ? { j_ongoing: 0 } : null,
  token: { state: gitlab, checked_at: checked }, sonar_token: { state: sonar, checked_at: checked } });

function page(collector = true) {
  const asked: string[] = [];
  let checked = false;
  vi.stubGlobal("fetch", async (url: string, init?: RequestInit) => {
    asked.push(`${init?.method ?? "GET"} ${url}`);
    if (url.endsWith("/tokens")) { checked = collector; return { ok: true, status: 202, json: async () => ({ queued: true }) }; }
    const body = url.includes("/overview")
      ? { instances: [checked ? instance("2026-12-13T09:00:00Z", "ok", "refused") : instance(BEFORE, "ok", "ok", collector)], runs_24h: [], active: [], failures_24h: [] }
      : url.includes("/settings") ? { values: {}, changed: {} } : url.endsWith("/checks") ? [] : { items: [] };
    return { ok: true, status: 200, json: async () => body };
  });
  render(<QueryClientProvider client={new QueryClient()}><MemoryRouter><Admin /></MemoryRouter></QueryClientProvider>);
  return asked;
}

afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

test("« Vérifier les jetons » asks the collector, then says which token to renew", async () => {
  const asked = page();
  fireEvent.click(await screen.findByRole("button", { name: "Vérifier les jetons de GitLab Toulon" }));
  expect(await screen.findByText(/GitLab accepté, SonarQube refusé/, {}, { timeout: 3000 })).toBeTruthy();
  expect(screen.getByText(/Renouvelez le secret sonar-token-gl dans periskope-deploy/)).toBeTruthy();
  expect(asked).toContain("POST /api/v1/admin/instances/gl/tokens");
});

test("without a collector, it says the check waits for it rather than spinning", async () => {
  page(false);
  fireEvent.click(await screen.findByRole("button", { name: "Vérifier les jetons de GitLab Toulon" }));
  expect(await screen.findByText(/Aucun collecteur ne tourne pour GitLab Toulon : les jetons seront vérifiés à son redémarrage/)).toBeTruthy();
});

test("« Vérifier les clés » asks the scheduler, then shows each source and what to renew", async () => {
  let checked = false;
  vi.stubGlobal("fetch", async (url: string) => {
    if (url.endsWith("/sources/check")) { checked = true; return { ok: true, status: 202, json: async () => ({ queued: true }) }; }
    const sources = checked ? { checked_at: "2026-12-14T09:00:00Z", sources: [
      { source: "dependency-track", host: "dt.local", state: "refused" }, { source: "harbor", host: "harbor.local", state: "ok" },
      { source: "nexus", host: "nexus.local", state: "missing" }] } : null;
    const body = url.includes("/overview") ? { instances: [], sources, scheduler: true, runs_24h: [], active: [], failures_24h: [] }
      : url.includes("/settings") ? { values: {}, changed: {} } : url.endsWith("/checks") ? [] : { items: [] };
    return { ok: true, status: 200, json: async () => body };
  });
  render(<QueryClientProvider client={new QueryClient()}><MemoryRouter><Admin /></MemoryRouter></QueryClientProvider>);
  expect(await screen.findByText(/Jamais vérifiées/)).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Vérifier les clés" }));
  expect(await screen.findByText("2 clés à reprendre : voir le tableau.", {}, { timeout: 3000 })).toBeTruthy();
  expect(screen.getByText("Renouveler la clé apiKey du secret periskope-dtrack.")).toBeTruthy();
  expect(screen.getByText(/Ajouter l'identifiant de cet hôte dans le secret periskope-registries : sans lui, l'accès anonyme ne prouve rien/)).toBeTruthy();
});

test("each workspace lists its own services: its Dependency-Track and Harbor, or that it has none", async () => {
  vi.stubGlobal("fetch", async (url: string) => {
    const sources = { checked_at: "2026-12-14T09:00:00Z", sources: [
      { source: "dependency-track", host: "dt-devex.local", state: "ok", workspaces: ["gl"], secret: "dtrack-gl" },
      { source: "harbor", host: "harbor.local", state: "refused", workspaces: ["gl"] }, { source: "argocd", host: "argo.local", state: "ok", workspaces: [] }] };
    const other = { ...instance(BEFORE, "ok", "ok"), slug: "gl-2", name: "GitLab Brest", sonar_token: null };
    const body = url.includes("/overview") ? { instances: [instance(BEFORE, "ok", "ok"), other], sources, scheduler: true, runs_24h: [], active: [], failures_24h: [] }
      : url.includes("/settings") ? { values: {}, changed: {} } : url.endsWith("/checks") ? [] : { items: [] };
    return { ok: true, status: 200, json: async () => body };
  });
  render(<QueryClientProvider client={new QueryClient()}><MemoryRouter><Admin /></MemoryRouter></QueryClientProvider>);
  const [toulon, brest] = (await screen.findAllByRole("list")).filter((l) => l.classList.contains("services"));
  expect(toulon.textContent).toContain("Dependency-Track : accepté");
  expect(toulon.textContent).toContain("Harbor : refusé");
  expect(brest.textContent).toContain("SonarQube : non relié");
  expect(brest.textContent).toContain("Dependency-Track : non relié");
  expect(screen.getByText("tout le tenant")).toBeTruthy();
});
