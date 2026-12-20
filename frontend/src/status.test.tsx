import { QueryClient, QueryClientProvider, useQuery } from "@tanstack/react-query";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import type { ReactNode } from "react";
import { expect, test, vi } from "vitest";
import { ApiError, projectUrl } from "./api";
import { safeReturn } from "./auth";
import { ActivityBadge, ago, CheckBadge, PageGuard, PracticeCounts, QueryError, Score, useUnsaved } from "./components/status";
import { useUrlSearch } from "./components/TableTools";

test("unknown is never displayed as a failure", () => {
  render(<><CheckBadge status="unknown" /><ActivityBadge status="unknown" /></>);
  for (const el of screen.getAllByText(/Indéterminée/)) {
    expect(el.className).toContain("tone-unknown");
    expect(el.className).not.toContain("tone-fail");
  }
});

test("score always shows its coverage", () => {
  render(<Score score={40} coverage={50} />);
  expect(screen.getByText(/couverture 50\s?%/)).toBeTruthy();
});

test("project paths keep their slashes, segments are encoded", () => {
  expect(projectUrl("gl-prod", "team/a b/api")).toBe("/projects/gl-prod/team/a%20b/api");
});

test("score chart needs two analyses and labels its range", async () => {
  const { MemoryRouter } = await import("react-router-dom");
  const { default: ScoreChart } = await import("./components/ScoreChart");
  const run = (id: number, score: number, day: number) => ({ id, branch: "main", commit_sha: "a", trigger: "nightly", requested_by: null,
    status: "succeeded" as const, created_at: `2026-10-${10 + day}T01:00:00Z`, finished_at: null, error: null, score, coverage: 80 });
  const { container } = render(<MemoryRouter><ScoreChart runs={[run(1, 40, 0), run(2, 55, 1), run(3, 61, 2)]} /></MemoryRouter>);
  expect(container.querySelector("svg")?.getAttribute("aria-label")).toBe("Score de 40 à 61 sur 3 analyses");
  expect(container.querySelectorAll("circle").length).toBe(3);
});

test("a score shows how many practices are absent, of how many expected", () => {
  render(<PracticeCounts p={{ done: 1, partial: 2, missing: 19, unknown: 1, counted: 23 }} />);
  expect(screen.getByText(/pratiques absentes sur 23 attendues/)).toBeTruthy();
  expect(screen.getByText(/1 en place/)).toBeTruthy();
  expect(screen.getByText(/2 partielles/)).toBeTruthy();
  expect(screen.getByText(/1 indéterminée$/)).toBeTruthy();
});

test("sign-in only returns to a page of this site", () => {
  expect(safeReturn("/p/gl/team/app?vue=preuves")).toBe("/p/gl/team/app?vue=preuves");
  for (const evil of ["//evil.example", "/\\evil.example", "/x\\..\\evil", "https://evil.example", "evil", null, 42]) expect(safeReturn(evil)).toBe("/");
});

test("absent practices carry their DSOMM family and filter by it", async () => {
  const { fireEvent } = await import("@testing-library/react");
  const { Gaps } = await import("./pages/Portfolio");
  const gap = (activity: string, dimension: string, missing: number) => ({ activity, dimension, level: 1, missing, partial: 0, measured: 10 });
  const { container } = render(<Gaps gaps={[gap("Defined build process", "Build and Deployment", 6), gap("A patch policy is defined", "Culture and Organization", 3),
    gap("Each team has a security champion", "Culture and Organization", 2)]} />);
  const rows = () => [...container.querySelectorAll(".fam-gaps li")];
  expect(rows().map((li) => li.className)).toEqual(["fam-1", "fam-2", "fam-2"]);
  // Icons are decorative: the family name is written in each row.
  expect(container.querySelectorAll(".fam-gaps .fam-tile[aria-hidden='true']").length).toBe(3);
  fireEvent.click(screen.getByRole("button", { name: /Culture et organisation/ }));
  expect(rows().length).toBe(2);
  expect(screen.getByRole("button", { name: /Culture et organisation/ }).getAttribute("aria-pressed")).toBe("true");
  fireEvent.click(screen.getByRole("button", { name: /Toutes/ }));
  expect(rows().length).toBe(3);
});

const wrapper = ({ children }: { children: ReactNode }) => <QueryClientProvider client={new QueryClient()}>{children}</QueryClientProvider>;

test("« Réessayer » asks again for everything the page is missing, not only its own block", async () => {
  cleanup();
  const other = vi.fn().mockRejectedValueOnce(new ApiError(500, "coupé")).mockResolvedValue("là");
  const Other = () => <output>{useQuery({ queryKey: ["other"], queryFn: other, retry: false }).data ?? "manque"}</output>;
  const client = new QueryClient();
  render(<QueryClientProvider client={client}><Other /><QueryError q={{ error: new ApiError(500, "coupé"), refetch: vi.fn(), isFetching: false }} /></QueryClientProvider>);
  await waitFor(() => expect(client.getQueryState(["other"])?.status).toBe("error"));
  fireEvent.click(screen.getByRole("button", { name: "Réessayer" }));
  await waitFor(() => expect(screen.getByRole("status").textContent).toBe("là"));
});

test("a page whose file is gone says to reload, and the next page shows again", () => {
  cleanup();
  const quiet = vi.spyOn(console, "error").mockImplementation(() => {});
  const Gone = (): ReactNode => { throw new TypeError("Failed to fetch dynamically imported module: /assets/Admin.js"); };
  const { rerender } = render(<PageGuard path="/admin"><Gone /></PageGuard>);
  expect(screen.getByRole("alert").textContent).toContain("nouvelle version");
  expect(screen.getByRole("button", { name: "Recharger la page" })).toBeTruthy();
  rerender(<PageGuard path="/"><p>Accueil</p></PageGuard>);
  expect(screen.getByText("Accueil")).toBeTruthy();
  quiet.mockRestore();
});

test("a link out of a form with unsaved changes asks first", () => {
  cleanup();
  const Form = ({ dirty }: { dirty: boolean }) => { useUnsaved(dirty); return <a href="#ailleurs">Ailleurs</a>; };
  const ask = vi.spyOn(window, "confirm").mockReturnValue(false);
  const { rerender } = render(<Form dirty />);
  expect(fireEvent.click(screen.getByText("Ailleurs"))).toBe(false);
  rerender(<Form dirty={false} />);
  expect(fireEvent.click(screen.getByText("Ailleurs"))).toBe(true);
  expect(ask).toHaveBeenCalledOnce();
  ask.mockRestore();
});

test("a search field follows the address, and the address follows the field after a pause", () => {
  cleanup();
  vi.useFakeTimers();
  const push = vi.fn();
  const Search = ({ q }: { q: string }) => { const [text, setText] = useUrlSearch(q, push); return <input value={text} onChange={(e) => setText(e.target.value)} />; };
  const { rerender } = render(<Search q="" />);
  const field = screen.getByRole("textbox") as HTMLInputElement;
  fireEvent.change(field, { target: { value: "log4j " } });
  act(() => { vi.advanceTimersByTime(300); });
  expect(push.mock.calls).toEqual([["log4j"]]);
  rerender(<Search q="log4j" />);
  expect(field.value).toBe("log4j ");  // what is being typed is not rewritten by its own echo
  rerender(<Search q="" />);           // Back
  expect(field.value).toBe("");
  act(() => { vi.advanceTimersByTime(300); });
  expect(push).toHaveBeenCalledOnce();
  vi.useRealTimers();
});

test("days are counted by the calendar", () => {
  vi.useFakeTimers({ now: new Date(2026, 11, 20, 16, 0) });
  expect(ago(new Date(2026, 11, 20, 15, 40).toISOString())).toBe("il y a moins d'une heure");
  expect(ago(new Date(2026, 11, 19, 1, 0).toISOString())).toBe("hier");
  vi.useRealTimers();
});

test("a failed read offers to try again when that can help, never on a refusal", () => {
  cleanup();
  const refetch = vi.fn();
  const { rerender } = render(<QueryError q={{ error: new ApiError(500, "Periskope n'a pas pu répondre (erreur 500)."), refetch, isFetching: false }} />, { wrapper });
  fireEvent.click(screen.getByRole("button", { name: "Réessayer" }));
  expect(refetch).toHaveBeenCalledOnce();
  rerender(<QueryError q={{ error: new ApiError(403, "Réservé aux mainteneurs."), refetch, isFetching: false }} />);
  expect(screen.getByRole("alert").textContent).toBe("Réservé aux mainteneurs.");
  expect(screen.queryByRole("button")).toBeNull();
});
