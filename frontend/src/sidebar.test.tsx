import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, useLocation } from "react-router-dom";
import { afterEach, beforeEach, expect, test, vi } from "vitest";
import GroupNav, { buildTree, monograms, pruneTree } from "./components/GroupNav";

const INSTANCES = [["toulon", "GitLab Toulon"], ["toulouse", "GitLab Toulouse"]].map(([slug, name]) => ({ slug, name, url: `https://${slug}.example.org` }));
const GROUPS = [
  { instance: "toulon", path: "data/pipelines", projects: 2, measured: 1, score_sum: 80 },
  { instance: "toulon", path: "sécurité", projects: 1, measured: 1, score_sum: 40 },
  { instance: "toulouse", path: "plateforme", projects: 3, measured: 0, score_sum: 0 },
];

vi.mock("./api", async (load) => ({ ...(await load<typeof import("./api")>()), api: async (p: string) => (p === "/instances" ? INSTANCES : p === "/me" ? {} : GROUPS) }));

function At() { const l = useLocation(); return <code>{l.pathname + l.search}</code>; }
async function show(props = {}) {
  render(<QueryClientProvider client={new QueryClient()}><MemoryRouter><GroupNav {...props} /><At /></MemoryRouter></QueryClientProvider>);
  await screen.findByRole("link", { name: /GitLab Toulouse/ });
}
beforeEach(() => localStorage.clear());
afterEach(cleanup);

test("two letters tell every instance apart, without the word they all start with", () => {
  expect(monograms(["GitLab Toulon", "GitLab Toulouse", "GitLab Brest"])).toEqual(["To", "Tu", "Br"]);
  expect(monograms(["GitLab Toulon"])).toEqual(["Gi"]);
  expect(monograms(["Forge", "Forge interne"])).toEqual(["Fo", "Fr"]);
});

test("the filter keeps the parents that lead to a match, and a matching group's own subgroups", () => {
  const tree = buildTree(GROUPS as never, "toulon");
  expect([...pruneTree(tree, "pipe")!.children.keys()]).toEqual(["data"]);
  expect([...pruneTree(tree, "data")!.children.get("data")!.children.keys()]).toEqual(["pipelines"]);
  expect(pruneTree(tree, "absent")).toBeNull();
});

test("filtering ignores accents, unfolds the matches, opens the first one on Enter, and says when nothing matches", async () => {
  await show();
  const field = screen.getByRole("searchbox");
  fireEvent.change(field, { target: { value: "securite" } });
  expect(screen.getByRole("link", { name: "sécurité" })).toBeTruthy();
  expect(screen.queryByRole("link", { name: /GitLab Toulouse/ })).toBeNull();
  fireEvent.change(field, { target: { value: "pipe" } });
  fireEvent.keyDown(field, { key: "Enter" });
  expect(screen.getByText("/?instance=toulon&namespace=data%2Fpipelines")).toBeTruthy();
  fireEvent.change(field, { target: { value: "absent" } });
  expect(screen.getByRole("status").textContent).toContain("absent");
  fireEvent.keyDown(field, { key: "Escape" });
  expect(screen.getByRole("link", { name: /GitLab Toulouse/ })).toBeTruthy();
});

test("arrows walk the entries, unfold and fold", async () => {
  await show();
  const toulouse = screen.getByRole("link", { name: /GitLab Toulouse/ });
  toulouse.focus();
  fireEvent.keyDown(toulouse, { key: "ArrowRight" });
  const group = await screen.findByRole("link", { name: "plateforme" });
  fireEvent.keyDown(toulouse, { key: "ArrowDown" });
  expect(document.activeElement).toBe(group);
  fireEvent.keyDown(group, { key: "ArrowLeft" });
  expect(document.activeElement).toBe(toulouse);
  fireEvent.keyDown(toulouse, { key: "ArrowLeft" });
  expect(screen.queryByRole("link", { name: "plateforme" })).toBeNull();
});

test("the reduced bar is kept from one page to the next, and every instance keeps its name", async () => {
  await show();
  fireEvent.click(screen.getByRole("button", { name: "Réduire la barre latérale" }));
  cleanup();
  await show();
  await waitFor(() => expect(screen.getByRole("navigation").className).toContain("rail"));
  expect(screen.getByRole("link", { name: /GitLab Toulon/ })).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Agrandir la barre latérale" }));
  expect(screen.getByRole("navigation").className).not.toContain("rail");
});
