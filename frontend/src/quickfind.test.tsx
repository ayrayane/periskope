import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter, Route, Routes, useLocation } from "react-router-dom";
import { afterEach, expect, test, vi } from "vitest";
import QuickFind from "./components/QuickFind";

vi.mock("./auth", () => ({ SIGNED_OUT: "periskope:signed-out", userManager: async () => ({ getUser: async () => ({ access_token: "t" }) }) }));

const asked: string[] = [];
const ROWS = [
  { id: 1, instance: "toulon", path: "data/notifications", score: 50 },
  { id: 2, instance: "brest", path: "plateforme/notifications", score: 68.4 },
];

function Where() {
  return <p>page : {useLocation().pathname}</p>;
}

function page(at = "/") {
  vi.stubGlobal("fetch", async (url: string) => {
    // The workspace names, for the line under each project: not a search, so not counted.
    if (url.endsWith("/instances")) return { ok: true, status: 200, json: async () => [{ slug: "toulon", name: "GitLab Toulon" }] };
    if (url.endsWith("/groups")) return { ok: true, status: 200, json: async () => [] };
    asked.push(url);
    return { ok: true, status: 200, json: async () => ({ items: new URL(url, "http://x").searchParams.get("q") === "rien" ? [] : ROWS }) };
  });
  render(
    <QueryClientProvider client={new QueryClient()}>
      <MemoryRouter initialEntries={[at]}><QuickFind /><Routes><Route path="*" element={<Where />} /></Routes></MemoryRouter>
    </QueryClientProvider>,
  );
  return screen.getByRole("combobox");
}

afterEach(() => {
  cleanup();
  asked.length = 0;
  localStorage.clear();
  vi.unstubAllGlobals();
});

test("« / » focuses the field, the arrows pick a project and Enter opens it", async () => {
  const box = page();
  fireEvent.keyDown(document.body, { key: "/" });
  expect(document.activeElement).toBe(box);
  fireEvent.change(box, { target: { value: "notif" } });
  expect(await screen.findByText("GitLab Toulon · data")).toBeTruthy();
  // One request for the pause in typing, at most eight rows.
  expect(asked).toEqual(["/api/v1/projects?q=notif&limit=8"]);
  fireEvent.keyDown(box, { key: "ArrowDown" });
  expect(screen.getAllByRole("option")[1].getAttribute("aria-selected")).toBe("true");
  expect(box.getAttribute("aria-activedescendant")).toBe(screen.getAllByRole("option")[1].id);
  fireEvent.keyDown(box, { key: "Enter" });
  expect(screen.getByText("page : /p/brest/plateforme/notifications")).toBeTruthy();
  expect((box as HTMLInputElement).value).toBe("");
});

test("one letter asks nothing, an unknown name says so, Escape closes", async () => {
  const box = page();
  fireEvent.change(box, { target: { value: "n" } });
  await new Promise((r) => setTimeout(r, 300));
  expect(asked).toEqual([]);
  fireEvent.change(box, { target: { value: "rien" } });
  expect(await screen.findByText("Aucun projet ne contient « rien » dans son nom ou son chemin")).toBeTruthy();
  fireEvent.keyDown(box, { key: "Escape" });
  expect(box.getAttribute("aria-expanded")).toBe("false");
});

test("« / » typed in another field stays in that field", () => {
  const box = page();
  const other = document.body.appendChild(document.createElement("input"));
  other.focus();
  fireEvent.keyDown(other, { key: "/" });
  expect(document.activeElement).toBe(other);
  expect(document.activeElement).not.toBe(box);
  other.remove();
});

test("empty, the field offers the projects opened before, without asking the server", async () => {
  localStorage.setItem("periskope-recent", JSON.stringify([{ instance: "toulon", path: "data/notifications" }]));
  const box = page("/p/brest/plateforme/notifications");
  fireEvent.focus(box);
  // The project on screen is not offered: only the one opened before it.
  expect(screen.getAllByRole("option")).toHaveLength(1);
  expect(screen.getByRole("listbox").getAttribute("aria-label")).toBe("Projets ouverts récemment");
  expect(await screen.findByText("GitLab Toulon · data")).toBeTruthy();
  fireEvent.keyDown(box, { key: "Enter" });
  expect(screen.getByText("page : /p/toulon/data/notifications")).toBeTruthy();
  expect(asked).toEqual([]);
});

test("the highlight never points past the list, even after the list shrank", () => {
  localStorage.setItem("periskope-recent", JSON.stringify(["a", "b", "c"].map((path) => ({ instance: "gl", path: `g/${path}` }))));
  const box = page();
  fireEvent.focus(box);
  fireEvent.keyDown(box, { key: "ArrowDown" });
  fireEvent.keyDown(box, { key: "ArrowDown" });
  fireEvent.keyDown(box, { key: "Enter" });
  expect(screen.getByText("page : /p/gl/g/c")).toBeTruthy();
  // On g/c, two projects are offered (g/c itself is not): the first is the one highlighted.
  fireEvent.focus(box);
  const options = screen.getAllByRole("option");
  expect(options.map((o) => o.getAttribute("aria-selected"))).toEqual(["true", "false"]);
  expect(box.getAttribute("aria-activedescendant")).toBe(options[0].id);
});

test("Enter after Escape opens nothing: the list it would pick from is no longer on screen", async () => {
  const box = page();
  fireEvent.change(box, { target: { value: "notif" } });
  expect(await screen.findByText("GitLab Toulon · data")).toBeTruthy();
  fireEvent.keyDown(box, { key: "Escape" });
  fireEvent.keyDown(box, { key: "Enter" });
  expect(screen.getByText("page : /")).toBeTruthy();
});

test.each([["{}"], ['[{"instance":"gl"}]'], ["null"]])("a stored recent list it did not write (%s) breaks nothing", (stored) => {
  localStorage.setItem("periskope-recent", stored);
  const box = page("/p/gl/g/a");
  fireEvent.focus(box);
  expect(screen.getByText("page : /p/gl/g/a")).toBeTruthy();
});

test("a malformed address (a lone %) breaks nothing", () => {
  const box = page("/p/gl/g/a%");
  fireEvent.focus(box);
  expect(box).toBeTruthy();
});

test("a CVE opens its sheet, any other word offers where that component is used", async () => {
  const box = page();
  fireEvent.change(box, { target: { value: "cve-2021-44228" } });
  fireEvent.click(await screen.findByText("CVE-2021-44228"));
  expect(screen.getByText("page : /vulnerabilites/cve/CVE-2021-44228")).toBeTruthy();
  fireEvent.change(box, { target: { value: "rien" } });
  // No project of that name: the component is the first choice, one Enter away.
  expect(await screen.findByText("Où est utilisé « rien » ?")).toBeTruthy();
  fireEvent.keyDown(box, { key: "Enter" });
  expect(screen.getByText("page : /vulnerabilites")).toBeTruthy();
});
