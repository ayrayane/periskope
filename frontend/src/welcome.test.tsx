import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, expect, test } from "vitest";
import type { Summary } from "./api";
import Welcome, { useWelcome } from "./components/Welcome";

const S = { gaps: [{ activity: "x", level: 1, dimension: "d", missing: 3, measured: 9 }], lowest: [{ instance: "gl", path: "g/api", score: 10, coverage: 50, last_success_at: null }],
  vulns: { by_response: { immediate: 2 } } } as unknown as Summary;

function Page() {
  const [open, show] = useWelcome();
  return open ? <Welcome s={S} analyse="?onglet=analyse" onClose={() => show(false)} /> : <button type="button" onClick={() => show(true)}>Par où commencer ?</button>;
}

afterEach(() => { cleanup(); localStorage.clear(); });

test("the guide shows on a first visit, with the scope's own first steps, and stays hidden once hidden", () => {
  render(<MemoryRouter><Page /></MemoryRouter>);
  expect(screen.getByRole("heading", { name: "Par où commencer" })).toBeTruthy();
  expect(screen.getByText(/manque dans 3 projets sur les 9 où elle a pu être vérifiée/)).toBeTruthy();
  // No list of « the latest » projects: a developer looks for their own, the search does that.
  expect(screen.queryByRole("link", { name: "api" })).toBeNull();
  expect(screen.getByText(/à corriger tout de suite/).textContent).toContain("2 vulnérabilités");
  fireEvent.click(screen.getByRole("button", { name: "Masquer ce guide" }));
  cleanup();
  render(<MemoryRouter><Page /></MemoryRouter>);
  expect(screen.queryByRole("heading", { name: "Par où commencer" })).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Par où commencer ?" }));
  expect(screen.getByRole("heading", { name: "Par où commencer" })).toBeTruthy();
});
