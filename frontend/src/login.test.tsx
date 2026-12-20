import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, expect, test, vi } from "vitest";

const signinRedirect = vi.fn();
vi.mock("oidc-client-ts", () => ({
  UserManager: class { settings = { authority: "https://kc.test/realms/x" }; signinRedirect = signinRedirect; getUser = async () => null; events = { addSilentRenewError: () => () => {} } },
  WebStorageStateStore: class {},
}));
vi.stubGlobal("fetch", async () => ({ json: async () => ({ authority: "https://kc.test/realms/x", clientId: "periskope" }) }));
const { Login, problem, RequireAuth } = await import("./auth");

afterEach(cleanup);

test("each sign-in failure reads as what happened and what to do", () => {
  expect(problem(Object.assign(new Error("x"), { name: "ErrorResponse", error: "access_denied", error_description: "no role" })).title)
    .toBe("Keycloak a refusé la connexion");
  expect(problem(new Error("No matching state found in storage")).title).toBe("La demande de connexion a expiré");
  expect(problem(new TypeError("Failed to fetch"), "https://kc.test").hint).toContain("https://kc.test");
  expect(problem(new Error("boom")).detail).toBe("boom");
});

test("nothing leaves for Keycloak before the button, and a failure stays on the page with a retry", async () => {
  signinRedirect.mockRejectedValueOnce(new TypeError("Failed to fetch"));
  render(<Login />);
  expect(signinRedirect).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: "Se connecter" }));
  expect((await screen.findByRole("alert")).textContent).toContain("Keycloak ne répond pas");
  expect((screen.getByRole("button", { name: "Réessayer la connexion" }) as HTMLButtonElement).disabled).toBe(false);
});

test("a new tab asks Keycloak once for the session it holds, only where someone signed in before, and never loops", async () => {
  signinRedirect.mockReset().mockResolvedValue(undefined);
  localStorage.clear(); sessionStorage.clear();
  const tab = () => render(<RequireAuth><p>page</p></RequireAuth>);
  tab();
  await screen.findByRole("button", { name: "Se connecter" });
  expect(signinRedirect).not.toHaveBeenCalled();
  cleanup();
  localStorage.setItem("periskope-signed-in", "1");
  tab();
  await vi.waitFor(() => expect(signinRedirect).toHaveBeenCalledWith(expect.objectContaining({ prompt: "none" })));
  cleanup();
  tab(); // back from Keycloak without a session
  await screen.findByRole("button", { name: "Se connecter" });
  expect(signinRedirect).toHaveBeenCalledOnce();
});
