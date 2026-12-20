// Keycloak sign-in: Authorization Code + PKCE, tokens kept in session storage, renewed silently.
import { User, UserManager, WebStorageStateStore } from "oidc-client-ts";
import { createContext, ReactNode, useContext, useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { branding } from "./lib/branding";

let manager: Promise<UserManager> | null = null;

export function userManager(): Promise<UserManager> {
  manager ??= fetch("/config.json")
    .then((r) => r.json())
    .then(
      (c: { authority: string; clientId: string }) =>
        new UserManager({
          authority: c.authority,
          client_id: c.clientId,
          redirect_uri: `${location.origin}/callback`,
          post_logout_redirect_uri: location.origin,
          response_type: "code",
          scope: "openid profile email",
          automaticSilentRenew: true,
          userStore: new WebStorageStateStore({ store: sessionStorage }),
        }),
    );
  return manager;
}

const UserContext = createContext<User | null>(null);
export const useUser = () => useContext(UserContext);

const DEMO_USER = { profile: { preferred_username: "démo" }, access_token: "", expired: false } as unknown as User;

// Tokens stay in this tab (session storage). A link opened in a new tab asks Keycloak once, without a page, whether the session there still
// holds: « signed » remembers that this browser signed in, « tried » that this tab has asked.
const SIGNED = "periskope-signed-in", TRIED = "periskope-sso-tried";
const store = (s: () => Storage, k: string, v: string | null) => { try { if (v) s().setItem(k, v); else s().removeItem(k); } catch { /* no storage: the button remains */ } };
const read = (s: () => Storage, k: string) => { try { return s().getItem(k); } catch { return null; } };
const here = () => (location.pathname === "/callback" ? "/" : location.pathname + location.search);
export const forgetSession = () => store(() => localStorage, SIGNED, null);

/** What went wrong at sign-in, in words a person can act on; the raw message stays for whoever administers Keycloak. */
export interface Problem { title: string; hint: string; detail?: string }

/** The API refused the token (wrong client, unverified e-mail…): the pages give way to the sign-in page, with the API's reason. */
export const SIGNED_OUT = "periskope:signed-out";

export function problem(e: unknown, authority?: string): Problem {
  const err = e as { name?: string; error?: string | null; error_description?: string | null; message?: string };
  const detail = [err.error, err.error_description ?? err.message].filter(Boolean).join(" : ") || String(e);
  if (err.name === "ErrorResponse" && err.error === "access_denied")
    return { title: "Keycloak a refusé la connexion", hint: "Votre compte n'a pas accès à Periskope. Demandez l'accès à l'équipe qui administre Keycloak.", detail };
  if (err.name === "ErrorResponse")
    return { title: "Keycloak n'a pas accepté la demande", hint: "La configuration du client Keycloak de Periskope est peut-être incomplète. Transmettez le détail ci-dessous à son administrateur.", detail };
  if (/no matching state/i.test(err.message ?? ""))
    return { title: "La demande de connexion a expiré", hint: "Elle a été ouverte dans un autre onglet ou il y a trop longtemps. Relancez la connexion.", detail };
  if (e instanceof TypeError || /fetch|network|metadata/i.test(err.message ?? ""))
    return { title: "Keycloak ne répond pas", hint: `Le serveur d'identité${authority ? ` (${authority})` : ""} est injoignable depuis votre navigateur. Réessayez dans un instant ; si cela dure, prévenez l'équipe plateforme.`, detail };
  return { title: "Connexion impossible", hint: "Réessayez ; si cela se reproduit, transmettez le détail ci-dessous à l'équipe qui administre Periskope.", detail };
}

// Only names the server in a message: when the configuration itself is unreadable, that is the error already being shown.
async function authority(): Promise<string | undefined> {
  return (await userManager().catch(() => null))?.settings.authority;
}

/** The sign-in page: nothing happens until the button, so a failure can be shown and the person can try again. */
export function Login({ error, expired }: { error?: Problem | null; expired?: boolean }) {
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState<Problem | null>(null);
  const shown = failed ?? error ?? null;
  const signIn = async () => {
    setBusy(true);
    setFailed(null);
    try {
      await (await userManager()).signinRedirect({ state: here() });
    } catch (e) {
      setFailed(problem(e, await authority()));
      setBusy(false);
    }
  };
  return (
    <main className="login" id="main">
      <section className="login-card" aria-labelledby="login-title">
        <img data-slot="brand-logo" src={branding().logoSrc} alt="" width="96" height="96" className="login-logo" />
        <h1 id="login-title">{branding().name}</h1>
        <p className="login-tagline">La maturité DevSecOps de vos projets GitLab, mesurée sur le référentiel OWASP DSOMM.</p>
        <div role="status">{expired && !shown && <p className="login-note">Votre session a expiré : reconnectez-vous pour reprendre où vous en étiez.</p>}</div>
        {shown && (
          <div className="login-error" role="alert">
            <p className="login-error-title">{shown.title}</p>
            <p>{shown.hint}</p>
            {shown.detail && <details><summary>Détail technique</summary><code>{shown.detail}</code></details>}
          </div>
        )}
        <button type="button" className="login-button" onClick={signIn} disabled={busy} autoFocus>
          {busy ? "Redirection vers Keycloak…" : shown ? "Réessayer la connexion" : "Se connecter"}
        </button>
        <p className="login-help">Vous passez par Keycloak, avec le compte de votre organisation. Periskope ne voit que les projets
          GitLab dont vous êtes membre.</p>
      </section>
    </main>
  );
}

export function RequireAuth({ children }: { children: ReactNode }) {
  // undefined: still looking for a session; null: none, the sign-in page shows.
  const [user, setUser] = useState<User | null | undefined>(import.meta.env.VITE_DEMO === "1" ? DEMO_USER : undefined);
  const [error, setError] = useState<Problem | null>(null);
  const [expired, setExpired] = useState(false);
  useEffect(() => {
    if (import.meta.env.VITE_DEMO === "1") return;
    let stop: (() => void) | undefined;
    userManager().then(async (m) => {
      const u = await m.getUser();
      if ((!u || u.expired) && read(() => localStorage, SIGNED) && !read(() => sessionStorage, TRIED)) {
        store(() => sessionStorage, TRIED, "1");
        return m.signinRedirect({ state: here(), prompt: "none" });
      }
      setExpired(!!u?.expired);
      setUser(u && !u.expired ? u : null);
      // A renewal that fails ends the session: the sign-in page says so instead of a failing screen.
      stop = m.events.addSilentRenewError(() => { setExpired(true); setUser(null); });
    }).catch(async (e) => { setError(problem(e, await authority())); setUser(null); });
    const refused = (e: Event) => {
      const { why, accepted } = (e as CustomEvent<{ why?: string; accepted?: boolean }>).detail;
      forgetSession();
      setError(accepted ? { title: "Votre session a pris fin", hint: "Reconnectez-vous : vous reviendrez sur cette page.", detail: why } : { title: "Periskope refuse votre jeton", hint: "Keycloak vous a bien connecté, mais l'API n'accepte pas le jeton reçu (client, audience ou e-mail non vérifié). Transmettez le détail à l'administrateur de Periskope.", detail: why });
      setUser(null);
    };
    window.addEventListener(SIGNED_OUT, refused);
    return () => { stop?.(); window.removeEventListener(SIGNED_OUT, refused); };
  }, []);
  if (user === undefined) return <p className="page-status" role="status">Connexion…</p>;
  if (user === null) return <Login error={error} expired={expired} />;
  return <UserContext.Provider value={user}>{children}</UserContext.Provider>;
}

/** Where to go back after sign-in: a page of this site only. "//host" and "/\\host" are other sites to a browser. */
export function safeReturn(state: unknown): string {
  return typeof state === "string" && /^\/(?![/\\])[^\\]*$/.test(state) ? state : "/";
}

export function Callback() {
  const navigate = useNavigate();
  const [error, setError] = useState<Problem | null>(null);
  useEffect(() => {
    userManager()
      .then((m) => m.signinRedirectCallback())
      .then((u) => {
        store(() => localStorage, SIGNED, "1");
        store(() => sessionStorage, TRIED, null);
        navigate(safeReturn(u.state), { replace: true });
      })
      .catch(async (e) => {
        // The silent question answered « no session »: the sign-in page, without calling it an error.
        if (/^(login|interaction|consent|account_selection)_required$/.test(e?.error ?? "")) { forgetSession(); navigate(safeReturn(e.state ?? e.userState), { replace: true }); return; }
        // Back to the sign-in's own address, long used, while this tab is signed in: home, not « your request has expired ».
        const u = await userManager().then((m) => m.getUser()).catch(() => null);
        if (u && !u.expired) { navigate("/", { replace: true }); return; }
        setError(problem(e, await authority()));
      });
  }, [navigate]);
  return error ? <Login error={error} /> : <p className="page-status" role="status">Connexion…</p>;
}
