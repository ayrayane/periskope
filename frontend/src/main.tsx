import "./branding";
import { QueryClient, QueryClientProvider, useQuery } from "@tanstack/react-query";
import { lazy, StrictMode, Suspense, useEffect, useLayoutEffect, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, Link, MemoryRouter, NavLink, Route, Routes, useLocation, useNavigationType } from "react-router-dom";
import { api, ApiError, meQuery } from "./api";
import { Callback, forgetSession, RequireAuth, useUser, userManager } from "./auth";
import { Brand } from "./components/Brand";
import { branding } from "./lib/branding";
import { scopeQuery } from "./components/Pilot";
import QuickFind from "./components/QuickFind";
import { Glossary } from "./components/Help";
import { NotFound, PageGuard } from "./components/status";
import Portfolio from "./pages/Portfolio";
import { RequireRights } from "./rights";

// The admin screen is for a few people: loaded only when opened.
const loadProject = () => import("./pages/Project");
const Project = lazy(loadProject);
// The page most opened after the dashboard: fetched once the browser is idle, so opening a project shows no loading step.
(window.requestIdleCallback ?? ((f: () => void) => setTimeout(f, 1500)))(() => void loadProject());
const Run = lazy(() => import("./pages/Run"));
const ScopePage = lazy(() => import("./pages/Scope"));
const Admin = lazy(() => import("./pages/Admin"));
const Report = lazy(() => import("./pages/Report"));
const Vulnerabilities = lazy(() => import("./pages/Vulnerabilities"));
const CveSheet = lazy(() => import("./pages/CveSheet"));
const CertQueue = lazy(() => import("./pages/CertQueue"));
const Profiles = lazy(() => import("./pages/Profiles"));
const Journal = lazy(() => import("./pages/Admin").then((m) => ({ default: () => <article><header className="page-head banner"><h1 tabIndex={-1}>Journal</h1>
  <p className="muted">Qui a fait quoi dans Periskope : décisions sur les CVE, profils, cadrage, lancements, réglages.</p></header><m.Audit heading={false} /></article> })));
import "./styles/globals.css";

const queries = new QueryClient({
  defaultOptions: { queries: { retry: (n, e) => n < 2 && !(e instanceof ApiError && e.status < 500), refetchOnWindowFocus: false } },
});

/** Light or dark, kept in this browser; public/theme.js applies it before the first paint and follows the system until a pick. */
function ThemeToggle() {
  const isDark = () => document.documentElement.classList.contains("dark");
  const [dark, setDark] = useState(isDark);
  // theme.js follows the system until a pick: the switch follows the page.
  useEffect(() => {
    const seen = new MutationObserver(() => setDark(isDark()));
    seen.observe(document.documentElement, { attributes: true, attributeFilter: ["class"] });
    return () => seen.disconnect();
  }, []);
  const flip = (e: React.MouseEvent<HTMLButtonElement>) => {
    const t = isDark() ? "light" : "dark";
    const apply = () => {
      document.documentElement.classList.toggle("dark", t === "dark");
      document.documentElement.style.colorScheme = t;
      try { localStorage.setItem("periskope-theme", t); } catch { /* storage blocked: this page only */ }
    };
    if (!document.startViewTransition || matchMedia("(prefers-reduced-motion: reduce)").matches) { apply(); return; }
    // The new theme spreads from the switch as a widening circle.
    const r = e.currentTarget.getBoundingClientRect();
    const x = r.left + r.width / 2, y = r.top + r.height / 2;
    const end = Math.hypot(Math.max(x, innerWidth - x), Math.max(y, innerHeight - y));
    document.startViewTransition(apply).ready.then(() => document.documentElement.animate(
      { clipPath: [`circle(0px at ${x}px ${y}px)`, `circle(${end}px at ${x}px ${y}px)`] },
      { duration: 600, easing: "cubic-bezier(0.22, 1, 0.36, 1)", pseudoElement: "::view-transition-new(root)" },
    ), () => {});
  };
  return (
    <button type="button" role="switch" aria-checked={dark} className="theme-switch" onClick={flip} title={dark ? "Passer en mode clair" : "Passer en mode sombre"}>
      <span className="sr-only">Mode sombre</span>
      <span className="theme-knob" aria-hidden="true">
        <svg viewBox="0 0 24 24" width="16" height="16">
          <mask id="theme-bite"><rect width="24" height="24" fill="#fff" /><circle className="theme-bite" cx="25" cy="3" r="6" fill="#000" /></mask>
          <circle className="theme-body" cx="12" cy="12" r="5" fill="currentColor" mask="url(#theme-bite)" />
          <g className="theme-rays" stroke="currentColor" strokeWidth="2" strokeLinecap="round">
            {[0, 45, 90, 135, 180, 225, 270, 315].map((a) => <line key={a} x1="12" y1="2.5" x2="12" y2="4.5" transform={`rotate(${a} 12 12)`} />)}
          </g>
        </svg>
      </span>
    </button>
  );
}

/** The account in one round button: a click shows who is signed in and the way out. */
function AccountMenu({ name }: { name: string }) {
  const [open, setOpen] = useState(false);
  const box = useRef<HTMLDivElement>(null);
  const out = useRef<HTMLButtonElement>(null);
  const { pathname } = useLocation();
  const demo = import.meta.env.VITE_DEMO === "1";
  const initials = name.split(/[\s._-]+/).filter(Boolean).slice(0, 2).map((w) => w[0]).join("").toUpperCase() || "?";
  useEffect(() => setOpen(false), [pathname]);
  useEffect(() => {
    if (!open) return;
    out.current?.focus();
    const away = (e: Event) => { if (!box.current?.contains(e.target as Node)) setOpen(false); };
    const esc = (e: KeyboardEvent) => { if (e.key === "Escape") { setOpen(false); box.current?.querySelector("button")?.focus(); } };
    document.addEventListener("pointerdown", away);
    document.addEventListener("focusin", away);
    document.addEventListener("keydown", esc);
    return () => { document.removeEventListener("pointerdown", away); document.removeEventListener("focusin", away); document.removeEventListener("keydown", esc); };
  }, [open]);
  return (
    <div className="account" ref={box}>
      <button type="button" className="avatar" aria-expanded={open} aria-controls="account-card" onClick={() => setOpen(!open)}
        aria-label={`Compte : ${name}`} title={name}>{initials}</button>
      {open && <div id="account-card" className="account-card">
        <p className="account-who">
          <span className="avatar" aria-hidden="true">{initials}</span>
          <span><strong>{name}</strong><span className="muted">{demo ? "Démo · données fictives" : "Connecté"}</span></span>
        </p>
        <button type="button" ref={out} className="account-out" disabled={demo} title={demo ? "Pas de session dans la démo" : undefined}
          onClick={() => { forgetSession(); void userManager().then((m) => m.signoutRedirect()); }}>
          <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
            <path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4" /><path d="m16 17 5-5-5-5" /><path d="M21 12H9" />
          </svg>
          Se déconnecter
        </button>
      </div>}
    </div>
  );
}

/** The cyber cell's queue in the menu, with how many subjects wait: new exploitations, proposals, lifted or ending decisions, contested scores. */
function CertNav() {
  const summary = useQuery({ queryKey: ["cert-summary"], queryFn: () => api<{ queue?: number }>("/cert/summary"), refetchInterval: 120_000 });
  const n = summary.data?.queue ?? 0;
  return <NavLink to="/arbitrer">À arbitrer{n > 0 && <span className="menu-count"><span className="sr-only">, </span>{n}<span className="sr-only"> sujets</span></span>}</NavLink>;
}

/** Back returns to where the reader was: a list gone through line by line starts again at the line just left, not at the top. */
function useScrollBack(key: string, back: boolean) {
  const seen = useRef(new Map<string, number>()), here = useRef(key);
  useEffect(() => {
    const keep = () => seen.current.set(here.current, scrollY);
    addEventListener("scroll", keep, { passive: true });
    return () => removeEventListener("scroll", keep);
  }, []);
  useLayoutEffect(() => {
    here.current = key;
    if (!back) seen.current.set(key, scrollY);
    const y = back ? seen.current.get(key) ?? 0 : 0;
    if (!y) return;
    // The page may still be reading its data: once it is long enough, two seconds at most.
    let tries = 0;
    const id = setInterval(() => {
      if (document.documentElement.scrollHeight - innerHeight < y && ++tries < 40) return;
      clearInterval(id);
      scrollTo({ top: y, behavior: "instant" });
    }, 50);
    return () => clearInterval(id);
  }, [key, back]);
}

function Shell() {
  const user = useUser();
  const me = useQuery(meQuery);
  const { pathname, search, key } = useLocation();
  const back = useNavigationType() === "POP";
  useScrollBack(key, back);
  // Workspace, group and environment follow the reader from one page of figures to the other; a page without them (a CVE, a project)
  // keeps the last ones chosen.
  const here = new URLSearchParams(search), kept = useRef("");
  if (["/", "/rapport", "/vulnerabilites"].includes(pathname)) kept.current = scopeQuery(here.get("instance") ?? undefined, here.get("namespace") ?? undefined, here.get("env") ?? undefined);
  const scope = kept.current;
  // The menu shares the top row while it fits, measured: an admin's longer menu goes below sooner than a reader's.
  const top = useRef<HTMLElement>(null);
  const [rows, setRows] = useState(1);
  useLayoutEffect(() => {
    const h = top.current;
    if (!h || typeof ResizeObserver === "undefined") return;
    const fit = () => {
      const w = (s: string) => h.querySelector(s)?.getBoundingClientRect().width ?? 0;
      const cs = getComputedStyle(h);
      const room = h.clientWidth - parseFloat(cs.paddingLeft) - parseFloat(cs.paddingRight) - 3 * parseFloat(cs.columnGap);
      setRows(w(".brand") + w(".quickfind") + (h.querySelector(".pill-nav")?.scrollWidth ?? 0) + w(".user") > room ? 2 : 1);
    };
    const seen = new ResizeObserver(fit);
    seen.observe(h);
    h.querySelectorAll(".pill-nav, .user").forEach((e) => seen.observe(e));
    return () => seen.disconnect();
  }, []);
  // After a navigation, focus and the tab title follow the new page's heading, for keyboard and screen-reader users.
  const firstPage = useRef(true);
  const titled = useRef<{ h1: Element | null; text: string | null }>({ h1: null, text: null });
  const path = useRef(pathname);
  // The search counts too: a drill-down (?instance=…&namespace=…) changes the heading without changing the path.
  useEffect(() => {
    const moved = path.current !== pathname;
    path.current = pathname;
    let tries = 0;
    const id = setInterval(() => {
      const h1 = document.querySelector<HTMLElement>("main h1");
      // A page still loading shows no heading, or the previous page's: wait for the new one, three seconds at most.
      if ((!h1?.textContent || (h1 === titled.current.h1 && h1.textContent === titled.current.text)) && ++tries < 30) return;
      clearInterval(id);
      titled.current = { h1, text: h1?.textContent ?? null };
      document.title = h1?.textContent ? `${h1.textContent} · ${branding().name}` : branding().name;
      // Not on the first page: keyboard users start from the skip link, the menu and the GitLab panel.
      if (moved && !firstPage.current && h1 && document.activeElement !== h1 && !document.activeElement?.closest("main")) h1.focus({ preventScroll: back });
      firstPage.current = false;
    }, 100);
    return () => clearInterval(id);
  }, [pathname, search, back]);
  return (
    <>
      {/* To the page heading, past the group tree: #main alone left some thirty tree stops before the content. */}
      <a className="skip" href="#main" onClick={(e) => { const h = document.querySelector<HTMLElement>("main h1"); if (h) { e.preventDefault(); h.focus(); } }}>Aller au contenu</a>
      <header className="top" ref={top} data-rows={rows}>
        <div className="top-start">
          <Link to="/" className="brand"><Brand /></Link>
          <QuickFind />
        </div>
        <nav aria-label="Navigation principale" className="pill-nav">
          <Link to={`/${scope && `?${scope}`}`} aria-current={pathname === "/" || pathname === "/rapport" || pathname.startsWith("/p/") || pathname.startsWith("/r/") ? "page" : undefined}>Tableau de bord</Link>
          <NavLink to={`/vulnerabilites${scope && `?${scope}`}`}>Vulnérabilités</NavLink>
          {/* The cyber cell acts, the auditor (reads_all) reads; admins do both. */}
          {(me.data?.admin || me.data?.cert || me.data?.reads_all) && <><CertNav /><NavLink to="/admin/profils">Profils d'exposition</NavLink></>}
          {me.data?.admin && <><NavLink to="/cadrage">Cadrage</NavLink><NavLink to="/admin" end>Administration</NavLink></>}
          {!me.data?.admin && me.data?.reads_all && <NavLink to="/journal">Journal</NavLink>}
        </nav>
        {/* Icons with their name in a tooltip: the whole header holds on one row, even with an admin's menu. */}
        <div className="user">
          <Link to="/glossaire" className="icon-btn" aria-label="Glossaire" title="Glossaire">?</Link>
          <ThemeToggle />
          <AccountMenu name={user?.profile.name ?? user?.profile.preferred_username ?? ""} />
        </div>
      </header>
      <main id="main">
        {/* The pages are open although GitLab rights are still being read: see RequireRights. */}
        <div role="status">{!!me.data?.pending?.length && !me.data.reads_all && (
          <p className="notice">Vos droits GitLab ne sont pas encore lus sur {me.data.pending.join(", ")} : des projets peuvent manquer. Cette page se mettra à jour toute seule.</p>
        )}</div>
        <PageGuard path={pathname}>
        <Suspense fallback={<p className="page-status" role="status">Chargement…</p>}>
        <Routes>
          <Route path="/" element={<Portfolio />} />
          <Route path="/p/:instance/*" element={<Project />} />
          <Route path="/r/:id" element={<Run />} />
          <Route path="/cadrage" element={<ScopePage />} />
          <Route path="/admin" element={<Admin />} />
          <Route path="/rapport" element={<Report />} />
          <Route path="/vulnerabilites" element={<Vulnerabilities />} />
          <Route path="/vulnerabilites/cve/:key" element={<CveSheet />} />
          <Route path="/arbitrer" element={<CertQueue />} />
          <Route path="/admin/profils" element={<Profiles />} />
          <Route path="/journal" element={<Journal />} />
          <Route path="/glossaire" element={<Glossary />} />
          <Route path="*" element={<NotFound />} />
        </Routes>
        </Suspense>
        </PageGuard>
      </main>
    </>
  );
}

// The demo is published on a page that cannot change its own address: navigation stays in memory there.
const Router = import.meta.env.VITE_DEMO === "1" ? MemoryRouter : BrowserRouter;

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <QueryClientProvider client={queries}>
      <Router>
        <Routes>
          <Route path="/callback" element={<Callback />} />
          <Route path="*" element={<RequireAuth><RequireRights><Shell /></RequireRights></RequireAuth>} />
        </Routes>
      </Router>
    </QueryClientProvider>
  </StrictMode>,
);
