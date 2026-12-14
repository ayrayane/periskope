import "./branding";
import { QueryClient, QueryClientProvider, useQuery } from "@tanstack/react-query";
import { lazy, StrictMode, Suspense, useEffect, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, Link, MemoryRouter, NavLink, Route, Routes, useLocation } from "react-router-dom";
import { api, ApiError, meQuery } from "./api";
import { Callback, RequireAuth, useUser, userManager } from "./auth";
import { Brand } from "./components/Brand";
import { branding } from "./lib/branding";
import QuickFind from "./components/QuickFind";
import { Glossary } from "./components/Help";
import Portfolio from "./pages/Portfolio";
import Project from "./pages/Project";
import Run from "./pages/Run";
import ScopePage from "./pages/Scope";
import { RequireRights } from "./rights";

// The admin screen is for a few people: loaded only when opened.
const Admin = lazy(() => import("./pages/Admin"));
const Report = lazy(() => import("./pages/Report"));
const Vulnerabilities = lazy(() => import("./pages/Vulnerabilities"));
const CveSheet = lazy(() => import("./pages/CveSheet"));
const CertQueue = lazy(() => import("./pages/CertQueue"));
const Profiles = lazy(() => import("./pages/Profiles"));
const Journal = lazy(() => import("./pages/Admin").then((m) => ({ default: () => <article><h1 tabIndex={-1}>Journal</h1>
  <p className="muted">Qui a fait quoi dans Periskope : décisions sur les CVE, profils, cadrage, lancements, réglages. Lecture seule.</p><m.Audit /></article> })));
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

/** The cyber cell's queue in the menu, with how many subjects wait: new exploitations, proposals, lifted or ending decisions, contested scores. */
function CertNav() {
  const summary = useQuery({ queryKey: ["cert-summary"], queryFn: () => api<{ queue?: number }>("/cert/summary"), refetchInterval: 120_000 });
  const n = summary.data?.queue ?? 0;
  return <NavLink to="/arbitrer">À arbitrer{n > 0 && <span className="menu-count"><span className="sr-only">, </span>{n}<span className="sr-only"> sujets</span></span>}</NavLink>;
}

function Shell() {
  const user = useUser();
  const me = useQuery(meQuery);
  const { pathname } = useLocation();
  // After a navigation, focus and the tab title follow the new page's heading, for keyboard and screen-reader users.
  const firstPage = useRef(true);
  const titled = useRef<{ h1: Element | null; text: string | null }>({ h1: null, text: null });
  useEffect(() => {
    let tries = 0;
    const id = setInterval(() => {
      const h1 = document.querySelector<HTMLElement>("main h1");
      // A page still loading shows no heading, or the previous page's: wait for the new one, three seconds at most.
      if ((!h1 || (h1 === titled.current.h1 && h1.textContent === titled.current.text)) && ++tries < 30) return;
      clearInterval(id);
      titled.current = { h1, text: h1?.textContent ?? null };
      document.title = h1?.textContent ? `${h1.textContent} · ${branding().name}` : branding().name;
      // Not on the first page: keyboard users start from the skip link, the menu and the GitLab panel.
      if (!firstPage.current && h1 && document.activeElement !== h1 && !document.activeElement?.closest("main")) h1.focus();
      firstPage.current = false;
    }, 100);
    return () => clearInterval(id);
  }, [pathname]);
  return (
    <>
      <a className="skip" href="#main">Aller au contenu</a>
      <header className="top">
        <div className="top-start">
          <Link to="/" className="brand"><Brand /></Link>
          <QuickFind />
        </div>
        <nav aria-label="Navigation principale" className="pill-nav">
          <Link to="/" aria-current={pathname === "/" || pathname === "/rapport" || pathname.startsWith("/p/") || pathname.startsWith("/r/") ? "page" : undefined}>Tableau de bord</Link>
          <NavLink to="/vulnerabilites">Vulnérabilités</NavLink>
          {/* The cyber cell acts, the auditor (reads_all) reads; admins do both. */}
          {(me.data?.admin || me.data?.cert || me.data?.reads_all) && <><CertNav /><NavLink to="/admin/profils">Profils d'exposition</NavLink></>}
          {me.data?.admin && <><NavLink to="/cadrage">Cadrage</NavLink><NavLink to="/admin" end>Administration</NavLink></>}
          {!me.data?.admin && me.data?.reads_all && <NavLink to="/journal">Journal</NavLink>}
        </nav>
        <div className="user">
          <Link to="/glossaire" className="small">Glossaire</Link>
          <span className="small">{user?.profile.preferred_username}</span>
          <ThemeToggle />
          {import.meta.env.VITE_DEMO === "1" ? <span className="small muted">données fictives</span>
            : <button type="button" className="link" onClick={() => userManager().then((m) => m.signoutRedirect())}>Se déconnecter</button>}
        </div>
      </header>
      <main id="main">
        {/* The pages are open although GitLab rights are still being read: see RequireRights. */}
        <div role="status">{!!me.data?.pending?.length && !me.data.reads_all && (
          <p className="banner">Vos droits GitLab ne sont pas encore lus sur {me.data.pending.join(", ")} : des projets peuvent manquer. Cette page se mettra à jour toute seule.</p>
        )}</div>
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
          <Route path="*" element={<article><h1 tabIndex={-1}>Page introuvable</h1><p className="empty">Cette adresse ne mène à aucune page. <Link to="/">Revenir au tableau de bord</Link></p></article>} />
        </Routes>
        </Suspense>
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
