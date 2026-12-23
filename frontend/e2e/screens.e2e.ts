// Every screen of the demo, in a real browser: it shows, it logs no error, its tables hold together (nothing overlapping, spilling
// out of its card, hidden by another element, or off its column title; targets of 24 px at least), its text reads (WCAG AA), and
// axe finds nothing against WCAG 2.2 AA.
import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";

/** A screen and how to reach it from the dashboard: the demo routes in memory, so it is reached by clicking. */
type Screen = { name: string; path: string[] };
const SCREENS: Screen[] = [
  { name: "tableau de bord · mesure", path: [] },
  { name: "tableau de bord · inventaire", path: ["tab:Inventaire"] },
  { name: "tableau de bord · analyse", path: ["tab:Analyse"] },
  { name: "instance", path: ["link:GitLab Toulon", "tab:Inventaire"] },
  { name: "projet · à faire", path: ["tab:Inventaire", "link:api-gateway"] },
  { name: "projet · pratiques", path: ["tab:Inventaire", "link:api-gateway", "tab:Pratiques"] },
  { name: "projet · preuves", path: ["tab:Inventaire", "link:api-gateway", "tab:Pratiques", "button:Tout déplier"] },
  { name: "projet · vulnérabilités", path: ["tab:Inventaire", "link:api-gateway", "tab:Vulnérabilités"] },
  { name: "projet · historique", path: ["tab:Inventaire", "link:api-gateway", "tab:Historique"] },
  { name: "vulnérabilités · par CVE", path: ["nav:Vulnérabilités"] },
  { name: "vulnérabilités · une CVE", path: ["nav:Vulnérabilités", "link:CVE-2021-44228"] },
  { name: "vulnérabilités · par projet", path: ["nav:Vulnérabilités", "button:Par projet"] },
  { name: "vulnérabilités · par version", path: ["nav:Vulnérabilités", "button:Par version livrée"] },
  { name: "vulnérabilités · gains rapides", path: ["nav:Vulnérabilités", "button:Gains rapides"] },
  { name: "vulnérabilités · exceptions", path: ["nav:Vulnérabilités", "button:Exceptions et VEX"] },
  { name: "à arbitrer", path: ["nav:À arbitrer"] },
  { name: "profils", path: ["nav:Profils"] },
  { name: "journal", path: ["nav:Journal"] },
  { name: "rapport", path: ["link:Ouvrir le rapport"] },
];

async function open(page: Page, screen: Screen, mode: "light" | "dark") {
  await page.addInitScript((m) => localStorage.setItem("periskope-theme", m), mode);
  await page.goto("/");
  await expect(page.locator("main h1")).toBeVisible();
  for (const step of screen.path) {
    const [kind, text] = step.split(/:(.*)/s);
    const target = {
      tab: page.getByRole("tab", { name: text, exact: false }),
      nav: page.locator("header nav a", { hasText: text }),
      link: page.locator("main a", { hasText: text }),
      button: page.locator("main button", { hasText: text }),
    }[kind]!.first();
    await target.click();
    if (kind === "tab") await expect(target).toHaveAttribute("aria-selected", "true");
    await page.waitForTimeout(250);
  }
  await expect(page.locator("main h1")).toBeVisible();
  // Charts and lists settle (fonts, virtual rows) before anything is measured.
  await page.evaluate(() => document.fonts.ready);
  await page.waitForTimeout(400);
  // Colours are judged at rest: a menu pill caught mid-transition (a slow lazy page commits late) reads as unreadable text.
  await page.waitForFunction(() => document.getAnimations().every((a) => !(a instanceof CSSTransition)));
}

/** Tables: overlap, spill, hidden cells, columns off their title, small targets. Returns what is wrong, in words. */
function tables(): string[] {
  const out: string[] = [];
  // checkVisibility: content folded in a closed <details> is not on screen.
  const vis = (e: Element) => (e as HTMLElement).offsetParent !== null && e.getClientRects().length > 0 && e.checkVisibility();
  const W = innerWidth;
  if (document.documentElement.scrollWidth > W + 1) out.push(`la page défile horizontalement (${document.documentElement.scrollWidth} > ${W})`);
  const all = [...document.querySelectorAll("table, [role=table]")].filter(vis);
  for (const t of all) {
    const name = (t.getAttribute("aria-label") || t.querySelector("th, [role=columnheader]")?.textContent || "table").trim().slice(0, 28);
    const r = t.getBoundingClientRect();
    let c = t.parentElement;
    while (c && c !== document.body && getComputedStyle(c).overflowX === "visible" && !c.matches(".card, section, article")) c = c.parentElement;
    if (c && c !== document.body) {
      const cr = c.getBoundingClientRect();
      if (getComputedStyle(c).overflowX === "visible" && r.right > cr.right + 1) out.push(`${name} : dépasse sa carte de ${Math.round(r.right - cr.right)} px`);
      if (getComputedStyle(c).overflowX !== "visible" && c.scrollWidth > c.clientWidth + 1) out.push(`${name} : défile dans sa carte`);
    }
    const rows = [...t.querySelectorAll("tr, [role=row]")].filter(vis);
    const head = rows.find((row) => row.querySelector("th, [role=columnheader]"));
    const titles = head ? [...head.children].filter(vis).map((x) => x.getBoundingClientRect().left) : [];
    for (const row of rows.slice(0, 30)) {
      const cells = [...row.children].filter(vis);
      if (row !== head && cells.length === titles.length && !cells.some((x) => (x as HTMLTableCellElement).colSpan > 1)) {
        cells.forEach((x, i) => { const d = Math.abs(x.getBoundingClientRect().left - titles[i]); if (d > 2) out.push(`${name} : colonne ${i} décalée de ${Math.round(d)} px`); });
      }
      cells.forEach((cell, i) => {
        const a = cell.getBoundingClientRect();
        const next = cells[i + 1]?.getBoundingClientRect();
        if (next && a.right > next.left + 1 && a.top < next.bottom && next.top < a.bottom) out.push(`${name} : cellules ${i} et ${i + 1} se chevauchent`);
        for (const d of cell.querySelectorAll("*")) {
          if (!vis(d)) continue;
          let box = d.parentElement, own = false;
          while (box && box !== cell) { if (getComputedStyle(box).overflowX !== "visible") { own = true; break; } box = box.parentElement; }
          if (own) continue;
          const dr = d.getBoundingClientRect();
          if (dr.width && (dr.right > a.right + 2 || dr.left < a.left - 2)) { out.push(`${name} : « ${d.textContent!.trim().slice(0, 30)} » sort de la colonne ${i}`); break; }
        }
        for (const b of cell.querySelectorAll("button, select, input:not([type=hidden])")) {
          const br = (b.closest("label") ?? b).getBoundingClientRect();
          if (vis(b) && br.height < 24) out.push(`${name} : contrôle « ${(b.textContent || b.getAttribute("aria-label") || "").trim().slice(0, 20)} » de ${Math.round(br.height)} px`);
        }
      });
    }
    t.scrollIntoView({ block: "center" });
    for (const row of rows.slice(0, 25)) {
      for (const cell of [...row.children].filter(vis)) {
        const cr = cell.getBoundingClientRect();
        const x = cr.left + cr.width / 2, y = cr.top + Math.min(cr.height / 2, 12);
        if (cr.width < 4 || cr.height < 4 || y < 140 || y > innerHeight - 10) continue;
        const top = document.elementFromPoint(x, y);
        if (top && !cell.contains(top) && !top.contains(cell)) out.push(`${name} : une cellule est cachée par « ${top.className || top.tagName} »`);
      }
    }
  }
  const blocks = [...document.querySelectorAll("main table, main [role=table], main .card")].filter(vis);
  for (let i = 0; i < blocks.length; i++) for (let j = i + 1; j < blocks.length; j++) {
    const [a, b] = [blocks[i], blocks[j]];
    if (a.contains(b) || b.contains(a)) continue;
    const p = a.getBoundingClientRect(), q = b.getBoundingClientRect();
    if (Math.min(p.right, q.right) - Math.max(p.left, q.left) > 1 && Math.min(p.bottom, q.bottom) - Math.max(p.top, q.top) > 1) out.push(`superposition : ${a.className} / ${b.className}`);
  }
  scrollTo(0, 0);
  return [...new Set(out)];
}

/** Text that does not reach WCAG AA against the background it really sits on (4.5:1, 3:1 for large text). Text on an image or a
    gradient is not judged: its background is not one colour. */
function contrast(): string[] {
  const pixel = document.createElement("canvas").getContext("2d", { willReadFrequently: true })!;
  type Rgba = { r: number; g: number; b: number; a: number };
  const parse = (css: string): Rgba => {
    pixel.clearRect(0, 0, 1, 1); pixel.fillStyle = "#000"; pixel.fillStyle = css; pixel.fillRect(0, 0, 1, 1);
    const [r, g, b, a] = pixel.getImageData(0, 0, 1, 1).data;
    return { r, g, b, a: a / 255 };
  };
  const over = (top: Rgba, bottom: Rgba): Rgba => ({ r: top.r * top.a + bottom.r * (1 - top.a), g: top.g * top.a + bottom.g * (1 - top.a), b: top.b * top.a + bottom.b * (1 - top.a), a: 1 });
  const lum = ({ r, g, b }: Rgba) => { const ch = (v: number) => ((v /= 255) <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4); return 0.2126 * ch(r) + 0.7152 * ch(g) + 0.0722 * ch(b); };
  const out: string[] = [];
  // The page under everything is a drawing: its text is judged on the tint that leaves it the least contrast, the deepest sea by day
  // and the lightest one by night (--color-scene-sea-3).
  const page = parse(getComputedStyle(document.documentElement).getPropertyValue("--color-scene-sea-3").trim());
  for (const e of document.querySelectorAll("main *, header *")) {
    const el = e as HTMLElement;
    if (!el.offsetParent || el.closest("[aria-hidden=true], [disabled], svg, .sr-only")) continue;
    const own = [...el.childNodes].some((n) => n.nodeType === 3 && n.textContent!.trim().length > 1);
    if (!own) continue;
    const s = getComputedStyle(el);
    if (s.visibility !== "visible" || parseFloat(s.opacity) === 0) continue;
    let bg: Rgba | null = null, opacity = 1;
    const layers: Rgba[] = [];
    for (let p: HTMLElement | null = el; p; p = p.parentElement) {
      const ps = getComputedStyle(p);
      opacity *= parseFloat(ps.opacity);
      if (ps.backgroundImage !== "none" && p !== document.body) { bg = null; layers.length = 0; layers.push({ r: -1, g: 0, b: 0, a: 0 }); break; }
      const c = parse(ps.backgroundColor);
      if (c.a > 0) layers.push(c);
      if (c.a >= 1) break;
    }
    if (layers[0]?.r === -1) continue;
    bg = layers.reverse().reduce((acc, l) => over(l, acc), page);
    const fg = over({ ...parse(s.color), a: parse(s.color).a * opacity }, bg);
    const [l1, l2] = [lum(fg), lum(bg)].sort((x, y) => y - x);
    const ratio = (l1 + 0.05) / (l2 + 0.05);
    const size = parseFloat(s.fontSize), bold = parseInt(s.fontWeight) >= 700;
    const need = size >= 24 || (size >= 18.66 && bold) ? 3 : 4.5;
    if (ratio < need) out.push(`« ${el.textContent!.trim().slice(0, 30)} » (${el.tagName.toLowerCase()}.${el.className}) : ${ratio.toFixed(2)} < ${need}`);
  }
  return [...new Set(out)].slice(0, 15);
}

for (const mode of ["light", "dark"] as const) {
  for (const screen of SCREENS) {
    test(`${screen.name} (${mode === "light" ? "clair" : "sombre"})`, async ({ page }) => {
      const errors: string[] = [];
      page.on("pageerror", (e) => errors.push(e.message));
      page.on("console", (m) => { if (m.type() === "error") errors.push(m.text()); });
      await open(page, screen, mode);
      expect(errors, "erreurs dans la console").toEqual([]);
      expect(await page.evaluate(contrast), "contraste du texte (WCAG AA)").toEqual([]);
      const axe = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze();
      expect(axe.violations.map((v) => `${v.id} : ${v.nodes.slice(0, 3).map((n) => n.target.join(" ")).join(" ; ")}`), "axe (WCAG 2.2 AA)").toEqual([]);
      for (const width of [1920, 1440, 1280]) {
        await page.setViewportSize({ width, height: 900 });
        await page.waitForTimeout(200);
        expect(await page.evaluate(tables), `tableaux à ${width} px`).toEqual([]);
      }
    });
  }
}

// The project page answers its daily questions without a detour: what changed, how to fix, which vulnerabilities.
test("fiche projet : changements, corrections et vulnérabilités sur place", async ({ page }) => {
  await open(page, { name: "projet", path: ["tab:Inventaire", "link:api-gateway"] }, "light");
  await expect(page.locator(".since")).toContainText("preuves validées");
  // The first three actions are open to whoever arrives, with their fix; a practice shows its evidences on demand.
  const fix = page.locator(".next details.fix").first();
  await fix.locator("summary").click();
  await expect(fix.locator(".fix-steps li").first()).toBeVisible();
  await page.getByRole("tab", { name: "Pratiques" }).click();
  const practice = page.locator(".act-toggle").first();
  await practice.click();
  await expect(practice).toHaveAttribute("aria-expanded", "true");
  await expect(page.locator(".act-detail .act-checks li").first()).toBeVisible();
  await page.getByRole("tab", { name: "Vulnérabilités" }).click();
  const first = page.getByRole("table", { name: "Vulnérabilités ouvertes du projet" }).locator("tbody a").first();
  const key = (await first.textContent())!;
  await first.click();
  await expect(page.locator("main h1")).toContainText(key);
  await expect(page.locator("main h1")).toBeFocused();
  // The demo routes in memory, without a browser history: the project is opened again from the quick find's recent list.
  const find = page.getByRole("combobox", { name: "Aller à un projet" });
  await find.click();
  await expect(page.getByRole("option", { name: /api-gateway/ })).toBeVisible();
  await find.press("Enter");
  await page.locator(".since a", { hasText: "Voir les changements" }).click();
  await expect(page.locator("main h2", { hasText: "Changements depuis l'analyse précédente" })).toBeVisible();
});

// The sidebar: filter, reduce to the portholes, and the panel of a small screen.
test("barre latérale : filtrer, réduire, petit écran", async ({ page }) => {
  await open(page, { name: "tableau de bord", path: [] }, "light");
  const bar = page.getByRole("navigation", { name: "Workspaces et groupes GitLab" });
  await bar.getByRole("searchbox").fill("pipelines");
  await bar.getByRole("searchbox").press("Enter");
  await expect(page.locator("main h1")).toHaveText("pipelines");
  await bar.getByRole("button", { name: "Réduire la barre latérale" }).click();
  await expect.poll(async () => (await bar.boundingBox())!.width).toBeLessThan(80);
  const axe = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"]).analyze();
  expect(axe.violations.map((v) => v.id), "axe, barre réduite").toEqual([]);
  await bar.getByRole("link", { name: /GitLab Lorient/ }).click();
  await expect(page.locator("main h1")).toHaveText("GitLab Lorient");
  // Kept on the project page.
  await page.getByRole("tab", { name: "Inventaire" }).click();
  await page.locator(".table .name a").first().click();
  await expect(page.locator(".project-head")).toBeVisible();
  expect((await bar.boundingBox())!.width).toBeLessThan(80);
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(bar.getByRole("searchbox")).toBeHidden();
  await bar.getByRole("button", { name: /Périmètre/ }).click();
  await bar.getByRole("link", { name: /GitLab Brest/ }).click();
  await expect(page.locator("main h1")).toHaveText("GitLab Brest");
  await expect(bar.getByRole("searchbox")).toBeHidden();
});
