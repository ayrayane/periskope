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
  { name: "vulnérabilités · à corriger", path: ["nav:Vulnérabilités"] },
  { name: "vulnérabilités · les commandes d'une mise à jour", path: ["nav:Vulnérabilités", "button:Comment corriger"] },
  { name: "vulnérabilités · suivi", path: ["nav:Vulnérabilités", "button:Suivi"] },
  { name: "vulnérabilités · suivi d'un workspace", path: ["nav:Vulnérabilités", "button:Suivi", "link:GitLab Toulon"] },
  { name: "vulnérabilités · suivi d'une équipe", path: ["nav:Vulnérabilités", "button:Suivi", "link:GitLab Toulon", "link:securite"] },
  { name: "vulnérabilités · par CVE", path: ["nav:Vulnérabilités", "button:Par CVE"] },
  { name: "vulnérabilités · une CVE", path: ["nav:Vulnérabilités", "button:Par CVE", "link:CVE-2021-44228"] },
  { name: "fiche d'une CVE", path: ["nav:Vulnérabilités", "link:CVE-2021-44228"] },
  { name: "vulnérabilités · par projet", path: ["nav:Vulnérabilités", "button:Par projet"] },
  { name: "vulnérabilités · peut-on livrer", path: ["nav:Vulnérabilités", "button:Versions"] },
  { name: "vulnérabilités · une version", path: ["nav:Vulnérabilités", "button:Versions", "button:CMS 5.2.0"] },
  { name: "vulnérabilités · où est ce composant", path: ["nav:Vulnérabilités", "button:Composants", "search:log4j"] },
  { name: "vulnérabilités · exceptions", path: ["nav:Vulnérabilités", "button:Exceptions"] },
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
    // Typed in the page's own search, whose answer comes after a pause.
    if (kind === "search") { await page.locator("main input[type=search]").first().fill(text); await page.waitForTimeout(700); continue; }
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
  // The page under everything: its gradient goes from near white to near black with the mode (data-theme, or the .dark class).
  const root = document.documentElement;
  const page = root.dataset.theme === "dark" || root.classList.contains("dark") ? { r: 0, g: 0, b: 0, a: 1 } : { r: 255, g: 255, b: 255, a: 1 };
  for (const e of document.querySelectorAll("main *, header *")) {
    const el = e as HTMLElement;
    // Folded in a closed <details>, or a choice that cannot be made: not judged.
    if (!el.offsetParent || !el.checkVisibility() || el.closest("[aria-hidden=true], [disabled], svg, .sr-only, label:has(:disabled)")) continue;
    const own = [...el.childNodes].some((n) => n.nodeType === 3 && n.textContent!.trim().length > 1);
    if (!own) continue;
    const s = getComputedStyle(el);
    if (s.visibility !== "visible" || parseFloat(s.opacity) === 0) continue;
    // On the band, a drawing: judged on its pixels (onBand).
    if (el.closest(".banner, .brand")) continue;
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

/** Text on the band behind the header and the page heads, against the pixels really behind it: the deep water, its light and its swell
    are not one colour. The darkest 3 % of each text's ground are left out: the thin line of a crest behind one letter. */
async function onBand(page: Page): Promise<string[]> {
  await page.evaluate(() => scrollTo(0, 0));
  const texts = await page.evaluate(() => {
    const out: [string, string, number, number, number, number, number][] = [];
    const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    while (walk.nextNode()) {
      const e = walk.currentNode.parentElement!, text = walk.currentNode.textContent!.trim();
      if (!text || !e.closest(".banner, .brand") || e.closest("[disabled], .sr-only")) continue;
      const s = getComputedStyle(e), size = parseFloat(s.fontSize), range = document.createRange();
      range.selectNodeContents(walk.currentNode);
      for (const r of range.getClientRects()) if (r.width > 3 && r.height > 6 && r.bottom < innerHeight && r.right < innerWidth)
        out.push([text.slice(0, 30), s.color, r.x, r.y, r.width, r.height, size >= 24 || (size >= 18.66 && parseInt(s.fontWeight) >= 700) ? 3 : 4.5]);
    }
    return out;
  });
  const hide = await page.addStyleTag({ content: "* { color: transparent !important; text-decoration-color: transparent !important; transition: none !important; }" });
  const shot = (await page.screenshot()).toString("base64");
  await hide.evaluate((e) => (e as HTMLStyleElement).remove());
  return page.evaluate(async ([png, list]) => {
    const image = new Image();
    image.src = `data:image/png;base64,${png}`;
    await image.decode();
    const canvas = Object.assign(document.createElement("canvas"), { width: image.width, height: image.height });
    const g = canvas.getContext("2d", { willReadFrequently: true })!;
    const lum = (d: Uint8ClampedArray, k: number) => { const ch = (v: number) => ((v /= 255) <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4); return 0.2126 * ch(d[k]) + 0.7152 * ch(d[k + 1]) + 0.0722 * ch(d[k + 2]); };
    return list.flatMap(([text, color, x, y, w, h, need]) => {
      g.fillStyle = color; g.fillRect(0, 0, 1, 1);
      const ink = lum(g.getImageData(0, 0, 1, 1).data, 0);
      g.drawImage(image, 0, 0);
      const d = g.getImageData(x, y, Math.max(1, w), Math.max(1, h)).data, ratios: number[] = [];
      for (let k = 0; k < d.length; k += 4) { const back = lum(d, k); ratios.push((Math.max(ink, back) + 0.05) / (Math.min(ink, back) + 0.05)); }
      const worst = ratios.sort((a, b) => a - b)[Math.floor(ratios.length * 0.03)];
      return worst < need - 0.2 ? [`« ${text} » : ${worst.toFixed(2)} < ${need}`] : [];
    });
  }, [shot, texts] as const);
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
        expect(await onBand(page), `texte du bandeau à ${width} px`).toEqual([]);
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
  // First the CVEs, with the commands one click away; then the practices, each with its reason.
  const update = page.locator(".next .fix-toggle").first();
  await update.click();
  await expect(page.locator(".howto .snippet").first()).toBeVisible();
  await expect(page.locator(".next .why").first()).toBeVisible();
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

// A head of security, from the dashboard to the person to call: who is late, team by team, then what nobody holds.
test("suivi : du tableau de bord à qui appeler", async ({ page }) => {
  await open(page, { name: "suivi", path: ["link:Voir qui est en retard"] }, "light");
  await expect(page.getByRole("button", { name: "Suivi", exact: true })).toHaveAttribute("aria-pressed", "true");
  const tile = page.getByRole("button", { name: /Urgentes sans responsable/ }), chase = page.getByRole("table", { name: "À relancer" });
  const alone = Number((await tile.locator(".kpi-value").textContent())!.replace(/\D/g, ""));
  await tile.click();
  await expect(page.locator("#chase-title")).toBeFocused();
  // The figure is the list it opens: every line of it, none that somebody holds.
  await expect(async () => {
    const more = page.getByRole("button", { name: "Afficher la suite" });
    if (await more.count()) await more.click({ timeout: 1000 });
    await expect(chase.locator("tbody tr")).toHaveCount(alone, { timeout: 1000 });
  }).toPass();
  await expect(chase.locator(".badge", { hasText: /Prise en charge|Merge request en cours/ })).toHaveCount(0);
  // One level down, the teams' figures add up to the workspace's.
  const figure = async (row: string) => (await page.locator(".teams-table tbody tr", { hasText: row }).locator("td").nth(3).textContent())!;
  const late = Number(await figure("GitLab Toulon"));
  await page.locator(".teams-table a", { hasText: "GitLab Toulon" }).click();
  await expect(page.locator("#teams-title")).toHaveText("Par équipe");
  const teams = await page.locator(".teams-table tbody tr td:nth-child(4)").allTextContents();
  expect(teams.reduce((a, b) => a + Number(b), 0)).toBe(late);
  await expect(page.getByRole("group", { name: "Chiffres clés du suivi" }).locator("a", { hasText: "Hors délai" }).locator(".kpi-value")).toHaveText(String(late));
  // The view is kept: the menu comes back to it.
  await page.locator("header nav a", { hasText: "Tableau de bord" }).click();
  await page.locator("header nav a", { hasText: "Vulnérabilités" }).click();
  await expect(page.getByRole("button", { name: "Suivi", exact: true })).toHaveAttribute("aria-pressed", "true");
});

// The day a flaw is announced: from any page, the name of the component, and where it runs.
test("où est utilisé ce composant, depuis la recherche de l'en-tête", async ({ page }) => {
  await open(page, { name: "accueil", path: [] }, "light");
  const find = page.getByRole("combobox", { name: "Aller à un projet" });
  await find.fill("log4j-core");
  await expect(page.getByRole("option", { name: /Où est utilisé « log4j-core »/ })).toBeVisible();
  await find.press("Enter");
  await expect(page.locator(".parts-answer")).toContainText("« log4j-core » est utilisé dans");
  await expect(page.getByRole("link", { name: /CVE ouvertes/ }).first()).toBeVisible();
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
