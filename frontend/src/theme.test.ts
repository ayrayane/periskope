// @vitest-environment node
// The theme's rules (docs/theming.md), checked on the sources: a component carries no style value, every var() names a token,
// a theme only redefines tokens that exist, cn() knows every token, and no component class is also a Tailwind utility.
import { readdir, readFile } from "node:fs/promises";
import { join } from "node:path";
import { expect, test } from "vitest";
import { THEME_TOKENS } from "./lib/utils";

const root = join(__dirname, "..");
const read = (path: string) => readFile(join(root, path), "utf8");
const defined = (css: string) => new Set([...css.matchAll(/(--[\w-]+)\s*:/g)].map((m) => m[1]));
// Per-element values a rule sets for its children (a band's colour, a gauge's percentage, a ring's size).
const LOCAL = new Set(["--tone", "--tone-bg", "--band", "--pct", "--size", "--fam"]);

test("components and element defaults carry no colour of their own", async () => {
  for (const file of ["src/styles/components.css", "theme/base.css"]) {
    const css = (await read(file)).replace(/\/\*[\s\S]*?\*\//g, "");
    expect(css.match(/#[0-9a-fA-F]{3,8}\b|\b(rgb|rgba|hsl|hsla|oklch)\(/g), file).toBeNull();
  }
});

test("every var() names a token of the theme", async () => {
  const tokens = defined(await read("theme/tokens.css"));
  for (const file of ["src/styles/components.css", "theme/base.css", "theme/theme.dark.css", "theme/theme.demo.css"]) {
    const used = [...(await read(file)).matchAll(/var\((--[\w-]+)/g)].map((m) => m[1]);
    expect(used.filter((v) => !tokens.has(v) && !LOCAL.has(v)), file).toEqual([]);
  }
});

test("media queries hold plain lengths: a browser ignores var() and --spacing() there, and the rule with it", async () => {
  for (const file of ["src/styles/components.css", "theme/base.css"]) {
    const queries = [...(await read(file)).matchAll(/@(?:media|container)[^{]*/g)].map((m) => m[0]);
    expect(queries.filter((q) => /var\(|--spacing\(/.test(q)), file).toEqual([]);
  }
});

test("dark mode and a fork theme only redefine tokens that exist", async () => {
  const tokens = defined(await read("theme/tokens.css"));
  for (const file of ["theme/theme.dark.css", "theme/theme.demo.css"]) {
    expect([...defined(await read(file))].filter((v) => !tokens.has(v)), file).toEqual([]);
  }
});

test("cn() knows every token of the theme", async () => {
  const tokens = [...defined(await read("theme/tokens.css"))];
  const names = (prefix: string) => tokens.filter((t) => t.startsWith(prefix) && !t.endsWith("-*")).map((t) => t.slice(prefix.length)).sort();
  expect([...THEME_TOKENS.text].sort()).toEqual(names("--text-"));
  expect([...THEME_TOKENS.radius].sort()).toEqual(names("--radius-"));
  expect([...THEME_TOKENS.shadow].sort()).toEqual(names("--shadow-"));
  expect([...THEME_TOKENS.container].sort()).toEqual(names("--container-"));
  expect([...THEME_TOKENS.fontWeight].sort()).toEqual(names("--font-weight-"));
  expect([...THEME_TOKENS.borderWidth].sort()).toEqual(names("--border-width-"));
  expect([...THEME_TOKENS.duration].sort()).toEqual(names("--transition-duration-"));
});

test("no component class is also a Tailwind utility, unless it is never generated", async () => {
  const lib = join(root, "node_modules/tailwindcss/dist/lib.mjs");
  const { __unstable__loadDesignSystem } = await import(/* @vite-ignore */ lib);
  const ds = await __unstable__loadDesignSystem(`${await read("node_modules/tailwindcss/theme.css")}\n${await read("theme/tokens.css")}`);
  const utilities = new Set<string>(ds.getClassList().map(([name]: [string]) => name));
  const blocked = new Set((/@source not inline\("([^"]+)"\)/.exec(await read("src/styles/globals.css"))?.[1] ?? "").split(" "));
  const classes = new Set([...(await read("src/styles/components.css")).matchAll(/\.([a-zA-Z][\w-]*)/g)].map((m) => m[1]));
  for (const dir of ["src", "src/pages", "src/components"]) {
    for (const f of (await readdir(join(root, dir))).filter((f: string) => f.endsWith(".tsx"))) {
      for (const m of (await read(`${dir}/${f}`)).matchAll(/className=(?:"([^"]*)"|\{`([^`]*)`\})/g)) {
        for (const w of (m[1] ?? m[2]).replace(/\$\{[^}]*\}/g, " ").split(/\s+/)) if (w) classes.add(w);
      }
    }
  }
  expect([...classes].filter((c) => utilities.has(c) && !blocked.has(c)).sort()).toEqual([]);
}, 30_000);
