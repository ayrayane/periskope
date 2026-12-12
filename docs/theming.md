# Theming

Periskope's look lives in tokens: CSS variables in [`frontend/theme`](../frontend/theme/README.md), on Tailwind v4. This page holds
the rules of the theming work. `frontend/src/theme.test.ts` checks them.

## Rules

- A component carries no style value: every colour, size, radius, shadow and duration is a token (`var(--color-…)`,
  `--spacing(n)`, a utility such as `bg-surface-card`). No hex, `rgb()` or `hsl()` in `src/styles/` or `theme/base.css`.
- Colours are named by role (what they are for), never by hue: `--color-danger-ink`, not `--color-red`. Tailwind's own palette,
  radii and shadows are switched off in `tokens.css`, so a component cannot reach for a value the theme does not define.
- A token exists only if it is used, and every `var()` names a token. Dark mode (`.dark`) and a fork theme
  (`:root[data-theme="…"]`) only redefine existing tokens.
- No component takes a `variant` or `style` prop for a look: a different look is a different token value. A fork overrides a
  piece through its `data-slot` (`brand-logo`, `brand-name`), its name, logo and icons through `configureBranding()`.
- Lengths are multiples of the 2 px unit: `--spacing(7)` is 14 px, `--spacing(2.5)` is 5 px. A drawing detail (an SVG's text
  size in its viewBox, a 2 px lift on hover, the switch's stars) may stay in px.

## Tailwind

- No preflight: `src/styles/globals.css` imports Tailwind's theme and utilities, not its reset. Periskope's CSS is written on the
  browser's own element styles; a reset would move every paragraph, list and heading.
- Layers, low to high: `theme` (tokens), `base` (`theme/base.css`), `components` (`src/styles/components.css`), `utilities`. Dark
  mode and fork themes are unlayered, so they redefine the tokens whatever the layer.
- Every `@theme` block is `static`: all tokens are in the output, used by a utility or not, so a theme or a `var()` can always read them.
- A component class must not be a Tailwind utility name: `.table` would also get `display: table`. The four that exist (`grid`,
  `ring`, `sr-only`, `table`) are blocked with `@source not inline(…)` in `globals.css`; the test lists any new one.
- `cn()` (`src/lib/utils.ts`, clsx and tailwind-merge) joins class names; its token lists follow `tokens.css` (the test checks).

## Checking a change

The demo runs without a server: `VITE_DEMO=1 npm run dev`. Look at it in light and dark mode, and with
`document.documentElement.dataset.theme = "demo"`. A change of the theme is a change of every screen: compare screenshots before
and after.
