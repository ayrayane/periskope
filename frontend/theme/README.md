# Periskope's theme

CSS variables only. A fork restyles Periskope by redefining them in its own file, never by editing a component. Rules:
[`docs/theming.md`](../../docs/theming.md).

| File | Content |
| --- | --- |
| `tokens.css` | Every token, in Tailwind's `@theme` |
| `base.css` | Element defaults: page, text, links, focus, headings |
| `theme.dark.css` | Dark mode: the `dark` class on `<html>` |
| `theme.demo.css` | A fork theme: variables only, selected by `data-theme="demo"` |

## Plug in a theme

Write one file of variables, in this order:

1. Surfaces and text: `--color-surface-*`, `--color-band-*` (the band behind the header and the page heads), `--color-ink*`. The sidebar: `--color-nav-*`.
2. Borders: `--color-line`, `--color-line-strong`.
3. Primary action: `--color-primary`, and `--color-on-primary` readable on it. Accent (links, selection): `--color-accent*`.
4. Status: `--color-success|warning|danger` (fills), their `-ink` (text) and `-soft` (backgrounds); `--color-unknown*`.
5. Shape: `--radius-*`, `--shadow-*`, `--border-width-*`.
6. Fonts: `--font-sans`, `--font-mono`. Load the font files yourself.
7. Dark mode: the same roles under `.dark`. A role not redefined there keeps its light value.

```css
/* theme.acme.css */
:root[data-theme="acme"] {
  --color-primary: #7a1f5c;
  --color-accent: #9b2c74;
  --color-band-1: #2a0a1f; --color-band-2: #3f1030; --color-band-3: #571742;
  --radius-card: 8px;
}
:root[data-theme="acme"].dark {
  --color-primary: #f0a6d4;
  --color-on-primary: #2a0a1f;
}
```

Import it after the theme in `src/styles/globals.css`, and select it on the root element: `<html data-theme="acme">` in
`index.html`. Name, logo and icons are not colours: they go in `src/branding.ts` (`configureBranding`, `lib/branding.ts`).
Check it with `VITE_DEMO=1 npm run dev`, in light and dark mode. `theme.demo.css` is a complete theme built this way.

No component takes a `variant` or a `style` prop for this: a different look is a different token value.

## Colour roles

| Role | Light | Dark | Use |
| --- | --- | --- | --- |
| `--color-ink` | `#1d1d1f` | `#f5f5f7` | Running text |
| `--color-ink-muted` | `#5f5f66` | `#a1a1a6` | Secondary text, hints, column headers |
| `--color-primary` / `--color-on-primary` | `#111114` / white | `#f5f5f7` / `#111114` | Ink pills: primary buttons, the current tab, filter and menu entry |
| `--color-accent` (+ `-hover`, `-soft`, `on-accent`) | `#0066cc` | `#2997ff` | Links, selection, a figure's default tone |
| `--color-focus` | `#0a84ff` | `#64b5ff` | Focus ring, a chart's comparison series |
| `--color-surface-page` | `#f4f6fa` | `#0b0e13` | Behind everything |
| `--color-band-1…3` | deep blue stops | darker blue stops | The band behind the header and each page's head, top to bottom |
| `--color-band-glow`, `--color-band-swell` | light blue, 14 and 44 % | 16 and 50 % | The light on its horizon and the swell drawn over it (`swell.svg`); `transparent` removes them |
| `--color-band-ink-muted`, `-accent`, `-raised`, `-line` | same in both modes | | Hints, links, controls and lines on the band, whose text takes the dark roles in both modes |
| `--color-surface-card` | white | `#16161e` | Cards, panels, tables |
| `--color-surface-raised` | white | `#1c1c1e` | Fields, popovers |
| `--color-surface-inset` | `#f0f0f3` | `#2c2c2e` | Wells, grey badges, hover rows |
| `--color-line`, `--color-line-strong` | `#e3e3e8`, `#8e8e96` | `#38383a`, `#6e6e73` | Borders; fields (3:1) |
| `--color-nav-*` | sea tints | night sea tints | The sidebar: current entry, tree line, portholes, a filter's match |
| `--color-success|warning|danger` | vivid fills | vivid fills | Rings, bars, segments |
| `…-ink`, `…-soft` | text, background | text, background | Status text and badges |
| `--color-unknown`, `-soft` | `#8034a8` | `#d48cff` | Unknown is never a failure: its own hue |
| `--color-neutral` | `#c7c7cc` | `#7c7c80` | A bar segment with no value |
| `--color-chart` | `#8b7cf6` | `#a99bff` | The main series of a chart |
| `--color-flow-in` / `--color-flow-out` | `#eb6834` / `#2a78d6` | `#d95926` / `#3987e5` | What comes in and what goes out (CVEs that arrive, CVEs corrected): two hues every reader tells apart, never a status |
| `--color-sev-*` | GitLab's | GitLab's | Severities, as GitLab's vulnerability report draws them |
| `--color-family-1…5` | validated palette | validated palette | The five DSOMM families |

## Other tokens

| Token | Role |
| --- | --- |
| `--font-sans`, `--font-mono` | Text and code |
| `--text-micro` … `--text-hero` | Sizes by role (see the comment in `tokens.css`) |
| `--font-weight-*`, `--tracking-*`, `--leading-*` | Weights, letter spacing, line heights |
| `--spacing` | The 2 px unit: `p-7` and `--spacing(7)` are 14 px |
| `--radius-xs` … `--radius-dialog`, `--radius-full` | Corners; `card` for cards, `full` for pills |
| `--border-width-hair|thick|band|tile` | 1, 2, 4 and 6 px |
| `--shadow-*` | By use: card, panel, bar, field, lift, button, tooltip, popover, menu, float… |
| `--container-page|nav|rail|report|login|measure` | Content width, group menu, report, sign-in card, reading measure |
| `--min-height-touch|target` | 44 px on a coarse pointer, 24 px elsewhere (WCAG 2.2) |
| `--z-index-*` | Stacking order |
| `--ease-*`, `--transition-duration-*`, `--animate-*` | Motion |
