// What a fork may rename or redraw without editing a component: the product name, its logo and every icon (docs/theming.md).
// Colours and sizes stay in the theme (frontend/theme).
//
// A fork calls configureBranding() in src/branding.ts, which main.tsx imports first:
//
//   configureBranding({ name: "Acme Radar", logoSrc: "/acme.png", icons: { "status.check": ["M4 12l5 5L20 6"] } });

import { DEFAULT_ICONS, type IconName } from "./icons";

export type { IconName } from "./icons";

export type Branding = {
  /** Shown in the top bar, on the sign-in page and in the tab title. */
  name: string;
  /** The logo: top bar and sign-in page. Under public/, served next to the application. */
  logoSrc: string;
  icons: Partial<Record<IconName, string[]>>;
};

let current: Branding = { name: "Periskope", logoSrc: `${import.meta.env.BASE_URL}logo.png`, icons: {} };

export function configureBranding(overrides: Partial<Branding>) {
  current = { ...current, ...overrides, icons: { ...current.icons, ...overrides.icons } };
}

export function branding(): Branding {
  return current;
}

/** The paths of that icon: the fork's, else Periskope's. */
export function brandIcon(name: IconName): string[] {
  return current.icons[name] ?? DEFAULT_ICONS[name];
}
