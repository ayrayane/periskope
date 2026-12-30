// Every icon of Periskope, as the paths of a 24-unit stroke icon: status marks next to their label, the sidebar, and the five DSOMM families.
// A fork redraws one through configureBranding({ icons }) (lib/branding.ts), never in a component.

export const DEFAULT_ICONS = {
  // The sidebar: every workspace (the periscope over the sea), filter, fold, reduce and expand.
  "nav.tenant": ["M8.5 15.5V8A3.5 3.5 0 0 1 12 4.5h5v4.5h-4v6.5", "M3 19c3-2 6-2 9 0s6 2 9 0"],
  "nav.search": ["M10.5 16.5a6 6 0 1 0 0-12 6 6 0 0 0 0 12Z", "m15 15 4.5 4.5"],
  "nav.fold": ["m9.5 6 6 6-6 6"],
  "nav.reduce": ["M7 4h10a4 4 0 0 1 4 4v8a4 4 0 0 1-4 4H7a4 4 0 0 1-4-4V8a4 4 0 0 1 4-4Z", "M9 4v16", "m16.5 9.5-2.5 2.5 2.5 2.5"],
  "nav.expand": ["M7 4h10a4 4 0 0 1 4 4v8a4 4 0 0 1-4 4H7a4 4 0 0 1-4-4V8a4 4 0 0 1 4-4Z", "M9 4v16", "m14 9.5 2.5 2.5-2.5 2.5"],
  "status.check": ["M5 12.5l4.5 4.5L19 7.5"],
  "status.cross": ["M6.5 6.5l11 11M17.5 6.5l-11 11"],
  "status.question": ["M9.2 9.3a3 3 0 1 1 4.3 2.7c-.9.5-1.5 1.1-1.5 2.1v.4M12 18.2h.01"],
  "status.dash": ["M6.5 12h11"],
  "status.half": ["M12 4a8 8 0 1 0 0 16zM12 4a8 8 0 1 1 0 16"],
  // A package: what is built and shipped.
  "family.Build and Deployment": ["M12 3 3.5 7.5v9L12 21l8.5-4.5v-9L12 3Z", "M3.5 7.5 12 12l8.5-4.5", "M12 12v9"],
  // People: teams, roles, training.
  "family.Culture and Organization": ["M9 11.2a3.2 3.2 0 1 0 0-6.4 3.2 3.2 0 0 0 0 6.4Z", "M3 19.5c.8-3.2 3.2-5 6-5s5.2 1.8 6 5", "M15.6 5a3.2 3.2 0 0 1 0 6", "M17.4 14.6c1.8.6 3 2.2 3.6 4.9"],
  // Code: how the software is written.
  "family.Implementation": ["m8.5 7-5 5 5 5", "m15.5 7 5 5-5 5", "m13.5 4.5-3 15"],
  // A magnifier: knowing what is there (inventory, metrics, threats).
  "family.Information Gathering": ["M10.5 16.5a6 6 0 1 0 0-12 6 6 0 0 0 0 12Z", "m15 15 5.5 5.5"],
  // A shield with a check: testing and verifying.
  "family.Test and Verification": ["M12 3 4.5 6v5.5c0 4.6 3.1 8.3 7.5 9.5 4.4-1.2 7.5-4.9 7.5-9.5V6L12 3Z", "m8.8 12.2 2.3 2.3 4.3-4.6"],
  // A family the referential does not know yet.
  "family.unknown": ["M12 8v5", "M12 16.5h.01", "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18Z"],
} satisfies Record<string, string[]>;

export type IconName = keyof typeof DEFAULT_ICONS;
