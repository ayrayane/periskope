import { clsx, type ClassValue } from "clsx";
import { extendTailwindMerge } from "tailwind-merge";

// The token names of frontend/theme/tokens.css, by namespace. tailwind-merge only knows Tailwind's own scale: without them it reads
// `text-cell` as a colour and drops it next to `text-ink`, or keeps both `rounded-card` and `rounded-md`. theme.test.ts checks
// these lists against tokens.css.
export const THEME_TOKENS = {
  text: ["micro", "tiny", "caption", "label", "small", "cell", "body", "lead", "subtitle", "title", "figure-sm", "figure", "figure-lg", "display", "hero"],
  radius: ["xs", "sm", "md", "lg", "xl", "card", "dialog", "full"],
  shadow: ["card", "panel", "bar", "field", "lift", "button", "button-lg", "tooltip", "popover", "menu", "float", "knob", "moon", "ring"],
  container: ["page", "nav", "report", "login", "measure"],
  fontWeight: ["normal", "medium", "book", "semibold", "strong", "bold", "heavy", "extrabold"],
  tracking: ["tighter", "tight", "snug", "wide"],
  leading: ["none", "tight", "snug", "normal", "relaxed", "body", "loose"],
  borderWidth: ["hair", "thick", "band", "tile"],
  minHeight: ["touch", "target"],
  zIndex: ["sticky", "skip", "dropdown", "popover"],
  ease: ["standard", "emphasized", "spring"],
  duration: ["fast", "base", "quick", "medium", "slow", "slower", "switch", "sky", "spring"],
};

const sides = ["x", "y", "s", "e", "t", "r", "b", "l"] as const;

const twMerge = extendTailwindMerge({
  extend: {
    theme: {
      text: THEME_TOKENS.text,
      radius: THEME_TOKENS.radius,
      shadow: THEME_TOKENS.shadow,
      container: THEME_TOKENS.container,
      "font-weight": THEME_TOKENS.fontWeight,
      tracking: THEME_TOKENS.tracking,
      leading: THEME_TOKENS.leading,
      ease: THEME_TOKENS.ease,
    },
    classGroups: {
      "border-w": [{ border: THEME_TOKENS.borderWidth }],
      ...Object.fromEntries(sides.map((side) => [`border-w-${side}`, [{ [`border-${side}`]: THEME_TOKENS.borderWidth }]])),
      "min-h": [{ "min-h": THEME_TOKENS.minHeight }],
      z: [{ z: THEME_TOKENS.zIndex }],
      duration: [{ duration: THEME_TOKENS.duration }],
    },
  },
});

/** Joins class names; a later class wins over an earlier one of the same utility. */
export function cn(...inputs: ClassValue[]) {
  return twMerge(clsx(inputs));
}
