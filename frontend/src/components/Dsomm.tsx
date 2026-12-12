// The five DSOMM families (dimensions): one outline icon and one colour each, the same on the profile and on the absent practices.
// Colours are the validated categorical palette (fixed order, CVD-checked, light and dark); the family's name is always written beside.
import { dimension } from "../labels";
import { brandIcon, type IconName } from "../lib/branding";

// Alphabetical, as the profile's axes; their icons are in lib/icons.ts.
export const FAMILIES = ["Build and Deployment", "Culture and Organization", "Implementation", "Information Gathering", "Test and Verification"];
const icon = (dim: string) => brandIcon(FAMILIES.includes(dim) ? (`family.${dim}` as IconName) : "family.unknown");

/** The family's slot (1–5) in the categorical palette: alphabetical, as the profile's axes. */
export const familySlot = (dim: string) => FAMILIES.indexOf(dim) + 1 || 6;

/** The family icon in its tinted tile; decorative, the family name is written next to it. */
export function FamilyIcon({ dim, size = 36 }: { dim: string; size?: number }) {
  return (
    <span className={`fam-tile fam-${familySlot(dim)}`} style={{ width: size, height: size }} aria-hidden="true" title={dimension(dim)}>
      <svg viewBox="0 0 24 24" width={Math.round(size * 0.56)} height={Math.round(size * 0.56)} fill="none" stroke="currentColor"
        strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round">
        {icon(dim).map((d) => <path key={d} d={d} />)}
      </svg>
    </span>
  );
}
