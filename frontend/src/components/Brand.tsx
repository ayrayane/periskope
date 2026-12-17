import { branding } from "../lib/branding";

/** The logo and the product name (lib/branding.ts). A theme restyles them through their data-slot. */
export function Brand({ size = 44, className }: { size?: number; className?: string }) {
  const { name, logoSrc } = branding();
  return (
    <>
      <img data-slot="brand-logo" src={logoSrc} alt="" width={size} height={size} className={className} />
      <span data-slot="brand-name">{name}</span>
    </>
  );
}
