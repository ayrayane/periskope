// The cyber cell's words: decision directions and reasons (VEX justifications to lower, threat or context to raise), statuses, scopes,
// and the environment profiles' choices. One table for every screen.
import type { Criticality, DataKind, Decision, DecisionScope, Direction, EnvProfile, Exposure } from "./api";

export const DIRECTIONS: [Direction, string, string][] = [
  ["lower", "Baisser", "Notre contexte réduit le risque"],
  ["raise", "Monter", "Menace ciblée, contexte aggravant"],
  ["not_affected", "Non concerné", "La faille ne s'applique pas chez nous"],
  ["confirm", "Confirmer", "La politique automatique est juste"],
  ["source", "Retenir une source", "Les sources s'écartent : l'une note mieux la faille"],
];
export const DIRECTION: Record<Direction, string> = Object.fromEntries(DIRECTIONS.map(([k, l]) => [k, l])) as Record<Direction, string>;

export const JUSTIFICATION: Record<string, string> = {
  runtime: "Le composant n'est pas présent à l'exécution (dépendance de build ou de test)",
  path: "Le code vulnérable n'est jamais appelé",
  config: "La fonction vulnérable n'est pas activée dans notre configuration",
  input: "Un attaquant ne peut pas atteindre l'entrée vulnérable",
  protection: "Une protection en place bloque l'attaque",
  threat: "Menace ciblée signalée sur notre secteur",
  exploit: "Exploit public fonctionnel disponible",
  internet: "Service exposé sur Internet",
  critical: "Application critique pour le métier",
};
export const REASONS: Record<Direction, string[]> = {
  lower: ["runtime", "path", "config", "input", "protection"],
  not_affected: ["runtime", "path", "config", "input"],
  raise: ["threat", "exploit", "internet", "critical"],
  confirm: [],
  source: [],
};

export const STATUS: Record<Decision["status"], [string, string]> = {
  proposed: ["Proposée", "tone-info"], active: ["En vigueur", "tone-pass"], refused: ["Refusée", "tone-muted"],
  lapsed: ["Levée", "tone-warn"], expired: ["Expirée", "tone-muted"], revoked: ["Retirée", "tone-muted"],
};

/** A decision as one line: « Baisser à Planifié », « Retenir la source GITHUB ». */
export function decisionLabel(d: Pick<Decision, "direction" | "response" | "source">, labels: Record<string, string>) {
  return d.direction === "source" ? `Retenir la source ${d.source}` : `${DIRECTION[d.direction]}${d.response ? ` à ${labels[d.response]}` : ""}`;
}

/** The status shown: a decision past its end no longer holds, even before the scheduler's next pass records it. */
export const statusOf = (d: Pick<Decision, "status" | "expires_at">): Decision["status"] =>
  d.status === "active" && new Date(d.expires_at) <= new Date() ? "expired" : d.status;

export function scopeLabel(d: { scope: DecisionScope; instance: string | null; path: string | null }) {
  return d.scope === "org" ? "toute l'organisation" : d.scope === "instance" ? `l'instance ${d.instance}`
    : d.scope === "group" ? `le groupe ${d.path}` : `le projet ${d.path}`;
}

export const EXPOSURE: [Exposure, string, string][] = [["internet", "Internet", "Joignable depuis Internet"], ["internal", "Réseau interne", "Joignable seulement depuis le réseau de l'entreprise : MAV adjacent"], ["isolated", "Poste isolé", "Sans accès réseau : MAV local"]];
export const DATA: [DataKind, string, string][] = [["sensitive", "Sensibles", "CR haute"], ["internal", "Internes", "CR moyenne"], ["public", "Publiques", "CR basse"]];
export const CRITICALITY: [Criticality, string, string][] = [["high", "Haute", "IR et AR hautes"], ["medium", "Moyenne", "IR et AR moyennes"], ["low", "Basse", "IR et AR basses"]];
const word = <K extends string>(list: [K, string, string][], k: K) => list.find(([x]) => x === k)?.[1] ?? k;

export function profileSummary(p: Pick<EnvProfile, "exposure" | "sso" | "data" | "criticality">) {
  return [word(EXPOSURE, p.exposure), p.sso ? "derrière le SSO" : "sans SSO", `données ${word(DATA, p.data).toLowerCase()}`,
    `criticité ${word(CRITICALITY, p.criticality).toLowerCase()}`].join(" · ");
}

export const day = (iso?: string | null) => (iso ? new Date(iso).toLocaleDateString("fr-FR", { day: "numeric", month: "short", year: "numeric" }) : "—");
export const pct = (x: number | null | undefined) => (x == null ? "—" : `${(x * 100).toLocaleString("fr-FR", { maximumFractionDigits: 1 })} %`);
export const cvss = (x: number | null | undefined) => (x == null ? "—" : x.toLocaleString("fr-FR", { minimumFractionDigits: 1, maximumFractionDigits: 1 }));
