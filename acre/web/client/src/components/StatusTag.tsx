import { CircleCheck, OctagonAlert, EyeOff, CircleSlash } from "lucide-react";
import type { Decision } from "../lib/api";

export const DECISION_LABEL: Record<Decision | "missed", string> = {
  pass: "Normal",
  alert: "Alert",
  evasion: "Suspected evasion",
  missed: "Missed attack",
};

export const DECISION_HINT: Record<Decision | "missed", string> = {
  pass: "None of the three models found the window unusual.",
  alert: "Flagged by the flow-statistics model (LightGBM), or by the packet-order model (Transformer) on its own.",
  evasion:
    "Flagged by the graph model (GNN) while the flow-statistics model calls it normal. Flow statistics are the easiest thing for an attacker to fake, so this split is what hiding looks like.",
  missed: "An attack window the detector let through.",
};

const ICON = { pass: CircleCheck, alert: OctagonAlert, evasion: EyeOff, missed: CircleSlash };

export default function StatusTag({ kind, compact = false }: { kind: Decision | "missed"; compact?: boolean }) {
  const Icon = ICON[kind];
  return (
    <span className={`tag tag--${kind}`} title={DECISION_HINT[kind]}>
      <Icon size={compact ? 13 : 15} strokeWidth={2.2} aria-hidden="true" />
      {DECISION_LABEL[kind]}
    </span>
  );
}
