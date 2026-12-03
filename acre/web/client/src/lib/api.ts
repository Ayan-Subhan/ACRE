export type Decision = "pass" | "alert" | "evasion";

export interface CaseInfo {
  what: string;
  how: string;
  watch: string;
}

export interface CaseResult {
  case: number;
  name: string;
  accuracy: number | null;
  recall: number | null;
  fpr: number | null;
  tp: number;
  fp: number;
  tn: number;
  fn: number;
  windows: number;
  attack_windows: number;
  outcomes: { pass: number; alert: number; evasion: number };
  unit_windows: number;
  unit_detected: number;
  unit_label: string;
  matches_offline: boolean;
  offline_differences: number;
  model_seconds: number;
  flows_scored: number;
  sequences_scored: number;
  seconds: number;
  finished_at: number;
}

export interface TestCase {
  id: number;
  name: string;
  summary: string;
  info: CaseInfo;
  available: boolean;
  verified: boolean | null;
  windows: number | null;
  minutes: number | null;
  result: CaseResult | null;
}

export interface WindowLine {
  decision: Decision;
  host: string;
  device: string;
  truth: string;
  attack: boolean;
  p: [number, number, number];
}

export type Message =
  | { type: "hello"; at: number; state: ServerState }
  | {
      type: "tick";
      mode: "case";
      case?: number;
      at: number;
      clock: string;
      minutes: number;
      windows: number;
      counts: { pass: number; alert: number; evasion: number };
      lines: WindowLine[];
      more: number;
      progress?: number;
      tally?: { tp: number; fp: number; tn: number; fn: number };
      models: ModelStats;
    }
  | { type: "case_start"; case: number; name: string; minutes: number; windows: number; at: number }
  | { type: "case_end"; case: number; result: CaseResult; at: number }
  | { type: "idle"; at: number };

export interface ModelStats {
  flows: number;
  sequences: number;
  distinct_sequences: number;
  graph_nodes: number;
  seconds: number;
}

export interface ServerState {
  mode: "idle" | "case";
  case: number | null;
  progress: number | null;
  tick_seconds: number;
  results: Record<string, CaseResult>;
}

export async function getCases(): Promise<TestCase[]> {
  const r = await fetch("/api/cases");
  if (!r.ok) throw new Error(`cases: ${r.status}`);
  return r.json();
}

export async function runCase(id: number): Promise<{ ok: boolean; status: number }> {
  const r = await fetch(`/api/cases/${id}/run`, { method: "POST" });
  return { ok: r.ok, status: r.status };
}

export interface Dashboard {
  models: { model: string; what: string; together: boolean; balanced_accuracy: number; recall: number; fpr: number }[];
  outcomes: { group: string; pass: number; alert: number; evasion: number }[];
  by_class: { class: string; recall: number }[];
  slowdown: { slow: string; recall: number }[];
  under_attack: { attack: string; note: string; before: number | null; after: number; evaded: boolean }[];
  evasions: {
    attacks: number;
    sweep_settings: number;
    sweep_evaded: number;
    tier2_attacks: number;
    tier2_evaded: number;
    cover_evaded: number;
  };
  headline: { balanced_accuracy: number; recall: number; fpr: number; accuracy: number };
}

export async function getDashboard(): Promise<Dashboard> {
  const r = await fetch("/api/dashboard");
  if (!r.ok) throw new Error(`dashboard: ${r.status}`);
  return r.json();
}
