import { useSyncExternalStore } from "react";
import type { CaseResult, Decision, Message, ModelStats, WindowLine } from "../lib/api";

/** One connection to the backend's detector console, shared by every component. */

export type LogLine =
  | { id: number; kind: "tick"; at: number; clock: string; minutes: number; windows: number;
      counts: Record<Decision, number>; caseId: number | null; models: ModelStats }
  | ({ id: number; kind: "win"; at: number } & WindowLine)
  | { id: number; kind: "more"; at: number; count: number }
  | { id: number; kind: "banner"; at: number; text: string; tone: "start" | "end" };

export interface LivePoint {
  at: number;
  pass: number;
  alert: number;
  evasion: number;
}

export interface ConsoleState {
  connected: boolean;
  lastAt: number | null;
  clock: string | null;
  mode: "idle" | "case";
  running: number | null;
  progress: number | null;
  tally: { tp: number; fp: number; tn: number; fn: number } | null;
  lines: LogLine[];
  results: Record<number, CaseResult>;
  live: LivePoint[];
}

const MAX_LINES = 600;
const MAX_LIVE = 90;

let state: ConsoleState = {
  connected: false,
  lastAt: null,
  clock: null,
  mode: "idle",
  running: null,
  progress: null,
  tally: null,
  lines: [],
  results: {},
  live: [],
};
const listeners = new Set<() => void>();
let socket: WebSocket | null = null;
let retry = 0;
let nextId = 1;
let names: Record<number, string> = {};

function emit(next: Partial<ConsoleState>) {
  state = { ...state, ...next };
  listeners.forEach((l) => l());
}

export function setCaseNames(n: Record<number, string>) {
  names = n;
}

function absorb(msgs: Message[]) {
  const lines = state.lines.slice();
  const live = state.live.slice();
  const next: Partial<ConsoleState> = {};
  for (const m of msgs) {
    if (m.type === "hello") {
      const results: Record<number, CaseResult> = {};
      Object.values(m.state.results ?? {}).forEach((r) => (results[r.case] = r));
      next.results = { ...state.results, ...results };
      next.mode = m.state.mode;
      next.running = m.state.case;
      next.progress = m.state.progress;
      continue;
    }
    if (m.type === "case_start") {
      lines.push({ id: nextId++, kind: "banner", at: m.at, tone: "start",
        text: `Test case started: ${m.name} (${m.minutes} minutes of traffic, ${m.windows.toLocaleString("en-US")} windows)` });
      next.mode = "case";
      next.running = m.case;
      next.progress = 0;
      next.tally = { tp: 0, fp: 0, tn: 0, fn: 0 };
      continue;
    }
    if (m.type === "case_end") {
      const r = m.result;
      const recall = r.recall === null ? "no attacks" : `recall ${(r.recall * 100).toFixed(1)}%`;
      lines.push({ id: nextId++, kind: "banner", at: m.at, tone: "end",
        text: `Test case finished: ${names[m.case] ?? r.name}. Accuracy ${((r.accuracy ?? 0) * 100).toFixed(1)}%, ${recall}, false positive rate ${((r.fpr ?? 0) * 100).toFixed(1)}%. The models scored ${r.flows_scored.toLocaleString("en-US")} flows in ${r.model_seconds.toFixed(1)} s.` });
      next.results = { ...(next.results ?? state.results), [m.case]: r };
      next.mode = "idle";
      next.running = null;
      next.progress = null;
      continue;
    }
    if (m.type === "idle") {             // heartbeat: the backend is up, no traffic
      next.lastAt = m.at;
      if (state.running === null && next.running === undefined) next.mode = "idle";
      continue;
    }
    // tick
    lines.push({ id: nextId++, kind: "tick", at: m.at, clock: m.clock, minutes: m.minutes,
      windows: m.windows, counts: m.counts, caseId: m.mode === "case" ? m.case ?? null : null, models: m.models });
    for (const w of m.lines) lines.push({ id: nextId++, kind: "win", at: m.at, ...w });
    if (m.more > 0) lines.push({ id: nextId++, kind: "more", at: m.at, count: m.more });
    live.push({ at: m.at, ...m.counts });
    next.lastAt = m.at;
    next.clock = m.clock;
    if (m.mode === "case") {
      next.mode = "case";
      next.running = m.case ?? null;
      next.progress = m.progress ?? null;
      next.tally = m.tally ?? null;
    }
  }
  emit({ ...next, lines: lines.slice(-MAX_LINES), live: live.slice(-MAX_LIVE) });
}

function connect() {
  if (socket) return;
  const proto = location.protocol === "https:" ? "wss" : "ws";
  const ws = new WebSocket(`${proto}://${location.host}/ws/console`);
  socket = ws;
  ws.onopen = () => {
    retry = 0;
    emit({ connected: true });
  };
  ws.onmessage = (ev) => {
    try {
      absorb(JSON.parse(ev.data) as Message[]);
    } catch {
      /* a malformed batch is skipped */
    }
  };
  ws.onclose = () => {
    socket = null;
    emit({ connected: false });
    const wait = Math.min(8000, 500 * 2 ** retry++);
    window.setTimeout(connect, wait);
  };
  ws.onerror = () => ws.close();
}

function subscribe(l: () => void) {
  listeners.add(l);
  connect();
  return () => listeners.delete(l);
}

export function useConsole(): ConsoleState {
  return useSyncExternalStore(subscribe, () => state, () => state);
}
