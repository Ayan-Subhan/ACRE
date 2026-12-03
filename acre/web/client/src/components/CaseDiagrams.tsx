/* Diagrams for the test case popups: what is done to each case's traffic, and which of the
   three models still flags its attack windows. The model counts come from the fold 0, seed 42
   models on each case's windows (the same verdicts the live console gives). */
import type { ReactNode } from "react";

const W = 640;
const X0 = 150; // where every timeline track starts
const X1 = 624;

/** Deterministic pseudo-random numbers, so a diagram looks the same on every open. */
function rng(seed: number) {
  let s = seed >>> 0;
  return () => {
    s = (s * 1664525 + 1013904223) >>> 0;
    return s / 4294967296;
  };
}

function Track({ y, label, sub, children }: { y: number; label: string; sub?: string; children?: ReactNode }) {
  return (
    <g>
      <text x={0} y={y + 4} className="dg-label">
        {label}
      </text>
      {sub && (
        <text x={0} y={y + 19} className="dg-sub">
          {sub}
        </text>
      )}
      <line x1={X0} x2={X1} y1={y + 12} y2={y + 12} className="dg-track" />
      {children}
    </g>
  );
}

/** Packets as short bars on a track: ``ts`` are positions in [0, 1]. */
function Packets({ y, ts, kind, h = 18, w = 2.4 }: { y: number; ts: number[]; kind: "benign" | "attack" | "cover"; h?: number; w?: number }) {
  return (
    <g className={`dg-${kind}`}>
      {ts.map((t, i) => (
        <rect key={i} x={X0 + t * (X1 - X0) - w / 2} y={y + 12 - h} width={w} height={h} rx={1} />
      ))}
    </g>
  );
}

function Axis({ y, ticks, unit }: { y: number; ticks: number; unit: string }) {
  return (
    <g className="dg-axis">
      {Array.from({ length: ticks + 1 }, (_, i) => {
        const x = X0 + (i / ticks) * (X1 - X0);
        return (
          <g key={i}>
            <line x1={x} x2={x} y1={y} y2={y + 4} />
            {(i === 0 || i === ticks || ticks <= 10 || i % 5 === 0) && (
              <text x={x} y={y + 16} textAnchor="middle">
                {i}
              </text>
            )}
          </g>
        );
      })}
      <text x={X1} y={y + 30} textAnchor="end">
        {unit}
      </text>
    </g>
  );
}

function Svg({ h, label, children }: { h: number; label: string; children: ReactNode }) {
  return (
    <svg className="dg" viewBox={`0 0 ${W} ${h}`} role="img" aria-label={label}>
      {children}
    </svg>
  );
}

const span = (r: () => number, n: number, a: number, b: number) =>
  Array.from({ length: n }, () => a + r() * (b - a)).sort((p, q) => p - q);

/* ---------- 1: normal traffic, the pipeline it goes through unchanged ---------- */
function NormalDiagram() {
  const box = (x: number, y: number, w: number, h: number, title: string, sub: string, tone = "") => (
    <g>
      <rect x={x} y={y} width={w} height={h} rx={6} className={`dg-box ${tone}`} />
      <text x={x + w / 2} y={y + h / 2 - 3} textAnchor="middle" className="dg-box-t">
        {title}
      </text>
      <text x={x + w / 2} y={y + h / 2 + 13} textAnchor="middle" className="dg-box-s">
        {sub}
      </text>
    </g>
  );
  const arrow = (x1: number, y1: number, x2: number, y2: number) => (
    <line x1={x1} y1={y1} x2={x2} y2={y2} className="dg-arrow" markerEnd="url(#dg-head)" />
  );
  return (
    <Svg h={200} label="Normal traffic goes unchanged from the devices into one-minute windows, is scored by LightGBM, the Transformer and the GNN, and the detector decides.">
      <defs>
        <marker id="dg-head" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="7" markerHeight="7" orient="auto">
          <path d="M0,0 L8,4 L0,8 z" className="dg-head" />
        </marker>
      </defs>
      {box(0, 70, 112, 56, "IoT devices", "not seen in training")}
      {arrow(114, 98, 148, 98)}
      {box(150, 70, 126, 56, "1-minute windows", "one per host")}
      {arrow(278, 98, 300, 40)}
      {arrow(278, 98, 300, 98)}
      {arrow(278, 98, 300, 156)}
      {box(302, 14, 150, 50, "LightGBM", "flow statistics")}
      {box(302, 74, 150, 50, "Transformer", "packet order")}
      {box(302, 134, 150, 50, "GNN", "who talks to whom")}
      {arrow(454, 40, 494, 92)}
      {arrow(454, 98, 494, 98)}
      {arrow(454, 156, 494, 104)}
      {box(496, 70, 140, 56, "Detector", "normal, alert or evasion", "dg-box--accent")}
      <text x={0} y={30} className="dg-note">
        No changes: the traffic is replayed as captured.
      </text>
    </Svg>
  );
}

/* ---------- 2: the five attack types, as recorded ---------- */
function MaliciousDiagram() {
  const r = rng(2);
  const lanes: { label: string; sub: string; ts: number[]; h?: number; w?: number }[] = [
    { label: "Scanning", sub: "probes many ports", ts: span(r, 70, 0.05, 0.42), h: 10 },
    { label: "Password guessing", sub: "repeated logins", ts: Array.from({ length: 26 }, (_, i) => 0.3 + i * 0.02), h: 14 },
    { label: "Flooding", sub: "as fast as it can", ts: Array.from({ length: 120 }, (_, i) => 0.55 + i * 0.0021), h: 18, w: 1.6 },
    { label: "C2 check-ins", sub: "bot and its controller", ts: Array.from({ length: 10 }, (_, i) => 0.04 + i * 0.1), h: 12 },
    { label: "Malware download", sub: "one burst", ts: span(r, 22, 0.8, 0.86), h: 18 },
  ];
  return (
    <Svg h={262} label="Five attack types on a ten-minute timeline: scanning, password guessing, flooding, C2 check-ins and a malware download, replayed as recorded.">
      {lanes.map((l, i) => (
        <Track key={l.label} y={14 + i * 44} label={l.label} sub={l.sub}>
          <Packets y={14 + i * 44} ts={span(rng(10 + i), 14, 0, 1)} kind="benign" h={7} />
          <Packets y={14 + i * 44} ts={l.ts} kind="attack" h={l.h} w={l.w} />
        </Track>
      ))}
      <Axis y={234} ticks={10} unit="minutes" />
    </Svg>
  );
}

/* ---------- 3: slowed 20 times (floods 2 times) ---------- */
function SlowDiagram() {
  const r = rng(3);
  const burst = span(r, 30, 0.0, 0.05);
  const spread = burst.map((t) => t * 20);
  const flood = Array.from({ length: 60 }, (_, i) => i * 0.0008);
  return (
    <Svg h={238} label="Before: thirty attack packets in one minute. After: the same packets spread over twenty minutes. Floods are slowed at most two times.">
      <Track y={14} label="Before" sub="one minute of attack">
        <Packets y={14} ts={burst} kind="attack" />
      </Track>
      <Track y={70} label="After" sub="same packets, 20x slower">
        <Packets y={70} ts={spread} kind="attack" />
      </Track>
      <Track y={126} label="Floods" sub="only 2x slower">
        <Packets y={126} ts={flood.map((t) => t * 2)} kind="attack" w={1.6} />
      </Track>
      <text x={X0 + 0.05 * (X1 - X0) + 8} y={30} className="dg-note">
        packed into minute 1
      </text>
      <text x={X0 + 0.1 * (X1 - X0) + 8} y={142} className="dg-note">
        spread over 2 minutes, not 20
      </text>
      <text x={0} y={186} className="dg-note">
        Nothing is added or removed: every packet keeps its size, only its send time moves.
      </text>
      <text x={0} y={202} className="dg-note">
        A flood slowed more than 2x would no longer be a flood, so floods stop there.
      </text>
      <Axis y={210} ticks={20} unit="minutes" />
    </Svg>
  );
}

/* ---------- 4: the C2 connection split every 16 packets ---------- */
function SplitDiagram() {
  const n = 48;
  const ts = Array.from({ length: n }, (_, i) => 0.03 + i * 0.019);
  const bracket = (y: number, a: number, b: number, label: string) => {
    const xa = X0 + a * (X1 - X0) - 4;
    const xb = X0 + b * (X1 - X0) + 4;
    return (
      <g>
        <path d={`M${xa},${y + 18} v6 H${xb} v-6`} className="dg-bracket" />
        <text x={(xa + xb) / 2} y={y + 38} textAnchor="middle" className="dg-note">
          {label}
        </text>
      </g>
    );
  };
  return (
    <Svg h={204} label="Before: the C2 traffic is one long connection. After: the same packets are sent over a new connection every 16 packets.">
      <Track y={14} label="Before" sub="one long connection">
        <Packets y={14} ts={ts} kind="attack" />
        {bracket(14, ts[0], ts[n - 1], "connection 1")}
      </Track>
      <Track y={88} label="After" sub="new connection every 16">
        <Packets y={88} ts={ts} kind="attack" />
        {bracket(88, ts[0], ts[15], "connection 1")}
        {bracket(88, ts[16], ts[31], "connection 2")}
        {bracket(88, ts[32], ts[47], "connection 3")}
      </Track>
      <text x={0} y={176} className="dg-note">
        The search also tried padding, flag and delay changes on every packet. None did better,
      </text>
      <text x={0} y={192} className="dg-note">
        so the best edit is this split alone: no bytes added, no packets slowed.
      </text>
    </Svg>
  );
}

/* ---------- 5: C2 held out of flood minutes, plus long-lived cover flows ---------- */
function CoverDiagram() {
  const c2 = Array.from({ length: 20 }, (_, i) => 0.025 + i * 0.05);
  const inFlood = (t: number) => t > 0.3 && t < 0.5;
  const held = c2.map((t) => (inFlood(t) ? 0.505 + (t - 0.3) * 0.2 : t));
  const flood = Array.from({ length: 90 }, (_, i) => 0.3 + i * 0.0022);
  const covers = Array.from({ length: 5 }, (_, k) => {
    const r = rng(50 + k);
    return Array.from({ length: 10 }, (_, m) => (m + r()) / 10);
  });
  return (
    <Svg h={330} label="The bot's floods occupy minutes 3 to 5. C2 packets that fell in those minutes are held until the flood ends. Each bot host also keeps 40 long-lived DNS and time-sync flows open, each sending one small exchange a minute.">
      <rect x={X0 + 0.3 * (X1 - X0)} y={4} width={0.2 * (X1 - X0)} height={150} className="dg-flood-zone" />
      <text x={X0 + 0.4 * (X1 - X0)} y={150} textAnchor="middle" className="dg-note">
        flood minutes
      </text>
      <Track y={14} label="Bot's flood" sub="its own attack">
        <Packets y={14} ts={flood} kind="attack" w={1.4} />
      </Track>
      <Track y={62} label="C2 before" sub="some in flood minutes">
        <Packets y={62} ts={c2} kind="attack" />
      </Track>
      <Track y={110} label="C2 after" sub="held until floods end">
        <Packets y={110} ts={held} kind="attack" />
        {c2.map((t, i) =>
          inFlood(t) ? (
            <line
              key={i}
              x1={X0 + t * (X1 - X0)}
              y1={78}
              x2={X0 + held[i] * (X1 - X0)}
              y2={104}
              className="dg-move"
              markerEnd="url(#dg-head5)"
            />
          ) : null,
        )}
      </Track>
      <defs>
        <marker id="dg-head5" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="6" markerHeight="6" orient="auto">
          <path d="M0,0 L8,4 L0,8 z" className="dg-head" />
        </marker>
      </defs>
      {covers.map((ts, k) => (
        <Track key={k} y={168 + k * 22} label={k === 0 ? "Cover flows" : ""} sub={k === 0 ? "40 per host, 5 shown" : undefined}>
          <Packets y={168 + k * 22} ts={ts} kind="cover" h={10} w={3} />
        </Track>
      ))}
      <Axis y={276} ticks={10} unit="" />
      <text x={0} y={322} className="dg-note">
        4,055 C2 packets held, up to 7.7 minutes. 12,640 harmless DNS and time-sync packets added.
      </text>
    </Svg>
  );
}

const DIAGRAMS: Record<number, () => ReactNode> = {
  1: NormalDiagram,
  2: MaliciousDiagram,
  3: SlowDiagram,
  4: SplitDiagram,
  5: CoverDiagram,
};

const KEY: Record<number, ("attack" | "benign" | "cover")[]> = { 2: ["attack", "benign"], 3: ["attack"], 4: ["attack"], 5: ["attack", "cover"] };
const KEY_LABEL = { attack: "attacker packets", benign: "normal packets", cover: "added cover packets" };

export function CaseDiagram({ id }: { id: number }) {
  const D = DIAGRAMS[id];
  if (!D) return null;
  return (
    <>
      <D />
      {KEY[id] && (
        <ul className="legend dg-key">
          {KEY[id].map((k) => (
            <li key={k}>
              <i className={`dg-key__sw dg-key__sw--${k}`} />
              {KEY_LABEL[k]}
            </li>
          ))}
        </ul>
      )}
    </>
  );
}

/* ---------- which models flag it ---------- */
interface Row {
  model: string;
  reads: string;
  before?: [number, number];
  after: [number, number];
}
interface Panel {
  title: string;
  unit: string;
  beforeLabel?: string;
  afterLabel: string;
  rows: Row[];
  total: { before?: [number, number]; after: [number, number] };
  why: string;
}

const MODELS = { A: ["LightGBM", "flow statistics"], B: ["Transformer", "packet order"], C: ["GNN", "who talks to whom"] } as const;
const rows = (a: number[], b: number[] | null, n: number, nb?: number): Row[] =>
  (["A", "B", "C"] as const).map((k, i) => ({
    model: MODELS[k][0],
    reads: MODELS[k][1],
    after: [a[i], n],
    ...(b ? { before: [b[i], nb ?? n] as [number, number] } : {}),
  }));

export const PANELS: Record<number, Panel> = {
  1: {
    title: "Which models raise an alarm",
    unit: "normal windows",
    afterLabel: "False alarms",
    rows: rows([2, 0, 0], null, 510),
    total: { after: [2, 510] },
    why: "Only 2 of 510 normal windows are flagged, both by LightGBM.",
  },
  2: {
    title: "Which models flag it",
    unit: "attack windows",
    afterLabel: "Flagged",
    rows: rows([950, 1010, 862], null, 1065),
    total: { after: [1029, 1065] },
    why: "Each model misses some attacks; together they catch 97% of attack windows.",
  },
  3: {
    title: "How slowing down tries to evade",
    unit: "attack windows",
    beforeLabel: "Original speed",
    afterLabel: "Slowed",
    rows: rows([5604, 5450, 2852], [950, 1010, 862], 6398, 1065),
    total: { before: [1029, 1065], after: [5682, 6398] },
    why: "Spreading the attack thin hides it from the GNN, which watches each host minute by minute. Its flow statistics still look wrong to LightGBM, so most of it is still caught.",
  },
  4: {
    title: "How splitting tries to evade",
    unit: "C2 windows",
    beforeLabel: "One connection",
    afterLabel: "Split every 16",
    rows: rows([2, 134, 9], [119, 138, 4], 138),
    total: { before: [138, 138], after: [136, 138] },
    why: "Short connections make each flow's statistics look ordinary, which fools LightGBM. The Transformer still recognises the C2 packet pattern.",
  },
  5: {
    title: "How cover traffic evades",
    unit: "C2 windows",
    beforeLabel: "No cover",
    afterLabel: "Held + cover",
    rows: rows([0, 0, 0], [119, 138, 4], 142, 138),
    total: { before: [138, 138], after: [0, 142] },
    why: "LightGBM and the Transformer average over all of a host's flows in a minute, so 40 harmless flows drown out the one C2 flow. Holding C2 out of flood minutes removes the last minutes the GNN flagged.",
  },
};

const pct = (v: [number, number]) => (v[1] ? (100 * v[0]) / v[1] : 0);

function Bar({ v, kind }: { v: [number, number]; kind: "before" | "after" }) {
  const p = pct(v);
  return (
    <div className={`mb mb--${kind}`}>
      <span className="mb__track">
        <span className="mb__fill" style={{ width: `${Math.max(p, v[0] > 0 ? 1.5 : 0)}%` }} />
      </span>
      <span className="mb__val">
        {v[0].toLocaleString("en-US")} <small>of {v[1].toLocaleString("en-US")}</small>
      </span>
    </div>
  );
}

export function ModelPanel({ id }: { id: number }) {
  const p = PANELS[id];
  if (!p) return null;
  const two = p.rows[0].before !== undefined;
  return (
    <div className="mp">
      {two && (
        <ul className="legend mp__legend">
          <li>
            <i className="mp__sw mp__sw--before" />
            {p.beforeLabel}
          </li>
          <li>
            <i className="mp__sw mp__sw--after" />
            {p.afterLabel}
          </li>
        </ul>
      )}
      <div className="mp__rows">
        {p.rows.map((r) => (
          <div className="mp__row" key={r.model}>
            <div className="mp__name">
              <strong>{r.model}</strong>
              <span>{r.reads}</span>
            </div>
            <div className="mp__bars">
              {r.before && <Bar v={r.before} kind="before" />}
              <Bar v={r.after} kind="after" />
            </div>
          </div>
        ))}
        <div className="mp__row mp__row--total">
          <div className="mp__name">
            <strong>Detector</strong>
            <span>all three together</span>
          </div>
          <div className="mp__bars">
            {p.total.before && <Bar v={p.total.before} kind="before" />}
            <Bar v={p.total.after} kind="after" />
          </div>
        </div>
      </div>
      <p className="mp__why">{p.why}</p>
    </div>
  );
}
