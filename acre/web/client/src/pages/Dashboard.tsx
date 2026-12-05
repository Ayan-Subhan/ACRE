import { useEffect, useMemo, useRef, useState } from "react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  LabelList,
  Line,
  LineChart,
  ResponsiveContainer,
  Scatter,
  ScatterChart,
  Tooltip,
  XAxis,
  YAxis,
  ZAxis,
} from "recharts";
import { gsap } from "gsap";
import { Pause, Play } from "lucide-react";
import Header from "../components/Header";
import ChartCard, { Tip } from "../components/charts/ChartCard";
import { getDashboard, type Dashboard as Data } from "../lib/api";
import { useConsole, type LivePoint } from "../hooks/useConsole";
import { usePageEnter } from "../motion/pageTransition";
import { prefersReducedMotion } from "../motion/smooth";

const C = {
  s1: "#12968f",
  s2: "#5163c2",
  ok: "#2e9a62",
  alert: "#c8402f",
  evade: "#d2a21c",
  grid: "#eceff0",
  axis: "#5f6368",
  surface: "#ffffff",
};
const AXIS = { stroke: C.grid, tick: { fill: C.axis, fontSize: 12 }, tickLine: false };
const f1 = (v: number | null | undefined) => (v === null || v === undefined ? "n/a" : `${v.toFixed(1)}%`);

function useNarrow() {
  const q = "(max-width: 560px)";
  const [n, setN] = useState(() => window.matchMedia(q).matches);
  useEffect(() => {
    const m = window.matchMedia(q);
    const on = () => setN(m.matches);
    m.addEventListener("change", on);
    return () => m.removeEventListener("change", on);
  }, []);
  return n;
}

function Kpi({ label, value, sub }: { label: string; value: string; sub?: string }) {
  return (
    <div className="kpi">
      <span className="kpi__label">{label}</span>
      <span className="kpi__value">{value}</span>
      {sub && <span className="kpi__sub">{sub}</span>}
    </div>
  );
}

function Models({ d }: { d: Data }) {
  const alone = d.models.filter((m) => !m.together);
  const together = d.models.filter((m) => m.together);
  const tip = ({ active, payload }: { active?: boolean; payload?: readonly { payload?: unknown }[] }) => {
    const m = active && payload?.length ? (payload[0].payload as Data["models"][number]) : null;
    return m ? (
      <Tip
        title={m.model}
        rows={[
          { label: "Reads", value: m.what },
          { label: "Attack windows caught", value: f1(m.recall) },
          { label: "False positive rate", value: f1(m.fpr) },
        ]}
      />
    ) : null;
  };
  const label = (props: { x?: number | string; y?: number | string; index?: number }, rows: Data["models"]) => {
    const { x = 0, y = 0, index = 0 } = props;
    return (
      <text x={Number(x) + 10} y={Number(y) - 8} fill={C.axis} fontSize={12}>
        {rows[index]?.model}
      </text>
    );
  };
  return (
    <ChartCard
      title="One model or three"
      caption="Each model alone against the three combined. Up is more attacks caught, left is fewer false alarms."
      legend={[
        { label: "One model alone", color: C.s2 },
        { label: "All three (the detector)", color: C.s1 },
      ]}
      table={{
        head: ["Model", "Reads", "Attack windows caught", "False positive rate"],
        rows: d.models.map((m) => [m.model, m.what, f1(m.recall), f1(m.fpr)]),
      }}
    >
      <ResponsiveContainer width="100%" height={260}>
        <ScatterChart margin={{ top: 22, right: 40, bottom: 18, left: 8 }}>
          <CartesianGrid stroke={C.grid} />
          <XAxis
            type="number"
            dataKey="fpr"
            name="False positive rate"
            domain={[0, 6]}
            ticks={[0, 1, 2, 3, 4, 5, 6]}
            tickFormatter={(v) => `${v}%`}
            label={{ value: "False positive rate", position: "insideBottom", offset: -10, fill: C.axis, fontSize: 12 }}
            {...AXIS}
          />
          <YAxis
            type="number"
            dataKey="recall"
            name="Attack windows caught"
            domain={[85, 100]}
            ticks={[85, 90, 95, 100]}
            tickFormatter={(v) => `${v}%`}
            width={48}
            {...AXIS}
            axisLine={false}
          />
          <ZAxis range={[120, 120]} />
          <Tooltip content={tip} cursor={false} />
          <Scatter data={alone} fill={C.s2} stroke={C.surface} strokeWidth={2} isAnimationActive={!prefersReducedMotion()}>
            <LabelList content={(p) => label(p as { x?: number; y?: number; index?: number }, alone)} />
          </Scatter>
          <Scatter data={together} fill={C.s1} stroke={C.surface} strokeWidth={2} isAnimationActive={!prefersReducedMotion()}>
            <LabelList content={(p) => label(p as { x?: number; y?: number; index?: number }, together)} />
          </Scatter>
        </ScatterChart>
      </ResponsiveContainer>
    </ChartCard>
  );
}

function Outcomes({ d }: { d: Data }) {
  const tip = ({ active, payload, label }: { active?: boolean; payload?: readonly { name?: unknown; value?: unknown; color?: string }[]; label?: unknown }) =>
    active && payload?.length ? (
      <Tip title={String(label ?? "")} rows={payload.map((p) => ({ label: String(p.name), value: f1(p.value as number), color: p.color }))} />
    ) : null;
  return (
    <ChartCard
      title="What the detector decides"
      caption="Share of windows per outcome, final models."
      legend={[
        { label: "Normal", color: C.ok },
        { label: "Alert", color: C.alert },
        { label: "Suspected evasion", color: C.evade },
      ]}
      table={{ head: ["Windows", "Normal", "Alert", "Suspected evasion"], rows: d.outcomes.map((o) => [o.group, f1(o.pass), f1(o.alert), f1(o.evasion)]) }}
    >
      <ResponsiveContainer width="100%" height={260}>
        <BarChart data={d.outcomes} layout="vertical" margin={{ top: 8, right: 24, bottom: 8, left: 8 }} barSize={24}>
          <CartesianGrid horizontal={false} stroke={C.grid} />
          <XAxis type="number" domain={[0, 100]} tickFormatter={(v) => `${v}%`} {...AXIS} />
          <YAxis type="category" dataKey="group" width={118} {...AXIS} axisLine={false} />
          <Tooltip content={tip} cursor={{ fill: "rgba(0,0,0,0.03)" }} />
          <Bar dataKey="pass" name="Normal" stackId="s" fill={C.ok} stroke={C.surface} strokeWidth={2} isAnimationActive={!prefersReducedMotion()} />
          <Bar dataKey="alert" name="Alert" stackId="s" fill={C.alert} stroke={C.surface} strokeWidth={2} isAnimationActive={!prefersReducedMotion()} />
          <Bar dataKey="evasion" name="Suspected evasion" stackId="s" fill={C.evade} stroke={C.surface} strokeWidth={2} radius={[0, 4, 4, 0]} isAnimationActive={!prefersReducedMotion()} />
        </BarChart>
      </ResponsiveContainer>
    </ChartCard>
  );
}

function ByClass({ d }: { d: Data }) {
  const narrow = useNarrow();
  return (
    <ChartCard
      title="Caught, by attack type"
      caption="Share of attack windows the detector flags."
      table={{ head: ["Attack type", "Recall"], rows: d.by_class.map((r) => [r.class, f1(r.recall)]) }}
    >
      <ResponsiveContainer width="100%" height={260}>
        <BarChart data={d.by_class} layout="vertical" margin={{ top: 8, right: 56, bottom: 8, left: 8 }} barSize={20}>
          <CartesianGrid horizontal={false} stroke={C.grid} />
          <XAxis type="number" domain={[0, 100]} tickFormatter={(v) => `${v}%`} {...AXIS} />
          <YAxis type="category" dataKey="class" width={narrow ? 104 : 150} {...AXIS} axisLine={false} />
          <Tooltip
            cursor={{ fill: "rgba(0,0,0,0.03)" }}
            content={({ active, payload }) =>
              active && payload?.length ? <Tip title={String(payload[0].payload.class)} rows={[{ label: "Recall", value: f1(payload[0].value as number) }]} /> : null
            }
          />
          <Bar dataKey="recall" fill={C.s1} radius={[0, 4, 4, 0]} isAnimationActive={!prefersReducedMotion()}>
            <LabelList dataKey="recall" position="right" formatter={(v: unknown) => f1(v as number)} style={{ fill: C.axis, fontSize: 12 }} />
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </ChartCard>
  );
}

function UnderAttack({ d }: { d: Data }) {
  const narrow = useNarrow();
  const rows = d.under_attack.map((r) => ({ ...r, label: r.evaded ? `${r.attack} (evaded)` : r.attack }));
  return (
    <ChartCard
      title="Attacks against the detector"
      caption="Attack windows flagged before and after each attack. Only the cover-traffic attack got through."
      legend={[
        { label: "Before the attack", color: C.s1 },
        { label: "After the attack", color: C.s2 },
      ]}
      table={{ head: ["Attack", "Scope", "Before", "After"], rows: d.under_attack.map((r) => [r.attack, r.note, f1(r.before), f1(r.after)]) }}
    >
      <ResponsiveContainer width="100%" height={300}>
        <BarChart data={rows} layout="vertical" margin={{ top: 8, right: 56, bottom: 8, left: 8 }} barSize={14} barGap={2}>
          <CartesianGrid horizontal={false} stroke={C.grid} />
          <XAxis type="number" domain={[0, 100]} tickFormatter={(v) => `${v}%`} {...AXIS} />
          <YAxis type="category" dataKey="label" width={narrow ? 112 : 190} {...AXIS} axisLine={false} />
          <Tooltip
            cursor={{ fill: "rgba(0,0,0,0.03)" }}
            content={({ active, payload }) =>
              active && payload?.length ? (
                <Tip
                  title={String(payload[0].payload.attack)}
                  rows={[
                    { label: "Scope", value: String(payload[0].payload.note) },
                    { label: "Before", value: f1(payload[0].payload.before), color: C.s1 },
                    { label: "After", value: f1(payload[0].payload.after), color: C.s2 },
                  ]}
                />
              ) : null
            }
          />
          <Bar dataKey="before" name="Before" fill={C.s1} radius={[0, 4, 4, 0]} isAnimationActive={!prefersReducedMotion()} />
          <Bar dataKey="after" name="After" fill={C.s2} radius={[0, 4, 4, 0]} minPointSize={2} isAnimationActive={!prefersReducedMotion()}>
            <LabelList dataKey="after" position="right" formatter={(v: unknown) => f1(v as number)} style={{ fill: C.axis, fontSize: 12 }} />
          </Bar>
        </BarChart>
      </ResponsiveContainer>
    </ChartCard>
  );
}

function Slowdown({ d }: { d: Data }) {
  return (
    <ChartCard
      title="Slowing the attack down"
      caption="Attack windows flagged as attackers send their packets more slowly."
      table={{ head: ["Slower by", "Attack windows caught"], rows: d.slowdown.map((r) => [r.slow, f1(r.recall)]) }}
    >
      <ResponsiveContainer width="100%" height={260}>
        <LineChart data={d.slowdown} margin={{ top: 12, right: 28, bottom: 8, left: 8 }}>
          <CartesianGrid vertical={false} stroke={C.grid} />
          <XAxis dataKey="slow" {...AXIS} />
          <YAxis domain={[90, 100]} tickFormatter={(v) => `${v}%`} width={48} {...AXIS} axisLine={false} />
          <Tooltip
            content={({ active, payload, label }) =>
              active && payload?.length ? (
                <Tip title={`${label} slower`} rows={payload.map((p) => ({ label: String(p.name), value: f1(p.value as number), color: p.color as string }))} />
              ) : null
            }
          />
          <Line dataKey="recall" name="Attack windows caught" stroke={C.s1} strokeWidth={2} dot={{ r: 4, fill: C.s1, stroke: C.surface, strokeWidth: 2 }} activeDot={{ r: 6 }} isAnimationActive={!prefersReducedMotion()}>
            <LabelList dataKey="recall" position="top" offset={10} formatter={(v: unknown) => f1(v as number)} style={{ fill: C.axis, fontSize: 12 }} />
          </Line>
        </LineChart>
      </ResponsiveContainer>
    </ChartCard>
  );
}

function LiveStrip() {
  const c = useConsole();
  const [paused, setPaused] = useState(false);
  const frozen = useRef<LivePoint[]>([]);
  if (!paused) frozen.current = c.live;
  const data = frozen.current.map((p, i) => ({ ...p, i }));
  const last = data[data.length - 1];
  return (
    <ChartCard
      title="Live decisions"
      caption={last ? `Windows per tick from the console, last ${data.length} ticks. Latest: ${last.pass} normal, ${last.alert} alert, ${last.evasion} suspected evasion.` : "Run a test case on the console to see live decisions here."}
      legend={[
        { label: "Normal", color: C.ok },
        { label: "Alert", color: C.alert },
        { label: "Suspected evasion", color: C.evade },
      ]}
      extra={
        <button type="button" className="chart__toggle" aria-pressed={paused} onClick={() => setPaused((p) => !p)}>
          {paused ? <Play size={13} aria-hidden="true" /> : <Pause size={13} aria-hidden="true" />} {paused ? "Resume" : "Pause"}
        </button>
      }
      table={{ head: ["Tick", "Normal", "Alert", "Suspected evasion"], rows: data.slice(-15).map((p) => [new Date(p.at * 1000).toLocaleTimeString("en-GB"), p.pass, p.alert, p.evasion]) }}
    >
      <ResponsiveContainer width="100%" height={260}>
        <AreaChart data={data} margin={{ top: 8, right: 16, bottom: 0, left: 0 }}>
          <CartesianGrid vertical={false} stroke={C.grid} />
          <XAxis dataKey="i" hide />
          <YAxis width={40} allowDecimals={false} {...AXIS} axisLine={false} />
          <Tooltip
            content={({ active, payload }) =>
              active && payload?.length ? (
                <Tip
                  title={new Date((payload[0].payload as LivePoint).at * 1000).toLocaleTimeString("en-GB")}
                  rows={payload.map((p) => ({ label: String(p.name), value: String(p.value), color: p.color as string }))}
                />
              ) : null
            }
          />
          <Area type="monotone" dataKey="pass" name="Normal" stackId="1" stroke={C.ok} strokeWidth={2} fill={C.ok} fillOpacity={0.1} isAnimationActive={false} />
          <Area type="monotone" dataKey="alert" name="Alert" stackId="1" stroke={C.alert} strokeWidth={2} fill={C.alert} fillOpacity={0.12} isAnimationActive={false} />
          <Area type="monotone" dataKey="evasion" name="Suspected evasion" stackId="1" stroke={C.evade} strokeWidth={2} fill={C.evade} fillOpacity={0.12} isAnimationActive={false} />
        </AreaChart>
      </ResponsiveContainer>
    </ChartCard>
  );
}

export default function Dashboard() {
  const page = useRef<HTMLDivElement>(null);
  const [d, setD] = useState<Data | null>(null);
  const [err, setErr] = useState(false);
  usePageEnter(page);

  useEffect(() => {
    getDashboard().then(setD).catch(() => setErr(true));
  }, []);

  useEffect(() => {
    if (!d || prefersReducedMotion() || !page.current) return;
    const ctx = gsap.context(() => {
      gsap.from(".kpi", { y: 18, opacity: 0, stagger: 0.06, duration: 0.5, ease: "power3.out" });
      gsap.utils.toArray<HTMLElement>(".chart").forEach((el) =>
        gsap.from(el, { y: 26, opacity: 0, duration: 0.6, ease: "power3.out", scrollTrigger: { trigger: el, start: "top 92%" } }),
      );
    }, page);
    return () => ctx.revert();
  }, [d]);

  const kpis = useMemo(
    () =>
      d && [
        { label: "Balanced accuracy", value: f1(d.headline.balanced_accuracy), sub: "LightGBM, Transformer and GNN together" },
        { label: "Recall", value: f1(d.headline.recall), sub: "attack windows flagged" },
        { label: "False positive rate", value: f1(d.headline.fpr), sub: "normal windows flagged" },
        { label: "Attacks tested", value: String(d.evasions.attacks), sub: `${d.evasions.sweep_settings} black-box settings each` },
        { label: "Evasions found", value: String(d.evasions.cover_evaded), sub: "C2 hidden by cover traffic" },
      ],
    [d],
  );

  return (
    <div data-page ref={page}>
      <Header />
      <main className="dash">
        <div className="dash__inner">
          <div className="dash__title">
            <h1>Results</h1>
            <p>The detector (LightGBM, Transformer and GNN together) on devices held out of training: four folds, three seeds.</p>
          </div>
          {err && (
            <p className="notice" role="alert" style={{ marginTop: 20 }}>
              The backend is not reachable, so the results cannot load.
            </p>
          )}
          {kpis && (
            <div className="kpis">
              {kpis.map((k) => (
                <Kpi key={k.label} {...k} />
              ))}
            </div>
          )}
          {d && (
            <div className="charts">
              <Models d={d} />
              <Outcomes d={d} />
              <UnderAttack d={d} />
              <Slowdown d={d} />
              <ByClass d={d} />
              <LiveStrip />
            </div>
          )}
        </div>
      </main>
    </div>
  );
}
