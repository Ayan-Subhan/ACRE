import { memo, useEffect, useLayoutEffect, useRef, useState } from "react";
import { Pause, Play } from "lucide-react";
import { useConsole, type LogLine } from "../hooks/useConsole";
import { clockTime, pval } from "../lib/format";
import { DECISION_HINT } from "./StatusTag";

const TAG: Record<string, string> = { pass: "MISSED ", alert: "ALERT  ", evasion: "EVASION" };

const Line = memo(function Line({ l }: { l: LogLine }) {
  if (l.kind === "banner") {
    return <div className={`tl tl--banner tl--${l.tone}`}>{l.text}</div>;
  }
  if (l.kind === "more") {
    return <div className="tl tl--more">{"          "}and {l.count} more windows this tick</div>;
  }
  if (l.kind === "tick") {
    return (
      <div className="tl tl--tick">
        <span className="tl__time">{clockTime(l.at)}</span>
        <span className="tl__clock">{l.clock}</span>
        <span className="tl__n">{String(l.windows).padStart(3)} windows</span>
        <span className="tl__ok">normal {l.counts.pass}</span>
        <span className={l.counts.alert ? "tl__alert" : "tl__zero"}>alert {l.counts.alert}</span>
        <span className={l.counts.evasion ? "tl__evade" : "tl__zero"}>suspected evasion {l.counts.evasion}</span>
        {l.minutes > 1 && <span className="tl__dim">({l.minutes} min)</span>}
        {l.models && (
        <span className="tl__model" title="What the three models just ran on: flow rows for LightGBM, packet sequences for the Transformer, graph nodes for the GNN">
          scored {l.models.flows.toLocaleString("en-US")} flows, {l.models.sequences.toLocaleString("en-US")} sequences, {l.models.graph_nodes} graph nodes in {l.models.seconds.toFixed(2)} s
        </span>
        )}
      </div>
    );
  }
  const kind = l.decision === "pass" ? "missed" : l.decision;
  return (
    <div className={`tl tl--win tl--${kind}`}>
      <span className="tl__tag">{TAG[l.decision]}</span>
      <span className="tl__host">{l.host.padEnd(15)}</span>
      <span className="tl__dev">{l.device.padEnd(22).slice(0, 22)}</span>
      <span className="tl__p">A {pval(l.p[0])}  B {pval(l.p[1])}  C {pval(l.p[2])}</span>
      <span className="tl__truth">{l.attack ? `truth ${l.truth}` : "truth benign"}</span>
    </div>
  );
});

export default function DetectorConsole({ caseNames }: { caseNames: Record<number, string> }) {
  const c = useConsole();
  const [paused, setPaused] = useState(false);
  const [frozen, setFrozen] = useState<LogLine[] | null>(null);
  const hover = useRef(false);
  const body = useRef<HTMLDivElement>(null);
  const lines = paused && frozen ? frozen : c.lines;

  useEffect(() => {
    setFrozen(paused ? c.lines : null);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [paused]);

  useLayoutEffect(() => {
    const el = body.current;
    if (el && !paused && !hover.current) el.scrollTop = el.scrollHeight;
  }, [lines, paused]);

  const running = c.running !== null;
  return (
    <section className="term" aria-label="Detector console">
      <div className="term__bar">
        <div className="term__title">
          <span className={`term__dot ${c.connected ? "is-live" : ""}`} aria-hidden="true" />
          <h2>Detector console</h2>
          <span className="term__mode">
            {running ? `Test case ${c.running}: ${caseNames[c.running!] ?? ""}` : "Idle until a test case runs"}
          </span>
        </div>
        <div className="term__tools">
          {c.clock && <span className="term__clock" title="Time in the captured traffic">{c.clock} UTC</span>}
          <button type="button" className="term__btn" onClick={() => setPaused((p) => !p)} aria-pressed={paused}>
            {paused ? <Play size={14} aria-hidden="true" /> : <Pause size={14} aria-hidden="true" />}
            {paused ? "Resume" : "Pause"}
          </button>
        </div>
      </div>
      <div className="term__progress" aria-hidden={!running}>
        <span style={{ transform: `scaleX(${running ? c.progress ?? 0 : 0})` }} />
      </div>
      <ul className="term__legend" aria-label="Legend">
        <li title={DECISION_HINT.pass}><i className="sw sw--ok" />normal</li>
        <li title={DECISION_HINT.alert}><i className="sw sw--alert" />alert</li>
        <li title={DECISION_HINT.evasion}><i className="sw sw--evade" />suspected evasion</li>
        <li title={DECISION_HINT.missed}><i className="sw sw--missed" />missed attack</li>
        <li className="term__legend-p" title="How unusual each model finds the window compared with normal traffic. Small means unusual; below 0.0033 the model flags it.">
          p-values: A LightGBM, B Transformer, C GNN
        </li>
      </ul>
      <div
        className="term__body"
        ref={body}
        data-lenis-prevent
        tabIndex={0}
        aria-label="Console output"
        onMouseEnter={() => (hover.current = true)}
        onMouseLeave={() => {
          hover.current = false;
          if (body.current && !paused) body.current.scrollTop = body.current.scrollHeight;
        }}
      >
        {lines.length === 0 && (
          <div className="term__empty">
            {c.connected && c.lastAt !== null ? (
              <>
                <strong>The detector is ready.</strong>
                <span>Run a test case and LightGBM, the Transformer and the GNN will score its traffic here, minute by minute.</span>
              </>
            ) : (
              <span>Loading the models and connecting...</span>
            )}
          </div>
        )}
        {lines.map((l) => (
          <Line key={l.id} l={l} />
        ))}
      </div>
    </section>
  );
}
