import { useLayoutEffect, useRef, useState } from "react";
import { MoreHorizontal, Play, RotateCcw, LoaderCircle } from "lucide-react";
import { gsap } from "gsap";
import type { CaseResult, TestCase } from "../lib/api";
import { pct } from "../lib/format";
import CaseInfoDialog from "./CaseInfoDialog";
import StatusTag from "./StatusTag";
import { prefersReducedMotion } from "../motion/smooth";

interface Props {
  item: TestCase;
  result: CaseResult | null;
  running: boolean;
  busy: boolean;
  progress: number | null;
  onRun: () => void;
}

function Tile({ label, value, hint }: { label: string; value: string; hint: string }) {
  return (
    <div className="tile" title={hint}>
      <span className="tile__label">{label}</span>
      <span className="tile__value">{value}</span>
    </div>
  );
}

export default function TestCaseCard({ item, result, running, busy, progress, onRun }: Props) {
  const [info, setInfo] = useState(false);
  const dots = useRef<HTMLButtonElement>(null);
  const res = useRef<HTMLDivElement>(null);
  const seen = useRef<number | null>(null);

  useLayoutEffect(() => {
    if (!result || !res.current || seen.current === result.finished_at) return;
    const first = seen.current === null;
    seen.current = result.finished_at;
    if (prefersReducedMotion() || first) return;
    gsap.fromTo(res.current, { height: 0, opacity: 0 }, { height: "auto", opacity: 1, duration: 0.45, ease: "power3.out" });
    gsap.fromTo(res.current.querySelectorAll(".tile"), { y: 10, opacity: 0 }, { y: 0, opacity: 1, duration: 0.4, stagger: 0.06, delay: 0.12, ease: "power3.out" });
  }, [result]);

  const unitLine = result && result.unit_windows > 0 && (
    <p className="card__unit">
      {`${result.unit_label[0].toUpperCase()}${result.unit_label.slice(1)} caught: `}
      <strong>
        {result.unit_detected.toLocaleString("en-US")} of {result.unit_windows.toLocaleString("en-US")}
      </strong>
    </p>
  );

  return (
    <article className={`card ${running ? "is-running" : ""} ${result ? "has-result" : ""}`} aria-busy={running}>
      <div className="card__main">
        <span className="card__num" aria-hidden="true">{String(item.id).padStart(2, "0")}</span>
        <div className="card__text">
          <h3 className="card__name">{item.name}</h3>
          <p className="card__summary">{item.summary}</p>
        </div>
        <div className="card__actions">
          <button
            type="button"
            className="btn btn--run"
            onClick={onRun}
            disabled={busy || !item.available}
            aria-label={`${result ? "Run again" : "Run"}: ${item.name}`}
          >
            {running ? (
              <>
                <LoaderCircle size={16} className="spin" aria-hidden="true" />
                {Math.round((progress ?? 0) * 100)}%
              </>
            ) : result ? (
              <>
                <RotateCcw size={15} aria-hidden="true" /> Run again
              </>
            ) : (
              <>
                <Play size={15} aria-hidden="true" /> Run
              </>
            )}
          </button>
          <button
            type="button"
            ref={dots}
            className="icon-btn"
            onClick={() => setInfo(true)}
            aria-label={`About ${item.name}`}
            aria-haspopup="dialog"
          >
            <MoreHorizontal size={20} aria-hidden="true" />
          </button>
        </div>
      </div>
      {running && (
        <div className="card__bar" aria-hidden="true">
          <span style={{ transform: `scaleX(${progress ?? 0})` }} />
        </div>
      )}
      {result && (
        <div className="card__result" ref={res}>
          <div className="tiles">
            <Tile label="Accuracy" value={pct(result.accuracy)} hint="Share of all windows judged correctly." />
            <Tile
              label="Recall"
              value={result.recall === null ? "n/a" : pct(result.recall)}
              hint={result.recall === null ? "No attack windows in this traffic." : "Share of attack windows flagged."}
            />
            <Tile label="False positive rate" value={pct(result.fpr)} hint="Share of normal windows flagged by mistake." />
          </div>
          <div className="card__counts">
            <span>{result.windows.toLocaleString("en-US")} windows</span>
            <StatusTag kind="pass" compact /> <b>{result.outcomes.pass.toLocaleString("en-US")}</b>
            <StatusTag kind="alert" compact /> <b>{result.outcomes.alert.toLocaleString("en-US")}</b>
            <StatusTag kind="evasion" compact /> <b>{result.outcomes.evasion.toLocaleString("en-US")}</b>
          </div>
          {unitLine}
          <p className="card__models">
            Scored live: {result.flows_scored.toLocaleString("en-US")} flows and {result.sequences_scored.toLocaleString("en-US")} packet sequences, {result.model_seconds.toFixed(1)} s of model time.
          </p>
        </div>
      )}
      {info && <CaseInfoDialog item={item} onClose={() => setInfo(false)} returnFocus={dots.current} />}
    </article>
  );
}
