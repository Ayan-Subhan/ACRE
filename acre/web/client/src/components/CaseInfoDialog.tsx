import { useEffect, useLayoutEffect, useRef } from "react";
import { createPortal } from "react-dom";
import { X } from "lucide-react";
import { gsap } from "gsap";
import type { TestCase } from "../lib/api";
import { prefersReducedMotion } from "../motion/smooth";
import { CaseDiagram, ModelPanel, PANELS } from "./CaseDiagrams";

interface Props {
  item: TestCase;
  onClose: () => void;
  returnFocus: HTMLElement | null;
}

/** The three-dot popup: what a test case is, how it was made, what to watch for. */
export default function CaseInfoDialog({ item, onClose, returnFocus }: Props) {
  const panel = useRef<HTMLDivElement>(null);
  const scrim = useRef<HTMLDivElement>(null);
  const closing = useRef(false);
  const titleId = `case-info-${item.id}`;

  const close = () => {
    if (closing.current) return;
    closing.current = true;
    const done = () => {
      onClose();
      returnFocus?.focus();
    };
    if (prefersReducedMotion()) return done();
    gsap.to(panel.current, { opacity: 0, y: 8, scale: 0.98, duration: 0.16, ease: "power2.in" });
    gsap.to(scrim.current, { opacity: 0, duration: 0.18, onComplete: done });
  };

  useLayoutEffect(() => {
    panel.current?.querySelector<HTMLElement>("button")?.focus();
    if (prefersReducedMotion()) return;
    gsap.fromTo(scrim.current, { opacity: 0 }, { opacity: 1, duration: 0.2 });
    gsap.fromTo(panel.current, { opacity: 0, y: 14, scale: 0.97 }, { opacity: 1, y: 0, scale: 1, duration: 0.32, ease: "power3.out" });
  }, []);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") close();
      if (e.key === "Tab" && panel.current) {
        const f = panel.current.querySelectorAll<HTMLElement>("button, [href], [tabindex]:not([tabindex='-1'])");
        const first = f[0];
        const last = f[f.length - 1];
        if (e.shiftKey && document.activeElement === first) {
          e.preventDefault();
          last.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
          e.preventDefault();
          first.focus();
        }
      }
    };
    document.addEventListener("keydown", onKey);
    return () => document.removeEventListener("keydown", onKey);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return createPortal(
    <div className="dialog" data-lenis-prevent>
      <div className="dialog__scrim" ref={scrim} onClick={close} />
      <div className="dialog__panel" ref={panel} role="dialog" aria-modal="true" aria-labelledby={titleId}>
        <div className="dialog__head">
          <span className="dialog__num">{String(item.id).padStart(2, "0")}</span>
          <h3 id={titleId}>{item.name}</h3>
          <button type="button" className="icon-btn" onClick={close} aria-label="Close">
            <X size={18} aria-hidden="true" />
          </button>
        </div>
        <div className="dialog__body">
        <dl className="dialog__rows">
          <div>
            <dt>What it is</dt>
            <dd>{item.info.what}</dd>
          </div>
          <div>
            <dt>How it is made</dt>
            <dd>{item.info.how}</dd>
          </div>
          <div>
            <dt>What to watch</dt>
            <dd>{item.info.watch}</dd>
          </div>
        </dl>
        <section className="dialog__sec" aria-label="What is done to the traffic">
          <h4>{item.id === 1 ? "How the traffic is checked" : item.id === 2 ? "What the attacks look like" : "What is done to the traffic"}</h4>
          <div className="dialog__fig">
            <CaseDiagram id={item.id} />
          </div>
        </section>
        <section className="dialog__sec" aria-label={PANELS[item.id]?.title}>
          <h4>{PANELS[item.id]?.title}</h4>
          <ModelPanel id={item.id} />
        </section>
        {item.minutes !== null && item.windows !== null && (
          <p className="dialog__foot">
            {item.minutes.toLocaleString("en-US")} minutes of traffic, {item.windows.toLocaleString("en-US")} device windows. Model counts are for the
            fold 0 models on this traffic.
          </p>
        )}
        </div>
      </div>
    </div>,
    document.body,
  );
}
