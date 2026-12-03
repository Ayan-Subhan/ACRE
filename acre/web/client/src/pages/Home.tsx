import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from "react";
import { useLocation } from "react-router-dom";
import { gsap } from "gsap";
import { ScrollTrigger } from "gsap/ScrollTrigger";
import { ArrowDown, ArrowRight } from "lucide-react";
import Header from "../components/Header";
import DetectorConsole from "../components/DetectorConsole";
import TestCaseCard from "../components/TestCaseCard";
import { getCases, runCase, type TestCase } from "../lib/api";
import { setCaseNames, useConsole } from "../hooks/useConsole";
import { prefersReducedMotion, scrollToY } from "../motion/smooth";
import { usePageEnter, usePageNavigate } from "../motion/pageTransition";

gsap.registerPlugin(ScrollTrigger);

const STEPS = [
  { n: "01", t: "Split", d: "Traffic from every device is cut into one-minute windows." },
  { n: "02", t: "Score", d: "Three models read each window: flow statistics, packet order, and who talks to whom." },
  { n: "03", t: "Decide", d: "The detector compares every score with normal traffic and returns normal, alert or suspected evasion." },
];

const JOURNEY_QUERY = "(min-width: 960px) and (min-height: 620px) and (prefers-reduced-motion: no-preference)";

export default function Home() {
  const page = useRef<HTMLDivElement>(null);
  const journey = useRef<HTMLElement>(null);
  const hero = useRef<HTMLDivElement>(null);
  const peek = useRef<HTMLDivElement>(null);
  const slot = useRef<HTMLDivElement>(null);
  const termWrap = useRef<HTMLDivElement>(null);
  const st = useRef<ScrollTrigger | null>(null);
  const [cases, setCases] = useState<TestCase[]>([]);
  const [ready, setReady] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [mode, setMode] = useState<"journey" | "static">(() => (window.matchMedia(JOURNEY_QUERY).matches ? "journey" : "static"));
  const [solid, setSolid] = useState(mode === "static");

  // switch layouts when the window crosses the breakpoint (the scroll journey needs room)
  useEffect(() => {
    const m = window.matchMedia(JOURNEY_QUERY);
    const on = () => {
      const next = m.matches ? "journey" : "static";
      setMode(next);
      if (next === "static") setSolid(true);
    };
    m.addEventListener("change", on);
    return () => m.removeEventListener("change", on);
  }, []);
  const c = useConsole();
  const { hash } = useLocation();
  const go = usePageNavigate();
  usePageEnter(page);

  // the backend needs about 20 s to load its models after a start: keep trying until it answers
  useEffect(() => {
    let stop = false;
    let timer = 0;
    const load = (attempt: number) =>
      getCases()
        .then((cs) => {
          if (stop) return;
          setError(null);
          setCases(cs);
          setCaseNames(Object.fromEntries(cs.map((x) => [x.id, x.name])));
        })
        .catch(() => {
          if (stop) return;
          setError("Waiting for the detector backend to start...");
          timer = window.setTimeout(() => load(attempt + 1), Math.min(5000, 1000 + attempt * 500));
        })
        .finally(() => !stop && setReady(true));
    load(0);
    return () => {
      stop = true;
      window.clearTimeout(timer);
    };
  }, []);

  const names = useMemo(() => Object.fromEntries(cases.map((x) => [x.id, x.name])), [cases]);

  const toConsole = useCallback(() => {
    if (st.current) scrollToY(st.current.end + 2);
    else if (journey.current) scrollToY(journey.current.querySelector<HTMLElement>(".app")!.offsetTop - 8);
  }, []);
  const toTop = useCallback(() => scrollToY(0, { duration: 1.8 }), []);

  // the scroll journey: hero -> steps -> the console, scrubbed and pinned
  useLayoutEffect(() => {
    if (!ready) return;
    const ctx = gsap.context(() => {
      if (mode === "static") {
        if (!prefersReducedMotion()) {
          gsap.from(".hero__content > *", { y: 24, opacity: 0, stagger: 0.08, duration: 0.8, ease: "power3.out" });
          gsap.utils.toArray<HTMLElement>(".card, .app__head, .term").forEach((el) =>
            gsap.from(el, { y: 28, opacity: 0, duration: 0.6, ease: "power3.out", scrollTrigger: { trigger: el, start: "top 88%" } }),
          );
        }
        return;
      }
      const measure = () => {
        const s = slot.current!.getBoundingClientRect();
        const p = peek.current!.getBoundingClientRect();
        return { dx: p.left - s.left, dy: p.top - s.top, k: p.width / s.width };
      };
      // entrance
      gsap.from(".hero__content > *", { y: 30, opacity: 0, stagger: 0.09, duration: 1, ease: "power3.out", delay: 0.05 });
      gsap.from(".term", { y: 60, opacity: 0, duration: 1.2, ease: "power3.out", delay: 0.35 });

      const tl = gsap.timeline({
        defaults: { ease: "none" },
        scrollTrigger: {
          trigger: journey.current,
          start: "top top",
          end: "+=240%",
          pin: true,
          scrub: 1,
          anticipatePin: 1,
          invalidateOnRefresh: true,
          // the header turns solid as the teal clears it (the wipe runs from 0.52 to 0.84)
          onUpdate: () => setSolid(tl.time() >= 0.78),
        },
      });
      tl.to(".hero__content", { y: -90, opacity: 0, duration: 0.16, ease: "power1.in" }, 0)
        .to(".hero__cue", { opacity: 0, duration: 0.05 }, 0)
        .to(".hero__pattern", { yPercent: -18, duration: 0.86 }, 0)
        .fromTo(".hero__step", { y: 48, opacity: 0 }, { y: 0, opacity: 1, stagger: 0.06, duration: 0.14, ease: "power2.out" }, 0.1)
        .to(".hero__step", { y: -36, opacity: 0, stagger: 0.04, duration: 0.1, ease: "power1.in" }, 0.5)
        .fromTo(
          termWrap.current,
          { x: () => measure().dx, y: () => measure().dy, scale: () => measure().k },
          { x: 0, y: 0, scale: 1, duration: 0.42, ease: "power2.inOut", immediateRender: true },
          0.4,
        )
        .fromTo(hero.current, { clipPath: "inset(0% 0% 0% 0%)" }, { clipPath: "inset(0% 0% 100% 0%)", duration: 0.32, ease: "power2.inOut" }, 0.52)
        .fromTo(".app__head > *", { y: 22, opacity: 0 }, { y: 0, opacity: 1, stagger: 0.04, duration: 0.1, ease: "power2.out" }, 0.74)
        .fromTo(".card", { x: -56, opacity: 0 }, { x: 0, opacity: 1, stagger: 0.035, duration: 0.14, ease: "power3.out" }, 0.76)
        .to({}, { duration: 0.06 });
      st.current = tl.scrollTrigger ?? null;
    }, page);
    document.fonts?.ready.then(() => ScrollTrigger.refresh());
    if (hash === "#console") {
      requestAnimationFrame(() => {
        if (st.current) scrollToY(st.current.end + 2, { immediate: true });
        else toConsole();
      });
    }
    return () => {
      st.current = null;
      ctx.revert();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [ready, mode, cases.length]);

  const run = async (id: number) => {
    setError(null);
    const r = await runCase(id).catch(() => ({ ok: false, status: 0 }));
    if (!r.ok) setError(r.status === 409 ? "Another test case is still running." : "The backend did not start the test case.");
  };

  return (
    <div className="home" data-page ref={page}>
      <Header overHero solid={solid} onConsole={toConsole} onOverview={toTop} />
      <section className={`journey journey--${mode}`} ref={journey} id="console">
        <div className="hero" ref={hero}>
          <div className="hero__pattern" aria-hidden="true" />
          <div className="hero__content">
            <p className="hero__eyebrow">IoT intrusion detection under attack</p>
            <h1 className="hero__title">
              Catching attacks
              <br /> that try to look normal
            </h1>
            <p className="hero__lead">
              ACRE watches IoT network traffic with three different models and one calibrated rule, then puts
              that rule against attackers who reshape their traffic to slip past it.
            </p>
            <div className="hero__cta">
              <button type="button" className="btn btn--light" onClick={toConsole}>
                Open the console <ArrowDown size={17} aria-hidden="true" />
              </button>
              <button type="button" className="btn btn--ghost" onClick={() => go("/dashboard")}>
                See the results <ArrowRight size={17} aria-hidden="true" />
              </button>
            </div>
          </div>
          <ol className="hero__steps" aria-label="How it works">
            {STEPS.map((s) => (
              <li className="hero__step" key={s.n}>
                <span className="hero__step-n">{s.n}</span>
                <span className="hero__step-t">{s.t}</span>
                <span className="hero__step-d">{s.d}</span>
              </li>
            ))}
          </ol>
          <div className="hero__peek" ref={peek} aria-hidden="true" />
          <span className="hero__cue" aria-hidden="true">
            Scroll
          </span>
        </div>

        <div className="app">
          <div className="app__grid">
            <aside className="cases" aria-labelledby="cases-title">
              <div className="app__head">
                <h2 id="cases-title">Test cases</h2>
                <p>Each case streams real traffic through the live detector, then scores the result. None of these devices were seen in training.</p>
              </div>
              {error && (
                <p className="notice" role="alert">
                  {error}
                </p>
              )}
              <div className="cases__list" data-lenis-prevent>
                {cases.map((item) => (
                  <TestCaseCard
                    key={item.id}
                    item={item}
                    result={c.results[item.id] ?? item.result}
                    running={c.running === item.id}
                    busy={c.running !== null}
                    progress={c.running === item.id ? c.progress : null}
                    onRun={() => run(item.id)}
                  />
                ))}
              </div>
            </aside>
            <div className="console-slot" ref={slot}>
              <div className="term-wrap" ref={termWrap}>
                <DetectorConsole caseNames={names} />
              </div>
            </div>
          </div>
        </div>
      </section>
    </div>
  );
}
