import { useCallback, useLayoutEffect, type RefObject } from "react";
import { useNavigate } from "react-router-dom";
import { gsap } from "gsap";
import { prefersReducedMotion } from "./smooth";

/** Fade and lift the current page out, then route. */
export function usePageNavigate() {
  const navigate = useNavigate();
  return useCallback(
    (to: string) => {
      const page = document.querySelector<HTMLElement>("[data-page]");
      if (!page || prefersReducedMotion()) {
        navigate(to);
        window.scrollTo(0, 0);
        return;
      }
      gsap.to(page, {
        opacity: 0,
        y: -14,
        duration: 0.28,
        ease: "power2.in",
        onComplete: () => {
          window.scrollTo(0, 0);
          navigate(to);
        },
      });
    },
    [navigate],
  );
}

/** Fade and lift a page in when it mounts. */
export function usePageEnter(ref: RefObject<HTMLElement | null>) {
  useLayoutEffect(() => {
    if (!ref.current || prefersReducedMotion()) return;
    const t = gsap.fromTo(ref.current, { opacity: 0, y: 18 }, { opacity: 1, y: 0, duration: 0.45, ease: "power3.out", clearProps: "transform" });
    return () => {
      t.kill();
    };
  }, [ref]);
}
