import { useLocation } from "react-router-dom";
import { usePageNavigate } from "../motion/pageTransition";

interface Props {
  /** over the teal hero: transparent with white text, until ``solid`` */
  overHero?: boolean;
  solid?: boolean;
  onConsole?: () => void;
  onOverview?: () => void;
}

export function Logo() {
  return (
    <svg className="logo__mark" viewBox="0 0 32 32" aria-hidden="true">
      <rect width="32" height="32" rx="6" fill="currentColor" className="logo__bg" />
      <path d="M8 22 L16 9 L24 22" fill="none" stroke="var(--logo-ink)" strokeWidth="2.6" strokeLinecap="round" strokeLinejoin="round" />
      <path d="M11.5 17.5 H20.5" stroke="var(--logo-ink)" strokeWidth="2.6" strokeLinecap="round" />
    </svg>
  );
}

export default function Header({ overHero = false, solid = true, onConsole, onOverview }: Props) {
  const go = usePageNavigate();
  const { pathname } = useLocation();
  const cls = ["header", overHero && !solid ? "header--hero" : "header--solid"].join(" ");
  const link = (label: string, active: boolean, onClick: () => void) => (
    <li>
      <button type="button" className={`nav__link ${active ? "is-active" : ""}`} aria-current={active ? "page" : undefined} onClick={onClick}>
        {label}
      </button>
    </li>
  );
  return (
    <header className={cls}>
      <div className="header__inner">
        <button type="button" className="logo" onClick={() => (onOverview ? onOverview() : go("/"))} aria-label="ACRE home">
          <Logo />
          <span className="logo__word">ACRE</span>
        </button>
        <nav aria-label="Main">
          <ul className="nav">
            {link("Overview", pathname === "/" && !solid, () => (onOverview ? onOverview() : go("/")))}
            {link("Console", pathname === "/" && solid, () => (onConsole ? onConsole() : go("/#console")))}
            {link("Dashboard", pathname === "/dashboard", () => go("/dashboard"))}
          </ul>
        </nav>
      </div>
    </header>
  );
}
