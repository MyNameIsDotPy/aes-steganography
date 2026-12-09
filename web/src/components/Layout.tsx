import { useEffect, useState, type ReactNode } from "react";
import { api } from "../lib/api";
import { usePath } from "../lib/hooks";
import { Link } from "./ui";

export const ROUTES = [
  { path: "/", label: "Inicio" },
  { path: "/explorar", label: "Explorar" },
  { path: "/playground", label: "Playground" },
  { path: "/como-funciona", label: "Cómo funciona" },
  { path: "/comparar", label: "Comparar" },
] as const;

function Mark() {
  return (
    <svg width="28" height="28" viewBox="0 0 28 28" aria-hidden>
      <path d="M14 3 L24 8.5 L14 14 L4 8.5 Z" fill="var(--pearl)" stroke="var(--navy)" strokeWidth="1.3" strokeLinejoin="round" />
      <path d="M4 8.5 L14 14 L14 25 L4 19.5 Z" fill="var(--ocean)" stroke="var(--navy)" strokeWidth="1.3" strokeLinejoin="round" />
      <path d="M24 8.5 L14 14 L14 25 L24 19.5 Z" fill="var(--navy)" stroke="var(--navy)" strokeWidth="1.3" strokeLinejoin="round" />
    </svg>
  );
}

export function Nav() {
  const path = usePath();
  const [open, setOpen] = useState(false);
  const [scrolled, setScrolled] = useState(false);

  useEffect(() => {
    const onScroll = () => setScrolled(window.scrollY > 8);
    onScroll();
    window.addEventListener("scroll", onScroll, { passive: true });
    return () => window.removeEventListener("scroll", onScroll);
  }, []);
  useEffect(() => setOpen(false), [path]);

  return (
    <header className={`nav ${scrolled ? "is-scrolled" : ""} ${open ? "is-open" : ""}`}>
      <nav className="nav-inner page" aria-label="Principal">
        <Link href="/" className="nav-brand">
          <Mark />
          <span>Estego AES</span>
        </Link>
        <button className="nav-toggle" aria-expanded={open} aria-controls="nav-links" onClick={() => setOpen((o) => !o)}>
          <span className="sr-only">Menú</span>
          <span aria-hidden className="nav-toggle-bars" />
        </button>
        <ul id="nav-links" className="nav-links">
          {ROUTES.map((r) => (
            <li key={r.path}>
              <Link href={r.path} aria-current={path === r.path ? "page" : undefined} className="nav-link">
                {r.label}
              </Link>
            </li>
          ))}
        </ul>
      </nav>
    </header>
  );
}

export function Footer() {
  const [status, setStatus] = useState<string>("Comprobando servidor…");
  useEffect(() => {
    api
      .health()
      .then((h) => setStatus(`Servidor en línea · formato v${h.formatVersion} · sobrecarga ${h.overhead} B`))
      .catch(() => setStatus("Servidor no disponible"));
  }, []);
  return (
    <footer className="footer">
      <div className="page footer-inner">
        <div className="footer-brand">
          <Mark />
          <div>
            <div className="footer-title">Estego AES</div>
            <div className="small faint">AES-256-GCM · permutación AES-CTR · LSB matching</div>
          </div>
        </div>
        <ul className="footer-links small">
          {ROUTES.map((r) => (
            <li key={r.path}>
              <Link href={r.path}>{r.label}</Link>
            </li>
          ))}
        </ul>
        <div className="small faint footer-status">
          <span className="live-dot" aria-hidden /> {status}
        </div>
      </div>
    </footer>
  );
}

export function PageHeader({ eyebrow, title, children }: { eyebrow: string; title: ReactNode; children?: ReactNode }) {
  return (
    <header className="page-header page">
      <div className="eyebrow">{eyebrow}</div>
      <h1 className="title-1">{title}</h1>
      {children && <p className="lead">{children}</p>}
    </header>
  );
}
