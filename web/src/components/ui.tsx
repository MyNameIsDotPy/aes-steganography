import { useId, useState, type ReactNode, type AnchorHTMLAttributes, type ButtonHTMLAttributes } from "react";
import { hexGroups } from "../lib/format";
import { navigate } from "../lib/hooks";

export function Link({ href, ...rest }: AnchorHTMLAttributes<HTMLAnchorElement> & { href: string }) {
  return (
    <a
      href={href}
      onClick={(e) => {
        if (e.metaKey || e.ctrlKey || e.shiftKey || e.button !== 0 || href.startsWith("http")) return;
        e.preventDefault();
        navigate(href);
      }}
      {...rest}
    />
  );
}

type ButtonProps = ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: "primary" | "secondary" | "plain";
  loading?: boolean;
  size?: "m" | "l";
};

export function Button({ variant = "primary", loading, size = "m", children, className = "", disabled, ...rest }: ButtonProps) {
  return (
    <button
      className={`btn btn-${variant} btn-${size} ${loading ? "is-loading" : ""} ${className}`}
      disabled={disabled || loading}
      aria-busy={loading || undefined}
      {...rest}
    >
      {loading && <span className="spinner" aria-hidden />}
      <span className="btn-label">{children}</span>
    </button>
  );
}

export function ButtonLink({ href, children, variant = "primary", size = "m" }: { href: string; children: ReactNode; variant?: "primary" | "secondary" | "plain"; size?: "m" | "l" }) {
  return (
    <Link href={href} className={`btn btn-${variant} btn-${size}`}>
      <span className="btn-label">{children}</span>
    </Link>
  );
}

export function Segmented<T extends string>({
  options,
  value,
  onChange,
  label,
}: {
  options: { value: T; label: string }[];
  value: T;
  onChange: (value: T) => void;
  label: string;
}) {
  const index = Math.max(0, options.findIndex((o) => o.value === value));
  return (
    <div
      className="segmented"
      role="tablist"
      aria-label={label}
      style={{ "--count": options.length, "--index": index } as React.CSSProperties}
    >
      <span className="segmented-thumb" aria-hidden />
      {options.map((o) => (
        <button
          key={o.value}
          role="tab"
          aria-selected={o.value === value}
          className={o.value === value ? "is-active" : ""}
          onClick={() => onChange(o.value)}
          type="button"
        >
          {o.label}
        </button>
      ))}
    </div>
  );
}

export function Field({
  label,
  hint,
  children,
}: {
  label: string;
  hint?: ReactNode;
  children: (id: string) => ReactNode;
}) {
  const id = useId();
  return (
    <div className="field">
      <label htmlFor={id} className="field-label">
        {label}
      </label>
      {children(id)}
      {hint && <div className="field-hint">{hint}</div>}
    </div>
  );
}

export function TextInput({
  label,
  value,
  onChange,
  hint,
  placeholder,
  multiline,
  maxLength,
}: {
  label: string;
  value: string;
  onChange: (v: string) => void;
  hint?: ReactNode;
  placeholder?: string;
  multiline?: boolean;
  maxLength?: number;
}) {
  return (
    <Field label={label} hint={hint}>
      {(id) =>
        multiline ? (
          <textarea
            id={id}
            className="input textarea"
            value={value}
            placeholder={placeholder}
            maxLength={maxLength}
            onChange={(e) => onChange(e.target.value)}
            rows={4}
          />
        ) : (
          <input
            id={id}
            className="input"
            value={value}
            placeholder={placeholder}
            maxLength={maxLength}
            onChange={(e) => onChange(e.target.value)}
            spellCheck={false}
          />
        )
      }
    </Field>
  );
}

export function PasswordInput({ label = "Contraseña", value, onChange, hint }: { label?: string; value: string; onChange: (v: string) => void; hint?: ReactNode }) {
  const [shown, setShown] = useState(false);
  return (
    <Field label={label} hint={hint}>
      {(id) => (
        <div className="input-group">
          <input
            id={id}
            className="input"
            type={shown ? "text" : "password"}
            value={value}
            autoComplete="off"
            spellCheck={false}
            onChange={(e) => onChange(e.target.value)}
          />
          <button type="button" className="input-action" onClick={() => setShown((s) => !s)} aria-pressed={shown}>
            {shown ? "Ocultar" : "Mostrar"}
          </button>
        </div>
      )}
    </Field>
  );
}

export function Slider({
  label,
  value,
  min,
  max,
  step = 1,
  onChange,
  format,
  onCommit,
}: {
  label: string;
  value: number;
  min: number;
  max: number;
  step?: number;
  onChange: (v: number) => void;
  format?: (v: number) => string;
  onCommit?: (v: number) => void;
}) {
  const id = useId();
  const fill = max > min ? ((value - min) / (max - min)) * 100 : 0;
  return (
    <div className="field">
      <div className="slider-head">
        <label htmlFor={id} className="field-label">
          {label}
        </label>
        <output htmlFor={id} className="slider-value">
          {format ? format(value) : value}
        </output>
      </div>
      <input
        id={id}
        type="range"
        className="slider"
        min={min}
        max={max}
        step={step}
        value={value}
        style={{ "--fill": `${fill}%` } as React.CSSProperties}
        onChange={(e) => onChange(Number(e.target.value))}
        onPointerUp={(e) => onCommit?.(Number((e.target as HTMLInputElement).value))}
        onKeyUp={(e) => onCommit?.(Number((e.target as HTMLInputElement).value))}
      />
    </div>
  );
}

export function Stat({ value, label, accent }: { value: ReactNode; label: ReactNode; accent?: boolean }) {
  return (
    <div className={`stat ${accent ? "stat-accent" : ""}`}>
      <div className="stat-value">{value}</div>
      <div className="stat-label">{label}</div>
    </div>
  );
}

export function Card({ children, className = "", as: Tag = "div" }: { children: ReactNode; className?: string; as?: "div" | "section" | "article" }) {
  return <Tag className={`card ${className}`}>{children}</Tag>;
}

export function Note({ children, tone = "error" }: { children: ReactNode; tone?: "error" | "info" | "ok" }) {
  return (
    <div className={`note note-${tone}`} role={tone === "error" ? "alert" : "status"}>
      <NoteIcon tone={tone} />
      <div>{children}</div>
    </div>
  );
}

function NoteIcon({ tone }: { tone: "error" | "info" | "ok" }) {
  return (
    <svg width="20" height="20" viewBox="0 0 20 20" aria-hidden className="note-icon">
      <circle cx="10" cy="10" r="9" fill="none" stroke="currentColor" strokeWidth="1.5" />
      {tone === "ok" ? (
        <path d="M6 10.5l2.6 2.5L14 7.5" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
      ) : tone === "error" ? (
        <path d="M10 5.5v5.5M10 14v.5" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" />
      ) : (
        <path d="M10 9v5.5M10 5.6v.4" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" />
      )}
    </svg>
  );
}

export function Hex({ label, value, group = 4, note }: { label: string; value: string; group?: number; note?: ReactNode }) {
  return (
    <div className="hex">
      <div className="hex-head">
        <span className="hex-label">{label}</span>
        <span className="hex-size faint small">{value.length / 2} B</span>
      </div>
      <div className="hex-value mono">
        {hexGroups(value, group).map((g, i) => (
          <span key={i}>{g}</span>
        ))}
      </div>
      {note && <div className="hex-note small muted">{note}</div>}
    </div>
  );
}

export function Check({ ok, label }: { ok: boolean; label?: string }) {
  return (
    <span className={`check ${ok ? "is-ok" : "is-no"}`} aria-label={label ?? (ok ? "sí" : "no")}>
      <svg width="18" height="18" viewBox="0 0 18 18" aria-hidden>
        {ok ? (
          <path d="M4 9.5l3.2 3L14 5.5" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" />
        ) : (
          <path d="M5 9h8" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" />
        )}
      </svg>
    </span>
  );
}

export function Skeleton({ height = 240, className = "" }: { height?: number | string; className?: string }) {
  return <div className={`skeleton ${className}`} style={{ height }} aria-hidden />;
}

export function SectionHead({ eyebrow, title, children, center }: { eyebrow?: string; title: ReactNode; children?: ReactNode; center?: boolean }) {
  return (
    <header className={`section-head reveal ${center ? "is-center" : ""}`}>
      {eyebrow && <div className="eyebrow">{eyebrow}</div>}
      <h2 className="title-1">{title}</h2>
      {children && <p className="lead">{children}</p>}
    </header>
  );
}
