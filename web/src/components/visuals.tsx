import { useId, useState, type CSSProperties, type ReactNode } from "react";
import type { Position } from "../lib/api";
import { int, num } from "../lib/format";

/* ------------------------------------------------------------ isometric */

/**
 * Real images stacked as isometric planes. Hover (or focus) spreads them
 * apart so each layer can be read.
 */
export function IsoStack({ layers, spread = false }: { layers: { src: string; label: string }[]; spread?: boolean }) {
  return (
    <div className={`iso ${spread ? "is-spread" : ""}`}>
      <div className="iso-stage" tabIndex={0} aria-label="Capas del proceso, en vista isométrica">
        <div className="iso-scene">
          {layers.map((layer, i) => (
            <figure key={layer.label} className="iso-plane" style={{ "--i": i } as CSSProperties}>
              <img src={layer.src} alt={layer.label} draggable={false} />
            </figure>
          ))}
        </div>
      </div>
      <ol className="iso-legend small" aria-label="Capas, de abajo arriba">
        <li className="faint" style={{ "--i": 0 } as CSSProperties}>De abajo arriba</li>
        {layers.map((layer, i) => (
          <li key={layer.label} style={{ "--i": i } as CSSProperties}>
            <span className="iso-legend-n">{i + 1}</span>
            {layer.label}
          </li>
        ))}
      </ol>
    </div>
  );
}

/** Small isometric pictograms, drawn with the three colors only. */
export function IsoIcon({ kind, size = 72 }: { kind: "cipher" | "scatter" | "layers" | "key" | "compare" | "play" | "book"; size?: number }) {
  const navy = "var(--navy)";
  const ocean = "var(--ocean)";
  const pearl = "var(--pearl)";
  // Isometric cube faces around (40, 40).
  const top = "M40 14 L62 26 L40 38 L18 26 Z";
  const left = "M18 26 L40 38 L40 64 L18 52 Z";
  const right = "M62 26 L40 38 L40 64 L62 52 Z";
  const plate = (y: number, fill: string, stroke = navy) => (
    <path d={`M40 ${y} L66 ${y + 13} L40 ${y + 26} L14 ${y + 13} Z`} fill={fill} stroke={stroke} strokeWidth="1.2" strokeLinejoin="round" />
  );
  return (
    <svg width={size} height={size} viewBox="0 0 80 80" aria-hidden className="iso-icon">
      {kind === "cipher" && (
        <g strokeLinejoin="round">
          <path d={top} fill={pearl} stroke={navy} strokeWidth="1.2" />
          <path d={left} fill={ocean} stroke={navy} strokeWidth="1.2" />
          <path d={right} fill={navy} stroke={navy} strokeWidth="1.2" />
          <circle cx="29" cy="43" r="3.2" fill={pearl} />
          <path d="M29 45 L29 52" stroke={pearl} strokeWidth="2.4" strokeLinecap="round" />
        </g>
      )}
      {kind === "scatter" && (
        <g>
          {plate(30, pearl)}
          {[
            [30, 40], [47, 37], [40, 47], [54, 44], [26, 45], [37, 52], [45, 32],
          ].map(([x, y], i) => (
            <circle key={i} cx={x} cy={y} r={i % 3 === 0 ? 2.6 : 1.8} fill={i % 2 ? ocean : navy} />
          ))}
          <path d="M40 10 L40 22" stroke={ocean} strokeWidth="1.4" strokeDasharray="2 3" />
        </g>
      )}
      {kind === "layers" && (
        <g>
          {plate(40, navy)}
          {plate(30, ocean)}
          {plate(20, pearl)}
        </g>
      )}
      {kind === "key" && (
        <g strokeLinejoin="round">
          {plate(36, pearl)}
          <circle cx="32" cy="34" r="8" fill="none" stroke={navy} strokeWidth="3" />
          <path d="M38 38 L56 48 M50 45 L50 52 M54 47 L54 53" stroke={ocean} strokeWidth="3" strokeLinecap="round" />
        </g>
      )}
      {kind === "compare" && (
        <g strokeLinejoin="round">
          <path d="M14 46 L26 52 L26 30 L14 24 Z" fill={pearl} stroke={navy} strokeWidth="1.2" />
          <path d="M30 54 L42 60 L42 26 L30 20 Z" fill={ocean} stroke={navy} strokeWidth="1.2" />
          <path d="M46 50 L58 56 L58 36 L46 30 Z" fill={pearl} stroke={navy} strokeWidth="1.2" />
          <path d="M62 46 L70 50 L70 16 L62 12 Z" fill={navy} stroke={navy} strokeWidth="1.2" />
        </g>
      )}
      {kind === "play" && (
        <g strokeLinejoin="round">
          {plate(34, pearl)}
          <path d="M33 22 L52 33 L33 44 Z" fill={ocean} stroke={navy} strokeWidth="1.2" />
        </g>
      )}
      {kind === "book" && (
        <g strokeLinejoin="round">
          <path d="M40 30 L64 18 L64 46 L40 58 Z" fill={pearl} stroke={navy} strokeWidth="1.2" />
          <path d="M40 30 L16 18 L16 46 L40 58 Z" fill={ocean} stroke={navy} strokeWidth="1.2" />
          <path d="M45 32 L59 25 M45 38 L59 31 M45 44 L55 39" stroke={navy} strokeWidth="1.4" strokeLinecap="round" />
        </g>
      )}
    </svg>
  );
}

/* --------------------------------------------------------- image compare */

/** Two images of the same size with a draggable divider. */
export function ImageCompare({ before, after, beforeLabel, afterLabel, pixelated }: { before: string; after: string; beforeLabel: string; afterLabel: string; pixelated?: boolean }) {
  const [split, setSplit] = useState(50);
  return (
    <div className={`compare ${pixelated ? "is-pixelated" : ""}`} style={{ "--split": `${split}%` } as CSSProperties}>
      <img src={after} alt={afterLabel} className="compare-img" draggable={false} />
      <div className="compare-before">
        <img src={before} alt={beforeLabel} className="compare-img" draggable={false} />
      </div>
      <div className="compare-divider" aria-hidden>
        <span className="compare-knob">
          <svg width="18" height="18" viewBox="0 0 18 18">
            <path d="M6 4 L2 9 L6 14 M12 4 L16 9 L12 14" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
        </span>
      </div>
      <span className="compare-tag is-left">{beforeLabel}</span>
      <span className="compare-tag is-right">{afterLabel}</span>
      <input
        type="range"
        min={0}
        max={100}
        value={split}
        onChange={(e) => setSplit(Number(e.target.value))}
        className="compare-range"
        aria-label={`Deslizar entre ${beforeLabel} y ${afterLabel}`}
      />
    </div>
  );
}

/* ------------------------------------------------------------ pixel grid */

export function PixelGrid({ before, after, width }: { before: number[]; after: number[]; width: number }) {
  const changed = before.filter((v, i) => v !== after[i]).length;
  const grid = (values: number[], mark: boolean, label: string) => (
    <figure className="pixgrid">
      <figcaption className="pixgrid-title small">{label}</figcaption>
      <div className="pixgrid-cells" style={{ gridTemplateColumns: `repeat(${width}, 1fr)` }}>
        {values.map((v, i) => {
          const diff = v - (before[i] ?? v);
          const isChanged = mark && after[i] !== before[i];
          return (
            <span
              key={i}
              className={`pixgrid-cell ${isChanged ? "is-changed" : ""}`}
              style={{ "--g": v, "--d": `${i * 18}ms` } as CSSProperties}
              title={isChanged ? `${before[i]} → ${v} (${diff > 0 ? "+" : ""}${diff})` : String(v)}
            >
              {v}
            </span>
          );
        })}
      </div>
    </figure>
  );
  return (
    <div className="pixgrid-pair">
      {grid(before, false, "Original · canal verde")}
      {grid(after, true, `Estego · ${changed} de ${before.length} cambiaron ±1`)}
    </div>
  );
}

/* ---------------------------------------------------------- position map */

export function PositionMap({ image, positions, width, height }: { image: string; positions: Position[]; width: number; height: number }) {
  const highlight = positions.slice(0, 8);
  return (
    <div className="posmap">
      <img src={image} alt="Portadora" className="posmap-img" />
      <svg viewBox={`0 0 ${width} ${height}`} className="posmap-svg" preserveAspectRatio="none" aria-label={`Primeros ${positions.length} bits del mensaje`}>
        {positions.map((p) => (
          <circle
            key={p.order}
            cx={p.x + 0.5}
            cy={p.y + 0.5}
            r={Math.max(width, height) / 160}
            className={`posmap-dot ${p.stage === 1 ? "is-stage1" : ""}`}
            style={{ "--o": 1 - (p.order / positions.length) * 0.7, "--d": `${p.order * 6}ms` } as CSSProperties}
          />
        ))}
        {highlight.map((p) => (
          <g key={`h${p.order}`} className="posmap-first" style={{ "--d": `${p.order * 6 + 300}ms` } as CSSProperties}>
            <circle cx={p.x + 0.5} cy={p.y + 0.5} r={Math.max(width, height) / 70} />
            <text x={p.x + Math.max(width, height) / 50} y={p.y + Math.max(width, height) / 90} fontSize={Math.max(width, height) / 32}>
              {p.order}
            </text>
          </g>
        ))}
      </svg>
    </div>
  );
}

/* ------------------------------------------------------------ line chart */

export interface Series {
  label: string;
  values: number[];
  tone: "ocean" | "navy" | "faint";
  dash?: "solid" | "dashed" | "dotted";
  strong?: boolean;
}

/** Probability (0-1) against share of the image read (0-100 %). */
export function LineChart({ series, threshold, height = 240, xLabel, yLabel }: { series: Series[]; threshold?: number; height?: number; xLabel: string; yLabel: string }) {
  const id = useId();
  const W = 960;
  const H = height;
  const pad = { l: 44, r: 16, t: 16, b: 34 };
  const x = (i: number, n: number) => pad.l + ((W - pad.l - pad.r) * (i + 1)) / n;
  const y = (v: number) => pad.t + (H - pad.t - pad.b) * (1 - v);
  const dash = { solid: "", dashed: "7 6", dotted: "1.5 5" };
  return (
    <figure className="chart">
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-labelledby={`${id}-t`} className="chart-svg">
        <title id={`${id}-t`}>{yLabel} según {xLabel}</title>
        {[0, 0.25, 0.5, 0.75, 1].map((v) => (
          <g key={v}>
            <line x1={pad.l} x2={W - pad.r} y1={y(v)} y2={y(v)} className="chart-grid" />
            <text x={pad.l - 10} y={y(v) + 4} className="chart-tick" textAnchor="end">
              {num(v, v % 0.5 ? 2 : 1)}
            </text>
          </g>
        ))}
        {[0, 25, 50, 75, 100].map((p) => (
          <text key={p} x={pad.l + ((W - pad.l - pad.r) * p) / 100} y={H - 10} className="chart-tick" textAnchor="middle">
            {p} %
          </text>
        ))}
        {threshold !== undefined && (
          <g>
            <line x1={pad.l} x2={W - pad.r} y1={y(threshold)} y2={y(threshold)} className="chart-threshold" />
            <text x={W - pad.r} y={y(threshold) - 6} textAnchor="end" className="chart-tick">
              umbral de detección
            </text>
          </g>
        )}
        {series.map((s) => {
          // Point i covers the first (i + 1) / n of the image.
          const d = s.values
            .map((v, i) => `${i ? "L" : "M"}${x(i, s.values.length).toFixed(1)} ${y(Math.min(1, Math.max(0, v))).toFixed(1)}`)
            .join(" ");
          return (
            <path
              key={s.label}
              d={d}
              className={`chart-line tone-${s.tone} ${s.strong ? "is-strong" : ""}`}
              strokeDasharray={dash[s.dash ?? "solid"]}
            />
          );
        })}
      </svg>
      <figcaption className="chart-legend small">
        {series.map((s) => (
          <span key={s.label} className="chart-key">
            <svg width="26" height="10" aria-hidden>
              <line x1="1" x2="25" y1="5" y2="5" className={`chart-line tone-${s.tone} ${s.strong ? "is-strong" : ""}`} strokeDasharray={dash[s.dash ?? "solid"]} />
            </svg>
            {s.label}
          </span>
        ))}
        <span className="faint">
          Eje X: {xLabel}. Eje Y: {yLabel}.
        </span>
      </figcaption>
    </figure>
  );
}

/* ----------------------------------------------------------- payload bar */

export function PayloadBar({ layout }: { layout: { name: string; bytes: number; stage: 1 | 2 }[] }) {
  const total = layout.reduce((a, s) => a + s.bytes, 0);
  return (
    <div className="payload">
      <div className="payload-bar">
        {layout.map((s, i) => (
          <div
            key={s.name}
            className={`payload-seg seg-${i}`}
            style={{ flexGrow: Math.max(s.bytes, total * 0.07), "--d": `${i * 90}ms` } as CSSProperties}
          >
            <span className="payload-name">{s.name}</span>
            <span className="payload-bytes mono">{int(s.bytes)} B</span>
          </div>
        ))}
      </div>
      <div className="payload-stages small">
        <span>
          <b>Etapa 1</b> · posiciones según la contraseña
        </span>
        <span>
          <b>Etapa 2</b> · posiciones según k_perm, saltando las de la etapa 1
        </span>
      </div>
      <p className="small faint">
        Total {int(total)} B = {int(total * 8)} bits. Fijo: 49 B. La barra no está a escala.
      </p>
    </div>
  );
}

/* -------------------------------------------------------------- bit strip */

export function BitStrip({ bits, label, mark8 }: { bits: string; label: ReactNode; mark8?: boolean }) {
  return (
    <div className="bitstrip">
      <div className="bitstrip-label small">{label}</div>
      <div className="bitstrip-cells">
        {[...bits].map((b, i) => (
          <span key={i} className={`bit ${b === "1" ? "is-one" : ""} ${mark8 && i % 8 === 0 ? "is-top" : ""}`} style={{ "--d": `${i * 8}ms` } as CSSProperties}>
            {b}
          </span>
        ))}
      </div>
    </div>
  );
}

/* --------------------------------------------------------------- meter */

export function Meter({ value, max, label }: { value: number; max: number; label: ReactNode }) {
  const share = max > 0 ? Math.min(1, value / max) : 0;
  return (
    <div className="meter">
      <div className="meter-head small">
        <span>{label}</span>
        <span className="mono">{num(share * 100, 1)} %</span>
      </div>
      <div className="meter-track" role="meter" aria-valuemin={0} aria-valuemax={max} aria-valuenow={value}>
        <div className="meter-fill" style={{ width: `${share * 100}%` }} />
      </div>
    </div>
  );
}
