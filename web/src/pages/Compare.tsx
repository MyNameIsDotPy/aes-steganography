import { useEffect, useState, type CSSProperties } from "react";
import { CoverPicker, sceneCover, type Cover } from "../components/CoverPicker";
import { PageHeader } from "../components/Layout";
import { Button, Check, Note, PasswordInput, Skeleton, Slider, Stat, TextInput } from "../components/ui";
import { LineChart, type Series } from "../components/visuals";
import { api, type Compare as CompareResult, type CompareMethod } from "../lib/api";
import { bytes, db, msFmt, num, pct, pngUrl, prob } from "../lib/format";
import { useAsync, useRevealOnScroll } from "../lib/hooks";

const SERIES_STYLE: Record<string, Pick<Series, "tone" | "dash" | "strong">> = {
  classic: { tone: "navy", dash: "dotted" },
  "sequential-aes": { tone: "navy", dash: "solid" },
  "dispersed-replace": { tone: "navy", dash: "dashed" },
  "dispersed-plain": { tone: "faint", dash: "dashed" },
  ours: { tone: "ocean", strong: true },
};

function Verdict({ m, t }: { m: CompareMethod; t: CompareResult["thresholds"] }) {
  const reasons = [
    m.chi > t.chi && "chi-cuadrado",
    m.readable > t.readable && "lectura directa",
    m.rs > t.rs && "RS",
  ].filter(Boolean) as string[];
  return (
    <span className={`verdict ${m.detected ? "is-bad" : "is-good"}`}>
      {m.detected ? `Detectado · ${reasons.join(", ")}` : "No detectado"}
    </span>
  );
}

export default function Compare() {
  const [cover, setCover] = useState<Cover>(() => sceneCover(7));
  const [text, setText] = useState("Informe confidencial: el envío sale el martes desde el puerto norte. ");
  const [fill, setFill] = useState(15);
  const [password, setPassword] = useState("puerto norte");
  const result = useAsync<CompareResult>();
  useRevealOnScroll([result.data]);

  const run = () => result.run((signal) => api.compare({ cover: cover.source, password, text, fillPercent: fill }, signal));
  useEffect(() => {
    void run();
  }, []);

  const c = result.data;
  const ours = c?.methods.find((m) => m.id === "ours");

  return (
    <main className="compare-page">
      <PageHeader eyebrow="Comparar" title="Cinco formas de esconder lo mismo.">
        El mismo texto, en la misma imagen, escondido de cinco maneras con el mismo código de cifrado, permutación y LSB. Luego tres detectores reales intentan encontrarlo.
      </PageHeader>

      <div className="page compare-controls card">
        <CoverPicker value={cover} onChange={setCover} compact />
        <div className="compare-form">
          <TextInput label="Texto a esconder" value={text} onChange={setText} multiline hint="Se repite hasta llenar el porcentaje de la capacidad elegido." />
          <Slider label="Cuánto de la imagen llenar" value={fill} min={1} max={60} onChange={setFill} format={(v) => `${v} %`} />
          <PasswordInput value={password} onChange={setPassword} />
          <Button onClick={run} loading={result.loading} disabled={!text || !password} size="l">
            Comparar
          </Button>
          {result.error && <Note>{result.error}</Note>}
        </div>
      </div>

      <div className="page">
        {!c ? (
          <Skeleton height={480} />
        ) : (
          <div className={result.loading ? "is-stale" : ""}>
            <div className="stats-row">
              <Stat value={bytes(c.dataBytes)} label={`escondidos en ${c.width} × ${c.height} (${pct(c.dataBytes / c.capacityBytes)} de la capacidad)`} />
              <Stat value={`${prob(c.coverChi)} · ${pct(c.coverReadable, 0)} · ${pct(c.coverRs)}`} label="portadora limpia: chi · legible · RS" />
              {ours && <Stat value={db(ours.psnr)} label="PSNR del nuestro" accent />}
            </div>

            <div className="table-wrap reveal">
              <table className="cmp-table">
                <thead>
                  <tr>
                    <th scope="col">Método</th>
                    <th scope="col">Resultado</th>
                    <th scope="col">Cifrado</th>
                    <th scope="col">Disperso</th>
                    <th scope="col">Matching</th>
                    <th scope="col">Encabezado<br />oculto</th>
                    <th scope="col" className="num">Chi-cuadrado</th>
                    <th scope="col" className="num">Lectura<br />directa</th>
                    <th scope="col" className="num">RS (real)</th>
                    <th scope="col" className="num">PSNR</th>
                    <th scope="col" className="num">Tiempo</th>
                  </tr>
                </thead>
                <tbody>
                  {c.methods.map((m, i) => (
                    <tr key={m.id} className={m.id === "ours" ? "is-ours" : ""} style={{ "--d": `${i * 70}ms` } as CSSProperties}>
                      <th scope="row">
                        <div className="cmp-name">{m.name}</div>
                        <div className="small faint">{m.summary}</div>
                      </th>
                      <td><Verdict m={m} t={c.thresholds} /></td>
                      <td><Check ok={m.encrypted} /></td>
                      <td><Check ok={m.dispersed} /></td>
                      <td><Check ok={m.matching} /></td>
                      <td><Check ok={m.maskedHeader} /></td>
                      <td className={`num mono ${m.chi > c.thresholds.chi ? "is-hit" : ""}`}>{prob(m.chi)}</td>
                      <td className={`num mono ${m.readable > c.thresholds.readable ? "is-hit" : ""}`}>{pct(m.readable, 0)}</td>
                      <td className={`num mono ${m.rs > c.thresholds.rs ? "is-hit" : ""}`}>
                        {pct(m.rs)} <span className="faint">({pct(m.rsTruth)})</span>
                      </td>
                      <td className="num mono">{db(m.psnr)}</td>
                      <td className="num mono">{msFmt(m.ms)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <div className="detectors reveal">
              <article>
                <h3 className="title-3">Chi-cuadrado</h3>
                <p className="small muted">
                  Westfeld y Pfitzmann, sobre el primer {pct(c.thresholds.fraction, 0)} de la imagen. Escribir bits al azar con reemplazo iguala los pares (2k, 2k+1). Detectado si la probabilidad supera {num(c.thresholds.chi, 1)}.
                </p>
              </article>
              <article>
                <h3 className="title-3">Lectura directa</h3>
                <p className="small muted">
                  Leer los últimos bits en orden y ver si forman texto. El chi-cuadrado no ve el texto en claro (sus bits no son aleatorios), esto sí. Detectado sobre {pct(c.thresholds.readable, 0)} imprimible; al azar sale ~38 %.
                </p>
              </article>
              <article>
                <h3 className="title-3">Análisis RS</h3>
                <p className="small muted">
                  Fridrich, Goljan y Du: estima qué parte de la imagen lleva bits por reemplazo, estén donde estén. Entre paréntesis, la parte realmente usada. Detectado sobre {pct(c.thresholds.rs, 0)}. El matching no encaja en su modelo.
                </p>
              </article>
            </div>

            <section className="reveal">
              <h2 className="title-2 cmp-sub">Dónde mira el detector</h2>
              <LineChart
                xLabel="parte de la imagen leída en orden"
                yLabel="probabilidad chi-cuadrado"
                threshold={c.thresholds.chi}
                series={[
                  { label: "Portadora", values: c.coverCurve, tone: "faint", dash: "dotted" },
                  ...c.methods.map((m) => ({ label: m.name, values: m.curve, ...SERIES_STYLE[m.id]! })),
                ]}
              />
              <p className="caption">
                Con reemplazo en orden, la probabilidad se queda arriba mientras el detector lee la zona con mensaje y cae cuando la pasa: delata dónde está y cuánto mide. Disperso, nunca sube.
              </p>
            </section>

            <section className="reveal">
              <h2 className="title-2 cmp-sub">El plano LSB de cada uno</h2>
              <div className="lsb-grid">
                <figure>
                  <img src={pngUrl(c.coverLsbPng)} alt="Plano LSB de la portadora" className="pixelated" />
                  <figcaption className="small muted">Portadora</figcaption>
                </figure>
                {c.methods.map((m) => (
                  <figure key={m.id} className={m.id === "ours" ? "is-ours" : ""}>
                    <img src={pngUrl(m.lsbPng)} alt={`Plano LSB: ${m.name}`} className="pixelated" />
                    <figcaption className="small muted">{m.name}</figcaption>
                  </figure>
                ))}
              </div>
            </section>

            <section className="reveal">
              <h2 className="title-2 cmp-sub">Qué bits se escribieron</h2>
              <div className="bits-bars">
                {[{ id: "plain", name: "Texto original", written: c.plainText }, ...c.methods.map((m) => ({ id: m.id, name: m.name, written: m.written }))].map((row) => (
                  <div key={row.id} className={`bits-row ${row.id === "ours" ? "is-ours" : ""}`}>
                    <span className="bits-name small">{row.name}</span>
                    <span className="bits-track" aria-hidden>
                      <span style={{ width: `${(row.written.entropy / 8) * 100}%` }} />
                    </span>
                    <span className="mono small">{num(row.written.entropy, 2)} bits/byte · primer bit 0: {pct(row.written.topBitZero, 0)}</span>
                  </div>
                ))}
              </div>
              <p className="caption">
                Entropía de los bytes escritos (máximo 8). El texto en claro deja su huella; cifrado, es indistinguible del ruido natural de una foto.
              </p>
            </section>

            <Note tone="info">
              Que estos detectores no encuentren el nuestro no significa que nada lo encuentre: con tasas altas, los detectores modernos con redes neuronales encuentran cualquier variante de LSB. Esconder poco en imágenes con textura sigue siendo la mejor defensa.
            </Note>
          </div>
        )}
      </div>
    </main>
  );
}
