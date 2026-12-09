import { useEffect, useMemo, useState } from "react";
import { CoverPicker, sceneCover, type Cover } from "../components/CoverPicker";
import { PageHeader } from "../components/Layout";
import { Hex, Link, Note, PasswordInput, Segmented, Skeleton, Slider, Stat } from "../components/ui";
import { ImageCompare, LineChart, PayloadBar, PixelGrid, PositionMap } from "../components/visuals";
import { api, type Hide, type Inspect } from "../lib/api";
import { bytes, db, int, msFmt, num, pct, pngUrl, prob } from "../lib/format";
import { useAsync, useDebounced } from "../lib/hooks";

type Tab = "view" | "zoom" | "lsb" | "positions" | "payload" | "detector";

const TABS: { value: Tab; label: string }[] = [
  { value: "view", label: "Vista" },
  { value: "zoom", label: "De cerca" },
  { value: "lsb", label: "Plano LSB" },
  { value: "positions", label: "Posiciones" },
  { value: "payload", label: "Qué se esconde" },
  { value: "detector", label: "Detector" },
];

export default function Explore() {
  const [cover, setCover] = useState<Cover>(() => sceneCover(7));
  const [size, setSize] = useState(14000);
  const [password, setPassword] = useState("muelle-9");
  const [tab, setTab] = useState<Tab>("view");
  const info = useAsync<Inspect>();
  const result = useAsync<Hide>();

  const capacity = info.data?.capacityBytes ?? 0;
  // Memoized so the debounce only fires when an input really changes.
  const params = useMemo(() => ({ cover, size: Math.min(size, capacity), password }), [cover, size, capacity, password]);
  const request = useDebounced(params, 350);

  useEffect(() => {
    void info.run((signal) => api.inspect(cover.source, signal));
  }, [cover]);

  useEffect(() => {
    if (!capacity || !request.password) return;
    void result.run((signal) =>
      api.hide(
        { cover: request.cover.source, password: request.password, randomBytes: request.size, detail: true, firstBits: 400 },
        signal,
      ),
    );
  }, [request, capacity]);

  const r = result.data;
  const d = r?.detail;

  return (
    <main className="explore">
      <PageHeader eyebrow="Explorar" title="Mira qué cambia, y dónde.">
        Elige una portadora y cuánto esconder. El servidor cifra bytes aleatorios de ese tamaño, los reparte con tu contraseña y te devuelve cada capa del resultado.
      </PageHeader>

      <div className="page workspace">
        <aside className="controls card">
          <CoverPicker value={cover} onChange={setCover} compact />
          <Slider
            label="Tamaño del mensaje"
            value={Math.min(size, capacity || size)}
            min={0}
            max={Math.max(capacity, 1)}
            step={Math.max(1, Math.round(capacity / 400))}
            onChange={setSize}
            format={(v) => `${bytes(v)} · ${capacity ? pct(v / capacity) : "–"}`}
          />
          <PasswordInput value={password} onChange={setPassword} hint="Cambia una letra: cambian las claves y todas las posiciones." />
          {info.data && (
            <div className="controls-meta small muted">
              Capacidad: <b>{bytes(info.data.capacityBytes)}</b> ({int(info.data.capacityBits)} bits, menos 49 B fijos)
            </div>
          )}
          {info.error && <Note>{info.error}</Note>}
          <div className={`run-state small ${result.loading ? "is-busy" : ""}`} aria-live="polite">
            <span className="live-dot" aria-hidden />
            {result.loading ? "Calculando en el servidor…" : r ? `Listo en ${msFmt(r.hideMs)}` : "Esperando…"}
          </div>
        </aside>

        <section className="results">
          {result.error && <Note>{result.error}</Note>}
          {r && (
            <div className="stats-row">
              <Stat value={int(r.usedBits)} label={`bits escritos (${pct(r.usedBits / r.capacityBits)} de la capacidad)`} />
              <Stat value={pct(r.changed / Math.max(r.usedBits, 1))} label="de los valores usados cambió" />
              <Stat value={db(r.psnr)} label={`PSNR · ${db(r.psnrUsed)} solo en los usados`} />
              <Stat value={prob(d?.detector.stego.all ?? 0)} label="chi-cuadrado (10 % inicial)" accent />
            </div>
          )}

          <Segmented label="Vista del resultado" value={tab} onChange={setTab} options={TABS} />

          <div className={`panel ${result.loading ? "is-stale" : ""}`} key={tab}>
            {!d ? (
              <Skeleton height={420} />
            ) : tab === "view" ? (
              <>
                <ImageCompare before={cover.preview} after={pngUrl(r!.stegoPng)} beforeLabel="Original" afterLabel={`Con ${bytes(r!.dataBytes)} cifrados`} />
                <p className="caption">Desliza para comparar. Ningún valor se movió más de 1 de 256; el ojo no puede verlo.</p>
              </>
            ) : tab === "zoom" ? (
              <>
                <PixelGrid before={d.zoom.before} after={d.zoom.after} width={d.zoom.width} />
                <p className="caption">
                  Bloque de {d.zoom.width} × {d.zoom.height} píxeles en ({d.zoom.x}, {d.zoom.y}): el de más cambios en el canal verde. Pasa el cursor sobre un valor para ver el antes y el después.
                </p>
              </>
            ) : tab === "lsb" ? (
              <>
                <div className="triptych">
                  <figure>
                    <img src={pngUrl(d.lsbCoverPng)} alt="Plano LSB original" className="pixelated" />
                    <figcaption className="small muted">Plano LSB original (verde)</figcaption>
                  </figure>
                  <figure>
                    <img src={pngUrl(d.lsbStegoPng)} alt="Plano LSB estego" className="pixelated" />
                    <figcaption className="small muted">Plano LSB estego</figcaption>
                  </figure>
                  <figure>
                    <img src={pngUrl(d.diffPng)} alt="Valores cambiados" className="pixelated" />
                    <figcaption className="small muted">
                      Cambios: claro +1 ({int(d.diffStats.plusOne)}), océano −1 ({int(d.diffStats.minusOne)})
                    </figcaption>
                  </figure>
                </div>
                <p className="caption">
                  El plano LSB pinta claro cada último bit en 1 y oscuro cada 0. Los cambios se reparten por toda la imagen, sin formar ninguna figura; las franjas naturales del cielo se conservan.
                </p>
              </>
            ) : tab === "positions" ? (
              <>
                <PositionMap image={cover.preview} positions={d.positions} width={r!.width} height={r!.height} />
                <p className="caption">
                  Dónde cayeron los primeros {d.positions.length} bits, del más intenso al más tenue según su orden. Los bits 0 a 7 están numerados: los primeros 128 son el salt (etapa 1). No hay patrón que permita adivinar el siguiente.
                </p>
              </>
            ) : tab === "payload" ? (
              <>
                <PayloadBar layout={d.layout} />
                <div className="hex-grid">
                  <Hex label="Salt (etapa 1)" value={d.salt} note="Al azar en cada escondido. Argon2id lo necesita, por eso va primero." />
                  <Hex label="Encabezado en claro" value={d.header} note={`Versión ${parseInt(d.header.slice(0, 2), 16)} · longitud ${int(parseInt(d.header.slice(2), 16))} B`} group={1} />
                  <Hex label="Encabezado escrito (XOR k_hdr)" value={d.maskedHeader} group={1} note="Sin la contraseña no se sabe ni cuánto mide el mensaje." />
                  <Hex label="Nonce" value={d.nonce} note="12 B al azar; nunca se repite con la misma clave." />
                  <Hex label={`Texto cifrado (primeros ${d.ciphertextPreview.length / 2} de ${int(d.ciphertextBytes)} B)`} value={d.ciphertextPreview} />
                  <Hex label="Tag GCM" value={d.tag} note="Firma todo: un bit alterado y el descifrado se niega." />
                </div>
                <details className="disclosure">
                  <summary>Claves derivadas de esta contraseña (solo para aprender)</summary>
                  <div className="hex-grid">
                    <Hex label="Clave de etapa 1 (Argon2id con salt fijo)" value={d.stage1Key} />
                    <Hex label="k_aes" value={d.kAes} />
                    <Hex label="k_perm" value={d.kPerm} />
                    <Hex label="k_hdr" value={d.kHdr} group={1} />
                  </div>
                </details>
                <p className="caption">
                  Bits escritos: {pct(d.writtenBits.ones)} son 1, entropía {num(d.writtenBits.entropy, 3)} bits por byte. Indistinguible de ruido.
                </p>
              </>
            ) : (
              <>
                <LineChart
                  xLabel="parte de la imagen leída"
                  yLabel="probabilidad de mensaje"
                  threshold={0.5}
                  series={[
                    { label: "Original", values: d.curve.cover, tone: "faint", dash: "dashed" },
                    { label: "Estego (nuestro)", values: d.curve.stego, tone: "ocean", strong: true },
                  ]}
                />
                <div className="stats-row is-compact">
                  <Stat value={prob(d.detector.cover.all)} label="original · 10 % inicial" />
                  <Stat value={prob(d.detector.stego.all)} label="estego · 10 % inicial" accent />
                  <Stat value={`${prob(d.detector.stego.r)} · ${prob(d.detector.stego.g)} · ${prob(d.detector.stego.b)}`} label="estego por canal R · G · B" />
                </div>
                <p className="caption">
                  El ataque chi-cuadrado de Westfeld y Pfitzmann mide si los pares de valores (2k, 2k+1) se igualaron. Cerca de 1 significa mensaje. Compara con otros métodos en <Link href="/comparar">Comparar</Link>.
                </p>
              </>
            )}
          </div>
        </section>
      </div>
    </main>
  );
}
