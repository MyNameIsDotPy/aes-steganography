import { useEffect, useRef, useState } from "react";
import { CoverPicker, sceneCover, type Cover } from "../components/CoverPicker";
import { PageHeader } from "../components/Layout";
import { Button, Note, PasswordInput, Segmented, Slider, Stat, TextInput } from "../components/ui";
import { Meter } from "../components/visuals";
import { api, type Hide, type Inspect, type Reveal, type Tamper } from "../lib/api";
import { download, fileToBase64 } from "../lib/files";
import { bytes, db, int, msFmt, pct, pngUrl } from "../lib/format";
import { useAsync } from "../lib/hooks";

interface StegoImage {
  png: string;
  label: string;
  /** Share of the color values the message uses, when we made it here. */
  usedShare?: number;
}

export default function Playground() {
  // ---- hide
  const [cover, setCover] = useState<Cover>(() => sceneCover(21));
  const [kind, setKind] = useState<"text" | "file">("text");
  const [text, setText] = useState("La reunión es el jueves a las 7. No traigas el teléfono.");
  const [file, setFile] = useState<{ name: string; size: number; b64: string } | null>(null);
  const [password, setPassword] = useState("");
  const info = useAsync<Inspect>();
  const hidden = useAsync<Hide>();

  // ---- reveal
  const [target, setTarget] = useState<StegoImage | null>(null);
  const [revealPassword, setRevealPassword] = useState("");
  const [flips, setFlips] = useState(10);
  const revealed = useAsync<Reveal>();
  const tampered = useAsync<Tamper>();
  const revealFile = useRef<HTMLInputElement>(null);
  const [fileName, setFileName] = useState("mensaje.bin");

  useEffect(() => {
    void info.run((signal) => api.inspect(cover.source, signal));
  }, [cover]);

  const messageBytes = kind === "text" ? new TextEncoder().encode(text).length : (file?.size ?? 0);
  const capacity = info.data?.capacityBytes ?? 0;
  const fits = messageBytes <= capacity;
  const canHide = password.length > 0 && messageBytes > 0 && fits && !info.loading;

  async function hide() {
    const result = await hidden.run(() =>
      api.hide(
        kind === "text"
          ? { cover: cover.source, password, text }
          : { cover: cover.source, password, dataB64: file!.b64 },
      ),
    );
    if (result) {
      setTarget({
        png: result.stegoPng,
        label: "La imagen que acabas de crear",
        usedShare: result.usedBits / result.capacityBits,
      });
      setFileName(kind === "file" && file ? file.name : "mensaje.txt");
      revealed.reset();
      tampered.reset();
    }
  }

  async function reveal() {
    if (!target) return;
    await revealed.run(() => api.reveal(target.png, revealPassword));
  }

  async function tamper() {
    if (!target) return;
    const result = await tampered.run(() => api.tamper(target.png, flips));
    if (result) {
      setTarget({ ...target, png: result.png, label: `Alterada: ${int(flips)} bits invertidos al azar` });
      revealed.reset();
    }
  }

  return (
    <main className="playground">
      <PageHeader eyebrow="Playground" title="Esconde, descarga, revela.">
        Todo pasa en el servidor con el mismo código que usa la herramienta de línea de comandos. La imagen viaja como archivo PNG: si la recomprimes (WhatsApp, JPEG…) el mensaje se pierde.
      </PageHeader>

      <div className="page play-grid">
        <section className="card play-card">
          <header className="play-head">
            <span className="step-num">1</span>
            <div>
              <h2 className="title-3">Esconder</h2>
              <p className="small muted">Elige la portadora, el mensaje y una contraseña.</p>
            </div>
          </header>

          <CoverPicker value={cover} onChange={setCover} compact />

          <Segmented
            label="Tipo de mensaje"
            value={kind}
            onChange={setKind}
            options={[
              { value: "text", label: "Texto" },
              { value: "file", label: "Archivo" },
            ]}
          />
          {kind === "text" ? (
            <TextInput label="Mensaje" value={text} onChange={setText} multiline />
          ) : (
            <label className="dropzone is-small">
              <span className="dropzone-title">{file ? `${file.name} · ${bytes(file.size)}` : "Elige un archivo"}</span>
              <span className="small faint">Cualquier tipo; tiene que caber en la imagen.</span>
              <input
                type="file"
                hidden
                onChange={async (e) => {
                  const f = e.target.files?.[0];
                  if (f) setFile({ name: f.name, size: f.size, b64: await fileToBase64(f) });
                }}
              />
            </label>
          )}

          {capacity > 0 && <Meter value={messageBytes} max={capacity} label={`${bytes(messageBytes)} de ${bytes(capacity)} disponibles`} />}
          {!fits && <Note>No cabe: usa una imagen más grande o un mensaje más corto.</Note>}

          <PasswordInput value={password} onChange={setPassword} hint="Sin ella no se puede revelar. No hay recuperación." />
          <Button onClick={hide} loading={hidden.loading} disabled={!canHide} size="l">
            Esconder
          </Button>
          {hidden.error && <Note>{hidden.error}</Note>}

          {hidden.data && (
            <div className="play-result">
              <img src={pngUrl(hidden.data.stegoPng)} alt="Imagen con el mensaje" />
              <div className="stats-row is-compact">
                <Stat value={int(hidden.data.changed)} label="valores cambiados" />
                <Stat value={db(hidden.data.psnr)} label="PSNR" />
                <Stat value={msFmt(hidden.data.hideMs)} label="tiempo" />
              </div>
              <Button variant="secondary" onClick={() => download(hidden.data!.stegoPng, "estego.png", "image/png")}>
                Descargar PNG
              </Button>
            </div>
          )}
        </section>

        <section className="card play-card">
          <header className="play-head">
            <span className="step-num">2</span>
            <div>
              <h2 className="title-3">Revelar</h2>
              <p className="small muted">Con la imagen recién creada o con un PNG tuyo.</p>
            </div>
          </header>

          {target ? (
            <figure className="play-target">
              <img src={pngUrl(target.png)} alt={target.label} />
              <figcaption className="small muted">{target.label}</figcaption>
            </figure>
          ) : (
            <p className="muted small empty">Todavía no hay imagen. Esconde algo a la izquierda o sube un PNG.</p>
          )}
          <Button variant="secondary" onClick={() => revealFile.current?.click()}>
            Subir un PNG estego
          </Button>
          <input
            ref={revealFile}
            type="file"
            accept="image/png"
            hidden
            onChange={async (e) => {
              const f = e.target.files?.[0];
              if (!f) return;
              // Sent byte for byte: re-encoding could alter the hidden bits.
              setTarget({ png: await fileToBase64(f), label: `${f.name} · ${bytes(f.size)}` });
              setFileName("mensaje.bin");
              revealed.reset();
            }}
          />

          <PasswordInput label="Contraseña para revelar" value={revealPassword} onChange={setRevealPassword} />
          <Button onClick={reveal} loading={revealed.loading} disabled={!target || !revealPassword} size="l">
            Revelar
          </Button>

          {revealed.error && (
            <Note>
              <b>{revealed.error}</b>
              <br />
              <span className="small">El servidor no distingue entre ambos casos a propósito, para no dar pistas.</span>
            </Note>
          )}
          {revealed.data && (
            <div className="revealed">
              <Note tone="ok">
                Tag verificado · {bytes(revealed.data.bytes)} en {msFmt(revealed.data.revealMs)}
              </Note>
              {revealed.data.text !== null && kind === "text" ? (
                <blockquote className="message">{revealed.data.text}</blockquote>
              ) : (
                <Button variant="secondary" onClick={() => download(revealed.data!.dataB64, fileName)}>
                  Descargar {fileName}
                </Button>
              )}
            </div>
          )}

          <div className="tamper">
            <h3 className="title-3">3 · Alterar la imagen</h3>
            <p className="small muted">Invierte el último bit de valores al azar, como haría una recompresión o un atacante. Luego intenta revelar.</p>
            <Slider label="Bits a invertir" value={flips} min={1} max={1000} onChange={setFlips} format={(v) => int(v)} />
            <Button variant="secondary" onClick={tamper} loading={tampered.loading} disabled={!target}>
              Alterar
            </Button>
            {target?.usedShare !== undefined && (
              <p className="small muted">
                El mensaje ocupa {pct(target.usedShare, 2)} de los valores. Probabilidad de que al menos uno de {int(flips)} cambios lo toque:{" "}
                <b>{pct(1 - Math.pow(1 - target.usedShare, flips))}</b>. Si no lo toca, revelar sigue funcionando; si lo toca, el tag lo detecta.
              </p>
            )}
            {tampered.data && (
              <p className="small muted">
                Bits invertidos en {tampered.data.flipped.slice(0, 3).map((f) => `(${f.x}, ${f.y})`).join(", ")}
                {tampered.data.flipped.length > 3 ? "…" : ""}. Ahora intenta revelar.
              </p>
            )}
            {tampered.error && <Note>{tampered.error}</Note>}
          </div>
        </section>
      </div>
    </main>
  );
}
