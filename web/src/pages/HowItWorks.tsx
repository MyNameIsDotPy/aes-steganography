import { useEffect, useMemo, useState, type CSSProperties, type ReactNode } from "react";
import { PageHeader } from "../components/Layout";
import { Button, Check, Hex, Note, PasswordInput, Segmented, Skeleton, Slider, Stat, TextInput } from "../components/ui";
import { BitStrip, IsoIcon, PayloadBar } from "../components/visuals";
import { api, type AesBlock, type Gcm, type Hide, type Keys, type Shuffle } from "../lib/api";
import { hexGroups, int, msFmt, num, pct } from "../lib/format";
import { useAsync, useRevealOnScroll } from "../lib/hooks";

const CHAPTERS = [
  { id: "lsb", title: "El bit menos significativo" },
  { id: "claves", title: "De la contraseña a las claves" },
  { id: "rondas", title: "Las llaves de ronda de AES" },
  { id: "permutacion", title: "Barajar con Fisher-Yates" },
  { id: "gcm", title: "Cifrar y firmar con GCM" },
  { id: "carga", title: "Qué se esconde y cómo se revela" },
];

function Chapter({ id, n, title, intro, children, icon }: { id: string; n: number; title: string; intro: ReactNode; children: ReactNode; icon: Parameters<typeof IsoIcon>[0]["kind"] }) {
  return (
    <section id={id} className="chapter">
      <header className="chapter-head reveal">
        <IsoIcon kind={icon} size={56} />
        <div>
          <div className="eyebrow">Capítulo {n}</div>
          <h2 className="title-2">{title}</h2>
        </div>
      </header>
      <div className="chapter-intro reveal">{intro}</div>
      <div className="chapter-demo card reveal">{children}</div>
    </section>
  );
}

export default function HowItWorks() {
  const [password, setPassword] = useState("faro del norte");
  const keys = useAsync<Keys>();
  const [active, setActive] = useState("lsb");
  useRevealOnScroll([keys.data]);

  useEffect(() => {
    void keys.run(() => api.keys(password));
  }, []);

  useEffect(() => {
    const observer = new IntersectionObserver(
      (entries) => {
        const visible = entries.filter((e) => e.isIntersecting).sort((a, b) => a.boundingClientRect.top - b.boundingClientRect.top);
        if (visible[0]) setActive(visible[0].target.id);
      },
      { rootMargin: "-30% 0px -60% 0px" },
    );
    CHAPTERS.forEach((c) => {
      const el = document.getElementById(c.id);
      if (el) observer.observe(el);
    });
    return () => observer.disconnect();
  }, []);

  return (
    <main className="how">
      <PageHeader eyebrow="Cómo funciona" title="Cada paso, con valores reales.">
        Seis capítulos, del bit a la imagen. Cada demostración llama al servidor, que usa el mismo código que esconde y revela. La contraseña del capítulo 2 alimenta los capítulos 3 y 4.
      </PageHeader>

      <div className="page how-layout">
        <nav className="toc" aria-label="Capítulos">
          <ol>
            {CHAPTERS.map((c, i) => (
              <li key={c.id}>
                <a href={`#${c.id}`} className={active === c.id ? "is-active" : ""}>
                  <span className="toc-n">{i + 1}</span>
                  {c.title}
                </a>
              </li>
            ))}
          </ol>
        </nav>

        <div className="chapters">
          <Chapter
            id="lsb"
            n={1}
            icon="layers"
            title="El bit menos significativo"
            intro={
              <p>
                Cada canal de color es un número de 0 a 255 guardado en 8 bits. El de la derecha vale solo 1: cambiarlo mueve el color un paso de 256. Hay dos formas de escribir ahí un bit, y no son iguales.
              </p>
            }
          >
            <LsbDemo />
          </Chapter>

          <Chapter
            id="claves"
            n={2}
            icon="key"
            title="De la contraseña a las claves"
            intro={
              <p>
                La contraseña nunca se usa como clave. Argon2id la estira (lento y con mucha memoria, a propósito) y HKDF-SHA256 la divide en tres claves independientes. Una segunda pasada de Argon2id con un salt fijo da la clave que esconde el salt.
              </p>
            }
          >
            <KeysDemo password={password} setPassword={setPassword} keys={keys} />
          </Chapter>

          <Chapter
            id="rondas"
            n={3}
            icon="cipher"
            title="Las llaves de ronda de AES"
            intro={
              <p>
                El orden de los bits sale de AES-256 en modo contador con <code>k_perm</code>. La clave se expande en 15 llaves de ronda; cada bloque del contador pasa por 14 rondas de sustitución, rotación, mezcla y XOR. Aquí se calcula a mano y se compara con el flujo que usa de verdad la permutación.
              </p>
            }
          >
            <AesDemo keyHex={keys.data?.kPerm} />
          </Chapter>

          <Chapter
            id="permutacion"
            n={4}
            icon="scatter"
            title="Barajar con Fisher-Yates"
            intro={
              <p>
                El flujo de AES-CTR baraja la lista de posiciones. En cada paso <i>i</i> se elige <i>j</i> entre <i>i</i> y el final (con muestreo por rechazo, para que todas tengan la misma probabilidad) y se intercambian. Barajar, y no sortear, garantiza que ninguna posición se use dos veces.
              </p>
            }
          >
            <ShuffleDemo keyHex={keys.data?.kPerm} />
          </Chapter>

          <Chapter
            id="gcm"
            n={5}
            icon="cipher"
            title="Cifrar y firmar con GCM"
            intro={
              <p>
                GCM cifra con un flujo de AES y firma con GHASH. El resultado no tiene patrones (en ASCII, el primer bit de cada byte es siempre 0; cifrado, no). El tag de 16 bytes cubre el texto y la versión del formato: un solo bit cambiado y el descifrado se niega.
              </p>
            }
          >
            <GcmDemo password={password} />
          </Chapter>

          <Chapter
            id="carga"
            n={6}
            icon="layers"
            title="Qué se esconde y cómo se revela"
            intro={
              <p>
                En la imagen no va solo el texto cifrado: también lo que el decodificador necesita para descifrarlo, y nada en un lugar fijo. Revelar es esconder al revés.
              </p>
            }
          >
            <PayloadDemo />
          </Chapter>
        </div>
      </div>
    </main>
  );
}

/* ------------------------------------------------------------ chapter 1 */

/** The ocean hue at brightness `v` (0-255), to show a one-step change. */
const oceanShade = (v: number) => `rgb(${Math.round(v * 0.324)}, ${Math.round(v * 0.775)}, ${v})`;

function LsbDemo() {
  const [value, setValue] = useState(182);
  const [bit, setBit] = useState<0 | 1>(1);
  const bits = value.toString(2).padStart(8, "0");
  const matches = (value & 1) === bit;
  const replaced = (value & ~1) | bit;
  const matchingOptions = matches ? [value] : value === 0 ? [1] : value === 255 ? [254] : [value - 1, value + 1];

  return (
    <div className="lsb-demo">
      <Slider label="Valor del canal" value={value} min={0} max={255} onChange={setValue} />
      <div className="byte" aria-label={`${value} en binario: ${bits}`}>
        {[...bits].map((b, i) => (
          <div key={i} className={`byte-cell ${i === 7 ? "is-lsb" : ""} ${b === "1" ? "is-one" : ""}`}>
            <span className="byte-bit">{b}</span>
            <span className="byte-weight">{2 ** (7 - i)}</span>
          </div>
        ))}
      </div>
      <Segmented
        label="Bit a escribir"
        value={String(bit)}
        onChange={(b) => setBit(Number(b) as 0 | 1)}
        options={[
          { value: "0", label: "Escribir un 0" },
          { value: "1", label: "Escribir un 1" },
        ]}
      />
      <div className="lsb-outcomes">
        <div className="outcome">
          <div className="eyebrow">Reemplazo</div>
          <div className="outcome-values mono">
            {value} → {replaced}
          </div>
          <p className="small muted">
            {replaced === value
              ? "Ya coincidía: no cambia."
              : value % 2 === 0
                ? "Los pares solo pueden subir. Esa asimetría es la huella que detecta el chi-cuadrado."
                : "Los impares solo pueden bajar. Esa asimetría es la huella que detecta el chi-cuadrado."}
          </p>
        </div>
        <div className="outcome is-ours">
          <div className="eyebrow">Matching ±1 (el nuestro)</div>
          <div className="outcome-values mono">
            {value} → {matchingOptions.join(" o ")}
          </div>
          <p className="small muted">
            {matches ? "Ya coincidía: no se toca. Pasa con la mitad de los bits cifrados." : "Se suma o resta 1 al azar. Al leer, el último bit es el correcto en ambos casos y la asimetría desaparece."}
          </p>
        </div>
        <div className="swatches" aria-hidden>
          <span style={{ background: oceanShade(value) } as CSSProperties} />
          <span style={{ background: oceanShade(matchingOptions[0]!) } as CSSProperties} />
          <span className="small faint">Intensidad {value} y {matchingOptions[0]}: el mismo color para el ojo.</span>
        </div>
      </div>
    </div>
  );
}

/* ------------------------------------------------------------ chapter 2 */

function KeysDemo({ password, setPassword, keys }: { password: string; setPassword: (p: string) => void; keys: ReturnType<typeof useAsync<Keys>> }) {
  const [fixedSalt, setFixedSalt] = useState(false);
  const [salt, setSalt] = useState("000102030405060708090a0b0c0d0e0f");
  const k = keys.data;
  return (
    <div className="keys-demo">
      <div className="demo-form">
        <PasswordInput value={password} onChange={setPassword} hint="Cambia una sola letra y vuelve a derivar: todas las claves cambian por completo." />
        <Segmented
          label="Salt"
          value={fixedSalt ? "fixed" : "random"}
          onChange={(v) => setFixedSalt(v === "fixed")}
          options={[
            { value: "random", label: "Salt al azar" },
            { value: "fixed", label: "Salt fijo" },
          ]}
        />
        {fixedSalt && <TextInput label="Salt (16 B en hexadecimal)" value={salt} onChange={setSalt} maxLength={32} />}
        <Button onClick={() => keys.run(() => api.keys(password, fixedSalt ? salt : undefined))} loading={keys.loading} disabled={!password}>
          Derivar claves
        </Button>
      </div>
      {keys.error && <Note>{keys.error}</Note>}
      {k ? (
        <div className={`keys-out ${keys.loading ? "is-stale" : ""}`}>
          <div className="stats-row is-compact">
            <Stat value={`${int(k.argon2.memoryKib / 1024)} MiB`} label={`Argon2id · ${k.argon2.passes} pasadas · ${k.argon2.lanes} carril`} />
            <Stat value={msFmt(k.deriveMs)} label="Argon2id + HKDF (con salt)" />
            <Stat value={msFmt(k.stage1Ms)} label="Argon2id con salt fijo (etapa 1)" />
          </div>
          <div className="keyflow">
            <Hex label={k.saltRandom ? "Salt (al azar)" : "Salt (fijo)"} value={k.salt} />
            <div className="keyflow-arrow" aria-hidden>
              Argon2id → HKDF-SHA256
            </div>
            <div className="hex-grid">
              <Hex label="k_aes · cifra con AES-256-GCM" value={k.kAes} />
              <Hex label="k_perm · elige dónde va cada bit" value={k.kPerm} />
              <Hex label="k_hdr · enmascara versión y longitud" value={k.kHdr} group={1} />
              <Hex label="Clave de etapa 1 · dónde va el salt" value={k.stage1Key} note="Solo depende de la contraseña: el decodificador la recalcula sin conocer el salt." />
            </div>
          </div>
        </div>
      ) : (
        <Skeleton height={260} />
      )}
    </div>
  );
}

/* ------------------------------------------------------------ chapter 3 */

type AesStep = "subBytes" | "shiftRows" | "mixColumns" | "output";

function StateGrid({ hex, highlight }: { hex: string; highlight?: string }) {
  const bytes = hexGroups(hex, 1);
  const prev = highlight ? hexGroups(highlight, 1) : [];
  // FIPS-197 order: byte i is row i % 4, column i / 4.
  const cells = Array.from({ length: 16 }, (_, k) => {
    const row = Math.floor(k / 4);
    const col = k % 4;
    return col * 4 + row;
  });
  return (
    <div className="state-grid">
      {cells.map((i) => (
        <span key={i} className={`state-cell mono ${prev[i] !== undefined && prev[i] !== bytes[i] ? "is-changed" : ""}`} style={{ "--d": `${i * 20}ms` } as CSSProperties}>
          {bytes[i]}
        </span>
      ))}
    </div>
  );
}

function AesDemo({ keyHex }: { keyHex?: string }) {
  const block = useAsync<AesBlock>();
  const [counter, setCounter] = useState(0);
  const [round, setRound] = useState(1);
  const [step, setStep] = useState<AesStep>("output");

  useEffect(() => {
    if (keyHex) void block.run(() => api.aesBlock({ keyHex, counter }));
  }, [keyHex, counter]);

  const b = block.data;
  const r = b?.rounds[round];
  const previous = b?.rounds[round - 1];
  const steps: { value: AesStep; label: string }[] = [
    { value: "subBytes", label: "SubBytes" },
    { value: "shiftRows", label: "ShiftRows" },
    ...(round < 14 ? [{ value: "mixColumns" as AesStep, label: "MixColumns" }] : []),
    { value: "output", label: "AddRoundKey" },
  ];
  const shown = r ? (step === "mixColumns" && !r.mixColumns ? r.output : (r[step] ?? r.output)) : "";
  const before = r
    ? step === "subBytes"
      ? previous?.output
      : step === "shiftRows"
        ? (r.subBytes ?? undefined)
        : step === "mixColumns"
          ? (r.shiftRows ?? undefined)
          : (r.mixColumns ?? r.shiftRows ?? undefined)
    : undefined;

  if (!keyHex) return <Skeleton height={320} />;
  return (
    <div className="aes-demo">
      {block.error && <Note>{block.error}</Note>}
      {b ? (
        <>
          <div className="aes-keys">
            <div className="small muted">15 llaves de ronda de k_perm (expansión de clave AES-256)</div>
            <ol className="round-keys mono">
              {b.roundKeys.map((k, i) => (
                <li key={i} className={i === round ? "is-active" : ""}>
                  <button type="button" onClick={() => setRound(Math.max(1, i))}>
                    <span className="rk-n">{i}</span>
                    {hexGroups(k, 4).join(" ")}
                  </button>
                </li>
              ))}
            </ol>
          </div>
          <div className="aes-rounds">
            <Slider label="Bloque del contador" value={counter} min={0} max={64} onChange={setCounter} format={(v) => `#${v}`} />
            <Slider label="Ronda" value={round} min={1} max={14} onChange={(v) => { setRound(v); if (v === 14 && step === "mixColumns") setStep("output"); }} format={(v) => `${v} de 14`} />
            <Segmented label="Paso de la ronda" value={step} onChange={setStep} options={steps} />
            <div className="aes-state">
              <div>
                <div className="small faint">Antes</div>
                {before ? <StateGrid hex={before} /> : <StateGrid hex={b.counterBlock} />}
              </div>
              <div className="aes-arrow" aria-hidden>→</div>
              <div>
                <div className="small faint">Después</div>
                <StateGrid hex={shown} highlight={before} key={`${round}-${step}`} />
              </div>
            </div>
            <div className="aes-result">
              <Hex label={`Salida del bloque #${counter} tras 14 rondas`} value={b.output} />
              <Hex label="Mismo bloque leído del KeyStream real" value={b.keystream} />
              <div className={`match ${b.matches ? "is-ok" : ""}`}>
                <Check ok={b.matches} /> {b.matches ? "Coinciden: estas rondas son exactamente las que ordenan los bits." : "No coinciden"}
              </div>
            </div>
          </div>
        </>
      ) : (
        <Skeleton height={320} />
      )}
    </div>
  );
}

/* ------------------------------------------------------------ chapter 4 */

function ShuffleDemo({ keyHex }: { keyHex?: string }) {
  const shuffle = useAsync<Shuffle>();
  const [len, setLen] = useState(8);
  const [take, setTake] = useState(4);
  const [step, setStep] = useState(0);
  const [playing, setPlaying] = useState(false);

  useEffect(() => {
    if (!keyHex) return;
    setStep(0);
    setPlaying(false);
    void shuffle.run(() => api.shuffle({ keyHex, len, take: Math.min(take, len) }));
  }, [keyHex, len, take]);

  const s = shuffle.data;
  const total = s?.steps.length ?? 0;
  useEffect(() => {
    if (!playing) return;
    if (step >= total) {
      setPlaying(false);
      return;
    }
    const t = setTimeout(() => setStep((x) => x + 1), 1100);
    return () => clearTimeout(t);
  }, [playing, step, total]);

  const cells = useMemo(() => (step === 0 || !s ? Array.from({ length: len }, (_, i) => i) : s.steps[step - 1]!.cells), [s, step, len]);
  const current = s && step > 0 ? s.steps[step - 1] : undefined;
  // Position of each value, for the swap animation.
  const slot = new Map(cells.map((v, i) => [v, i]));

  if (!keyHex) return <Skeleton height={260} />;
  return (
    <div className="shuffle-demo">
      <div className="demo-form is-row">
        <Slider label="Posiciones (N)" value={len} min={4} max={16} onChange={(v) => { setLen(v); setTake((t) => Math.min(t, v)); }} />
        <Slider label="Bits a ubicar" value={Math.min(take, len)} min={1} max={len} onChange={setTake} />
      </div>
      {shuffle.error && <Note>{shuffle.error}</Note>}
      {s && (
        <>
          <div className="fy" style={{ "--n": len } as CSSProperties} aria-live="polite">
            {Array.from({ length: len }, (_, value) => {
              const at = slot.get(value) ?? value;
              const fixed = at < step;
              const isI = current && at === current.i;
              const isJ = current && at === current.j;
              return (
                <span
                  key={value}
                  className={`fy-cell ${fixed ? "is-fixed" : ""} ${isI || isJ ? "is-swap" : ""}`}
                  style={{ "--at": at } as CSSProperties}
                >
                  {value}
                </span>
              );
            })}
          </div>
          <div className="fy-index small faint" style={{ "--n": len } as CSSProperties}>
            {Array.from({ length: len }, (_, i) => (
              <span key={i}>{i}</span>
            ))}
          </div>
          <p className="fy-caption">
            {step === 0
              ? `Inicio: los ${len} índices en orden. Cada uno es un canal de color: índice = (y · ancho + x) · 3 + canal.`
              : current!.i === current!.j
                ? `Paso i = ${current!.i}: sale j = ${current!.j}. j = i, la celda se queda igual.`
                : `Paso i = ${current!.i}: sale j = ${current!.j} (entre ${current!.i} y ${len - 1}). Se intercambian las celdas ${current!.i} y ${current!.j}.`}
          </p>
          <div className="fy-controls">
            <Button variant="secondary" onClick={() => setStep((x) => Math.max(0, x - 1))} disabled={step === 0}>
              Anterior
            </Button>
            <Button onClick={() => (step >= total ? (setStep(0), setPlaying(true)) : setPlaying((p) => !p))}>
              {playing ? "Pausa" : step >= total ? "Repetir" : "Reproducir"}
            </Button>
            <Button variant="secondary" onClick={() => setStep((x) => Math.min(total, x + 1))} disabled={step >= total}>
              Siguiente
            </Button>
          </div>
          {step >= total && (
            <Note tone="info">
              Resultado: los bits 0 a {total - 1} del mensaje van a las posiciones {s.positions.join(", ")}. Se detiene cuando hay tantas celdas fijas como bits.
            </Note>
          )}
          <Hex label="Primeros 32 B del flujo AES-CTR(k_perm) que eligieron cada j" value={s.keystream} />
        </>
      )}
    </div>
  );
}

/* ------------------------------------------------------------ chapter 5 */

function GcmDemo({ password }: { password: string }) {
  const [text, setText] = useState("Hola, esto es texto en claro.");
  const [flip, setFlip] = useState(0);
  const gcm = useAsync<Gcm>();
  const tampered = useAsync<Gcm>();
  const g = gcm.data;
  const totalBits = g ? (g.ciphertext.length / 2 + 16) * 8 : 0;

  useEffect(() => {
    void gcm.run(() => api.gcm({ password: password || "x", text }));
  }, []);

  return (
    <div className="gcm-demo">
      <div className="demo-form">
        <TextInput label="Mensaje" value={text} onChange={setText} maxLength={400} />
        <Button onClick={() => { tampered.reset(); void gcm.run(() => api.gcm({ password: password || "x", text })); }} loading={gcm.loading} disabled={!text}>
          Cifrar
        </Button>
      </div>
      {gcm.error && <Note>{gcm.error}</Note>}
      {g ? (
        <>
          <BitStrip bits={g.plainBits} mark8 label={<>Texto en claro · el primer bit de cada byte (marcado) es <b>0</b> en el {pct(g.plainStats.topBitZero, 0)} de los bytes</>} />
          <BitStrip bits={g.cipherBits} mark8 label={<>Cifrado · primer bit 0 en el {pct(g.cipherStats.topBitZero, 0)}, como al azar</>} />
          <div className="stats-row is-compact">
            <Stat value={`${num(g.plainStats.entropy, 2)} → ${num(g.cipherStats.entropy, 2)}`} label="entropía (bits por byte, máx. 8)" />
            <Stat value={`${pct(g.plainStats.ones)} → ${pct(g.cipherStats.ones)}`} label="proporción de unos" />
            <Stat value={<Check ok={g.roundtrip} />} label="descifra y verifica el tag" />
          </div>
          <div className="hex-grid">
            <Hex label="Nonce (12 B al azar)" value={g.nonce} />
            <Hex label="Texto cifrado" value={g.ciphertext} />
            <Hex label="Tag (16 B)" value={g.tag} />
          </div>
          <div className="tamper-gcm">
            <Slider label="Bit a invertir" value={Math.min(flip, totalBits - 1)} min={0} max={Math.max(0, totalBits - 1)} onChange={setFlip} format={(v) => `${v} (${v >= totalBits - 128 ? "en el tag" : "en el texto cifrado"})`} />
            <Button variant="secondary" onClick={() => tampered.run(() => api.gcm({ password: password || "x", text, flipBit: flip }))} loading={tampered.loading}>
              Invertir y descifrar
            </Button>
            {tampered.data?.flipped && (
              <Note tone={tampered.data.flipped.accepted ? "ok" : "error"}>
                {tampered.data.flipped.accepted ? "Aceptado (no debería pasar nunca)." : `Rechazado: «${tampered.data.flipped.error?.replace(/\.$/, "")}». El descifrado se detiene sin devolver nada.`}
                <br />
                <span className="small">Se cifró de nuevo con otro nonce y salt: cada cifrado es distinto aunque el texto sea igual.</span>
              </Note>
            )}
          </div>
        </>
      ) : (
        <Skeleton height={260} />
      )}
    </div>
  );
}

/* ------------------------------------------------------------ chapter 6 */

function PayloadDemo() {
  const hide = useAsync<Hide>();
  useEffect(() => {
    void hide.run(() =>
      api.hide({ cover: { sample: { seed: 3, width: 320, height: 200 } }, password: "faro del norte", text: "Nos vemos a las nueve.", detail: true, firstBits: 1 }),
    );
  }, []);
  const d = hide.data?.detail;
  return (
    <div className="payload-demo">
      {d ? <PayloadBar layout={d.layout} /> : <Skeleton height={120} />}
      <div className="steps-cols">
        <div>
          <h3 className="title-3">Esconder</h3>
          <ol className="steps">
            <li>Generar un salt de 16 B al azar.</li>
            <li>Con la contraseña y el salt fijo de la aplicación, calcular las posiciones de la etapa 1 y escribir ahí el salt.</li>
            <li>Argon2id con el salt da la clave maestra; HKDF la divide en k_aes, k_perm y k_hdr.</li>
            <li>Cifrar con AES-256-GCM usando k_aes, un nonce al azar y la versión como AAD.</li>
            <li>Armar el encabezado (versión y longitud) y enmascararlo con k_hdr.</li>
            <li>Barajar las posiciones restantes con AES-CTR(k_perm) y tomar tantas como bits.</li>
            <li>Escribir cada bit con LSB matching y guardar como PNG.</li>
          </ol>
        </div>
        <div>
          <h3 className="title-3">Revelar</h3>
          <ol className="steps">
            <li>Recalcular las posiciones de la etapa 1 y leer el salt.</li>
            <li>Derivar las mismas tres claves.</li>
            <li>Leer los 40 bits del encabezado y quitarles la máscara.</li>
            <li>
              <span>
                <b>Validación temprana:</b> si la versión no es 1 o la longitud no cabe, abortar.
              </span>
            </li>
            <li>Leer nonce, texto cifrado y tag, y descifrar.</li>
            <li>Si el tag no coincide, abortar. Si coincide, entregar el mensaje.</li>
          </ol>
        </div>
      </div>
      {d && (
        <p className="small muted">
          En este ejemplo («Nos vemos a las nueve.», {d.layout[3]?.bytes} B): el encabezado en claro es <span className="mono">{d.header}</span> y en la imagen queda como <span className="mono">{d.maskedHeader}</span>.
        </p>
      )}
    </div>
  );
}
