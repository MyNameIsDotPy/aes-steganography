import { useEffect, useState } from "react";
import { IsoIcon, IsoStack } from "../components/visuals";
import { ButtonLink, Link, Note, SectionHead, Skeleton, Stat } from "../components/ui";
import { api, sampleUrl, type Hide } from "../lib/api";
import { db, int, msFmt, pct, pngUrl, prob } from "../lib/format";
import { useAsync, useRevealOnScroll } from "../lib/hooks";

const DEMO = { seed: 7, width: 640, height: 400 };
const DEMO_TEXT = "Nos vemos a las nueve en el muelle. Trae el mapa.";

const PIECES = [
  {
    icon: "cipher" as const,
    eyebrow: "Qué se escribe",
    title: "AES-256-GCM",
    text: "El mensaje se cifra y se firma antes de tocar la imagen. Lo que se esconde no se distingue de bits al azar, y cualquier cambio rompe el tag.",
  },
  {
    icon: "scatter" as const,
    eyebrow: "Dónde se escribe",
    title: "Permutación con AES-CTR",
    text: "Las 15 llaves de ronda de k_perm generan un flujo que baraja todas las posiciones con Fisher-Yates. Sin la contraseña, el orden es impredecible.",
  },
  {
    icon: "layers" as const,
    eyebrow: "Cómo se escribe",
    title: "LSB matching ±1",
    text: "Cada bit vive en el último bit de un canal de color. Si no coincide, el valor sube o baja 1 al azar: invisible para el ojo y sin la asimetría del reemplazo.",
  },
];

const SECTIONS = [
  { href: "/explorar", icon: "layers" as const, title: "Explorar", text: "Cambia el tamaño del mensaje y mira, píxel a píxel, qué cambia y dónde." },
  { href: "/playground", icon: "play" as const, title: "Playground", text: "Esconde tu propio texto o archivo, descarga la imagen y revélalo. O altérala y mira cómo falla." },
  { href: "/como-funciona", icon: "book" as const, title: "Cómo funciona", text: "Cada paso con valores reales: claves, llaves de ronda, Fisher-Yates y el tag de GCM." },
  { href: "/comparar", icon: "compare" as const, title: "Comparar", text: "Cinco formas de esconder lo mismo frente a tres detectores reales. La nuestra incluida." },
];

export default function Landing() {
  const demo = useAsync<Hide>();
  const [spread, setSpread] = useState(false);
  useRevealOnScroll([demo.data]);

  useEffect(() => {
    void demo
      .run((signal) =>
        api.hide(
          { cover: { sample: DEMO }, password: `demo-${crypto.randomUUID()}`, text: DEMO_TEXT, detail: true, firstBits: 400 },
          signal,
        ),
      )
      .then((r) => r && setTimeout(() => setSpread(true), 500));
    // One real run when the page opens.
  }, []);

  const d = demo.data;
  return (
    <main>
      <section className="hero">
        <div className="page hero-inner">
          <div className="hero-copy">
            <div className="eyebrow reveal">Esteganografía con AES</div>
            <h1 className="display reveal" style={{ "--delay": "80ms" } as React.CSSProperties}>
              Un mensaje cifrado, escondido donde nadie mira.
            </h1>
            <p className="lead reveal" style={{ "--delay": "160ms" } as React.CSSProperties}>
              AES decide qué se escribe, la permutación decide dónde y LSB decide cómo. Las dos primeras dependen de tu contraseña: sin ella, no se puede repetir ninguna.
            </p>
            <div className="hero-cta reveal" style={{ "--delay": "240ms" } as React.CSSProperties}>
              <ButtonLink href="/playground" size="l">
                Probarlo ahora
              </ButtonLink>
              <ButtonLink href="/como-funciona" variant="secondary" size="l">
                Cómo funciona
              </ButtonLink>
            </div>
          </div>

          <div className="hero-visual" onMouseEnter={() => setSpread(true)}>
            {d?.detail ? (
              <IsoStack
                spread={spread}
                layers={[
                  { src: sampleUrl(DEMO.seed, DEMO.width, DEMO.height), label: "Portadora" },
                  { src: pngUrl(d.detail.lsbStegoPng), label: "Plano LSB" },
                  { src: pngUrl(d.detail.diffPng), label: `${int(d.changed)} valores cambiados` },
                  { src: pngUrl(d.stegoPng), label: "Imagen estego" },
                ]}
              />
            ) : demo.error ? (
              <Note>{demo.error}</Note>
            ) : (
              <Skeleton height={420} className="hero-skeleton" />
            )}
          </div>
        </div>

        <div className="page hero-stats reveal">
          {d ? (
            <>
              <Stat value={db(d.psnr)} label="PSNR de la imagen completa" />
              <Stat value={pct(d.changed / d.usedBits)} label="de los valores usados cambió" />
              <Stat value={prob(d.detail?.detector.stego.all ?? 0)} label="probabilidad según chi-cuadrado" />
              <Stat value={msFmt(d.hideMs)} label="Argon2id + AES + escritura" />
            </>
          ) : (
            <Skeleton height={72} />
          )}
          <p className="small faint hero-stats-note">
            Calculado ahora mismo por el servidor: «{DEMO_TEXT}» escondido con una contraseña aleatoria en la escena de arriba.
          </p>
        </div>
      </section>

      <section className="band">
        <div className="page">
          <SectionHead eyebrow="La idea" title="Tres piezas, una contraseña." center>
            Cada pieza responde una pregunta distinta. Juntas, el mensaje es ilegible, está en ningún lugar fijo y la imagen se ve igual.
          </SectionHead>
          <div className="pieces">
            {PIECES.map((p, i) => (
              <article key={p.title} className="piece reveal" style={{ "--delay": `${i * 100}ms` } as React.CSSProperties}>
                <IsoIcon kind={p.icon} size={88} />
                <div className="eyebrow">{p.eyebrow}</div>
                <h3 className="title-3">{p.title}</h3>
                <p className="muted">{p.text}</p>
              </article>
            ))}
          </div>
        </div>
      </section>

      <section className="band band-plain">
        <div className="page">
          <SectionHead eyebrow="Recorre el sistema" title="Cuatro formas de verlo por dentro.">
            Nada aquí es una animación grabada: cada imagen, número y clave sale del mismo código en Rust que esconde y revela.
          </SectionHead>
          <div className="tiles">
            {SECTIONS.map((s, i) => (
              <Link key={s.href} href={s.href} className="tile reveal" style={{ "--delay": `${i * 80}ms` } as React.CSSProperties}>
                <IsoIcon kind={s.icon} size={64} />
                <div>
                  <h3 className="title-3">{s.title}</h3>
                  <p className="muted small">{s.text}</p>
                </div>
                <span className="tile-arrow" aria-hidden>
                  →
                </span>
              </Link>
            ))}
          </div>
        </div>
      </section>

      <section className="closing">
        <div className="page closing-inner reveal">
          <div className="eyebrow">Revelar</div>
          <p className="closing-quote">Revelar es esconder al revés: la misma contraseña recalcula las mismas posiciones y las mismas claves.</p>
          <p className="closing-sub">Con una contraseña equivocada, el proceso se detiene sin mostrar nada.</p>
          <ButtonLink href="/playground" variant="secondary" size="l">
            Intentar revelar
          </ButtonLink>
        </div>
      </section>
    </main>
  );
}
