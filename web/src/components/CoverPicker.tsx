import { useEffect, useRef, useState } from "react";
import { sampleUrl, type CoverSource } from "../lib/api";
import { MAX_SIDE, imageToPngBase64 } from "../lib/files";
import { bytes } from "../lib/format";
import { Button, Note, Segmented } from "./ui";

export interface Cover {
  source: CoverSource;
  /** URL to show the cover. */
  preview: string;
  label: string;
}

const SIZES = [
  { value: "480x300", label: "480×300" },
  { value: "640x400", label: "640×400" },
  { value: "960x600", label: "960×600" },
];

export function sceneCover(seed: number, size = "640x400"): Cover {
  const [width, height] = size.split("x").map(Number) as [number, number];
  return {
    source: { sample: { seed, width, height } },
    preview: sampleUrl(seed, width, height),
    label: `Escena ${seed} · ${width} × ${height}`,
  };
}

export function CoverPicker({ value, onChange, compact }: { value: Cover; onChange: (c: Cover) => void; compact?: boolean }) {
  const [mode, setMode] = useState<"scene" | "upload">("sample" in value.source && value.source.sample ? "scene" : "upload");
  const sample = "sample" in value.source ? value.source.sample : undefined;
  const [size, setSize] = useState(sample ? `${sample.width}x${sample.height}` : "640x400");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [drag, setDrag] = useState(false);
  const input = useRef<HTMLInputElement>(null);
  const objectUrl = useRef<string | null>(null);

  useEffect(() => () => {
    if (objectUrl.current) URL.revokeObjectURL(objectUrl.current);
  }, []);

  const seed = sample?.seed ?? 7;

  async function takeFile(file: File | undefined) {
    if (!file) return;
    if (!file.type.startsWith("image/")) {
      setError("Elige una imagen (PNG, JPEG o WebP).");
      return;
    }
    if (file.size > 12 * 1024 * 1024) {
      setError("La imagen supera 12 MB.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const image = await imageToPngBase64(file);
      if (objectUrl.current) URL.revokeObjectURL(objectUrl.current);
      objectUrl.current = null;
      const notes = [`${file.name} · ${bytes(file.size)}`];
      if (image.original) {
        notes.push(
          `reducida de ${image.original.width} × ${image.original.height} a ${image.width} × ${image.height}`,
        );
      }
      if (file.type !== "image/png" || image.original) notes.push("convertida a PNG");
      onChange({
        source: { png: image.png },
        // Show exactly what the server gets: the shrunk PNG when it was shrunk.
        preview: image.original
          ? `data:image/png;base64,${image.png}`
          : (objectUrl.current = URL.createObjectURL(file)),
        label: notes.join(" · "),
      });
    } catch {
      setError("No se pudo leer esa imagen.");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className={`cover-picker ${compact ? "is-compact" : ""}`}>
      <Segmented
        label="Origen de la portadora"
        value={mode}
        onChange={(m) => {
          setMode(m);
          if (m === "scene") onChange(sceneCover(seed, size));
        }}
        options={[
          { value: "scene", label: "Escena generada" },
          { value: "upload", label: "Tu imagen" },
        ]}
      />

      {mode === "scene" ? (
        <div className="cover-scene">
          <Segmented
            label="Tamaño"
            value={size}
            onChange={(s) => {
              setSize(s);
              onChange(sceneCover(seed, s));
            }}
            options={SIZES}
          />
          <Button
            variant="secondary"
            onClick={() => onChange(sceneCover(Math.floor(Math.random() * 100000), size))}
          >
            Otra escena
          </Button>
        </div>
      ) : (
        <button
          type="button"
          className={`dropzone ${drag ? "is-drag" : ""}`}
          onClick={() => input.current?.click()}
          onDragOver={(e) => {
            e.preventDefault();
            setDrag(true);
          }}
          onDragLeave={() => setDrag(false)}
          onDrop={(e) => {
            e.preventDefault();
            setDrag(false);
            void takeFile(e.dataTransfer.files[0]);
          }}
        >
          <span className="dropzone-title">{busy ? "Leyendo…" : "Arrastra una imagen o haz clic"}</span>
          <span className="small faint">PNG, JPEG o WebP · las grandes se reducen a {MAX_SIDE} px por lado</span>
          <input
            ref={input}
            type="file"
            accept="image/*"
            hidden
            onChange={(e) => void takeFile(e.target.files?.[0])}
          />
        </button>
      )}

      <figure className="cover-preview">
        <img src={value.preview} alt="Portadora elegida" />
        <figcaption className="small faint">{value.label}</figcaption>
      </figure>
      {error && <Note>{error}</Note>}
    </div>
  );
}
