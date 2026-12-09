const nf = new Intl.NumberFormat("es");

export const num = (n: number, digits = 0) =>
  new Intl.NumberFormat("es", {
    minimumFractionDigits: digits,
    maximumFractionDigits: digits,
  }).format(n);

export const int = (n: number) => nf.format(Math.round(n));

export const pct = (share: number, digits = 1) => `${num(share * 100, digits)} %`;

export const db = (x: number | null) => (x === null ? "∞ dB" : `${num(x, 1)} dB`);

export const msFmt = (ms: number) => (ms < 1000 ? `${num(ms, ms < 10 ? 1 : 0)} ms` : `${num(ms / 1000, 2)} s`);

export function bytes(n: number) {
  if (n < 1024) return `${int(n)} B`;
  if (n < 1024 * 1024) return `${num(n / 1024, 1)} KB`;
  return `${num(n / 1024 / 1024, 2)} MB`;
}

/** Probability as shown by a detector: tiny values become "≈ 0". */
export function prob(p: number) {
  if (p < 0.0005) return "≈ 0";
  if (p > 0.9995) return "≈ 1";
  return num(p, 3);
}

/** Hex split in groups of `group` bytes. */
export const hexGroups = (hex: string, group = 4) =>
  hex.match(new RegExp(`.{1,${group * 2}}`, "g")) ?? [];

export const pngUrl = (b64: string) => `data:image/png;base64,${b64}`;

export const channelName = (c: number) => ["R", "G", "B"][c] ?? "?";
