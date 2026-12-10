// Turning files into what the API takes, and results back into files.

function readAsDataUrl(blob: Blob): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result));
    reader.onerror = () => reject(reader.error);
    reader.readAsDataURL(blob);
  });
}

const stripPrefix = (dataUrl: string) => dataUrl.slice(dataUrl.indexOf(",") + 1);

export const fileToBase64 = async (blob: Blob) => stripPrefix(await readAsDataUrl(blob));

/** Limits the API enforces on uploaded covers (server/src/util.rs). */
export const MAX_SIDE = 2048;
export const MAX_PIXELS = 2_400_000;

export interface PngImage {
  png: string;
  width: number;
  height: number;
  /** Size before shrinking, when the image had to be shrunk to fit. */
  original?: { width: number; height: number };
}

/** Largest size with the same aspect ratio that fits the API's limits. */
function fitWithinLimits(width: number, height: number) {
  const scale = Math.min(1, MAX_SIDE / width, MAX_SIDE / height, Math.sqrt(MAX_PIXELS / (width * height)));
  if (scale === 1) return { width, height };
  return {
    width: Math.max(1, Math.floor(width * scale)),
    height: Math.max(1, Math.floor(height * scale)),
  };
}

/**
 * A cover image as base64 PNG. A PNG that already fits is sent byte for
 * byte; anything else (JPEG, WebP, or an image too large for the API) is
 * decoded by the browser, shrunk to fit if needed and re-encoded as PNG,
 * which is lossless from then on.
 */
export async function imageToPngBase64(file: File): Promise<PngImage> {
  const bitmap = await createImageBitmap(file);
  try {
    const { width, height } = fitWithinLimits(bitmap.width, bitmap.height);
    const shrunk = width !== bitmap.width || height !== bitmap.height;
    if (file.type === "image/png" && !shrunk) {
      return { png: await fileToBase64(file), width, height };
    }
    const canvas = document.createElement("canvas");
    canvas.width = width;
    canvas.height = height;
    const ctx = canvas.getContext("2d")!;
    ctx.imageSmoothingQuality = "high";
    ctx.drawImage(bitmap, 0, 0, width, height);
    const blob = await new Promise<Blob>((resolve, reject) =>
      canvas.toBlob((b) => (b ? resolve(b) : reject(new Error("PNG"))), "image/png"),
    );
    return {
      png: await fileToBase64(blob),
      width,
      height,
      original: shrunk ? { width: bitmap.width, height: bitmap.height } : undefined,
    };
  } finally {
    bitmap.close();
  }
}

export function base64ToBlob(b64: string, type: string) {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return new Blob([bytes], { type });
}

export function download(b64: string, name: string, type = "application/octet-stream") {
  const url = URL.createObjectURL(base64ToBlob(b64, type));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}
