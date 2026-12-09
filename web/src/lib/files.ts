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

/**
 * A cover image as base64 PNG. PNG files are sent byte for byte; other
 * formats (JPEG, WebP...) are decoded by the browser and re-encoded as
 * PNG, which is lossless from then on.
 */
export async function imageToPngBase64(file: File): Promise<string> {
  if (file.type === "image/png") return fileToBase64(file);
  const bitmap = await createImageBitmap(file);
  const canvas = document.createElement("canvas");
  canvas.width = bitmap.width;
  canvas.height = bitmap.height;
  canvas.getContext("2d")!.drawImage(bitmap, 0, 0);
  const blob = await new Promise<Blob>((resolve, reject) =>
    canvas.toBlob((b) => (b ? resolve(b) : reject(new Error("PNG"))), "image/png"),
  );
  return fileToBase64(blob);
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
