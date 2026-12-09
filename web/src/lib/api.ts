// Typed client for the stego-server API. Every value shown in the
// interface comes from one of these calls; nothing is computed or
// invented on this side except presentation.

export type CoverSource =
  | { png: string; sample?: never }
  | { sample: { seed: number; width: number; height: number }; png?: never };

export interface Detector {
  all: number;
  r: number;
  g: number;
  b: number;
}

export interface BitStats {
  ones: number;
  topBitZero: number;
  entropy: number;
}

export interface Health {
  status: string;
  version: string;
  formatVersion: number;
  overhead: number;
}

export interface Inspect {
  width: number;
  height: number;
  capacityBits: number;
  capacityBytes: number;
  detector: Detector;
  curve: number[];
  lsbPng: string;
}

export interface Position {
  order: number;
  index: number;
  x: number;
  y: number;
  c: number;
  stage: 1 | 2;
  bit: 0 | 1;
  changed: boolean;
}

export interface HideDetail {
  salt: string;
  nonce: string;
  stage1Key: string;
  kAes: string;
  kPerm: string;
  kHdr: string;
  header: string;
  maskedHeader: string;
  ciphertextPreview: string;
  ciphertextBytes: number;
  tag: string;
  layout: { name: string; bytes: number; stage: 1 | 2 }[];
  positions: Position[];
  diffPng: string;
  diffStats: { perChannel: [number, number, number]; plusOne: number; minusOne: number };
  lsbCoverPng: string;
  lsbStegoPng: string;
  zoom: { x: number; y: number; width: number; height: number; before: number[]; after: number[] };
  detector: { cover: Detector; stego: Detector };
  curve: { cover: number[]; stego: number[] };
  writtenBits: BitStats;
}

export interface Hide {
  stegoPng: string;
  width: number;
  height: number;
  capacityBits: number;
  capacityBytes: number;
  dataBytes: number;
  usedBits: number;
  changed: number;
  psnr: number | null;
  psnrUsed: number | null;
  hideMs: number;
  detail?: HideDetail;
}

export interface Reveal {
  bytes: number;
  text: string | null;
  dataB64: string;
  revealMs: number;
}

export interface Tamper {
  png: string;
  flipped: { x: number; y: number; c: number }[];
}

export interface CompareMethod {
  id: string;
  name: string;
  summary: string;
  encrypted: boolean;
  dispersed: boolean;
  matching: boolean;
  maskedHeader: boolean;
  revealable: boolean;
  usedBits: number;
  changed: number;
  changedShare: number;
  psnr: number | null;
  chi: number;
  readable: number;
  rs: number;
  rsTruth: number;
  detected: boolean;
  curve: number[];
  written: BitStats;
  ms: number;
  lsbPng: string;
}

export interface Compare {
  width: number;
  height: number;
  dataBytes: number;
  capacityBytes: number;
  coverChi: number;
  coverReadable: number;
  coverRs: number;
  coverCurve: number[];
  coverLsbPng: string;
  plainText: BitStats;
  thresholds: { chi: number; readable: number; rs: number; fraction: number };
  methods: CompareMethod[];
}

export interface Keys {
  salt: string;
  saltRandom: boolean;
  stage1Key: string;
  kAes: string;
  kPerm: string;
  kHdr: string;
  stage1Ms: number;
  deriveMs: number;
  argon2: { memoryKib: number; passes: number; lanes: number };
  permRoundKeys: string[];
}

export interface AesRound {
  round: number;
  subBytes: string | null;
  shiftRows: string | null;
  mixColumns: string | null;
  roundKey: string;
  output: string;
}

export interface AesBlock {
  key: string;
  counterBlock: string;
  roundKeys: string[];
  rounds: AesRound[];
  output: string;
  keystream: string;
  matches: boolean;
}

export interface Shuffle {
  key: string;
  keystream: string;
  steps: { i: number; j: number; cells: number[] }[];
  positions: number[];
}

export interface Gcm {
  salt: string;
  nonce: string;
  kAes: string;
  plainHex: string;
  ciphertext: string;
  tag: string;
  roundtrip: boolean;
  plainBits: string;
  cipherBits: string;
  plainStats: BitStats;
  cipherStats: BitStats;
  flipped: { bit: number; inTag: boolean; accepted: boolean; error: string | null } | null;
}

export class ApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
  ) {
    super(message);
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let response: Response;
  try {
    response = await fetch(path, init);
  } catch {
    throw new ApiError("No hay conexión con el servidor.", 0);
  }
  const body = await response.json().catch(() => null);
  if (!response.ok) {
    const message =
      body && typeof body.error === "string" ? body.error : `Error ${response.status}`;
    throw new ApiError(message, response.status);
  }
  return body as T;
}

function post<T>(path: string, body: unknown, signal?: AbortSignal): Promise<T> {
  return request<T>(path, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
    signal,
  });
}

export const sampleUrl = (seed: number, width: number, height: number) =>
  `/api/sample.png?seed=${seed}&width=${width}&height=${height}`;

export const api = {
  health: () => request<Health>("/api/health"),
  inspect: (cover: CoverSource, signal?: AbortSignal) =>
    post<Inspect>("/api/inspect", { cover }, signal),
  hide: (
    body: {
      cover: CoverSource;
      password: string;
      text?: string;
      dataB64?: string;
      randomBytes?: number;
      detail?: boolean;
      firstBits?: number;
    },
    signal?: AbortSignal,
  ) => post<Hide>("/api/hide", body, signal),
  reveal: (png: string, password: string) => post<Reveal>("/api/reveal", { png, password }),
  tamper: (png: string, flips: number) => post<Tamper>("/api/tamper", { png, flips }),
  compare: (
    body: { cover: CoverSource; password: string; text: string; fillPercent: number },
    signal?: AbortSignal,
  ) => post<Compare>("/api/compare", body, signal),
  keys: (password: string, salt?: string) => post<Keys>("/api/keys", { password, salt }),
  aesBlock: (body: { password?: string; keyHex?: string; counter: number }) =>
    post<AesBlock>("/api/aes-block", body),
  shuffle: (body: { password?: string; keyHex?: string; len: number; take: number }) =>
    post<Shuffle>("/api/shuffle", body),
  gcm: (body: { password: string; text: string; flipBit?: number }) =>
    post<Gcm>("/api/gcm", body),
};
