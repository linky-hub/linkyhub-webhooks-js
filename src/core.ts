/** The envelope every Linky Hub webhook carries. */
export interface WebhookEvent<T = Record<string, unknown>> {
  id: string;
  type: string;
  /** Epoch milliseconds. */
  timestamp: number;
  instance_id: string;
  actor: unknown;
  idempotency_key: string;
  data: T;
  creator: { id: string };
  test?: boolean;
}

export type HeaderSource = Headers | Record<string, string | string[] | undefined>;

export interface VerifyOptions {
  /** Max age (and future skew) of `webhook-timestamp`, in seconds. Default 300. */
  toleranceSeconds?: number;
  /** For tests: the current time in epoch seconds. */
  now?: number;
}

export class WebhookVerificationError extends Error {
  override readonly name = "WebhookVerificationError";
}

export function header(h: HeaderSource, name: string): string | undefined {
  if (typeof (h as Headers).get === "function") return (h as Headers).get(name) ?? undefined;
  const rec = h as Record<string, string | string[] | undefined>;
  const v = rec[name] ?? Object.entries(rec).find(([k]) => k.toLowerCase() === name)?.[1];
  return Array.isArray(v) ? v[0] : v;
}

export interface Prepared {
  key: Uint8Array;
  signedContent: string;
  signatures: string[];
  payload: string;
}

/** Everything but the HMAC: parse headers and secret, check the timestamp. */
export function prepare(secret: string, headers: HeaderSource, payload: string | Uint8Array, opts: VerifyOptions = {}): Prepared {
  const id = header(headers, "webhook-id");
  const ts = header(headers, "webhook-timestamp");
  const sig = header(headers, "webhook-signature");
  if (!id || !ts || !sig) throw new WebhookVerificationError("Missing webhook-id, webhook-timestamp or webhook-signature header");
  const t = Number(ts);
  if (!/^\d+$/.test(ts)) throw new WebhookVerificationError("Invalid webhook-timestamp");
  const now = opts.now ?? Math.floor(Date.now() / 1000);
  const tol = opts.toleranceSeconds ?? 300;
  if (now - t > tol) throw new WebhookVerificationError("Message timestamp too old");
  if (t - now > tol) throw new WebhookVerificationError("Message timestamp too new");
  const body = typeof payload === "string" ? payload : new TextDecoder().decode(payload);
  const signatures = sig
    .split(" ")
    .filter((s) => s.startsWith("v1,"))
    .map((s) => s.slice(3));
  if (!signatures.length) throw new WebhookVerificationError("No v1 signature");
  return { key: decodeSecret(secret), signedContent: `${id}.${ts}.${body}`, signatures, payload: body };
}

export function decodeSecret(secret: string): Uint8Array {
  const b64 = secret.startsWith("whsec_") ? secret.slice(6) : secret;
  try {
    const bin = atob(b64);
    if (!bin.length) throw new Error();
    return Uint8Array.from(bin, (c) => c.charCodeAt(0));
  } catch {
    throw new WebhookVerificationError("Signing secret is not valid base64 (expected whsec_…)");
  }
}

export function toBase64(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s);
}

function safeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

/** Accept if any `v1,` signature (there are two during secret rotation) matches. */
export function finish<T>(p: Prepared, expected: string): WebhookEvent<T> {
  let ok = false;
  for (const s of p.signatures) ok = safeEqual(s, expected) || ok;
  if (!ok) throw new WebhookVerificationError("No matching signature");
  try {
    return JSON.parse(p.payload) as WebhookEvent<T>;
  } catch {
    throw new WebhookVerificationError("Payload is not JSON");
  }
}

/** One click, as sent by the `link.clicked` webhook. */
export interface LinkClicked {
  pageId: string;
  blockId: string;
  blockKey: string | null;
  url: string;
  referrer: string | null;
  country: string | null;
  device: string | null;
  /** ISO-8601 time of the click. */
  ts: string;
}
/** `link.clicked` data: a single click, or a batch `{ events: [...] }`. */
export type LinkClickedData = LinkClicked | { events: LinkClicked[] };

/** Clicks in a verified `link.clicked` event, whether it arrived single or batched. */
export function linkClicks(event: WebhookEvent<unknown>): LinkClicked[] {
  if (event.type !== "link.clicked") throw new WebhookVerificationError(`Expected link.clicked, got ${event.type}`);
  const d = event.data as LinkClickedData;
  return "events" in d && Array.isArray(d.events) ? d.events : [d as LinkClicked];
}
