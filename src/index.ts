import { linkClicks, type LinkClicked, decodeSecret, finish, prepare, toBase64, type HeaderSource, type VerifyOptions, type WebhookEvent } from "./core.js";

export { WebhookVerificationError, linkClicks, type LinkClicked, type LinkClickedData, type HeaderSource, type VerifyOptions, type WebhookEvent } from "./core.js";

/**
 * Verify a Linky Hub webhook with WebCrypto (Node 20+, Deno, Bun, Cloudflare Workers, Vercel Edge).
 * Pass the raw request body, not re-serialised JSON. Returns the parsed event or throws WebhookVerificationError.
 */
export async function verify<T = Record<string, unknown>>(
  secret: string,
  headers: HeaderSource,
  payload: string | Uint8Array,
  opts?: VerifyOptions,
): Promise<WebhookEvent<T>> {
  const p = prepare(secret, headers, payload, opts);
  const key = await crypto.subtle.importKey("raw", p.key as BufferSource, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(p.signedContent));
  return finish<T>(p, toBase64(new Uint8Array(mac)));
}

/** Sign a payload the way Linky Hub does; for tests and local tooling. Returns the `webhook-signature` value. */
export async function sign(secret: string, id: string, timestamp: number, payload: string): Promise<string> {
  const key = await crypto.subtle.importKey("raw", decodeSecret(secret) as BufferSource, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const mac = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(`${id}.${timestamp}.${payload}`));
  return `v1,${toBase64(new Uint8Array(mac))}`;
}

/** Verify a `link.clicked` webhook and return its clicks (one, or every click in a batch). */
export async function verifyLinkClicked(secret: string, headers: HeaderSource, payload: string | Uint8Array, opts?: VerifyOptions): Promise<LinkClicked[]> {
  return linkClicks(await verify(secret, headers, payload, opts));
}
