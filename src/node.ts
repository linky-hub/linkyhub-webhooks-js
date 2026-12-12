import { createHmac } from "node:crypto";
import { linkClicks, type LinkClicked, finish, legacySignature, parseLegacy, prepare, type HeaderSource, type VerifyOptions, type WebhookEvent } from "./core.js";

export { WebhookVerificationError, linkClicks, type LinkClicked, type LinkClickedData, type HeaderSource, type VerifyOptions, type WebhookEvent } from "./core.js";

/** Synchronous verify using node:crypto. Same contract as the WebCrypto `verify`. */
export function verify<T = Record<string, unknown>>(
  secret: string,
  headers: HeaderSource,
  payload: string | Uint8Array,
  opts?: VerifyOptions,
): WebhookEvent<T> {
  const p = prepare(secret, headers, payload, opts);
  return finish<T>(p, createHmac("sha256", p.key).update(p.signedContent).digest("base64"));
}

/** Verify a `link.clicked` webhook and return its clicks (one, or every click in a batch). */
export function verifyLinkClicked(secret: string, headers: HeaderSource, payload: string | Uint8Array, opts?: VerifyOptions): LinkClicked[] {
  const legacy = legacySignature(headers, opts);
  if (legacy === undefined) return linkClicks(verify(secret, headers, payload, opts));
  return linkClicks(parseLegacy(payload, legacy, createHmac("sha256", secret).update(payload).digest("hex")));
}
