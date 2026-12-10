import { createHmac } from "node:crypto";
import { finish, prepare, type HeaderSource, type VerifyOptions, type WebhookEvent } from "./core.js";

export { WebhookVerificationError, type HeaderSource, type VerifyOptions, type WebhookEvent } from "./core.js";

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
