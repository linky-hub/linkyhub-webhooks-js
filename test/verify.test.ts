import { describe, expect, it } from "vitest";
import { sign, verify, verifyLinkClicked, WebhookVerificationError } from "../src/index.js";
import { verify as verifyNode, verifyLinkClicked as verifyLinkClickedNode } from "../src/node.js";

// Vector from the Standard Webhooks reference test suite.
const V = {
  secret: "whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw",
  id: "msg_p5jXN8AQM9LWM0D4loKWxJek",
  ts: 1614265330,
  payload: '{"test": 2432232314}',
  sig: "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=",
};
const headers = (sig = V.sig, ts = V.ts) => ({ "webhook-id": V.id, "webhook-timestamp": String(ts), "webhook-signature": sig });
const opts = { now: V.ts };

for (const [name, fn] of [
  ["webcrypto", verify],
  ["node", async (...a: Parameters<typeof verifyNode>) => verifyNode(...a)],
] as const) {
  describe(`verify (${name})`, () => {
    it("accepts the reference vector", async () => {
      await expect(fn(V.secret, headers(), V.payload, opts)).resolves.toEqual({ test: 2432232314 });
    });
    it("accepts Headers objects and byte payloads", async () => {
      await expect(fn(V.secret, new Headers(headers()), new TextEncoder().encode(V.payload), opts)).resolves.toBeTruthy();
    });
    it("accepts any of several signatures (rotation)", async () => {
      await expect(fn(V.secret, headers(`v1,Zm9vYmFy ${V.sig}`), V.payload, opts)).resolves.toBeTruthy();
    });
    it("rejects a tampered payload", async () => {
      await expect(fn(V.secret, headers(), '{"test": 2432232315}', opts)).rejects.toThrow(WebhookVerificationError);
    });
    it("rejects a wrong secret", async () => {
      await expect(fn("whsec_" + btoa("another-secret"), headers(), V.payload, opts)).rejects.toThrow(/No matching signature/);
    });
    it("rejects non-v1 signatures", async () => {
      await expect(fn(V.secret, headers(V.sig.replace("v1,", "v2,")), V.payload, opts)).rejects.toThrow(/No v1 signature/);
    });
    it("enforces the 5-minute tolerance both ways", async () => {
      await expect(fn(V.secret, headers(), V.payload, { now: V.ts + 301 })).rejects.toThrow(/too old/);
      await expect(fn(V.secret, headers(), V.payload, { now: V.ts - 301 })).rejects.toThrow(/too new/);
      await expect(fn(V.secret, headers(), V.payload, { now: V.ts + 299 })).resolves.toBeTruthy();
    });
    it("rejects missing headers", async () => {
      await expect(fn(V.secret, { "webhook-id": V.id }, V.payload, opts)).rejects.toThrow(/Missing/);
    });
  });
}

describe("sign", () => {
  it("round-trips a Linky Hub envelope", async () => {
    const secret = "whsec_" + btoa("linkyhub-test-secret-0123456789");
    const body = JSON.stringify({ id: "evt_1", type: "order.paid", timestamp: 1765000000000, instance_id: "i", actor: null, idempotency_key: "k", data: { orderId: "o1" }, creator: { id: "c1" } });
    const now = Math.floor(Date.now() / 1000);
    const sig = await sign(secret, "msg_1", now, body);
    const evt = await verify<{ orderId: string }>(secret, { "webhook-id": "msg_1", "webhook-timestamp": String(now), "webhook-signature": sig }, body);
    expect(evt.type).toBe("order.paid");
    expect(evt.data.orderId).toBe("o1");
    expect(evt.creator.id).toBe("c1");
  });
});

describe("link.clicked", () => {
  const secret = V.secret;
  const click = { pageId: "p", blockId: "b", blockKey: "shop", url: "https://x", referrer: null, country: "NZ", device: "mobile", ts: "2026-12-11T00:00:00Z" };
  const send = async (data: unknown, type = "link.clicked") => {
    const body = JSON.stringify({ id: "e", type, timestamp: 0, data });
    return [{ "webhook-id": "m", "webhook-timestamp": String(V.ts), "webhook-signature": await sign(secret, "m", V.ts, body) }, body] as const;
  };
  it("returns a single click as one item", async () => {
    const [h, b] = await send(click);
    await expect(verifyLinkClicked(secret, h, b, opts)).resolves.toEqual([click]);
    expect(verifyLinkClickedNode(secret, h, b, opts)).toEqual([click]);
  });
  it("unwraps a batch", async () => {
    const [h, b] = await send({ events: [click, { ...click, blockKey: null }] });
    expect(await verifyLinkClicked(secret, h, b, opts)).toHaveLength(2);
  });
  it("rejects other event types", async () => {
    const [h, b] = await send(click, "order.paid");
    await expect(verifyLinkClicked(secret, h, b, opts)).rejects.toThrow(WebhookVerificationError);
  });
  it("reads a page click webhook body and rejects old timestamps", async () => {
    const body = JSON.stringify({ event: "link.clicked", events: [click] });
    const sig = await sign(secret, "msg_1", V.ts, body);
    const h = { "webhook-id": "msg_1", "webhook-timestamp": String(V.ts), "webhook-signature": sig };
    await expect(verifyLinkClicked(secret, h, body, opts)).resolves.toEqual([click]);
    expect(verifyLinkClickedNode(secret, h, body, opts)).toEqual([click]);
    await expect(verifyLinkClicked(secret, h, body, { now: V.ts + 301 })).rejects.toThrow(/too old/);
    expect(() => verifyLinkClickedNode(secret, h, body, { now: V.ts + 301 })).toThrow(/too old/);
  });
  it("accepts the legacy x-linkyhub-signature only when allowed", async () => {
    const custom = "my own page secret!";
    const body = JSON.stringify({ event: "link.clicked", events: [click] });
    const { createHmac } = await import("node:crypto");
    const h = { "x-linkyhub-signature": `sha256=${createHmac("sha256", custom).update(body).digest("hex")}` };
    await expect(verifyLinkClicked(custom, h, body)).rejects.toThrow(/Missing/);
    await expect(verifyLinkClicked(custom, h, body, { allowLegacySignature: true })).resolves.toEqual([click]);
    expect(verifyLinkClickedNode(custom, h, body, { allowLegacySignature: true })).toEqual([click]);
    await expect(verifyLinkClicked(custom, h, body + " ", { allowLegacySignature: true })).rejects.toThrow(/No matching/);
  });
  it("uses a non-base64 custom secret as its own bytes", async () => {
    const custom = "my own page secret!";
    const body = JSON.stringify({ event: "link.clicked", events: [click] });
    const h = { "webhook-id": "m", "webhook-timestamp": String(V.ts), "webhook-signature": await sign(custom, "m", V.ts, body) };
    expect(verifyLinkClickedNode(custom, h, body, opts)).toEqual([click]);
  });
});
