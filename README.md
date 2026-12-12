# @linkyhub/webhooks

Verify [Linky Hub](https://linkyhub.net) webhooks. Zero dependencies; works in Node 20+, Bun, Deno, Cloudflare Workers and Vercel Edge.

Linky Hub signs deliveries with [Standard Webhooks](https://www.standardwebhooks.com): headers `webhook-id`, `webhook-timestamp` and `webhook-signature` (`v1,<base64 HMAC-SHA256>`), a `whsec_…` secret, a 5-minute tolerance, and two signatures during a secret rotation. This package checks all of that and returns the parsed event.

## Install

```bash
npm install @linkyhub/webhooks
```

> Not on npm yet? `npm install https://github.com/linky-hub/linkyhub-webhooks-js/releases/download/v0.1.0/linkyhub-webhooks-0.1.0.tgz`

## Use

Pass the **raw** body, exactly as received.

```ts
// Next.js route handler, Workers, Deno, Bun: WebCrypto, async
import { verify, WebhookVerificationError } from "@linkyhub/webhooks";

export async function POST(req: Request) {
  const body = await req.text();
  try {
    const event = await verify(process.env.LINKYHUB_WEBHOOK_SECRET!, req.headers, body);
    if (event.type === "order.paid") { /* event.data, event.creator.id */ }
    return new Response(null, { status: 204 });
  } catch (err) {
    if (err instanceof WebhookVerificationError) return new Response("invalid signature", { status: 400 });
    throw err;
  }
}
```

```ts
// Express: node:crypto, synchronous
import express from "express";
import { verify } from "@linkyhub/webhooks/node";

app.post("/webhooks/linkyhub", express.raw({ type: "application/json" }), (req, res) => {
  const event = verify(process.env.LINKYHUB_WEBHOOK_SECRET!, req.headers, req.body); // throws on a bad signature
  res.sendStatus(204);
});
```

The event is the Linky Hub envelope:

```ts
interface WebhookEvent<T> {
  id: string; type: string; timestamp: number /* epoch ms */; instance_id: string;
  actor: unknown; idempotency_key: string; data: T; creator: { id: string }; test?: boolean;
}
```

Deliveries can arrive more than once and out of order: skip duplicates by `webhook-id`, answer `2xx` quickly and do the work afterwards.

### Options

`verify(secret, headers, payload, { toleranceSeconds = 300 })`. `headers` is a `Headers` or a plain object (Node's `req.headers`). `payload` is a string or bytes.

`sign(secret, id, timestampSeconds, payload)` produces a `webhook-signature` value, for tests.

### Link clicks

`link.clicked` carries `{ pageId, blockId, blockKey, url, referrer, country, device, ts }`, or a batch `{ events: [...] }`. `verifyLinkClicked` verifies and always gives you an array:

```ts
import { verifyLinkClicked } from "@linkyhub/webhooks";

const clicks = await verifyLinkClicked(process.env.LINKYHUB_WEBHOOK_SECRET!, req.headers, rawBody);
for (const c of clicks) console.log(c.blockKey, c.url, c.country);
```

It works for app webhooks and for a page's own click webhook (body `{ event: "link.clicked", events }`), checks `webhook-signature` over `id.timestamp.body` and rejects timestamps more than 5 minutes off (`toleranceSeconds`), so a captured request can't be replayed. Code still relying on the deprecated body-only `x-linkyhub-signature` can pass `{ allowLegacySignature: true }` during the migration; it is used only when `webhook-signature` is absent and is replayable, so turn it off once you see the new headers.

For an event you already verified, `linkClicks(event)` does the unwrapping.

## Develop

```bash
pnpm install && pnpm build && pnpm test
```

Tests include the Standard Webhooks reference vector. Releases: publish a GitHub release tagged `vX.Y.Z` and the Release workflow publishes to npm using the `NPM_TOKEN` secret.

## License

MIT
