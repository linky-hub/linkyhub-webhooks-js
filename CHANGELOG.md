# Changelog: @linkyhub/webhooks

## 0.3.0 (2026-12-12)
- `verifyLinkClicked` verifies page click webhooks the Standard Webhooks way (`id.timestamp.body`, 5-minute tolerance); the legacy `x-linkyhub-signature` is opt-in. Non-base64 custom secrets are used as raw bytes.

## 0.2.0 (2026-12-11)
- `link.clicked`: `LinkClicked` types, `linkClicks()` for single or batched events, `verifyLinkClicked` (WebCrypto and node).

## 0.1.1 (2026-12-11)
- Packaging update.

## 0.1.0 (2026-12-11)
- First release: verify Linky Hub webhooks (Standard Webhooks). Zero dependencies; Node and edge runtimes.
