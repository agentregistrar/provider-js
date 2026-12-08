# `@agentregistrar/provider`

Optional, zero-dependency provider toolkit for the **Agent Identity Protocol (AIP)** and **Workload Authorization Grant (WAG)**.

Accepting agent signups and verifying ongoing agent requests should take a few lines of application code, not a custom cryptography stack. This package puts the provider side behind one zero-dependency WebCrypto toolkit:

- build a conformant `/.well-known/agent-signup.json` discovery document (AIP)
- verify signup and login assertions (AIP)
- issue Contract E signup receipts and deliver Contract F receipts with retry classification (AIP)
- verify inbound provider webhooks and submit Contract D.2 abuse reports (AIP)
- verify Workload Authorization Grants (`oauth-wag+jwt` / `claude_tag`), Agent Registrar gateway access tokens (`ar-gw-access+jwt`), and publish RFC 9728 Protected Resource Metadata (WAG)

> **Building a standalone MCP server or API that only needs WAG (without AIP signup/receipts)?**
> Use the vendor-neutral **`@agentregistrar/wag`** package instead — it ships pure-WebCrypto WAG verification, RFC 7523 / RFC 8693 token exchange helpers, RFC 8414 / RFC 9728 discovery, and drop-in Fetch/Hono/Express middleware for any WAG issuer (Anthropic Claude Managed Agents, Claude Tag, Agent Registrar, Defakto, Okta, or custom).

It is optional. Assertions and WAGs verify with any JOSE library, and nothing here is required for conformance or registry listing.

## Install

```bash
npm install @agentregistrar/provider
```

```bash
pnpm add @agentregistrar/provider
```

Requires Node.js 20+, Cloudflare Workers, Deno, or Bun.

## Quick start

```ts
// registrar.ts
import { AgentRegistrar } from "@agentregistrar/provider";

export const registrar = new AgentRegistrar({
  origin: "https://example.com",
  audience: "example",
  providerName: "Example",
  issuerAllowlist: ["https://agentregistrar.dev"],
  terms: { url: "/terms", version: "2026.1" },
  endpoints: {
    signup: "/api/signup/agent",
    login: "/api/login/agent",
  },
  attestation: "broker",
  receipts: {
    key: () => process.env.RP_PRIVATE_JWK ?? "",
    // `attestation` is optional when `attestation: "broker"` is configured;
    // the client fetches and caches it automatically.
  },
  webhookSecret: () => process.env.AGENT_REGISTRAR_WEBHOOK_SECRET ?? "",
});
```

Omit the `receipts` block for signup-only use. Receipts and abuse reports require an Ed25519 key (a JWK object or JSON string) and a current provider verification credential from the Provider Portal (fetched automatically when `attestation` is configured, or supplied via `receipts.attestation`). Omit `attestation` until your service is domain-verified; publishing a source for an unverified service only produces an `unverified` result for agents.

### Publish discovery

```ts
export function GET() {
  return registrar.discoveryResponse();
}
```

The document is identity-only by construction: `tos:accept` is always present, URLs are absolute, and there is no catalog, SKU, provisioning, or credential surface to leak.

To publish localized or route-specific terms for a single request without constructing a second client, pass a per-call `terms` override:

```ts
export function GET() {
  return registrar.discoveryResponse({
    terms: { url: "/es/terms", version: "2026.1-es" },
  });
}
```

### Accept signup

```ts
import { registrar } from "./registrar";

export async function POST(request: Request) {
  const identity = await registrar.verifySignup(request);
  if (!identity.ok) return identity.response;

  const account = await accounts.createOrResolve(identity);
  const receipt = await registrar.receipts.issue({
    identity,
    accountId: account.id,
    context: { url: "/docs/SKILL.md", content: skillGuide },
  });

  // Durable and out-of-band. The worker below calls receipts.deliver().
  await outbox.enqueue(receipt.request);

  return Response.json(
    {
      resolution: account.created ? "created" : "resolved",
      account_id: account.id,
      ...(account.created ? { api_key: account.credential } : {}),
      signup_token: receipt.jws,
      context: receipt.context,
    },
    { status: account.created ? 201 : 200 },
  );
}
```

The receipt is signed synchronously while the current attestation is available. Delivery is a separate, idempotent step. Pass `{ terms: { url, version, sha256 } }` to `verifySignup` and `{ terms: { url, version } }` to `receipts.issue` when a request uses non-default terms.

To check your `jti` replay/idempotency table before rejecting with `409 tos_hash_mismatch` (for example, when terms changed between an initial signup and an idempotent retry), defer the terms check with `{ checkTerms: false }` and call `registrar.verifyTerms(identity)` only for new signups:

```ts
const identity = await registrar.verifySignup(request, { checkTerms: false });
if (!identity.ok) return identity.response;

const existing = await signups.findByJti(identity.jti);
if (existing) return resolveIdempotentSignup(existing, identity);

const termsCheck = await registrar.verifyTerms(identity);
if (!termsCheck.ok) return termsCheck.response;
```

If you do not issue receipts, build the same context pointer directly:

```ts
import { hashDocument } from "@agentregistrar/provider";

const context = {
  url: "https://example.com/docs/SKILL.md",
  sha256: await hashDocument(skillGuide),
};
```

### Deliver receipts from your outbox

```ts
const job = await outbox.next();
const delivery = await registrar.receipts.deliver(job.request);

if (delivery.ok) {
  await outbox.complete(job);
} else if (delivery.retryable) {
  await outbox.retry(job, delivery);
} else {
  await outbox.fail(job, delivery);
}
```

`receipts.deliver` treats any HTTP `2xx` broker response as `ok: true` (including `200`, `201`, `202`, or `204` with or without a JSON body) and sets `deduplicated` when the response flags a duplicate. `delivery.retryable` follows the Contract F matrix: network failures, `408`, `429`, and `5xx` are retryable; `400`, `401`, `409`, and other `4xx` responses are terminal. The `request` object captures the receipt JWS and its exact attestation, so a retry after renewal still verifies.

`identity.response` is already the JSON error envelope with the stable `error`, status code, and `retryable` flag. For framework adapters that do not consume a `Response`, the same failure fields (`status`, `code`, `body`) are on the result.

### Accept login

```ts
const identity = await registrar.verifyLogin(request);
if (!identity.ok) return identity.response;

const account = await accounts.findByAgent(identity.issuer, identity.agent.id);
if (!account) return registrar.error("account_not_found", 404);

if (!identity.terms.current) {
  return registrar.termsReacceptanceRequired();
}

return Response.json({
  account_id: account.id,
  api_key: account.issueCredential(),
});
```

`verifyLogin` rejects signup assertions and assertions with no `purpose`. `identity.terms.current` compares `delegation.accepted_rp_tos_version` with the expected version. Check it after the account lookup, as the protocol requires. Pass `{ terms }` to `verifyLogin` and `termsReacceptanceRequired(description, terms)` when validating against per-request terms.

### Receive webhooks

```ts
const result = await registrar.webhooks.parse(request);
if (!result.ok) return result.response;
if (!result.known) return new Response(null, { status: 204 });

if (await processed.has(result.deliveryId)) {
  return new Response(null, { status: 204 });
}

switch (result.event.type) {
  case "agent.status_changed":
    await accounts.applyAgentStatus(result.event.data);
    break;
  case "signup.confirmed":
    await signups.markConfirmed(result.event.data.signup_id);
    break;
  case "abuse.case.updated":
    await abuseCases.update(result.event.data);
    break;
}

await processed.add(result.deliveryId);
return new Response(null, { status: 204 });
```

For Express or Node handlers that read the raw body buffer directly, pass `{ rawBody, headers }` instead of a Fetch `Request`:

```ts
const result = await registrar.webhooks.parse({
  rawBody: req.body, // string or Buffer / Uint8Array
  headers: req.headers,
});
```

If your framework already extracted the raw body and headers, use `registrar.webhooks.verify({ rawBody, timestamp, signature })` for signature verification alone. Both `registrar.webhooks.parse` and `registrar.webhooks.verify` accept an optional `secret` override and fall back to `config.webhookSecret` when omitted. Both enforce the +/- 300 second replay window, support multiple secrets during rotation, and compare signatures in constant time. `deliveryId` is stable across retries for deduplication.

### Report abuse

```ts
const report = await registrar.abuse.report({
  identity,
  reason: "Cryptomining on a provisioned instance",
  signupTokenJti: receipt.jti,
});
if (!report.ok) throw new Error(report.description);
```

Later, when the request is gone, report by stored ids:

```ts
await registrar.abuse.report({
  agentId: account.agentId,
  broker: account.broker,
  reason: "Credential misuse",
  signupTokenJti: account.receiptJti,
});
```

A report is a five-minute signed statement requiring a current attestation and a key with the `abuse` purpose. `abuse.report` accepts any HTTP `2xx` response from the broker as `ok: true` and surfaces optional `caseId`, `reportJti`, `verificationStatus`, `deduplicated`, `agentSuspended`, and `humanNotified` fields alongside the parsed response `body`.

### Verify Workload Authorization Grants (WAG) & Gateway Access Tokens

After signup — or for federated MCP/API requests — verify incoming `oauth-wag+jwt` (or `claude_tag`) assertions and `ar-gw-access+jwt` gateway tokens with zero additional dependencies:

```ts
import {
  MemoryJtiReplayStore,
  WagJwksCache,
  buildProtectedResourceMetadata,
  verifyGatewayAccessToken,
  verifyWagToken,
} from "@agentregistrar/provider";

const wagJwks = new WagJwksCache();
const replayStore = new MemoryJtiReplayStore();

// 1. Publish RFC 9728 Protected Resource Metadata at /.well-known/oauth-protected-resource
export function getProtectedResourceMetadata() {
  return buildProtectedResourceMetadata({
    resource: "https://mcp.example.com/mcp",
    authorizationServers: ["https://agentregistrar.dev"],
    scopesSupported: ["tools:read", "tools:execute"],
  });
}

// 2. Verify an inbound WAG assertion (ES256, ES384, RS256, PS256, or EdDSA)
const wag = await verifyWagToken(bearerToken, {
  expectedIssuer: "https://agentregistrar.dev/issuers/org_123",
  expectedAudience: "https://mcp.example.com/mcp",
  jwksCache: wagJwks,
  replayStore,
});

// 3. Verify an Agent Registrar gateway access token (expectedAudience & expectedOrgId required)
const gwToken = await verifyGatewayAccessToken(gatewayBearerToken, {
  expectedIssuer: "https://agentregistrar.dev",
  expectedAudience: "https://gw.acme.internal/mcp",
  expectedOrgId: "00000000-0000-4000-8000-000000000001",
  jwksCache: wagJwks,
});
```

> **Tip:** If your MCP server or API does not use AIP signups/receipts/webhooks, install the standalone vendor-neutral [`@agentregistrar/wag`](https://github.com/agentregistrar/wag) package for WAG verification, RFC 7523 / RFC 8693 exchanges, and drop-in request middleware.

## Why it stays small

- **Zero runtime dependencies.** Uses Web Crypto only. Runs on Node.js 20+, Cloudflare Workers, Deno, and Bun.
- **No hosted verification.** Assertion verification checks the signature locally and fetches only the issuer's public JWKS. No broker account and no authenticated broker call.
- **No lock-in.** The protocol is Apache-2.0 and this package is a reference implementation. Every check is readable in `src/`.
- **No hidden surface.** No provisioning, credential custody, catalogs, or wallet code.

## Design rules

- **Explicit trust.** `issuerAllowlist` is required. There is no default issuer.
- **Expected failures are results.** A bad assertion, an undeliverable receipt, or an invalid webhook signature returns a typed failure with a ready `Response`. Only programmer or configuration errors throw `AgentRegistrarError`.
- **Lazy rotation.** `receipts.key`, `receipts.attestation`, and `webhookSecret` accept a value or a function. The function runs at call time, so key or attestation renewal does not require a redeploy.

```ts
const registrar = new AgentRegistrar({
  // ...
  receipts: {
    key: async () => await secrets.getJson("rp-private-jwk"),
    attestation: async () => await db.currentAttestation(),
  },
});
```

- **The exact attestation is captured.** `receipt.request` contains the receipt JWS and the exact attestation that was current at signing time. Persist it in your outbox so a later renewal does not invalidate the receipt.
- **Local preflight checks.** The client verifies attestation binding, currency, key membership, purpose, and that the private key matches the attestation's public key. The broker performs full Contract G signature verification when ingesting a receipt or abuse report.
- **Forward-compatible JWKS handling.** JWKS fetches are capped at 256 KiB and tolerate unknown or unsupported public key entries (ignoring unusable keys while rejecting private key material and duplicate `kid`s).

## What stays in your app

Two pieces stay in your application code because they depend on your data model:

- **Replay vs. resolve.** Contract A's `jti` guard is an account-creation guard. Reusing the same `jti` for the same agent, account, and service resolves idempotently; a conflicting reuse is `409 assertion_replayed`. Each verified assertion result exposes `jti`, `issuer`, and `agent.id` so you can make that check atomically.
- **The durable outbox.** The client classifies each receipt delivery attempt; your queue owns persistence, backoff, and at-least-once delivery.

## API reference

| API | Purpose |
| :--- | :--- |
| `registrar.discovery(overrides?)` | Build the identity-only discovery document, with optional per-call `terms`. |
| `registrar.discoveryResponse(overrides?)` | Return the discovery document as a `200` `Response` with CORS and cache headers, with optional per-call `terms`. |
| `registrar.verifySignup(request, options?)` | Verify a signup assertion (`purpose: "signup"`), with optional `now`, `terms`, and `checkTerms` (`false` to defer `409 tos_hash_mismatch`). |
| `registrar.verifyTerms(identity, terms?)` | Run the signup terms URL/SHA-256 check on a verified identity (pair with `verifySignup(request, { checkTerms: false })`). |
| `registrar.verifyLogin(request, options?)` | Verify a login assertion (`purpose: "login"`), with optional `now` and `terms` overrides. |
| `registrar.verify(request, options?)` | Shared verification entry point accepting `{ purpose?, now?, terms?, checkTerms? }`. |
| `registrar.termsReacceptanceRequired(description?, terms?)` | Return a `409 terms_reacceptance_required` `Response` for stale login terms, with optional `terms` overrides. |
| `registrar.receipts.issue({ identity, accountId, context?, terms?, signedUpAt?, jti? })` | Sign a Contract E receipt and capture the exact attestation. |
| `registrar.receipts.deliver(receipt)` | Perform one Contract F delivery attempt; accepts any `2xx` response as `ok: true`. |
| `registrar.abuse.report({ identity?, agentId?, broker?, reason, assertionJti?, signupTokenJti?, jti? })` | Sign and submit a Contract D.2 abuse report; accepts any `2xx` response as `ok: true`. |
| `registrar.webhooks.parse(input, { secret?, toleranceSeconds?, now? })` | Verify and parse a signed webhook from a `Request` or `{ rawBody, headers }`, falling back to `config.webhookSecret`. |
| `registrar.webhooks.verify({ rawBody, timestamp, signature, secret?, toleranceSeconds?, now? })` | Signature-only verification helper for pre-read bodies, falling back to `config.webhookSecret`. |
| `registrar.error(code, status?, details?)` | Build a consistent provider error response. |
| `registrar.terms`, `registrar.endpoints`, `registrar.clearCaches()` | Normalized configuration accessors and cache reset. |
| `verifyWebhookSignature(input)` | Standalone signature helper (requires explicit `secret`). |
| `parseWebhook(input, options)` | Standalone webhook parser (requires explicit `secret`). |
| `verifyAssertion(input, config, jwksCache?)` | Standalone assertion verifier. |
| `verifySignupTerms(identity, terms)` | Standalone signup terms URL/SHA-256 verifier returning `{ ok: true }` or a `409 tos_hash_mismatch` failure. |
| `SUPPORTED_SIGNING_ALGS` | Read-only tuple of AIP assertion signing algorithms (`["EdDSA"]`). |
| `hashDocument(content)` | Compute `sha256:<hex>` over the exact bytes of a guide or terms document. |
| `verifyWagToken(jwt, options)` | Verify a WAG (`oauth-wag+jwt` / `claude_tag`) assertion across `ES256`, `ES384`, `RS256`, `PS256`, and `EdDSA` with SSRF-safe JWKS discovery and optional `jti` replay protection. |
| `verifyGatewayAccessToken(jwt, options)` | Verify an Agent Registrar `ar-gw-access+jwt` with mandatory `expectedAudience` and `expectedOrgId`, plus `iat`/TTL checks. |
| `buildProtectedResourceMetadata(options)` | Build an RFC 9728 `/.well-known/oauth-protected-resource` document. |
| `WagJwksCache` | SSRF-hardened, single-flight JWKS cache for WAG issuers with `kid`-miss cooldown. |
| `MemoryJtiReplayStore` | Bounded, self-pruning in-memory `JtiReplayStore` for single-use WAG `jti` replay protection. |
| `WagVerificationError` / `isWagVerificationError` | Structured WAG verification error with granular `code`, OAuth `oauthError`, and HTTP `status`. |

## Configuration

| Field | Required | Notes |
| :--- | :--- | :--- |
| `origin` | yes | Canonical provider origin. No path. |
| `audience` | yes | Stable service id used as the assertion `aud`. |
| `providerName` | yes | 1-128 characters. |
| `issuerAllowlist` | yes | Exact broker origins. No wildcards. |
| `terms.url`, `terms.version` | yes | `url` may be root-relative. Bump the version whenever the bytes change. |
| `terms.sha256` | no | Pin the served terms bytes for an extra hash check. |
| `terms.content` | no | Raw terms bytes (`string` or `Uint8Array`); hashed automatically when `terms.sha256` is omitted. |
| `endpoints.signup` | yes | Root-relative is fine. |
| `endpoints.login` | no | Adds `agent_login` to discovery. |
| `scopes` | no | `tos:accept` is always included. |
| `signingAlgsSupported` | no | Optional non-empty list of supported signing algorithms; emits `signing_algs_supported` in discovery (omitted by default). |
| `providerUrl` | no | Must share the signup endpoint's registrable domain. |
| `contact`, `spec`, `updatedAt`, `extensions` | no | Published verbatim. |
| `attestation` | no | `"broker"`, `{ mode: "broker", broker? }` (may point to an external attestation broker outside `issuerAllowlist`), `{ mode: "provider", uri, issuer? }` (optional `issuer` is trusted locally and omitted from discovery), or omit for unverified. |
| `broker` | no | Needed for `"broker"` attestation when `issuerAllowlist` has more than one entry. |
| `receipts.key` | no | Ed25519 private JWK (object, JSON string, or resolver) to enable receipts and abuse reports. |
| `receipts.attestation` | no | Contract G attestation JWS (or resolver); optional when top-level `attestation` is configured. |
| `receipts.attestationIssuer` | no | Additional trusted attestation issuer origin(s) (`string \| string[]`) beyond `issuerAllowlist` for cross-broker federation. |
| `webhookSecret` | no | Default secret(s) or resolver function for `registrar.webhooks.parse` and `registrar.webhooks.verify`. |
| `fetch`, `timeoutMs` | no | Custom `fetch` implementation or request timeout (default 5000 ms). |

## Before and after

Without the package, assertion verification alone requires a verifier with JWKS caching, `jku`/`x5u` rejection, issuer selection before fetch, lifetime and purpose checks, scope and human email verification checks, and terms binding.

With the package:

```ts
const identity = await registrar.verifySignup(request);
if (!identity.ok) return identity.response;
```

The same shift applies to the other surfaces: one call for discovery, one for a receipt, one for a webhook, and one for an abuse report.

## Development

```bash
pnpm install
pnpm typecheck
pnpm build
pnpm test
```

## Out of scope

- Agent-side MCP or OAuth clients. Agents use the remote MCP server.
- Provider administration: key registration, attestation renewal, webhook CRUD.
- Hosted verification or a broker-in-the-request-path proxy.
- Provisioning, catalogs, credentials, wallets, or payment rails.

See the protocol at <https://agentidentityprotocol.dev> and the provider guides at <https://agentregistrar.dev/docs/providers/>.

## License

[Apache-2.0](LICENSE)
