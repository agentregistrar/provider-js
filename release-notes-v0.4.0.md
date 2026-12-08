# Release Notes — `@agentregistrar/provider` `v0.4.0`

## Highlights

- **Workload Authorization Grant (WAG) & Gateway Access Token verification (`src/wag.ts`, `src/index.ts`):**
  - Added zero-dependency pure-WebCrypto `verifyWagToken(jwt, options)` supporting `oauth-wag+jwt` (and `application/oauth-wag+jwt`) and `claude_tag` profiles across `ES256`, `ES384`, `RS256`, `PS256`, and `EdDSA`, with strict rejection of `alg: "none"`, `HS*`, embedded key headers, and private JWK material.
  - Enforces bounded TTL (`<= 900s`), clock skew, audience (`string` or 1-element array), scope requirements, tenant claim / `subjectPrefix` / `aud_tenant` binding, and pluggable `jti` replay protection via `JtiReplayStore` and bounded `MemoryJtiReplayStore`.
  - Added `verifyGatewayAccessToken(jwt, options)` for Agent Registrar `ar-gw-access+jwt` tokens with mandatory `expectedIssuer`, `expectedAudience`, and `expectedOrgId`.
  - Added hardened `WagJwksCache` (SSRF protection, 256 KiB cap, `kid`-miss refresh cooldown, single-flight coalescing) and `buildProtectedResourceMetadata` (RFC 9728).
  - Exported structured `WagVerificationError`, `isWagVerificationError`, and WAG constants (`WAG_TYP`, `WAG_GRANT_PROFILE`, `WAG_GRANT_TYPE_JWT_BEARER`, `WAG_GRANT_TYPE_TOKEN_EXCHANGE`, `WAG_TOKEN_TYPE`, `GW_ACCESS_TOKEN_TYP`).
- **Vitest unit test suite (`test/`):**
  - Added comprehensive unit test coverage for WAG verification, replay protection, JWKS caching, gateway access token verification, and metadata helpers.
- **Documentation (`README.md`):**
  - Documented WAG & gateway access token verification alongside AIP signup/receipts/webhooks, and cross-referenced the standalone vendor-neutral `@agentregistrar/wag` package.
