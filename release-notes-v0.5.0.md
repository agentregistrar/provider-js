# Release Notes — `@agentregistrar/provider` `v0.5.0`

## Breaking Changes

- **Removed Workload Authorization Grant (WAG) & Agent Registrar gateway access token (`ar-gw-access+jwt`) verification (`src/wag.ts`, `src/index.ts`):**
  - Removed `verifyWagToken`, `verifyGatewayAccessToken`, `WagJwksCache`, `MemoryJtiReplayStore`, `WagVerificationError`, `isWagVerificationError`, `buildProtectedResourceMetadata`, and all `WAG_*` / `GW_ACCESS_TOKEN_TYP` constants and types.
  - `@agentregistrar/provider` is now scoped strictly to the **Agent Identity Protocol (AIP)**: discovery, `agent-id+jwt` signup/login assertion verification, hash-pinned terms checks, Contract E/F signup receipts, Contract D.2 abuse reporting, and signed provider webhooks.
  - For Workload Authorization Grant (`oauth-wag+jwt` / `claude_tag`) and RFC 9068 access token (`at+jwt`) signing, verification, token exchange, and discovery, migrate to the standalone, vendor-neutral [`@agentregistrar/wag`](https://github.com/agentregistrar/wag) (`^0.2.0`) package.

## Quality & Tests

- Added focused AIP Vitest unit tests (`test/provider.test.ts`) covering discovery generation, Ed25519 `agent-id+jwt` verification, rejection of non-AIP `typ` headers, Contract E `agent-signup-receipt+jwt` issuance, and HMAC-SHA256 webhook verification.
- Updated `package.json` metadata and `README.md` to reflect AIP-only scope and direct WAG users to `@agentregistrar/wag` (`0.2.0`).
