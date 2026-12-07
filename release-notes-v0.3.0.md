# Release Notes — `@agentregistrar/provider` `v0.3.0`

## Highlights

- **Cross-broker attestation issuer support (`src/types.ts`, `src/config.ts`, `src/attestation.ts`):**
  - Added optional `receipts.attestationIssuer?: string | string[]` and `attestation.issuer?: string` (on `{ mode: "provider", uri, issuer? }`), both validated and normalized as HTTPS/loopback origins at construction.
  - Allowed `{ mode: "broker", broker }` to reference an explicit attestation broker origin outside `issuerAllowlist`.
  - Resolved trusted attestation issuers as the deduplicated union of `issuerAllowlist`, `receipts.attestationIssuer`, `attestation.broker`, and `attestation.issuer`, while keeping `discovery()` strictly `{ mode, uri }` (never leaking `issuer`).
  - Preserved default single-broker behavior when no separate attestation issuer is configured.
- **Deferred signup terms check for `jti`-first idempotency (`src/types.ts`, `src/verify.ts`, `src/client.ts`, `src/index.ts`):**
  - Moved non-empty `jti` validation (`401 invalid_assertion`) ahead of the signup terms check so missing-`jti` assertions always return `401 invalid_assertion`.
  - Added `checkTerms?: boolean` (default `true`) to `VerifyConfig` and `VerifyOptions` so `verifySignup(request, { checkTerms: false })` returns the verified identity (with accurate `terms.current`) before enforcing `409 tos_hash_mismatch`.
  - Exported `verifySignupTerms(identity, terms)` and `type TermsCheckResult`, and added `registrar.verifyTerms(identity, terms?)` using the same terms/hash resolution as `verify()`.
