# Release Notes — `@agentregistrar/provider` `v0.2.0`

## Highlights

- **Crypto-agility JWS dispatch (`src/jws.ts`, `src/index.ts`):**
  - Exported `SUPPORTED_SIGNING_ALGS` (`["EdDSA"]`) and `type SupportedSigningAlg`, plus `isSupportedSigningAlg`.
  - Replaced direct Ed25519 calls in `signJws` and `verifyJwsSignature` with an internal `SIGNING_ALGORITHMS` dispatch registry that enforces algorithm/key compatibility and rejects unsupported algorithms (including `"none"`).
- **JWKS capacity & hardening (`src/verify.ts`):**
  - Increased `JWKS_MAX_BYTES` from `64 KiB` to `256 KiB` to accommodate larger key sets.
  - Preserved silent tolerance for JWKS entries with unknown `kty`/`crv`/`alg` while failing closed if any JWKS entry includes private key material (`d !== undefined`).
- **Signing algorithm discovery & broker metadata (`src/types.ts`, `src/config.ts`, `src/discovery.ts`, `src/broker.ts`):**
  - Added optional `signingAlgsSupported` configuration (validated as non-empty unique non-whitespace strings) emitted as `signing_algs_supported` in the discovery document when set.
  - Parsed and cached `signing_algs_supported` from `/.well-known/agent-broker.json` via `BrokerMetadataCache.resolveSigningAlgs(...)` (defaulting to `["EdDSA"]` when omitted or invalid).
