/**
 * Contract G attestation parsing and signing-key selection.
 *
 * The provider receives its attestation from the broker and signs receipts
 * with a key named inside it. This module checks the binding the provider can
 * check locally: issuer trust, origin/audience, currency at signing time, key
 * membership and purpose, and that the private key really is the public key in
 * the attestation. The broker performs the full signature verification when it
 * ingests a receipt or report.
 */

import { AgentRegistrarError } from "./errors.js";
import {
  fetchJsonLimited,
  isRecord,
  tryNormalizeOrigin,
} from "./http.js";
import { decodeJws } from "./jws.js";
import type { JwsHeader } from "./jws.js";
import type { NormalizedConfig } from "./config.js";
import type { Resolver } from "./types.js";

export interface AttestationKey {
  kid: string;
  kty: "OKP";
  crv: "Ed25519";
  alg: "EdDSA";
  x: string;
  purposes: string[];
}

export interface AttestationClaims {
  iss: string;
  sub: string;
  aud: "agent-identity-protocol";
  jti: string;
  iat: number;
  exp: number;
  rp: {
    id: string;
    origin: string;
    audience: string;
    name: string;
    legal_name?: string;
    contact?: { email: string; name?: string };
    verification?: Record<string, unknown>;
  };
  keys: AttestationKey[];
  [claim: string]: unknown;
}

export interface ParsedAttestation {
  header: JwsHeader;
  claims: AttestationClaims;
  jws: string;
}

export interface SigningMaterial {
  attestationJws: string;
  claims: AttestationClaims;
  signingKey: JsonWebKey;
  keyId: string;
  key: AttestationKey;
}

const KID_PATTERN = /^[A-Za-z0-9._-]{1,64}$/;
const ATTESTATION_JTI_PATTERN = /^rpa_[0-9a-hjkmnp-tv-z]{26}$/;
const KEY_X_PATTERN = /^[A-Za-z0-9_-]{43}$/;
const ATTESTATION_MAX_BYTES = 64 * 1024;
export const ATTESTATION_RENEWAL_BUFFER_SECONDS = 3600;

export class AttestationCache {
  readonly #entries = new Map<string, ParsedAttestation>();
  readonly #inFlight = new Map<string, Promise<ParsedAttestation>>();

  async get(
    config: NormalizedConfig,
    now: number,
  ): Promise<ParsedAttestation> {
    const uri = config.attestation?.uri;
    if (!uri) {
      throw new AgentRegistrarError(
        "missing_receipts_config",
        "receipts.attestation or top-level attestation must be configured",
      );
    }

    const cached = this.#entries.get(uri);
    if (
      cached &&
      now >= cached.claims.iat &&
      cached.claims.exp - now > ATTESTATION_RENEWAL_BUFFER_SECONDS
    ) {
      return cached;
    }

    const existing = this.#inFlight.get(uri);
    if (existing) return existing;

    const canFallback =
      cached !== undefined &&
      now >= cached.claims.iat &&
      now <= cached.claims.exp;

    let promise!: Promise<ParsedAttestation>;
    promise = (async (): Promise<ParsedAttestation> => {
      try {
        const response = await fetchJsonLimited(config.fetch, uri, {
          timeoutMs: config.timeoutMs,
          maxBytes: ATTESTATION_MAX_BYTES,
        });
        if (
          !response.ok ||
          !isRecord(response.json) ||
          typeof response.json.attestation !== "string"
        ) {
          if (canFallback) return cached;
          throw new AgentRegistrarError(
            "attestation_unavailable",
            `Unable to fetch attestation from ${uri} (HTTP ${response.status})`,
          );
        }

        const parsed = parseAttestation(response.json.attestation);
        if (this.#inFlight.get(uri) === promise) {
          this.#entries.set(uri, parsed);
        }
        return parsed;
      } catch (error) {
        if (canFallback) return cached;
        if (
          error instanceof AgentRegistrarError &&
          error.code === "invalid_attestation"
        ) {
          throw error;
        }
        if (
          error instanceof AgentRegistrarError &&
          error.code === "attestation_unavailable"
        ) {
          throw error;
        }
        throw new AgentRegistrarError(
          "attestation_unavailable",
          `Unable to fetch attestation from ${uri}`,
        );
      }
    })().finally(() => {
      if (this.#inFlight.get(uri) === promise) {
        this.#inFlight.delete(uri);
      }
    });

    this.#inFlight.set(uri, promise);
    return promise;
  }

  clear(): void {
    this.#entries.clear();
    this.#inFlight.clear();
  }
}

export function parseAttestation(jws: string): ParsedAttestation {
  let decoded;
  try {
    decoded = decodeJws(jws);
  } catch {
    throw new AgentRegistrarError(
      "invalid_attestation",
      "Attestation is not a compact JWS",
    );
  }

  const { header, payload } = decoded;
  if (header.alg !== "EdDSA") {
    throw new AgentRegistrarError(
      "invalid_attestation",
      "Attestation alg must be EdDSA",
    );
  }
  if (header.typ !== "agent-rp-attestation+jwt") {
    throw new AgentRegistrarError(
      "invalid_attestation",
      "Attestation typ must be agent-rp-attestation+jwt",
    );
  }
  if (typeof header.kid !== "string" || !KID_PATTERN.test(header.kid)) {
    throw new AgentRegistrarError(
      "invalid_attestation",
      "Attestation must carry one valid kid",
    );
  }
  if ("jku" in header || "x5u" in header) {
    throw new AgentRegistrarError(
      "invalid_attestation",
      "Attestation must not use jku or x5u",
    );
  }

  const iss = typeof payload.iss === "string" ? payload.iss : undefined;
  if (iss === undefined) {
    throw new AgentRegistrarError(
      "invalid_attestation",
      "Attestation iss is missing",
    );
  }
  const issuer = tryNormalizeOrigin(iss);
  if (issuer === undefined) {
    throw new AgentRegistrarError(
      "invalid_attestation",
      "Attestation iss must be a valid origin",
    );
  }

  if (payload.aud !== "agent-identity-protocol") {
    throw new AgentRegistrarError(
      "invalid_attestation",
      "Attestation aud must be agent-identity-protocol",
    );
  }

  const jti = typeof payload.jti === "string" ? payload.jti : "";
  if (!ATTESTATION_JTI_PATTERN.test(jti)) {
    throw new AgentRegistrarError(
      "invalid_attestation",
      "Attestation jti must be rpa_ followed by a ULID",
    );
  }

  const iat = payload.iat;
  const exp = payload.exp;
  if (
    typeof iat !== "number" ||
    typeof exp !== "number" ||
    !Number.isInteger(iat) ||
    !Number.isInteger(exp) ||
    exp - iat !== 86_400
  ) {
    throw new AgentRegistrarError(
      "invalid_attestation",
      "Attestation iat and exp must be integers with exp - iat = 86400",
    );
  }

  const rp = isRecord(payload.rp) ? payload.rp : undefined;
  if (!rp) {
    throw new AgentRegistrarError(
      "invalid_attestation",
      "Attestation rp is missing",
    );
  }
  const rpOrigin =
    typeof rp.origin === "string" ? tryNormalizeOrigin(rp.origin) : undefined;
  if (rpOrigin === undefined) {
    throw new AgentRegistrarError(
      "invalid_attestation",
      "Attestation rp.origin must be a valid origin",
    );
  }
  const rpAudience =
    typeof rp.audience === "string" ? rp.audience : undefined;
  if (
    rpAudience === undefined ||
    rpAudience.length === 0 ||
    rpAudience.length > 256 ||
    /\s/.test(rpAudience)
  ) {
    throw new AgentRegistrarError(
      "invalid_attestation",
      "Attestation rp.audience must be a single token",
    );
  }
  const rpId = typeof rp.id === "string" ? rp.id : undefined;
  if (rpId === undefined || rpId.length === 0) {
    throw new AgentRegistrarError(
      "invalid_attestation",
      "Attestation rp.id is missing",
    );
  }
  if (typeof payload.sub === "string" && payload.sub !== rpId) {
    throw new AgentRegistrarError(
      "invalid_attestation",
      "Attestation sub must equal rp.id",
    );
  }
  if (
    typeof rp.name !== "string" ||
    rp.name.length === 0 ||
    rp.name.length > 128
  ) {
    throw new AgentRegistrarError(
      "invalid_attestation",
      "Attestation rp.name must be 1-128 characters",
    );
  }

  if (!Array.isArray(payload.keys) || payload.keys.length > 8) {
    throw new AgentRegistrarError(
      "invalid_attestation",
      "Attestation keys must be an array of at most 8 entries",
    );
  }
  const seen = new Set<string>();
  const keys: AttestationKey[] = [];
  for (const candidate of payload.keys) {
    if (!isRecord(candidate)) {
      throw new AgentRegistrarError(
        "invalid_attestation",
        "Attestation key entries must be objects",
      );
    }
    if (
      typeof candidate.kid !== "string" ||
      !KID_PATTERN.test(candidate.kid) ||
      seen.has(candidate.kid)
    ) {
      throw new AgentRegistrarError(
        "invalid_attestation",
        "Attestation key kids must be unique and valid",
      );
    }
    if (
      candidate.kty !== "OKP" ||
      candidate.crv !== "Ed25519" ||
      candidate.alg !== "EdDSA" ||
      typeof candidate.x !== "string" ||
      !KEY_X_PATTERN.test(candidate.x)
    ) {
      throw new AgentRegistrarError(
        "invalid_attestation",
        `Attestation key ${candidate.kid} is not an Ed25519 OKP key`,
      );
    }
    if (
      !Array.isArray(candidate.purposes) ||
      !candidate.purposes.every((purpose) => typeof purpose === "string")
    ) {
      throw new AgentRegistrarError(
        "invalid_attestation",
        `Attestation key ${candidate.kid} has invalid purposes`,
      );
    }
    seen.add(candidate.kid);
    keys.push({
      kid: candidate.kid,
      kty: "OKP",
      crv: "Ed25519",
      alg: "EdDSA",
      x: candidate.x,
      purposes: candidate.purposes as string[],
    });
  }

  return {
    header,
    jws,
    claims: {
      ...payload,
      iss: issuer,
      jti,
      iat,
      exp,
      rp: {
        ...rp,
        id: rpId,
        origin: rpOrigin,
        audience: rpAudience,
        name: rp.name,
      },
      keys,
    } as AttestationClaims,
  };
}

export async function resolveSigningMaterial(
  config: NormalizedConfig,
  purpose: "receipt" | "abuse",
  now: number,
  attestationCache?: AttestationCache,
): Promise<SigningMaterial> {
  if (!config.receipts) {
    throw new AgentRegistrarError(
      "missing_receipts_config",
      "receipts.key is not configured",
    );
  }

  const resolvedKey = await resolveValue(config.receipts.key, "receipts.key");
  let signingKey: unknown = resolvedKey;
  if (typeof resolvedKey === "string") {
    try {
      signingKey = JSON.parse(resolvedKey);
    } catch {
      throw new AgentRegistrarError(
        "invalid_signing_key",
        "receipts.key string is not valid JSON",
      );
    }
  }
  if (!isRecord(signingKey)) {
    throw new AgentRegistrarError(
      "invalid_signing_key",
      "receipts.key must resolve to an Ed25519 private JWK",
    );
  }

  let parsed: ParsedAttestation;
  if (config.receipts.attestation !== undefined) {
    const attestationJws = await resolveValue(
      config.receipts.attestation,
      "receipts.attestation",
    );
    if (typeof attestationJws !== "string" || attestationJws.length === 0) {
      throw new AgentRegistrarError(
        "invalid_attestation",
        "receipts.attestation must resolve to a compact JWS string",
      );
    }
    parsed = parseAttestation(attestationJws);
  } else {
    if (config.attestation === undefined) {
      throw new AgentRegistrarError(
        "missing_receipts_config",
        "receipts.attestation or top-level attestation must be configured",
      );
    }
    parsed = await (attestationCache ?? new AttestationCache()).get(
      config,
      now,
    );
  }

  const { claims } = parsed;

  if (!config.attestationIssuers.includes(claims.iss)) {
    throw new AgentRegistrarError(
      "untrusted_attestation_issuer",
      `Attestation issuer ${claims.iss} is not trusted; add it to issuerAllowlist, receipts.attestationIssuer, or attestation.issuer`,
    );
  }
  if (claims.rp.origin !== config.origin) {
    throw new AgentRegistrarError(
      "attestation_mismatch",
      `The attestation is for ${claims.rp.origin}, not ${config.origin}`,
    );
  }
  if (claims.rp.audience !== config.audience) {
    throw new AgentRegistrarError(
      "attestation_mismatch",
      `The attestation is for audience ${claims.rp.audience}, not ${config.audience}`,
    );
  }
  if (now < claims.iat || now > claims.exp) {
    throw new AgentRegistrarError(
      "attestation_expired",
      `The current attestation is not valid at signing time (${new Date(
        claims.exp * 1000,
      ).toISOString()}); renew it before signing`,
    );
  }

  const key = selectKey(claims, signingKey, purpose);
  return {
    attestationJws: parsed.jws,
    claims,
    signingKey: signingKey as JsonWebKey,
    keyId: key.kid,
    key,
  };
}

function selectKey(
  claims: AttestationClaims,
  privateJwk: Record<string, unknown>,
  purpose: "receipt" | "abuse",
): AttestationKey {
  if (
    privateJwk.kty !== "OKP" ||
    privateJwk.crv !== "Ed25519" ||
    typeof privateJwk.x !== "string" ||
    typeof privateJwk.d !== "string"
  ) {
    throw new AgentRegistrarError(
      "invalid_signing_key",
      "receipts.key must be an Ed25519 private JWK with x and d",
    );
  }

  const usable = claims.keys.filter((key) => key.purposes.includes(purpose));
  if (usable.length === 0) {
    throw new AgentRegistrarError(
      "missing_signing_key",
      `The attestation contains no key with the ${purpose} purpose`,
    );
  }

  let key: AttestationKey;
  if (typeof privateJwk.kid === "string") {
    const match = usable.find((candidate) => candidate.kid === privateJwk.kid);
    if (!match) {
      throw new AgentRegistrarError(
        "missing_signing_key",
        `Key ${privateJwk.kid} is not an active ${purpose} key in the attestation`,
      );
    }
    key = match;
  } else if (usable.length === 1) {
    key = usable[0];
  } else {
    throw new AgentRegistrarError(
      "ambiguous_signing_key",
      "The private JWK has no kid and the attestation has multiple usable keys",
    );
  }

  if (privateJwk.x !== key.x) {
    throw new AgentRegistrarError(
      "signing_key_mismatch",
      "The private key does not match the public key in the attestation",
    );
  }

  return key;
}

async function resolveValue<T>(
  value: Resolver<T>,
  field: string,
): Promise<T> {
  const resolved =
    typeof value === "function"
      ? await (value as () => T | Promise<T>)()
      : value;
  if (resolved === undefined || resolved === null) {
    throw new AgentRegistrarError(
      "invalid_config",
      `${field} resolved to ${String(resolved)}`,
    );
  }
  return resolved;
}
