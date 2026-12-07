/**
 * Contract A assertion verification.
 *
 * Expected verification failures never throw. They return a discriminated
 * result with the protocol's stable error code, status, and a ready-to-return
 * `Response`. A JWKS outage is a retryable 503 rather than an authentication
 * failure.
 */

import {
  decodeJws,
  isSupportedSigningAlg,
  SUPPORTED_SIGNING_ALGS,
  verifyJwsSignature,
} from "./jws.js";
import {
  fetchJsonLimited,
  isRecord,
  normalizeComparableUrl,
  normalizeOrigin,
  protocolErrorResponse,
} from "./http.js";
import type {
  AuthorizationInput,
  Purpose,
  TermsCheckResult,
  VerifiedAgent,
  VerifiedHuman,
  VerifiedIdentity,
  VerifyConfig,
  VerifyFailure,
  VerifyResult,
} from "./types.js";

const CLOCK_SKEW_SECONDS = 60;
const MAX_LIFETIME_SECONDS = 300;
const JWKS_MAX_AGE_DEFAULT_SECONDS = 300;
const JWKS_FORCE_REFRESH_COOLDOWN_MS = 30_000;
const JWKS_MAX_BYTES = 256 * 1024;

/** The DOM `JsonWebKey` type omits `kid`; signed JWKS entries require one. */
export interface SigJwk extends JsonWebKey {
  kid: string;
}

interface JwksCacheEntry {
  keys: SigJwk[];
  fetchedAt: number;
  expiresAt: number;
}

/**
 * Per-issuer JWKS cache. Never merges issuers. An unknown kid triggers one
 * refresh, with a cooldown so random kids cannot turn verification into a
 * fetch amplifier.
 */
export class JwksCache {
  readonly #entries = new Map<string, JwksCacheEntry>();

  async get(
    issuer: string,
    fetchImpl: typeof fetch,
    timeoutMs: number,
    force = false,
  ): Promise<SigJwk[]> {
    const cached = this.#entries.get(issuer);
    const now = Date.now();

    if (cached && !force && now < cached.expiresAt) {
      return cached.keys;
    }
    if (
      cached &&
      force &&
      now - cached.fetchedAt < JWKS_FORCE_REFRESH_COOLDOWN_MS
    ) {
      return cached.keys;
    }

    const url = new URL("/.well-known/jwks.json", issuer).toString();
    const response = await fetchJsonLimited(fetchImpl, url, {
      timeoutMs,
      maxBytes: JWKS_MAX_BYTES,
    });

    if (
      !response.ok ||
      !isRecord(response.json) ||
      !Array.isArray(response.json.keys)
    ) {
      throw new Error("jwks_unavailable");
    }

    const keys: SigJwk[] = [];
    const kids = new Set<string>();
    for (const candidate of response.json.keys) {
      if (isRecord(candidate) && candidate.d !== undefined) {
        throw new Error("jwks_contains_private_key");
      }
      if (!isUsableJwk(candidate)) continue;
      if (kids.has(candidate.kid)) {
        throw new Error("jwks_duplicate_kid");
      }
      kids.add(candidate.kid);
      keys.push(candidate);
    }
    if (keys.length === 0) {
      throw new Error("jwks_unavailable");
    }

    const maxAge =
      parseMaxAge(response.headers.get("cache-control")) ??
      JWKS_MAX_AGE_DEFAULT_SECONDS;
    const ttl = Math.min(Math.max(maxAge, 30), 3600);
    this.#entries.set(issuer, {
      keys,
      fetchedAt: now,
      expiresAt: now + ttl * 1000,
    });
    return keys;
  }

  clear(): void {
    this.#entries.clear();
  }
}

export async function verifyAssertion(
  input: AuthorizationInput,
  config: VerifyConfig,
  cache: JwksCache = new JwksCache(),
): Promise<VerifyResult> {
  const now = Math.floor((config.now?.() ?? Date.now()) / 1000);
  const fetchImpl = config.fetch ?? globalThis.fetch;
  const timeoutMs = config.timeoutMs ?? 5000;

  const authorization = readAuthorization(input);
  if (!authorization) {
    return fail(
      400,
      "invalid_request",
      "Authorization header must be Bearer <assertion>",
    );
  }
  const token = readToken(authorization);
  if (!token) {
    return fail(
      400,
      "invalid_request",
      "Authorization header must be Bearer <assertion>",
    );
  }

  let decoded;
  try {
    decoded = decodeJws(token);
  } catch {
    return fail(401, "invalid_assertion", "Assertion is not a compact JWS");
  }

  const header = decoded.header;
  if (
    !isSupportedSigningAlg(header.alg) ||
    header.typ !== "agent-id+jwt" ||
    typeof header.kid !== "string" ||
    header.kid.length === 0
  ) {
    return fail(
      401,
      "invalid_assertion",
      `Assertion must use a supported alg (${SUPPORTED_SIGNING_ALGS.join(", ")}), typ agent-id+jwt, and a kid`,
    );
  }
  if ("jku" in header || "x5u" in header) {
    return fail(
      401,
      "invalid_assertion",
      "Remote key headers jku and x5u are not allowed",
    );
  }

  const payload = decoded.payload;
  const rawIssuer = payload.iss;
  if (typeof rawIssuer !== "string" || !issuerAllowed(rawIssuer, config)) {
    return fail(
      403,
      "issuer_not_allowed",
      "Issuer is not in issuerAllowlist",
    );
  }

  let issuer: string;
  try {
    issuer = normalizeOrigin(rawIssuer, "iss");
  } catch {
    return fail(
      403,
      "issuer_not_allowed",
      "Issuer is not a valid https origin",
    );
  }

  let keys: SigJwk[];
  try {
    keys = await cache.get(issuer, fetchImpl, timeoutMs);
  } catch {
    return fail(
      503,
      "service_unavailable",
      "Issuer JWKS is unavailable; retry shortly",
      true,
    );
  }

  let key = findKey(keys, header.kid);
  if (!key) {
    try {
      keys = await cache.get(issuer, fetchImpl, timeoutMs, true);
      key = findKey(keys, header.kid);
    } catch {
      return fail(
        503,
        "service_unavailable",
        "Issuer JWKS is unavailable; retry shortly",
        true,
      );
    }
  }
  if (!key) {
    return fail(
      401,
      "invalid_assertion",
      "No JWKS key matches the assertion kid",
    );
  }

  if (
    (key.alg !== undefined && key.alg !== header.alg) ||
    !(await verifyJwsSignature(decoded, key))
  ) {
    return fail(
      401,
      "invalid_assertion",
      "Assertion signature verification failed",
    );
  }

  const signedIssuer = payload.iss;
  let signedOrigin: string | undefined;
  if (typeof signedIssuer === "string") {
    try {
      signedOrigin = normalizeOrigin(signedIssuer, "iss");
    } catch {
      signedOrigin = undefined;
    }
  }
  if (signedOrigin === undefined || signedOrigin !== issuer) {
    return fail(
      403,
      "issuer_not_allowed",
      "Verified issuer does not match the issuer used to resolve keys",
    );
  }

  if (payload.aud !== config.audience) {
    return fail(
      403,
      "audience_mismatch",
      "Assertion audience does not match",
    );
  }

  const rawPurpose = payload.purpose;
  if (
    rawPurpose !== undefined &&
    rawPurpose !== "signup" &&
    rawPurpose !== "login"
  ) {
    return fail(
      401,
      "invalid_assertion",
      "Assertion purpose must be signup or login",
    );
  }
  const purpose: Purpose = rawPurpose ?? "signup";
  const expected = config.purpose ?? "signup";
  if (expected === "login" && purpose !== "login") {
    return fail(
      401,
      "invalid_assertion",
      "Login endpoint requires purpose login",
    );
  }
  if (expected === "signup" && purpose !== "signup") {
    return fail(
      401,
      "invalid_assertion",
      "Signup endpoint rejects login assertions",
    );
  }

  const iat = payload.iat;
  const exp = payload.exp;
  if (
    typeof iat !== "number" ||
    typeof exp !== "number" ||
    !Number.isInteger(iat) ||
    !Number.isInteger(exp) ||
    exp <= iat
  ) {
    return fail(
      401,
      "invalid_assertion",
      "Assertion must carry integer iat and exp with a positive lifetime",
    );
  }
  if (exp + CLOCK_SKEW_SECONDS <= now) {
    return fail(401, "assertion_expired", "Assertion has expired");
  }
  if (iat > now + CLOCK_SKEW_SECONDS) {
    return fail(
      401,
      "invalid_assertion",
      "Assertion was issued too far in the future",
    );
  }
  if (exp - iat > MAX_LIFETIME_SECONDS) {
    return fail(
      401,
      "invalid_assertion",
      "Assertion lifetime exceeds 300 seconds",
    );
  }

  const delegation = isRecord(payload.delegation)
    ? payload.delegation
    : undefined;
  if (!delegation) {
    return fail(401, "invalid_assertion", "Assertion delegation is missing");
  }

  const rawScopes = delegation.scopes;
  const scopes: string[] = Array.isArray(rawScopes)
    ? rawScopes.filter((scope): scope is string => typeof scope === "string")
    : [];
  if (!config.requiredScopes.every((scope) => scopes.includes(scope))) {
    return fail(
      403,
      "insufficient_scope",
      "Delegated scopes do not cover required_scopes",
    );
  }

  const human = isRecord(payload.human) ? payload.human : undefined;
  const humanId = human?.id;
  if (!human || human.verified !== true || typeof humanId !== "string" || humanId.length === 0) {
    return fail(403, "human_unverified", "The human owner is not verified");
  }

  const agent = isRecord(payload.agent) ? payload.agent : undefined;
  const sub = payload.sub;
  if (!agent || typeof sub !== "string" || sub.length === 0) {
    return fail(
      401,
      "invalid_assertion",
      "Assertion agent and sub claims are missing",
    );
  }
  if (typeof agent.id === "string" && agent.id !== sub) {
    return fail(
      401,
      "invalid_assertion",
      "Assertion agent.id must equal sub",
    );
  }

  const jti = payload.jti;
  if (typeof jti !== "string" || jti.length === 0) {
    return fail(
      401,
      "invalid_assertion",
      "Assertion must carry a non-empty jti",
    );
  }

  const acceptedUrl = delegation.accepted_rp_tos_url;
  const acceptedHash =
    typeof delegation.accepted_rp_tos_hash === "string"
      ? delegation.accepted_rp_tos_hash
      : undefined;
  const acceptedVersion =
    typeof delegation.accepted_rp_tos_version === "string"
      ? delegation.accepted_rp_tos_version
      : undefined;

  if (purpose === "signup" && config.checkTerms !== false) {
    const termsResult = checkSignupTerms(acceptedUrl, acceptedHash, {
      url: config.termsUrl,
      ...(config.termsSha256 !== undefined
        ? { sha256: config.termsSha256 }
        : {}),
    });
    if (!termsResult.ok) return termsResult;
  }

  let termsCurrent: boolean;
  if (purpose === "login") {
    const urlMatches =
      typeof acceptedUrl !== "string"
        ? true
        : normalizeComparableUrl(acceptedUrl) ===
          normalizeComparableUrl(config.termsUrl);
    termsCurrent =
      config.termsSha256 !== undefined
        ? urlMatches && acceptedHash === config.termsSha256
        : urlMatches &&
          (config.termsVersion === undefined ||
            acceptedVersion === config.termsVersion);
  } else {
    const urlMatches =
      typeof acceptedUrl === "string" &&
      acceptedUrl.length > 0 &&
      normalizeComparableUrl(acceptedUrl) ===
        normalizeComparableUrl(config.termsUrl);
    const hashMatches =
      config.termsSha256 === undefined || acceptedHash === config.termsSha256;
    const versionMatches =
      config.termsVersion === undefined ||
      (acceptedVersion !== undefined &&
        acceptedVersion === config.termsVersion);
    termsCurrent = urlMatches && hashMatches && versionMatches;
  }

  return {
    ok: true,
    issuer,
    agent: { ...agent, id: typeof agent.id === "string" ? agent.id : sub } as VerifiedAgent,
    human: { ...human, id: humanId, verified: true } as VerifiedHuman,
    delegation,
    scopes,
    purpose,
    jti,
    terms: {
      url:
        typeof acceptedUrl === "string"
          ? acceptedUrl
          : purpose === "signup"
            ? ""
            : config.termsUrl,
      ...(acceptedHash !== undefined ? { hash: acceptedHash } : {}),
      ...(acceptedVersion !== undefined ? { version: acceptedVersion } : {}),
      ...(typeof delegation.accepted_at === "number"
        ? { acceptedAt: delegation.accepted_at }
        : {}),
      current: termsCurrent,
    },
    claims: payload,
  };
}

/**
 * Verify that a verified signup identity accepted the expected terms URL and
 * optional SHA-256 hash. Returns `{ ok: true }` or a ready-to-return
 * `409 tos_hash_mismatch` failure.
 */
export function verifySignupTerms(
  identity: VerifiedIdentity,
  terms: { url: string; sha256?: string },
): TermsCheckResult {
  const acceptedUrl =
    isRecord(identity.delegation) &&
    "accepted_rp_tos_url" in identity.delegation
      ? identity.delegation.accepted_rp_tos_url
      : identity.terms.url;
  const acceptedHash =
    isRecord(identity.delegation) &&
    typeof identity.delegation.accepted_rp_tos_hash === "string"
      ? identity.delegation.accepted_rp_tos_hash
      : identity.terms.hash;
  return checkSignupTerms(acceptedUrl, acceptedHash, terms);
}

function checkSignupTerms(
  acceptedUrl: unknown,
  acceptedHash: string | undefined,
  terms: { url: string; sha256?: string },
): TermsCheckResult {
  if (
    typeof acceptedUrl !== "string" ||
    acceptedUrl.length === 0 ||
    normalizeComparableUrl(acceptedUrl) !== normalizeComparableUrl(terms.url)
  ) {
    return fail(
      409,
      "tos_hash_mismatch",
      "Accepted terms URL does not match the published terms URL",
    );
  }

  if (terms.sha256 !== undefined && acceptedHash !== terms.sha256) {
    return fail(
      409,
      "tos_hash_mismatch",
      "Accepted terms hash does not match the served terms bytes",
    );
  }

  return { ok: true };
}

function fail(
  status: number,
  code: string,
  description: string,
  retryable = false,
): VerifyFailure {
  return {
    ok: false,
    status,
    code,
    description,
    retryable,
    body: { error: code, error_description: description, retryable },
    response: protocolErrorResponse(status, code, description, retryable),
  };
}

function issuerAllowed(issuer: string, config: VerifyConfig): boolean {
  let normalized: string;
  try {
    normalized = normalizeOrigin(issuer, "iss");
  } catch {
    return false;
  }
  for (const allowed of config.issuerAllowlist) {
    try {
      if (normalizeOrigin(allowed, "issuer") === normalized) return true;
    } catch {
      if (normalizeComparableUrl(allowed) === normalized) return true;
    }
  }
  return false;
}

function findKey(
  keys: readonly SigJwk[],
  kid: string,
): SigJwk | undefined {
  return keys.find((key) => key.kid === kid);
}

function isUsableJwk(value: unknown): value is SigJwk {
  if (!isRecord(value)) return false;
  if (value.d !== undefined) return false;
  if (
    value.kty !== "OKP" ||
    value.crv !== "Ed25519" ||
    typeof value.kid !== "string" ||
    value.kid.length === 0 ||
    typeof value.x !== "string" ||
    !/^[A-Za-z0-9_-]{43}$/.test(value.x)
  ) {
    return false;
  }
  if (value.alg !== undefined && !isSupportedSigningAlg(value.alg)) {
    return false;
  }
  if (value.use !== undefined && value.use !== "sig") return false;
  if (
    Array.isArray(value.key_ops) &&
    !value.key_ops.includes("verify")
  ) {
    return false;
  }
  return true;
}

function parseMaxAge(cacheControl: string | null): number | undefined {
  if (!cacheControl) return undefined;
  const match = /(?:^|,)\s*max-age\s*=\s*(\d+)/i.exec(cacheControl);
  return match ? Number(match[1]) : undefined;
}

function readAuthorization(input: AuthorizationInput): string | null {
  if (typeof input === "string") return input;
  if (input === null || input === undefined) return null;

  const candidate = input as {
    headers?: {
      get?: (name: string) => string | null;
      authorization?: unknown;
    };
    get?: (name: string) => string | null;
    authorization?: unknown;
  };

  if (candidate.headers) {
    if (typeof candidate.headers.get === "function") {
      return candidate.headers.get("authorization");
    }
    if (typeof candidate.headers.authorization === "string") {
      return candidate.headers.authorization;
    }
  }
  if (typeof candidate.get === "function") {
    return candidate.get("authorization");
  }
  if (typeof candidate.authorization === "string") {
    return candidate.authorization;
  }
  return null;
}

function readToken(authorization: string): string | null {
  const trimmed = authorization.trim();
  if (trimmed.length === 0) return null;
  const match = /^Bearer\s+(\S+)$/i.exec(trimmed);
  if (match) return match[1];
  if (!/\s/.test(trimmed)) return trimmed;
  return null;
}
