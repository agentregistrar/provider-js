/**
 * Zero-dependency, pure-WebCrypto Workload Authorization Grant (WAG) and
 * Agent Registrar gateway access token (`ar-gw-access+jwt`) verification
 * helpers for `@agentregistrar/provider`.
 *
 * Implements `draft-carleton-workload-authz-grant-02`, MCP `ext-auth`,
 * RFC 7515 §4.1.9 normalized `typ`, RFC 8414 / OIDC discovery with SSRF
 * protection, `kid`-miss cooldown, single-flight JWKS coalescing, and
 * RFC 9728 Protected Resource Metadata generation.
 *
 * For non-AIP MCP servers or standalone WAG clients (RFC 7523 / RFC 8693
 * exchanges and framework middleware), see the vendor-neutral
 * `@agentregistrar/wag` package.
 */

export const WAG_GRANT_TYPE_JWT_BEARER =
  "urn:ietf:params:oauth:grant-type:jwt-bearer" as const;
export const WAG_GRANT_TYPE_TOKEN_EXCHANGE =
  "urn:ietf:params:oauth:grant-type:token-exchange" as const;
export const WAG_GRANT_PROFILE =
  "urn:ietf:params:oauth:grant-profile:wag" as const;
export const WAG_TOKEN_TYPE = "urn:ietf:params:oauth:token-type:wag" as const;
export const WAG_TYP = "oauth-wag+jwt" as const;
export const GW_ACCESS_TOKEN_TYP = "ar-gw-access+jwt" as const;

export const SUPPORTED_WAG_ALGS = [
  "ES256",
  "ES384",
  "RS256",
  "PS256",
  "EdDSA",
] as const;

export type SupportedWagAlg = (typeof SUPPORTED_WAG_ALGS)[number];
export type WagIssuerProfile = "wag" | "claude_tag";
export type WagAudience = string | readonly [string];

const FORBIDDEN_HEADER_PARAMS = ["jwk", "jku", "x5u", "x5c"] as const;
const PRIVATE_JWK_PARAMS = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"] as const;
const CLAUDE_TAG_DEFAULT_ACCEPTED_TYPS: readonly (string | null)[] = [
  WAG_TYP,
  "jwt",
  null,
] as const;

const WAG_DEFAULT_MAX_TTL_SECONDS = 900;
const WAG_DEFAULT_CLOCK_SKEW_SECONDS = 60;
const GW_ACCESS_TOKEN_DEFAULT_MAX_TTL_SECONDS = 3600;
const GW_ACCESS_TOKEN_DEFAULT_CLOCK_SKEW_SECONDS = 30;
const MAX_JTI_LENGTH = 512;
const DEFAULT_MAX_RESPONSE_BYTES = 256 * 1024;
const DEFAULT_FETCH_TIMEOUT_MS = 5_000;
const DEFAULT_JWKS_TTL_MS = 300_000;
const DEFAULT_JWKS_KID_MISS_COOLDOWN_MS = 30_000;

const BASE64URL_RE = /^[A-Za-z0-9_-]+$/;
const utf8Encoder = new TextEncoder();
const utf8DecoderFatal = new TextDecoder("utf-8", { fatal: true });

export type WagOAuthErrorCode =
  | "invalid_grant"
  | "invalid_request"
  | "invalid_scope"
  | "invalid_target"
  | "invalid_token"
  | "server_error"
  | "temporarily_unavailable";

export type WagErrorCode =
  | "invalid_grant"
  | "invalid_request"
  | "invalid_scope"
  | "invalid_target"
  | "invalid_token"
  | "jwt_malformed"
  | "jwt_header_invalid"
  | "jwt_alg_rejected"
  | "jwt_header_forbidden"
  | "jwt_typ_invalid"
  | "jwks_unavailable"
  | "jwks_invalid"
  | "jwks_no_matching_key"
  | "signature_invalid"
  | "claims_invalid"
  | "issuer_mismatch"
  | "audience_mismatch"
  | "token_expired"
  | "token_not_yet_valid"
  | "token_ttl_exceeded"
  | "jti_replayed"
  | "tenant_claim_mismatch"
  | "subject_prefix_mismatch"
  | "aud_tenant_mismatch"
  | "org_mismatch"
  | "discovery_failed"
  | "issuer_metadata_mismatch"
  | "ssrf_blocked"
  | "response_too_large";

function defaultOAuthError(code: WagErrorCode): WagOAuthErrorCode {
  switch (code) {
    case "invalid_request":
      return "invalid_request";
    case "invalid_scope":
      return "invalid_scope";
    case "invalid_target":
    case "audience_mismatch":
      return "invalid_target";
    case "invalid_token":
      return "invalid_token";
    case "jwks_unavailable":
    case "discovery_failed":
      return "temporarily_unavailable";
    default:
      return "invalid_grant";
  }
}

function defaultHttpStatus(code: WagErrorCode): number {
  switch (code) {
    case "jwks_unavailable":
    case "discovery_failed":
      return 503;
    case "invalid_scope":
      return 403;
    case "invalid_request":
    case "invalid_target":
    case "ssrf_blocked":
    case "response_too_large":
      return 400;
    default:
      return 401;
  }
}

export class WagVerificationError extends Error {
  readonly code: WagErrorCode;
  readonly oauthError: WagOAuthErrorCode;
  readonly status: number;

  constructor(
    code: WagErrorCode,
    message: string,
    options: { oauthError?: WagOAuthErrorCode; status?: number; cause?: unknown } = {},
  ) {
    super(
      message,
      options.cause !== undefined ? { cause: options.cause } : undefined,
    );
    this.name = "WagVerificationError";
    this.code = code;
    this.oauthError = options.oauthError ?? defaultOAuthError(code);
    this.status = options.status ?? defaultHttpStatus(code);
  }

  toOAuthErrorBody(): { error: WagOAuthErrorCode; error_description: string } {
    return {
      error: this.oauthError,
      error_description: this.message,
    };
  }
}

export function isWagVerificationError(
  value: unknown,
): value is WagVerificationError {
  return value instanceof WagVerificationError;
}

export interface WagHeader {
  alg: SupportedWagAlg;
  typ?: string;
  kid?: string;
  [key: string]: unknown;
}

export interface WagClaims {
  iss: string;
  sub: string;
  aud: WagAudience;
  exp: number;
  iat: number;
  nbf?: number;
  jti: string;
  scope?: string;
  tenant?: string;
  aud_tenant?: string;
  workspace?: string;
  agent_id?: string;
  nickname?: string;
  platform?: string;
  roles?: string[];
  ar_steward?: string;
  [key: string]: unknown;
}

export interface GatewayAccessTokenClaims {
  iss: string;
  sub: string;
  aud: WagAudience;
  jti: string;
  iat: number;
  exp: number;
  nbf?: number;
  org_id: string;
  team_id?: string | null;
  steward_sub: string;
  scopes?: string[];
  scope?: string;
  external_iss?: string;
  external_sub?: string;
  [key: string]: unknown;
}

export interface WagPublicJwk extends JsonWebKey {
  kty: "EC" | "RSA" | "OKP";
  kid?: string;
  alg?: string;
  use?: "sig";
}

export type WagJwksInput =
  | { readonly keys: readonly JsonWebKey[] }
  | readonly JsonWebKey[];

export interface VerifiedWagAssertion {
  header: WagHeader;
  claims: WagClaims;
  issuer: string;
  subject: string;
  audience: string;
  jti: string;
  scopes: string[];
  matchedKid: string | null;
  issuedAt: number;
  expiresAt: number;
}

export interface VerifiedGatewayAccessToken {
  header: WagHeader;
  claims: GatewayAccessTokenClaims;
  issuer: string;
  subject: string;
  audience: string;
  orgId: string;
  teamId: string | null;
  stewardSub: string;
  jti: string;
  scopes: string[];
  matchedKid: string | null;
  issuedAt: number;
  expiresAt: number;
}

export interface ProtectedResourceMetadata {
  resource: string;
  authorization_servers?: string[];
  jwks_uri?: string;
  scopes_supported?: string[];
  bearer_methods_supported?: string[];
  resource_name?: string;
  resource_documentation?: string;
  [key: string]: unknown;
}

export interface JtiReplayStore {
  consume(
    issuer: string,
    jti: string,
    expiresAtMs: number,
  ): Promise<boolean> | boolean;
}

export class MemoryJtiReplayStore implements JtiReplayStore {
  readonly #entries = new Map<string, number>();
  readonly #maxEntries: number;
  readonly #now: () => number;

  constructor(options: { maxEntries?: number; now?: () => number } = {}) {
    const maxEntries = options.maxEntries ?? 10_000;
    if (!Number.isInteger(maxEntries) || maxEntries < 1) {
      throw new RangeError("maxEntries must be a positive integer");
    }
    this.#maxEntries = maxEntries;
    this.#now = options.now ?? (() => Date.now());
  }

  get size(): number {
    return this.#entries.size;
  }

  async consume(
    issuer: string,
    jti: string,
    expiresAtMs: number,
  ): Promise<boolean> {
    const nowMs = this.#now();
    const key = `${issuer}\0${jti}`;
    const existing = this.#entries.get(key);
    if (existing !== undefined && existing > nowMs) {
      return false;
    }
    if (existing !== undefined) {
      this.#entries.delete(key);
    }
    if (this.#entries.size >= this.#maxEntries) {
      this.prune(nowMs);
    }
    while (this.#entries.size >= this.#maxEntries) {
      const oldestKey = this.#entries.keys().next().value;
      if (oldestKey === undefined) break;
      this.#entries.delete(oldestKey);
    }
    this.#entries.set(key, Math.max(expiresAtMs, nowMs + 1));
    return true;
  }

  prune(nowMs: number = this.#now()): number {
    let removed = 0;
    for (const [key, expiresAtMs] of this.#entries) {
      if (expiresAtMs <= nowMs) {
        this.#entries.delete(key);
        removed += 1;
      }
    }
    return removed;
  }

  clear(): void {
    this.#entries.clear();
  }
}

// ============================================================================
// Internal WebCrypto, SSRF, and JWS helpers
// ============================================================================

function asBufferSource(bytes: Uint8Array): BufferSource {
  return bytes as unknown as BufferSource;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function stripBrackets(hostname: string): string {
  return hostname.startsWith("[") && hostname.endsWith("]")
    ? hostname.slice(1, -1)
    : hostname;
}

function parseIpv4Octets(host: string): [number, number, number, number] | null {
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (!match) return null;
  const a = Number(match[1]);
  const b = Number(match[2]);
  const c = Number(match[3]);
  const d = Number(match[4]);
  if (a > 255 || b > 255 || c > 255 || d > 255) return null;
  return [a, b, c, d];
}

function isPrivateOrReservedIpv4(
  octets: [number, number, number, number],
): boolean {
  const [a, b, c] = octets;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true;
  if (a === 192 && b === 168) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  if (a >= 224) return true;
  return false;
}

function parseIpv6Groups(raw: string): number[] | null {
  const percentIdx = raw.indexOf("%");
  const addr = (percentIdx >= 0 ? raw.slice(0, percentIdx) : raw).toLowerCase();
  if (!addr.includes(":")) return null;

  let normalized = addr;
  const lastColon = addr.lastIndexOf(":");
  const tail = addr.slice(lastColon + 1);
  if (tail.includes(".")) {
    const v4 = parseIpv4Octets(tail);
    if (!v4) return null;
    const hi = ((v4[0] << 8) | v4[1]).toString(16);
    const lo = ((v4[2] << 8) | v4[3]).toString(16);
    normalized = `${addr.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const parts = normalized.split("::");
  if (parts.length > 2) return null;
  const left = parts[0] === "" ? [] : parts[0].split(":");
  const right = parts.length === 2 && parts[1] !== "" ? parts[1].split(":") : [];

  const parseSeg = (seg: string): number | null =>
    /^[0-9a-f]{1,4}$/.test(seg) ? Number.parseInt(seg, 16) : null;

  const leftNums: number[] = [];
  for (const s of left) {
    const n = parseSeg(s);
    if (n === null) return null;
    leftNums.push(n);
  }
  const rightNums: number[] = [];
  for (const s of right) {
    const n = parseSeg(s);
    if (n === null) return null;
    rightNums.push(n);
  }

  if (parts.length === 1) {
    return leftNums.length === 8 ? leftNums : null;
  }
  const missing = 8 - leftNums.length - rightNums.length;
  if (missing < 1) return null;
  return [...leftNums, ...new Array<number>(missing).fill(0), ...rightNums];
}

function isPrivateOrReservedIpv6(groups: number[]): boolean {
  const [g0, g1, g2, g3, g4, g5, g6, g7] = groups;
  if (
    g0 === 0 &&
    g1 === 0 &&
    g2 === 0 &&
    g3 === 0 &&
    g4 === 0 &&
    g5 === 0 &&
    g6 === 0 &&
    (g7 === 0 || g7 === 1)
  ) {
    return true;
  }
  if (
    g0 === 0 &&
    g1 === 0 &&
    g2 === 0 &&
    g3 === 0 &&
    g4 === 0 &&
    g5 === 0xffff
  ) {
    return isPrivateOrReservedIpv4([
      (g6 >> 8) & 0xff,
      g6 & 0xff,
      (g7 >> 8) & 0xff,
      g7 & 0xff,
    ]);
  }
  if (g0 === 0x0064 && g1 === 0xff9b) {
    if (g2 === 0x0001) return true;
    if (g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) {
      return isPrivateOrReservedIpv4([
        (g6 >> 8) & 0xff,
        g6 & 0xff,
        (g7 >> 8) & 0xff,
        g7 & 0xff,
      ]);
    }
  }
  if (g0 === 0x0100 && g1 === 0 && g2 === 0 && g3 === 0) return true;
  if (g0 === 0x2001 && g1 === 0x0db8) return true;
  if ((g0 & 0xfe00) === 0xfc00) return true;
  if ((g0 & 0xffc0) === 0xfe80) return true;
  if ((g0 & 0xff00) === 0xff00) return true;
  return false;
}

function isExplicitLocalhost(hostname: string): boolean {
  const normalized = stripBrackets(hostname.toLowerCase()).replace(/\.$/, "");
  return (
    normalized === "localhost" ||
    normalized === "127.0.0.1" ||
    normalized === "::1"
  );
}

function isBlockedHost(hostname: string): boolean {
  const normalized = stripBrackets(hostname.toLowerCase()).replace(/\.$/, "");
  if (normalized.length === 0) return true;
  if (
    normalized === "localhost" ||
    normalized.endsWith(".localhost") ||
    normalized.endsWith(".local") ||
    normalized.endsWith(".internal") ||
    normalized === "metadata.google.internal" ||
    normalized === "metadata.goog"
  ) {
    return true;
  }
  if (/^(0x[0-9a-f]+|\d+)$/i.test(normalized)) return true;
  const v4 = parseIpv4Octets(normalized);
  if (v4) return isPrivateOrReservedIpv4(v4);
  const v6 = parseIpv6Groups(normalized);
  if (v6) return isPrivateOrReservedIpv6(v6);
  return false;
}

function assertSafeUrl(rawUrl: string, allowInsecureLocalhost = false): URL {
  const trimmed = rawUrl.trim();
  if (trimmed.length === 0 || /\s/.test(trimmed)) {
    throw new WagVerificationError(
      "ssrf_blocked",
      "URL must not be empty or contain whitespace",
    );
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new WagVerificationError("ssrf_blocked", "Invalid URL");
  }
  if (parsed.username || parsed.password) {
    throw new WagVerificationError(
      "ssrf_blocked",
      "URL must not contain embedded credentials",
    );
  }
  const isLocal = isExplicitLocalhost(parsed.hostname);
  if (parsed.protocol === "http:") {
    if (allowInsecureLocalhost && isLocal) return parsed;
    throw new WagVerificationError(
      "ssrf_blocked",
      "Insecure http:// URLs are blocked unless allowInsecureLocalhost is enabled for localhost",
    );
  }
  if (parsed.protocol !== "https:") {
    throw new WagVerificationError(
      "ssrf_blocked",
      `Unsupported URL scheme "${parsed.protocol}"`,
    );
  }
  if (isLocal && allowInsecureLocalhost) return parsed;
  if (isBlockedHost(parsed.hostname)) {
    throw new WagVerificationError(
      "ssrf_blocked",
      `Blocked private, loopback, or metadata host "${parsed.hostname}"`,
    );
  }
  return parsed;
}

function normalizeIssuerUrl(
  issuerUrl: string,
  allowInsecureLocalhost = false,
): string {
  const parsed = assertSafeUrl(issuerUrl, allowInsecureLocalhost);
  if (parsed.search || parsed.hash) {
    throw new WagVerificationError(
      "ssrf_blocked",
      "Issuer URL must not contain query or fragment components",
    );
  }
  const normalizedPath = parsed.pathname.replace(/\/+$/, "");
  return `${parsed.origin}${normalizedPath}`;
}

function base64urlDecode(segment: string): Uint8Array {
  if (!BASE64URL_RE.test(segment)) {
    throw new WagVerificationError(
      "jwt_malformed",
      "JWT segment is not valid base64url",
    );
  }
  const normalized = segment.replace(/-/g, "+").replace(/_/g, "/");
  const mod = normalized.length % 4;
  if (mod === 1) {
    throw new WagVerificationError(
      "jwt_malformed",
      "JWT segment has invalid base64url length",
    );
  }
  const padded = mod === 0 ? normalized : normalized + "=".repeat(4 - mod);
  let binary: string;
  try {
    binary = atob(padded);
  } catch {
    throw new WagVerificationError(
      "jwt_malformed",
      "Failed to base64url-decode JWT segment",
    );
  }
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

function isSupportedWagAlg(alg: unknown): alg is SupportedWagAlg {
  return (
    typeof alg === "string" &&
    (SUPPORTED_WAG_ALGS as readonly string[]).includes(alg)
  );
}

function normalizeJwtTyp(typ: string | null | undefined): string | null {
  if (typ === null || typ === undefined) return null;
  const trimmed = typ.trim().toLowerCase();
  if (trimmed.length === 0) return null;
  return trimmed.startsWith("application/")
    ? trimmed.slice("application/".length)
    : trimmed;
}

interface DecodedCompactJws {
  header: WagHeader;
  payload: Record<string, unknown>;
  signingInput: Uint8Array;
  signature: Uint8Array;
}

function decodeCompactJws(
  jwt: string,
  allowedAlgorithms: readonly SupportedWagAlg[],
): DecodedCompactJws {
  if (typeof jwt !== "string") {
    throw new WagVerificationError("jwt_malformed", "JWT must be a string");
  }
  const parts = jwt.split(".");
  if (
    parts.length !== 3 ||
    parts[0].length === 0 ||
    parts[1].length === 0 ||
    parts[2].length === 0
  ) {
    throw new WagVerificationError(
      "jwt_malformed",
      "JWT must be a 3-segment compact JWS",
    );
  }

  let rawHeader: unknown;
  let rawPayload: unknown;
  try {
    rawHeader = JSON.parse(utf8DecoderFatal.decode(base64urlDecode(parts[0])));
  } catch (error) {
    if (error instanceof WagVerificationError) throw error;
    throw new WagVerificationError(
      "jwt_header_invalid",
      "Failed to decode JWT protected header",
    );
  }
  if (!isRecord(rawHeader)) {
    throw new WagVerificationError(
      "jwt_header_invalid",
      "JWT protected header must be a JSON object",
    );
  }
  for (const param of FORBIDDEN_HEADER_PARAMS) {
    if (rawHeader[param] !== undefined) {
      throw new WagVerificationError(
        "jwt_header_forbidden",
        `Forbidden JWT header parameter "${param}"`,
      );
    }
  }
  const alg = rawHeader.alg;
  if (!isSupportedWagAlg(alg) || !allowedAlgorithms.includes(alg)) {
    throw new WagVerificationError(
      "jwt_alg_rejected",
      `Unsupported or disallowed JWT alg "${String(alg)}"`,
    );
  }
  if (
    rawHeader.typ !== undefined &&
    (typeof rawHeader.typ !== "string" || rawHeader.typ.trim().length === 0)
  ) {
    throw new WagVerificationError(
      "jwt_header_invalid",
      "JWT header typ must be a non-empty string when present",
    );
  }
  if (
    rawHeader.kid !== undefined &&
    (typeof rawHeader.kid !== "string" ||
      rawHeader.kid.length === 0 ||
      rawHeader.kid.length > 256)
  ) {
    throw new WagVerificationError(
      "jwt_header_invalid",
      "JWT header kid must be a non-empty string up to 256 characters",
    );
  }

  try {
    rawPayload = JSON.parse(utf8DecoderFatal.decode(base64urlDecode(parts[1])));
  } catch (error) {
    if (error instanceof WagVerificationError) throw error;
    throw new WagVerificationError(
      "jwt_malformed",
      "Failed to decode JWT payload",
    );
  }
  if (!isRecord(rawPayload)) {
    throw new WagVerificationError(
      "jwt_malformed",
      "JWT payload must be a JSON object",
    );
  }

  return {
    header: rawHeader as WagHeader,
    payload: rawPayload,
    signingInput: utf8Encoder.encode(`${parts[0]}.${parts[1]}`),
    signature: base64urlDecode(parts[2]),
  };
}

function hasPrivateParam(entry: Record<string, unknown>): boolean {
  for (const p of PRIVATE_JWK_PARAMS) {
    if (entry[p] !== undefined) return true;
  }
  return false;
}

function isNonEmptyB64(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && BASE64URL_RE.test(value);
}

function isPublicWagJwk(value: unknown): value is WagPublicJwk {
  if (!isRecord(value)) return false;
  if (hasPrivateParam(value)) return false;
  if (value.use !== undefined && value.use !== "sig") return false;
  if (Array.isArray(value.key_ops) && !value.key_ops.includes("verify")) {
    return false;
  }
  if (
    value.kid !== undefined &&
    (typeof value.kid !== "string" ||
      value.kid.length === 0 ||
      value.kid.length > 256)
  ) {
    return false;
  }
  if (value.alg !== undefined && !isSupportedWagAlg(value.alg)) return false;

  if (value.kty === "EC") {
    return (
      (value.crv === "P-256" || value.crv === "P-384") &&
      isNonEmptyB64(value.x) &&
      isNonEmptyB64(value.y)
    );
  }
  if (value.kty === "RSA") {
    return isNonEmptyB64(value.n) && isNonEmptyB64(value.e);
  }
  if (value.kty === "OKP") {
    return value.crv === "Ed25519" && isNonEmptyB64(value.x);
  }
  return false;
}

function isJwkCompatibleWithAlg(
  jwk: WagPublicJwk,
  alg: SupportedWagAlg,
): boolean {
  if (jwk.alg !== undefined && jwk.alg !== alg) return false;
  switch (alg) {
    case "ES256":
      return jwk.kty === "EC" && jwk.crv === "P-256";
    case "ES384":
      return jwk.kty === "EC" && jwk.crv === "P-384";
    case "RS256":
    case "PS256":
      return jwk.kty === "RSA";
    case "EdDSA":
      return jwk.kty === "OKP" && jwk.crv === "Ed25519";
  }
}

function extractPublicJwks(
  input: WagJwksInput | null | undefined,
): WagPublicJwk[] {
  if (!input) return [];
  const rawKeys = Array.isArray(input) ? input : input.keys;
  if (!Array.isArray(rawKeys)) {
    throw new WagVerificationError(
      "jwks_invalid",
      "JWKS must contain a keys array",
    );
  }
  const keys: WagPublicJwk[] = [];
  const seenKids = new Set<string>();
  for (const entry of rawKeys) {
    if (isRecord(entry) && hasPrivateParam(entry)) {
      throw new WagVerificationError(
        "jwks_invalid",
        "JWKS must not contain private or symmetric key material",
      );
    }
    if (!isPublicWagJwk(entry)) continue;
    if (entry.kid !== undefined) {
      if (seenKids.has(entry.kid)) {
        throw new WagVerificationError(
          "jwks_invalid",
          `JWKS contains duplicate kid "${entry.kid}"`,
        );
      }
      seenKids.add(entry.kid);
    }
    const base: Partial<WagPublicJwk> = {
      ...(entry.kid !== undefined ? { kid: entry.kid } : {}),
      ...(entry.alg !== undefined ? { alg: entry.alg } : {}),
      ...(entry.use !== undefined ? { use: "sig" as const } : {}),
    };
    if (entry.kty === "EC") {
      keys.push({
        kty: "EC",
        crv: entry.crv,
        x: entry.x,
        y: entry.y,
        ...base,
      });
    } else if (entry.kty === "RSA") {
      keys.push({ kty: "RSA", n: entry.n, e: entry.e, ...base });
    } else {
      keys.push({ kty: "OKP", crv: "Ed25519", x: entry.x, ...base });
    }
  }
  return keys;
}

async function verifySignature(
  decoded: DecodedCompactJws,
  jwk: WagPublicJwk,
): Promise<boolean> {
  const alg = decoded.header.alg;
  if (!isJwkCompatibleWithAlg(jwk, alg)) return false;
  if (alg === "ES256" && decoded.signature.byteLength !== 64) return false;
  if (alg === "ES384" && decoded.signature.byteLength !== 96) return false;
  if (alg === "EdDSA" && decoded.signature.byteLength !== 64) return false;

  try {
    const sig = asBufferSource(decoded.signature);
    const data = asBufferSource(decoded.signingInput);
    switch (alg) {
      case "ES256": {
        const key = await crypto.subtle.importKey(
          "jwk",
          { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y },
          { name: "ECDSA", namedCurve: "P-256" },
          false,
          ["verify"],
        );
        return await crypto.subtle.verify(
          { name: "ECDSA", hash: "SHA-256" },
          key,
          sig,
          data,
        );
      }
      case "ES384": {
        const key = await crypto.subtle.importKey(
          "jwk",
          { kty: "EC", crv: "P-384", x: jwk.x, y: jwk.y },
          { name: "ECDSA", namedCurve: "P-384" },
          false,
          ["verify"],
        );
        return await crypto.subtle.verify(
          { name: "ECDSA", hash: "SHA-384" },
          key,
          sig,
          data,
        );
      }
      case "RS256": {
        const key = await crypto.subtle.importKey(
          "jwk",
          { kty: "RSA", n: jwk.n, e: jwk.e },
          { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
          false,
          ["verify"],
        );
        return await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, sig, data);
      }
      case "PS256": {
        const key = await crypto.subtle.importKey(
          "jwk",
          { kty: "RSA", n: jwk.n, e: jwk.e },
          { name: "RSA-PSS", hash: "SHA-256" },
          false,
          ["verify"],
        );
        return await crypto.subtle.verify(
          { name: "RSA-PSS", saltLength: 32 },
          key,
          sig,
          data,
        );
      }
      case "EdDSA": {
        const key = await crypto.subtle.importKey(
          "jwk",
          { kty: "OKP", crv: "Ed25519", x: jwk.x },
          { name: "Ed25519" },
          false,
          ["verify"],
        );
        return await crypto.subtle.verify("Ed25519", key, sig, data);
      }
    }
  } catch {
    return false;
  }
}

async function readBoundedJson(
  response: Response,
  maxBytes: number,
  unavailableCode: WagErrorCode,
  invalidCode: WagErrorCode,
): Promise<unknown> {
  const cl = response.headers.get("content-length");
  if (cl !== null && /^\d+$/.test(cl.trim()) && Number(cl.trim()) > maxBytes) {
    throw new WagVerificationError(
      "response_too_large",
      `Response exceeds ${maxBytes} byte limit`,
    );
  }
  let bytes: Uint8Array;
  if (response.body && typeof response.body.getReader === "function") {
    const reader = response.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value && value.byteLength > 0) {
          total += value.byteLength;
          if (total > maxBytes) {
            await reader.cancel().catch(() => undefined);
            throw new WagVerificationError(
              "response_too_large",
              `Response exceeds ${maxBytes} byte limit`,
            );
          }
          chunks.push(value);
        }
      }
    } catch (error) {
      if (error instanceof WagVerificationError) throw error;
      throw new WagVerificationError(
        unavailableCode,
        "Failed to read response body",
        { cause: error },
      );
    } finally {
      reader.releaseLock();
    }
    bytes = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      bytes.set(chunk, offset);
      offset += chunk.byteLength;
    }
  } else {
    let buffer: ArrayBuffer;
    try {
      buffer = await response.arrayBuffer();
    } catch (error) {
      throw new WagVerificationError(
        unavailableCode,
        "Failed to read response body",
        { cause: error },
      );
    }
    if (buffer.byteLength > maxBytes) {
      throw new WagVerificationError(
        "response_too_large",
        `Response exceeds ${maxBytes} byte limit`,
      );
    }
    bytes = new Uint8Array(buffer);
  }

  try {
    return JSON.parse(utf8DecoderFatal.decode(bytes)) as unknown;
  } catch (error) {
    throw new WagVerificationError(
      invalidCode,
      "Response body is not valid UTF-8 JSON",
      { cause: error },
    );
  }
}

async function timedGet(
  fetchImpl: typeof fetch,
  url: string,
  timeoutMs: number,
): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetchImpl(url, {
      method: "GET",
      headers: { accept: "application/json" },
      redirect: "manual",
      cache: "no-store",
      credentials: "omit",
      signal: controller.signal,
    });
  } finally {
    clearTimeout(timer);
  }
}

// ============================================================================
// WAG JWKS Cache & Discovery
// ============================================================================

export interface WagJwksCacheOptions {
  fetch?: typeof fetch;
  ttlMs?: number;
  kidMissCooldownMs?: number;
  timeoutMs?: number;
  maxBytes?: number;
  allowInsecureLocalhost?: boolean;
  now?: () => number;
}

interface JwksEntry {
  keys: WagPublicJwk[];
  fetchedAtMs: number;
  expiresAtMs: number;
}

interface DiscoveredIssuerEntry {
  jwksUri: string;
  discoveredAtMs: number;
  expiresAtMs: number;
}

function parseMaxAgeMs(cacheControl: string | null): number | null {
  if (!cacheControl) return null;
  const match = /(?:^|,)\s*max-age\s*=\s*(\d+)/i.exec(cacheControl);
  if (!match) return null;
  const sec = Number(match[1]);
  if (!Number.isFinite(sec)) return null;
  return Math.min(Math.max(sec, 30), 3600) * 1000;
}

/**
 * SSRF-hardened, single-flight JWKS cache for WAG issuers with TTL caching
 * and per-URI `kid`-miss refresh cooldown.
 */
export class WagJwksCache {
  readonly #fetch: typeof fetch;
  readonly #ttlMs: number;
  readonly #kidMissCooldownMs: number;
  readonly #timeoutMs: number;
  readonly #maxBytes: number;
  readonly #allowInsecureLocalhost: boolean;
  readonly #now: () => number;

  readonly #entries = new Map<string, JwksEntry>();
  readonly #inFlight = new Map<string, Promise<WagPublicJwk[]>>();
  readonly #issuerJwksUris = new Map<string, DiscoveredIssuerEntry>();
  readonly #issuerInFlight = new Map<string, Promise<string>>();

  constructor(options: WagJwksCacheOptions = {}) {
    this.#fetch = options.fetch ?? globalThis.fetch;
    this.#ttlMs = options.ttlMs ?? DEFAULT_JWKS_TTL_MS;
    this.#kidMissCooldownMs =
      options.kidMissCooldownMs ?? DEFAULT_JWKS_KID_MISS_COOLDOWN_MS;
    this.#timeoutMs = options.timeoutMs ?? DEFAULT_FETCH_TIMEOUT_MS;
    this.#maxBytes = options.maxBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
    this.#allowInsecureLocalhost = options.allowInsecureLocalhost === true;
    this.#now = options.now ?? (() => Date.now());
  }

  async getKeys(
    jwksUri: string,
    options: { forceRefresh?: boolean } = {},
  ): Promise<WagPublicJwk[]> {
    const safeUrl = assertSafeUrl(
      jwksUri,
      this.#allowInsecureLocalhost,
    ).toString();
    const nowMs = this.#now();
    const cached = this.#entries.get(safeUrl);
    const force = options.forceRefresh === true;

    if (cached && !force && nowMs < cached.expiresAtMs) {
      return cached.keys;
    }
    if (cached && force && nowMs - cached.fetchedAtMs < this.#kidMissCooldownMs) {
      return cached.keys;
    }

    const existing = this.#inFlight.get(safeUrl);
    if (existing) return existing;

    const promise = this.#fetchJwks(safeUrl).finally(() => {
      this.#inFlight.delete(safeUrl);
    });
    this.#inFlight.set(safeUrl, promise);
    return promise;
  }

  async getKeysForIssuer(
    issuerUrl: string,
    options: { jwksUri?: string; forceRefresh?: boolean } = {},
  ): Promise<WagPublicJwk[]> {
    if (options.jwksUri) {
      return this.getKeys(options.jwksUri, {
        forceRefresh: options.forceRefresh,
      });
    }
    const normalizedIssuer = normalizeIssuerUrl(
      issuerUrl,
      this.#allowInsecureLocalhost,
    );
    const jwksUri = await this.#discoverJwksUri(
      normalizedIssuer,
      options.forceRefresh === true,
    );
    return this.getKeys(jwksUri, { forceRefresh: options.forceRefresh });
  }

  async #discoverJwksUri(
    normalizedIssuer: string,
    forceRefresh: boolean,
  ): Promise<string> {
    const nowMs = this.#now();
    const cached = this.#issuerJwksUris.get(normalizedIssuer);
    if (cached && !forceRefresh && nowMs < cached.expiresAtMs) {
      return cached.jwksUri;
    }
    if (
      cached &&
      forceRefresh &&
      nowMs - cached.discoveredAtMs < this.#kidMissCooldownMs
    ) {
      return cached.jwksUri;
    }

    const existing = this.#issuerInFlight.get(normalizedIssuer);
    if (existing) return existing;

    const promise = this.#runDiscovery(normalizedIssuer)
      .then((jwksUri) => {
        const ts = this.#now();
        this.#issuerJwksUris.set(normalizedIssuer, {
          jwksUri,
          discoveredAtMs: ts,
          expiresAtMs: ts + this.#ttlMs,
        });
        return jwksUri;
      })
      .finally(() => {
        this.#issuerInFlight.delete(normalizedIssuer);
      });
    this.#issuerInFlight.set(normalizedIssuer, promise);
    return promise;
  }

  async #runDiscovery(normalizedIssuer: string): Promise<string> {
    const parsed = new URL(normalizedIssuer);
    const path =
      parsed.pathname === "/" ? "" : parsed.pathname.replace(/\/+$/, "");
    const candidates = [
      ...new Set([
        `${parsed.origin}/.well-known/oauth-authorization-server${path}`,
        `${normalizedIssuer}/.well-known/oauth-authorization-server`,
        `${normalizedIssuer}/.well-known/openid-configuration`,
      ]),
    ];

    let lastError = "No discovery endpoint returned valid metadata";
    for (const url of candidates) {
      let response: Response;
      try {
        response = await timedGet(this.#fetch, url, this.#timeoutMs);
      } catch (error) {
        lastError =
          error instanceof Error ? error.message : "Network error fetching metadata";
        continue;
      }
      if (response.status < 200 || response.status > 299) {
        lastError = `HTTP ${response.status} from ${url}`;
        continue;
      }
      let body: unknown;
      try {
        body = await readBoundedJson(
          response,
          this.#maxBytes,
          "discovery_failed",
          "discovery_failed",
        );
      } catch (error) {
        if (
          error instanceof WagVerificationError &&
          error.code === "response_too_large"
        ) {
          throw error;
        }
        lastError =
          error instanceof Error ? error.message : "Invalid discovery JSON";
        continue;
      }
      if (!isRecord(body) || typeof body.issuer !== "string") {
        lastError = `Invalid discovery metadata at ${url}`;
        continue;
      }
      if (body.issuer !== normalizedIssuer) {
        throw new WagVerificationError(
          "issuer_metadata_mismatch",
          `Discovery metadata issuer "${body.issuer}" does not match expected issuer "${normalizedIssuer}"`,
        );
      }
      if (typeof body.jwks_uri !== "string" || body.jwks_uri.trim().length === 0) {
        lastError = `Discovery metadata at ${url} is missing jwks_uri`;
        continue;
      }
      return assertSafeUrl(
        body.jwks_uri,
        this.#allowInsecureLocalhost,
      ).toString();
    }

    throw new WagVerificationError(
      "discovery_failed",
      `Failed to discover JWKS URI for issuer "${normalizedIssuer}": ${lastError}`,
    );
  }

  async #fetchJwks(safeUrl: string): Promise<WagPublicJwk[]> {
    let response: Response;
    try {
      response = await timedGet(this.#fetch, safeUrl, this.#timeoutMs);
    } catch (error) {
      throw new WagVerificationError(
        "jwks_unavailable",
        `Unable to fetch JWKS from ${safeUrl}`,
        { cause: error },
      );
    }
    if (response.status < 200 || response.status > 299) {
      throw new WagVerificationError(
        "jwks_unavailable",
        `JWKS endpoint returned HTTP ${response.status}`,
      );
    }
    const body = await readBoundedJson(
      response,
      this.#maxBytes,
      "jwks_unavailable",
      "jwks_invalid",
    );
    if (!isRecord(body) || !Array.isArray(body.keys)) {
      throw new WagVerificationError(
        "jwks_invalid",
        "JWKS document must be an object with a keys array",
      );
    }
    const keys = extractPublicJwks(body as { keys: readonly JsonWebKey[] });
    if (keys.length === 0) {
      throw new WagVerificationError(
        "jwks_invalid",
        "JWKS document contains no usable public asymmetric keys",
      );
    }
    const nowMs = this.#now();
    const ttlMs =
      parseMaxAgeMs(response.headers.get("cache-control")) ?? this.#ttlMs;
    this.#entries.set(safeUrl, {
      keys,
      fetchedAtMs: nowMs,
      expiresAtMs: nowMs + ttlMs,
    });
    return keys;
  }

  clear(key?: string): void {
    if (key === undefined) {
      this.#entries.clear();
      this.#issuerJwksUris.clear();
      return;
    }
    this.#entries.delete(key);
    this.#issuerJwksUris.delete(key);
  }
}

// ============================================================================
// Core Verifiers & PRM Builder
// ============================================================================

export interface VerifyWagTokenOptions {
  expectedIssuer: string | readonly string[];
  expectedAudience: string | readonly string[];
  jwks?: WagJwksInput | null;
  jwksUri?: string;
  jwksCache?: WagJwksCache;
  fetch?: typeof fetch;
  allowInsecureLocalhost?: boolean;
  profile?: WagIssuerProfile;
  acceptedTyps?: readonly (string | null)[];
  allowedAlgorithms?: readonly SupportedWagAlg[];
  clockSkewSeconds?: number;
  maxTtlSeconds?: number;
  nowSeconds?: number;
  replayStore?: JtiReplayStore | null;
  tenantClaimName?: string | null;
  tenantClaimValue?: string | null;
  subjectPrefix?: string | null;
  expectedAudTenant?: string | null;
  requiredScopes?: readonly string[];
}

export interface VerifyGatewayAccessTokenOptions {
  expectedIssuer: string;
  expectedAudience: string | readonly string[];
  expectedOrgId: string;
  jwks?: WagJwksInput | null;
  jwksUri?: string;
  jwksCache?: WagJwksCache;
  fetch?: typeof fetch;
  allowInsecureLocalhost?: boolean;
  allowedAlgorithms?: readonly SupportedWagAlg[];
  clockSkewSeconds?: number;
  maxTtlSeconds?: number;
  nowSeconds?: number;
  replayStore?: JtiReplayStore | null;
  requiredScopes?: readonly string[];
}

export interface BuildProtectedResourceMetadataOptions {
  resource: string;
  authorizationServers: readonly string[];
  scopesSupported?: readonly string[];
  bearerMethodsSupported?: readonly string[];
  jwksUri?: string;
  resourceName?: string;
  resourceDocumentation?: string;
  extra?: Record<string, unknown>;
}

function stripTrailingSlashes(value: string): string {
  return value.trim().replace(/\/+$/, "");
}

function parseAudienceClaim(rawAud: unknown): string {
  if (typeof rawAud === "string" && rawAud.length > 0) return rawAud;
  if (
    Array.isArray(rawAud) &&
    rawAud.length === 1 &&
    typeof rawAud[0] === "string" &&
    rawAud[0].length > 0
  ) {
    return rawAud[0];
  }
  throw new WagVerificationError(
    "claims_invalid",
    "Token aud must be a non-empty string or a 1-element string array",
  );
}

function matchesExpectedAudience(
  actualAud: string,
  expectedAudience: string | readonly string[],
): boolean {
  const allowedList = (
    Array.isArray(expectedAudience) ? expectedAudience : [expectedAudience]
  )
    .filter((v): v is string => typeof v === "string")
    .map(stripTrailingSlashes)
    .filter(Boolean);
  if (allowedList.length === 0) return false;
  const normalizedActual = stripTrailingSlashes(actualAud);
  return (
    allowedList.includes(actualAud) || allowedList.includes(normalizedActual)
  );
}

function normalizeScopeList(
  scopes?: readonly unknown[],
  scopeString?: unknown,
): string[] {
  const out = new Set<string>();
  if (Array.isArray(scopes)) {
    for (const s of scopes) {
      if (typeof s === "string" && s.trim().length > 0) out.add(s.trim());
    }
  }
  if (typeof scopeString === "string") {
    for (const part of scopeString.split(/\s+/)) {
      if (part.trim().length > 0) out.add(part.trim());
    }
  }
  return [...out];
}

function findMatchingKey(
  keys: readonly WagPublicJwk[],
  kid: string | null,
  alg: SupportedWagAlg,
): WagPublicJwk | null {
  const compatible = keys.filter((k) => isJwkCompatibleWithAlg(k, alg));
  if (kid !== null) {
    return compatible.find((k) => k.kid === kid) ?? null;
  }
  return compatible.length === 1 ? compatible[0] : null;
}

async function resolveKeyAndVerify(
  decoded: DecodedCompactJws,
  matchedIssuer: string,
  options: {
    jwks?: WagJwksInput | null;
    jwksUri?: string;
    jwksCache?: WagJwksCache;
    fetch?: typeof fetch;
    allowInsecureLocalhost?: boolean;
  },
): Promise<{ matchedKid: string | null }> {
  const kid =
    typeof decoded.header.kid === "string" && decoded.header.kid.length > 0
      ? decoded.header.kid
      : null;
  const alg = decoded.header.alg;

  const cache =
    options.jwksCache ??
    (options.jwksUri || !options.jwks
      ? new WagJwksCache({
          fetch: options.fetch,
          allowInsecureLocalhost: options.allowInsecureLocalhost,
        })
      : null);

  let candidate: WagPublicJwk | null = null;
  if (options.jwks) {
    candidate = findMatchingKey(extractPublicJwks(options.jwks), kid, alg);
  }
  if (candidate === null && cache !== null) {
    if (options.jwksUri) {
      const keys = await cache.getKeys(options.jwksUri);
      candidate = findMatchingKey(keys, kid, alg);
      if (candidate === null) {
        const refreshed = await cache.getKeys(options.jwksUri, {
          forceRefresh: true,
        });
        candidate = findMatchingKey(refreshed, kid, alg);
      }
    } else if (!options.jwks) {
      const keys = await cache.getKeysForIssuer(matchedIssuer);
      candidate = findMatchingKey(keys, kid, alg);
      if (candidate === null) {
        const refreshed = await cache.getKeysForIssuer(matchedIssuer, {
          forceRefresh: true,
        });
        candidate = findMatchingKey(refreshed, kid, alg);
      }
    }
  }

  if (candidate === null) {
    throw new WagVerificationError(
      "jwks_no_matching_key",
      kid
        ? `No matching ${alg} public key found for kid "${kid}"`
        : `No unambiguous ${alg} public key found in JWKS`,
    );
  }

  const valid = await verifySignature(decoded, candidate);
  if (!valid) {
    throw new WagVerificationError(
      "signature_invalid",
      "JWT cryptographic signature verification failed",
    );
  }

  return { matchedKid: candidate.kid ?? kid };
}

function validateTimeClaims(
  payload: Record<string, unknown>,
  nowSec: number,
  skewSec: number,
  maxTtlSec: number,
  label: string,
): { iat: number; exp: number } {
  const iat = payload.iat;
  const exp = payload.exp;
  const nbf = payload.nbf;

  if (
    typeof iat !== "number" ||
    !Number.isInteger(iat) ||
    typeof exp !== "number" ||
    !Number.isInteger(exp)
  ) {
    throw new WagVerificationError(
      "claims_invalid",
      `${label} must carry integer iat and exp claims`,
    );
  }
  if (nbf !== undefined && (typeof nbf !== "number" || !Number.isInteger(nbf))) {
    throw new WagVerificationError(
      "claims_invalid",
      `${label} nbf claim must be an integer when present`,
    );
  }
  if (exp <= iat) {
    throw new WagVerificationError(
      "token_ttl_exceeded",
      `${label} exp must be strictly greater than iat`,
    );
  }
  if (exp - iat > maxTtlSec) {
    throw new WagVerificationError(
      "token_ttl_exceeded",
      `${label} lifetime (${exp - iat}s) exceeds maximum allowed (${maxTtlSec}s)`,
    );
  }
  if (iat > nowSec + skewSec) {
    throw new WagVerificationError(
      "token_not_yet_valid",
      `${label} iat is too far in the future`,
    );
  }
  if (exp + skewSec <= nowSec) {
    throw new WagVerificationError("token_expired", `${label} has expired`);
  }
  if (nbf !== undefined && nbf - skewSec > nowSec) {
    throw new WagVerificationError(
      "token_not_yet_valid",
      `${label} is not yet valid (nbf)`,
    );
  }
  return { iat, exp };
}

/**
 * Verifies a Workload Authorization Grant (`oauth-wag+jwt` or `claude_tag`)
 * assertion using pure WebCrypto (`ES256`, `ES384`, `RS256`, `PS256`, `EdDSA`).
 */
export async function verifyWagToken(
  jwt: string,
  options: VerifyWagTokenOptions,
): Promise<VerifiedWagAssertion> {
  const allowedAlgorithms = options.allowedAlgorithms ?? SUPPORTED_WAG_ALGS;
  const decoded = decodeCompactJws(jwt, allowedAlgorithms);

  const profile: WagIssuerProfile = options.profile ?? "wag";
  const normalizedTyp = normalizeJwtTyp(decoded.header.typ);
  if (profile === "wag") {
    if (normalizedTyp !== WAG_TYP) {
      throw new WagVerificationError(
        "jwt_typ_invalid",
        `Expected JWT typ "${WAG_TYP}", got "${String(decoded.header.typ ?? null)}"`,
      );
    }
  } else {
    const accepted = (
      options.acceptedTyps ?? CLAUDE_TAG_DEFAULT_ACCEPTED_TYPS
    ).map((t) => normalizeJwtTyp(t));
    if (!accepted.includes(normalizedTyp)) {
      throw new WagVerificationError(
        "jwt_typ_invalid",
        `JWT typ "${String(decoded.header.typ ?? null)}" is not accepted for profile "${profile}"`,
      );
    }
  }

  const rawIss = decoded.payload.iss;
  if (typeof rawIss !== "string" || rawIss.trim().length === 0) {
    throw new WagVerificationError(
      "claims_invalid",
      "WAG iss claim must be a non-empty string",
    );
  }
  const normalizedIss = stripTrailingSlashes(rawIss);
  const expectedIssuers = (
    Array.isArray(options.expectedIssuer)
      ? options.expectedIssuer
      : [options.expectedIssuer]
  )
    .filter((v): v is string => typeof v === "string")
    .map(stripTrailingSlashes)
    .filter(Boolean);
  if (!expectedIssuers.includes(normalizedIss)) {
    throw new WagVerificationError(
      "issuer_mismatch",
      `WAG issuer "${rawIss}" is not in expectedIssuer`,
    );
  }

  const { matchedKid } = await resolveKeyAndVerify(decoded, normalizedIss, {
    jwks: options.jwks,
    jwksUri: options.jwksUri,
    jwksCache: options.jwksCache,
    fetch: options.fetch,
    allowInsecureLocalhost: options.allowInsecureLocalhost,
  });

  const payload = decoded.payload;
  const sub = payload.sub;
  if (typeof sub !== "string" || sub.length === 0) {
    throw new WagVerificationError(
      "claims_invalid",
      "WAG sub claim must be a non-empty string",
    );
  }
  const jti = payload.jti;
  if (
    typeof jti !== "string" ||
    jti.length === 0 ||
    jti.length > MAX_JTI_LENGTH
  ) {
    throw new WagVerificationError(
      "claims_invalid",
      `WAG jti claim must be a non-empty string up to ${MAX_JTI_LENGTH} characters`,
    );
  }

  const actualAud = parseAudienceClaim(payload.aud);
  if (!matchesExpectedAudience(actualAud, options.expectedAudience)) {
    throw new WagVerificationError(
      "audience_mismatch",
      `WAG audience "${actualAud}" is not permitted`,
    );
  }

  const nowSec = options.nowSeconds ?? Math.floor(Date.now() / 1000);
  const skewSec = Math.min(
    Math.max(0, options.clockSkewSeconds ?? WAG_DEFAULT_CLOCK_SKEW_SECONDS),
    WAG_DEFAULT_CLOCK_SKEW_SECONDS,
  );
  const maxTtlSec = Math.min(
    Math.max(1, options.maxTtlSeconds ?? WAG_DEFAULT_MAX_TTL_SECONDS),
    WAG_DEFAULT_MAX_TTL_SECONDS,
  );
  const { iat, exp } = validateTimeClaims(
    payload,
    nowSec,
    skewSec,
    maxTtlSec,
    "WAG assertion",
  );

  if (payload.scope !== undefined && typeof payload.scope !== "string") {
    throw new WagVerificationError(
      "claims_invalid",
      "WAG scope claim must be a string when present",
    );
  }

  const tenantClaimName = options.tenantClaimName?.trim() || null;
  const tenantClaimValue = options.tenantClaimValue?.trim() || null;
  if (tenantClaimName !== null || tenantClaimValue !== null) {
    if (tenantClaimName === null || tenantClaimValue === null) {
      throw new WagVerificationError(
        "tenant_claim_mismatch",
        "Both tenantClaimName and tenantClaimValue must be provided together",
      );
    }
    const rawTenantVal = payload[tenantClaimName];
    if (typeof rawTenantVal !== "string" || rawTenantVal !== tenantClaimValue) {
      throw new WagVerificationError(
        "tenant_claim_mismatch",
        `WAG claim "${tenantClaimName}" did not match expected tenant value`,
      );
    }
  }

  const subjectPrefix = options.subjectPrefix?.trim() || null;
  if (subjectPrefix !== null && !sub.startsWith(subjectPrefix)) {
    throw new WagVerificationError(
      "subject_prefix_mismatch",
      "WAG subject does not match required subjectPrefix",
    );
  }

  const expectedAudTenant = options.expectedAudTenant?.trim() || null;
  if (expectedAudTenant !== null && payload.aud_tenant !== expectedAudTenant) {
    throw new WagVerificationError(
      "aud_tenant_mismatch",
      "WAG aud_tenant claim is missing or does not match expectedAudTenant",
    );
  }

  const scopes = normalizeScopeList(undefined, payload.scope);
  if (options.requiredScopes && options.requiredScopes.length > 0) {
    const missing = options.requiredScopes.filter((s) => !scopes.includes(s));
    if (missing.length > 0) {
      throw new WagVerificationError(
        "invalid_scope",
        `WAG assertion is missing required scope(s): ${missing.join(", ")}`,
      );
    }
  }

  if (options.replayStore) {
    const fresh = await options.replayStore.consume(
      normalizedIss,
      jti,
      (exp + skewSec) * 1000,
    );
    if (!fresh) {
      throw new WagVerificationError(
        "jti_replayed",
        `WAG assertion jti "${jti}" has already been consumed`,
      );
    }
  }

  return {
    header: decoded.header,
    claims: payload as WagClaims,
    issuer: normalizedIss,
    subject: sub,
    audience: actualAud,
    jti,
    scopes,
    matchedKid,
    issuedAt: iat,
    expiresAt: exp,
  };
}

/**
 * Verifies an Agent Registrar gateway access token (`ar-gw-access+jwt`)
 * offline with mandatory `expectedAudience` and `expectedOrgId`, plus `iat`
 * and max-TTL validation.
 */
export async function verifyGatewayAccessToken(
  jwt: string,
  options: VerifyGatewayAccessTokenOptions,
): Promise<VerifiedGatewayAccessToken> {
  const expectedIssuer = stripTrailingSlashes(options.expectedIssuer ?? "");
  if (expectedIssuer.length === 0) {
    throw new WagVerificationError(
      "invalid_request",
      "expectedIssuer is required for verifyGatewayAccessToken",
    );
  }
  const rawAud = options.expectedAudience;
  const expectedAudList = Array.isArray(rawAud)
    ? rawAud
        .filter((v): v is string => typeof v === "string")
        .map(stripTrailingSlashes)
        .filter(Boolean)
    : typeof rawAud === "string"
      ? [stripTrailingSlashes(rawAud)].filter(Boolean)
      : [];
  if (expectedAudList.length === 0) {
    throw new WagVerificationError(
      "invalid_request",
      "expectedAudience is mandatory for verifyGatewayAccessToken",
    );
  }
  const expectedOrgId = (options.expectedOrgId ?? "").trim();
  if (expectedOrgId.length === 0) {
    throw new WagVerificationError(
      "invalid_request",
      "expectedOrgId is mandatory for verifyGatewayAccessToken",
    );
  }

  const allowedAlgorithms = options.allowedAlgorithms ?? SUPPORTED_WAG_ALGS;
  const decoded = decodeCompactJws(jwt, allowedAlgorithms);

  if (normalizeJwtTyp(decoded.header.typ) !== GW_ACCESS_TOKEN_TYP) {
    throw new WagVerificationError(
      "jwt_typ_invalid",
      `Expected JWT typ "${GW_ACCESS_TOKEN_TYP}", got "${String(decoded.header.typ ?? null)}"`,
    );
  }

  const rawIss = decoded.payload.iss;
  if (
    typeof rawIss !== "string" ||
    stripTrailingSlashes(rawIss) !== expectedIssuer
  ) {
    throw new WagVerificationError(
      "issuer_mismatch",
      `Gateway access token issuer "${String(rawIss)}" does not match expected issuer "${expectedIssuer}"`,
    );
  }

  const { matchedKid } = await resolveKeyAndVerify(decoded, expectedIssuer, {
    jwks: options.jwks,
    jwksUri: options.jwksUri,
    jwksCache: options.jwksCache,
    fetch: options.fetch,
    allowInsecureLocalhost: options.allowInsecureLocalhost,
  });

  const payload = decoded.payload;
  const sub = payload.sub;
  if (typeof sub !== "string" || sub.length === 0) {
    throw new WagVerificationError(
      "claims_invalid",
      "Gateway access token sub claim must be a non-empty string",
    );
  }
  const jti = payload.jti;
  if (
    typeof jti !== "string" ||
    jti.length === 0 ||
    jti.length > MAX_JTI_LENGTH
  ) {
    throw new WagVerificationError(
      "claims_invalid",
      `Gateway access token jti claim must be a non-empty string up to ${MAX_JTI_LENGTH} characters`,
    );
  }
  const orgId = payload.org_id;
  if (typeof orgId !== "string" || orgId.length === 0) {
    throw new WagVerificationError(
      "claims_invalid",
      "Gateway access token org_id claim must be a non-empty string",
    );
  }
  if (orgId !== expectedOrgId) {
    throw new WagVerificationError(
      "org_mismatch",
      "Gateway access token org_id does not match expectedOrgId",
    );
  }
  const stewardSub = payload.steward_sub;
  if (typeof stewardSub !== "string" || stewardSub.length === 0) {
    throw new WagVerificationError(
      "claims_invalid",
      "Gateway access token steward_sub claim must be a non-empty string",
    );
  }
  const teamId =
    payload.team_id === undefined || payload.team_id === null
      ? null
      : typeof payload.team_id === "string" && payload.team_id.length > 0
        ? payload.team_id
        : (() => {
            throw new WagVerificationError(
              "claims_invalid",
              "Gateway access token team_id must be a non-empty string or null",
            );
          })();

  const actualAud = parseAudienceClaim(payload.aud);
  if (!matchesExpectedAudience(actualAud, expectedAudList)) {
    throw new WagVerificationError(
      "audience_mismatch",
      `Gateway access token audience "${actualAud}" is not permitted`,
    );
  }

  const nowSec = options.nowSeconds ?? Math.floor(Date.now() / 1000);
  const skewSec = Math.min(
    Math.max(
      0,
      options.clockSkewSeconds ?? GW_ACCESS_TOKEN_DEFAULT_CLOCK_SKEW_SECONDS,
    ),
    WAG_DEFAULT_CLOCK_SKEW_SECONDS,
  );
  const maxTtlSec = Math.min(
    Math.max(
      1,
      options.maxTtlSeconds ?? GW_ACCESS_TOKEN_DEFAULT_MAX_TTL_SECONDS,
    ),
    GW_ACCESS_TOKEN_DEFAULT_MAX_TTL_SECONDS,
  );
  const { iat, exp } = validateTimeClaims(
    payload,
    nowSec,
    skewSec,
    maxTtlSec,
    "Gateway access token",
  );

  const scopes = normalizeScopeList(
    Array.isArray(payload.scopes) ? payload.scopes : undefined,
    payload.scope,
  );
  if (options.requiredScopes && options.requiredScopes.length > 0) {
    const missing = options.requiredScopes.filter((s) => !scopes.includes(s));
    if (missing.length > 0) {
      throw new WagVerificationError(
        "invalid_scope",
        `Gateway access token is missing required scope(s): ${missing.join(", ")}`,
      );
    }
  }

  if (options.replayStore) {
    const fresh = await options.replayStore.consume(
      expectedIssuer,
      jti,
      (exp + skewSec) * 1000,
    );
    if (!fresh) {
      throw new WagVerificationError(
        "jti_replayed",
        `Gateway access token jti "${jti}" has already been consumed`,
      );
    }
  }

  return {
    header: decoded.header,
    claims: payload as GatewayAccessTokenClaims,
    issuer: expectedIssuer,
    subject: sub,
    audience: actualAud,
    orgId,
    teamId,
    stewardSub,
    jti,
    scopes,
    matchedKid,
    issuedAt: iat,
    expiresAt: exp,
  };
}

/**
 * Builds a conformant RFC 9728 OAuth 2.0 Protected Resource Metadata document
 * suitable for serving at `/.well-known/oauth-protected-resource`.
 */
export function buildProtectedResourceMetadata(
  options: BuildProtectedResourceMetadataOptions,
): ProtectedResourceMetadata {
  const resource = options.resource.trim().replace(/\/+$/, "");
  if (resource.length === 0) {
    throw new WagVerificationError(
      "invalid_request",
      "Protected resource identifier must be a non-empty URI",
    );
  }
  const authorizationServers = options.authorizationServers
    .map((s) => s.trim().replace(/\/+$/, ""))
    .filter((s) => s.length > 0);
  if (authorizationServers.length === 0) {
    throw new WagVerificationError(
      "invalid_request",
      "At least one authorization server URL is required",
    );
  }

  return {
    ...(options.extra ?? {}),
    resource,
    authorization_servers: authorizationServers,
    bearer_methods_supported: [
      ...(options.bearerMethodsSupported ?? ["header"]),
    ],
    ...(options.scopesSupported && options.scopesSupported.length > 0
      ? { scopes_supported: [...options.scopesSupported] }
      : {}),
    ...(options.jwksUri ? { jwks_uri: options.jwksUri } : {}),
    ...(options.resourceName ? { resource_name: options.resourceName } : {}),
    ...(options.resourceDocumentation
      ? { resource_documentation: options.resourceDocumentation }
      : {}),
  };
}
