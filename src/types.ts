/** Public types for the provider toolkit. */

export type Purpose = "signup" | "login";

export type Resolver<T> = T | (() => T | Promise<T>);

export interface AttestationSource {
  mode: "broker" | "provider";
  uri: string;
}

export type AttestationOption =
  | false
  | "broker"
  | { mode: "broker"; broker?: string }
  | { mode: "provider"; uri: string; issuer?: string };

export interface ReceiptConfig {
  /** Ed25519 private JWK (or JSON-encoded JWK string). Must carry `x` and may carry `kid`. */
  key: Resolver<JsonWebKey | string>;
  /**
   * The exact current Contract G attestation JWS. Optional when top-level
   * `attestation` is configured; resolve lazily on renewal if supplied.
   */
  attestation?: Resolver<string>;
  /**
   * Additional trusted attestation issuer origin(s) beyond `issuerAllowlist`
   * (for cross-broker federation).
   */
  attestationIssuer?: string | string[];
}

export interface AgentRegistrarConfig {
  /** Canonical provider origin, for example `https://example.com`. */
  origin: string;
  /** Stable service identifier used as the assertion `aud`. */
  audience: string;
  /** Human-readable service name published in discovery. */
  providerName: string;
  /** Exact broker origins whose assertions you accept. */
  issuerAllowlist: string[];
  /** `url` may be root-relative; `version` changes whenever the bytes change. */
  terms: {
    url: string;
    version: string;
    /** Optional pinned hash of the exact terms bytes you serve. */
    sha256?: string;
    /** Optional raw terms bytes; hashed automatically when `sha256` is omitted. */
    content?: string | Uint8Array;
  };
  /** Signup endpoint is required; login is optional. Root-relative is fine. */
  endpoints: {
    signup: string;
    login?: string;
  };
  /** Extra scopes beyond the automatic `tos:accept`. */
  scopes?: string[];
  /** Signing algorithms advertised in discovery (`signing_algs_supported`). */
  signingAlgsSupported?: string[];
  providerUrl?: string;
  contact?: string;
  spec?: string;
  updatedAt?: string;
  extensions?: Record<string, unknown>;
  /** Publish an attestation source in discovery. Omit for unverified. */
  attestation?: AttestationOption;
  /** Broker used for a broker-managed attestation URI. */
  broker?: string;
  /** Enables `receipts.issue` and `receipts.deliver`. */
  receipts?: ReceiptConfig;
  /** Default webhook signing secret(s) used by `ar.webhooks.parse`. */
  webhookSecret?: Resolver<string | string[]>;
  /** Override fetch (tests, custom runtimes). */
  fetch?: typeof fetch;
  /** Default 5000 ms for JWKS, metadata, receipt, and abuse calls. */
  timeoutMs?: number;
}

export interface DiscoveryDocument {
  protocol: "agent-identity-protocol";
  protocol_version: "2.0";
  audience: string;
  provider_name: string;
  issuer_allowlist: string[];
  required_scopes: string[];
  signing_algs_supported?: string[];
  terms: { version: string; url: string };
  endpoints: { agent_signup: string; agent_login?: string };
  provider_url?: string;
  contact?: string;
  spec?: string;
  updated_at?: string;
  extensions?: Record<string, unknown>;
  attestation?: AttestationSource;
}

export interface VerifiedAgent {
  id: string;
  name?: string;
  email?: string;
  [claim: string]: unknown;
}

export interface VerifiedHuman {
  id: string;
  name?: string;
  email?: string;
  verified: true;
  [claim: string]: unknown;
}

export interface TermsOverride {
  url?: string;
  version?: string;
  sha256?: string;
}

export interface TermsAcceptance {
  url: string;
  hash?: string;
  version?: string;
  acceptedAt?: number;
  /**
   * True when the accepted terms match the expected version (and URL / SHA-256
   * hash when configured).
   */
  current: boolean;
}

export interface VerifiedIdentity {
  /** Human broker origin (`iss`). */
  issuer: string;
  agent: VerifiedAgent;
  human: VerifiedHuman;
  delegation: Record<string, unknown>;
  scopes: string[];
  purpose: Purpose;
  jti: string;
  terms: TermsAcceptance;
  /** The verified JWT payload, for audit fields the typed views omit. */
  claims: Record<string, unknown>;
}

export interface VerifyFailure {
  ok: false;
  status: number;
  code: string;
  description: string;
  retryable: boolean;
  body: Record<string, unknown>;
  response: Response;
}

export type VerifyResult = ({ ok: true } & VerifiedIdentity) | VerifyFailure;

export type TermsCheckResult = { ok: true } | VerifyFailure;

export type AuthorizationInput =
  | string
  | null
  | undefined
  | { headers: { get(name: string): string | null } }
  | { headers: { authorization?: unknown } }
  | { get(name: string): string | null }
  | { authorization?: unknown };

export interface VerifyConfig {
  issuerAllowlist: string[];
  audience: string;
  requiredScopes: string[];
  termsUrl: string;
  termsVersion?: string;
  termsSha256?: string;
  purpose?: Purpose;
  /**
   * When `false` on signup verification, skips failing with `409 tos_hash_mismatch`
   * so callers can check `jti` idempotency first and call `verifyTerms()` /
   * `verifySignupTerms()` for new signups. Defaults to `true`.
   */
  checkTerms?: boolean;
  fetch?: typeof fetch;
  timeoutMs?: number;
  now?: () => number;
}

export type ContextInput =
  | { url: string; content: string | Uint8Array; sha256?: string }
  | { url: string; sha256: string };

export interface ContextPointer {
  url: string;
  sha256: string;
}

export interface ReceiptServiceClaims {
  audience: string;
  origin: string;
  provider_name: string;
  provider_url?: string;
  account_id: string;
  attestation_jti: string;
  key_id: string;
}

export interface ReceiptActorClaims {
  id: string;
  name: string;
  email: string;
}

export interface ReceiptHumanClaims extends ReceiptActorClaims {
  verified: boolean;
}

export interface ReceiptTermsClaims {
  version: string;
  url: string;
  sha256: string;
  master_tos_version?: string;
}

export interface ReceiptClaims {
  iss: string;
  aud: string;
  sub: string;
  jti: string;
  iat: number;
  signed_up_at: number;
  assertion_jti: string;
  service: ReceiptServiceClaims;
  agent: ReceiptActorClaims;
  human: ReceiptHumanClaims;
  tos: ReceiptTermsClaims;
  context?: ContextPointer;
}

export interface ReceiptInput {
  identity: VerifiedIdentity;
  /** Opaque account reference in your system. Never a SKU or resource id. */
  accountId: string;
  context?: ContextInput;
  /** Optional per-call terms overrides (url/version). */
  terms?: { url?: string; version?: string };
  /** Unix seconds. Defaults to now; must fall inside the attestation window. */
  signedUpAt?: number;
  /** Reuse on retry so the broker deduplicates instead of creating a second row. */
  jti?: string;
}

export interface IssuedReceipt {
  jws: string;
  jti: string;
  claims: ReceiptClaims;
  context?: ContextPointer;
  /** Ready to persist in an outbox and deliver with `receipts.deliver`. */
  request: {
    signup_token: string;
    rp_attestation: string;
  };
}

export interface ReceiptDeliveryResult {
  ok: boolean;
  status: number;
  retryable: boolean;
  deduplicated?: boolean;
  code?: string;
  description?: string;
  body?: Record<string, unknown>;
}

export interface AbuseReportInput {
  /** Convenience path: derives agent id, broker, and assertion jti. */
  identity?: VerifiedIdentity;
  agentId?: string;
  /** Human broker origin. Required unless `identity` is supplied. */
  broker?: string;
  reason: string;
  assertionJti?: string;
  signupTokenJti?: string;
  /** Reuse on retry; reports are idempotent on jti. */
  jti?: string;
}

export type AbuseVerificationStatus = "verified" | "unverified";

export interface AbuseReportSuccess {
  ok: true;
  status: number;
  caseId?: string;
  reportJti: string;
  verificationStatus?: AbuseVerificationStatus;
  deduplicated: boolean;
  agentSuspended?: boolean;
  humanNotified?: boolean;
  body: Record<string, unknown>;
}

export interface AbuseReportFailure {
  ok: false;
  status: number;
  code: string;
  description: string;
  retryable: boolean;
  body?: Record<string, unknown>;
}

export type AbuseReportResult = AbuseReportSuccess | AbuseReportFailure;

export interface AffectedAccount {
  service_id: string | null;
  service_audience: string;
  provider_account_id: string;
}

export interface AgentStatusChangedData {
  agent_id: string;
  previous_status: string;
  status: "active" | "revoked" | "suspended";
  reason_category:
    | "human_kill_switch"
    | "human_reactivated"
    | "abuse_suspension"
    | "operator_restored"
    | string;
  affected_accounts: AffectedAccount[];
}

export interface AbuseCaseUpdatedData {
  case_id: string;
  report_jti: string | null;
  agent_id: string;
  status: string;
  verification_status: string | null;
  resolution_action: string | null;
}

export interface ServiceHealthChangedData {
  service_id: string;
  service_audience: string;
  previous_status: string;
  status: string;
  reason_code: string | null;
  origin_id: string | null;
}

export interface SignupConfirmedData {
  signup_id: string;
  signup_token_jti: string;
  assertion_jti: string;
  agent_id: string;
  service_id: string | null;
  service_audience: string;
  provider_account_id: string;
  proof_source: "rp_callback" | "rp_signed" | string;
  signed_up_at: string;
}

export interface SignupConflictData {
  signup_id: string;
  agent_id: string;
  service_id: string | null;
  service_audience: string;
  conflict_reason: string;
}

export interface AttestationExpiringData {
  attestation_jti: string;
  service_id: string | null;
  service_audience: string;
  origin: string;
  expires_at: string;
}

export interface AttestationStatusChangedData {
  attestation_jti: string;
  service_id: string | null;
  service_audience: string;
  previous_status: string;
  status: string;
}

export interface WebhookTestData {
  endpoint_id: string;
  message: string;
}

export interface WebhookEventOf<T extends string, D> {
  id: string;
  type: T;
  api_version: string;
  created_at: string;
  provider_id: string;
  data: D;
  /** From `X-AgentRegistrar-Delivery-Id`; stable across retries. */
  deliveryId: string;
}

export type KnownWebhookEvent =
  | WebhookEventOf<"agent.status_changed", AgentStatusChangedData>
  | WebhookEventOf<"abuse.case.updated", AbuseCaseUpdatedData>
  | WebhookEventOf<"service.health_changed", ServiceHealthChangedData>
  | WebhookEventOf<"signup.confirmed", SignupConfirmedData>
  | WebhookEventOf<"signup.conflict", SignupConflictData>
  | WebhookEventOf<"attestation.expiring", AttestationExpiringData>
  | WebhookEventOf<"attestation.status_changed", AttestationStatusChangedData>
  | WebhookEventOf<"webhook.test", WebhookTestData>;

export type UnknownWebhookEvent = WebhookEventOf<
  string,
  Record<string, unknown>
>;

export type WebhookEvent = KnownWebhookEvent | UnknownWebhookEvent;

export type WebhookHeaders =
  | { get(name: string): string | null }
  | Record<string, string | string[] | undefined>;

export type WebhookInput =
  | Request
  | { rawBody: string | Uint8Array; headers: WebhookHeaders };

export interface WebhookOptions {
  secret: string | string[];
  toleranceSeconds?: number;
  now?: () => number;
}

export interface ClientWebhookOptions {
  secret?: string | string[];
  toleranceSeconds?: number;
  now?: () => number;
}

export type WebhookParseResult =
  | {
      ok: true;
      /** True when the event type is in the frozen catalog. */
      known: true;
      event: KnownWebhookEvent;
      deliveryId: string;
      rawBody: string;
    }
  | {
      ok: true;
      /** Forward-compatible unknown event type; acknowledge and log it. */
      known: false;
      event: UnknownWebhookEvent;
      deliveryId: string;
      rawBody: string;
    }
  | {
      ok: false;
      status: number;
      code: string;
      description: string;
      response: Response;
    };

export interface WebhookVerifyInput {
  rawBody: string | Uint8Array;
  timestamp: string | number | null | undefined;
  signature: string | null | undefined;
  secret: string | string[];
  toleranceSeconds?: number;
  now?: () => number;
}

export type ClientWebhookVerifyInput = Omit<WebhookVerifyInput, "secret"> & {
  secret?: string | string[];
};
