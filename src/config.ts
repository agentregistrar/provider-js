/**
 * Configuration is validated once, at construction. A misconfigured provider
 * fails immediately with a precise message instead of minting invalid
 * receipts or publishing a non-conformant discovery document.
 */

import { AgentRegistrarError } from "./errors.js";
import {
  isRecord,
  isSameOrSubdomain,
  isSameSite,
  normalizeOrigin,
  requireString,
  resolveUrl,
  SHA256_TAG_PATTERN,
} from "./http.js";
import type {
  AgentRegistrarConfig,
  AttestationSource,
  ReceiptConfig,
  Resolver,
} from "./types.js";

export interface NormalizedConfig {
  origin: string;
  audience: string;
  providerName: string;
  issuerAllowlist: string[];
  attestationIssuers: string[];
  terms: {
    url: string;
    version: string;
    sha256?: string;
    content?: string | Uint8Array;
  };
  endpoints: { signup: string; login?: string };
  scopes: string[];
  signingAlgsSupported?: string[];
  providerUrl?: string;
  contact?: string;
  spec?: string;
  updatedAt?: string;
  extensions?: Record<string, unknown>;
  attestation?: AttestationSource;
  broker?: string;
  receipts?: ReceiptConfig;
  webhookSecret?: Resolver<string | string[]>;
  fetch: typeof fetch;
  timeoutMs: number;
}

const SCOPE_PATTERN = /^\S{1,256}$/;

export function normalizeConfig(input: AgentRegistrarConfig): NormalizedConfig {
  if (!isRecord(input)) {
    throw new AgentRegistrarError(
      "invalid_config",
      "Configuration must be an object",
    );
  }

  const origin = normalizeOrigin(input.origin, "origin");
  const audience = requireString(input.audience, "audience", 256);
  if (!SCOPE_PATTERN.test(audience)) {
    throw new AgentRegistrarError(
      "invalid_config",
      "audience must be a single token with no whitespace",
    );
  }
  const providerName = requireString(input.providerName, "providerName", 128);

  if (!Array.isArray(input.issuerAllowlist) || input.issuerAllowlist.length === 0) {
    throw new AgentRegistrarError(
      "invalid_config",
      "issuerAllowlist must be a non-empty array of broker origins",
    );
  }
  const issuerAllowlist = [
    ...new Set(
      input.issuerAllowlist.map((issuer, index) =>
        normalizeOrigin(issuer, `issuerAllowlist[${index}]`),
      ),
    ),
  ];

  if (!isRecord(input.terms)) {
    throw new AgentRegistrarError(
      "invalid_config",
      "terms must contain a version and a url",
    );
  }
  const termsUrl = resolveUrl(input.terms.url, origin, "terms.url");
  const termsVersion = requireString(input.terms.version, "terms.version", 256);
  let termsSha256: string | undefined;
  if (input.terms.sha256 !== undefined) {
    if (
      typeof input.terms.sha256 !== "string" ||
      !SHA256_TAG_PATTERN.test(input.terms.sha256)
    ) {
      throw new AgentRegistrarError(
        "invalid_config",
        "terms.sha256 must be sha256:<64 lowercase hex>",
      );
    }
    termsSha256 = input.terms.sha256;
  }
  let termsContent: string | Uint8Array | undefined;
  if (input.terms.content !== undefined) {
    if (
      typeof input.terms.content !== "string" &&
      !(input.terms.content instanceof Uint8Array)
    ) {
      throw new AgentRegistrarError(
        "invalid_config",
        "terms.content must be a string or Uint8Array",
      );
    }
    termsContent = input.terms.content;
  }

  if (!isRecord(input.endpoints)) {
    throw new AgentRegistrarError(
      "invalid_config",
      "endpoints.signup is required",
    );
  }
  const signup = resolveUrl(
    input.endpoints.signup,
    origin,
    "endpoints.signup",
  );
  const login =
    input.endpoints.login === undefined
      ? undefined
      : resolveUrl(input.endpoints.login, origin, "endpoints.login");

  const scopes = normalizeScopes(input.scopes);
  const signingAlgsSupported = normalizeSigningAlgsSupported(
    input.signingAlgsSupported,
  );

  let providerUrl: string | undefined;
  if (input.providerUrl !== undefined) {
    providerUrl = resolveUrl(input.providerUrl, origin, "providerUrl");
    if (!isSameSite(new URL(providerUrl).hostname, new URL(signup).hostname)) {
      throw new AgentRegistrarError(
        "invalid_config",
        "providerUrl must share the signup endpoint's registrable domain",
      );
    }
  }

  const broker =
    input.broker === undefined
      ? undefined
      : normalizeOrigin(input.broker, "broker");
  if (broker !== undefined && !issuerAllowlist.includes(broker)) {
    throw new AgentRegistrarError(
      "invalid_config",
      "broker must also appear in issuerAllowlist",
    );
  }

  const normalizedAttestation = normalizeAttestation(
    input.attestation,
    origin,
    audience,
    broker,
    issuerAllowlist,
  );
  const attestation = normalizedAttestation?.source;

  let receiptAttestationIssuers: string[] = [];
  if (input.receipts !== undefined) {
    if (!isRecord(input.receipts)) {
      throw new AgentRegistrarError(
        "invalid_config",
        "receipts must be an object",
      );
    }
    if (!input.receipts.key) {
      throw new AgentRegistrarError(
        "invalid_config",
        "receipts.key is required",
      );
    }
    if (!input.receipts.attestation && attestation === undefined) {
      throw new AgentRegistrarError(
        "invalid_config",
        "receipts.attestation is required unless attestation is configured",
      );
    }
    receiptAttestationIssuers = normalizeReceiptAttestationIssuers(
      input.receipts.attestationIssuer,
    );
  }

  const attestationIssuers = [
    ...new Set([
      ...issuerAllowlist,
      ...(normalizedAttestation?.issuer !== undefined
        ? [normalizedAttestation.issuer]
        : []),
      ...receiptAttestationIssuers,
    ]),
  ];

  if (input.webhookSecret !== undefined) {
    const secret = input.webhookSecret;
    const valid =
      typeof secret === "function" ||
      (typeof secret === "string" && secret.length > 0) ||
      (Array.isArray(secret) &&
        secret.length > 0 &&
        secret.every((s) => typeof s === "string" && s.length > 0));
    if (!valid) {
      throw new AgentRegistrarError(
        "invalid_config",
        "webhookSecret must be a secret string, array of secrets, or resolver function",
      );
    }
  }

  return {
    origin,
    audience,
    providerName,
    issuerAllowlist,
    attestationIssuers,
    terms: {
      url: termsUrl,
      version: termsVersion,
      ...(termsSha256 !== undefined ? { sha256: termsSha256 } : {}),
      ...(termsContent !== undefined ? { content: termsContent } : {}),
    },
    endpoints: { signup, ...(login !== undefined ? { login } : {}) },
    scopes,
    ...(signingAlgsSupported !== undefined ? { signingAlgsSupported } : {}),
    ...(providerUrl !== undefined ? { providerUrl } : {}),
    ...(input.contact !== undefined
      ? { contact: requireString(input.contact, "contact", 512) }
      : {}),
    ...(input.spec !== undefined
      ? { spec: resolveUrl(input.spec, origin, "spec") }
      : {}),
    ...(input.updatedAt !== undefined
      ? { updatedAt: requireString(input.updatedAt, "updatedAt", 64) }
      : {}),
    ...(input.extensions !== undefined
      ? { extensions: input.extensions }
      : {}),
    ...(attestation !== undefined ? { attestation } : {}),
    ...(broker !== undefined ? { broker } : {}),
    ...(input.receipts !== undefined ? { receipts: input.receipts } : {}),
    ...(input.webhookSecret !== undefined
      ? { webhookSecret: input.webhookSecret }
      : {}),
    fetch: input.fetch ?? globalThis.fetch,
    timeoutMs: normalizeTimeout(input.timeoutMs),
  };
}

export function buildBrokerAttestationSource(
  broker: string,
  origin: string,
  audience: string,
): AttestationSource {
  const url = new URL("/api/broker/provider-verification", broker);
  url.searchParams.set("origin", origin);
  url.searchParams.set("audience", audience);
  return { mode: "broker", uri: url.toString() };
}

function normalizeAttestation(
  option: AgentRegistrarConfig["attestation"],
  origin: string,
  audience: string,
  broker: string | undefined,
  issuerAllowlist: string[],
): { source: AttestationSource; issuer?: string } | undefined {
  if (option === undefined || option === false) return undefined;

  if (option === "broker") {
    return {
      source: buildBrokerAttestationSource(
        requireBroker(broker, issuerAllowlist),
        origin,
        audience,
      ),
    };
  }

  if (!isRecord(option)) {
    throw new AgentRegistrarError(
      "invalid_config",
      'attestation must be false, "broker", or a mode/uri object',
    );
  }

  if (option.mode === "broker") {
    const explicit =
      option.broker !== undefined
        ? normalizeOrigin(option.broker, "attestation.broker")
        : undefined;
    return {
      source: buildBrokerAttestationSource(
        explicit ?? requireBroker(broker, issuerAllowlist),
        origin,
        audience,
      ),
      ...(explicit !== undefined ? { issuer: explicit } : {}),
    };
  }

  if (option.mode === "provider") {
    const uri = resolveUrl(option.uri, origin, "attestation.uri");
    const uriHost = new URL(uri).hostname;
    const originHost = new URL(origin).hostname;
    if (!isSameOrSubdomain(uriHost, originHost)) {
      throw new AgentRegistrarError(
        "invalid_config",
        "a provider attestation URI must be on the discovery origin or a subdomain",
      );
    }
    const issuer =
      option.issuer !== undefined
        ? normalizeOrigin(option.issuer, "attestation.issuer")
        : undefined;
    return {
      source: { mode: "provider", uri },
      ...(issuer !== undefined ? { issuer } : {}),
    };
  }

  throw new AgentRegistrarError(
    "invalid_config",
    'attestation.mode must be "broker" or "provider"',
  );
}

function normalizeReceiptAttestationIssuers(input: unknown): string[] {
  if (input === undefined) return [];
  if (typeof input === "string") {
    return [normalizeOrigin(input, "receipts.attestationIssuer")];
  }
  if (Array.isArray(input) && input.length > 0) {
    return [
      ...new Set(
        input.map((issuer, index) =>
          normalizeOrigin(issuer, `receipts.attestationIssuer[${index}]`),
        ),
      ),
    ];
  }
  throw new AgentRegistrarError(
    "invalid_config",
    "receipts.attestationIssuer must be an origin string or non-empty array of origins",
  );
}

function requireBroker(
  broker: string | undefined,
  issuerAllowlist: string[],
): string {
  if (broker !== undefined) return broker;
  if (issuerAllowlist.length === 1) return issuerAllowlist[0];
  throw new AgentRegistrarError(
    "invalid_config",
    'attestation: "broker" needs a broker when issuerAllowlist has more than one entry',
  );
}

function normalizeScopes(input: unknown): string[] {
  if (input === undefined) return ["tos:accept"];
  if (!Array.isArray(input)) {
    throw new AgentRegistrarError("invalid_config", "scopes must be an array");
  }
  const scopes = ["tos:accept"];
  for (const value of input) {
    if (typeof value !== "string" || !SCOPE_PATTERN.test(value)) {
      throw new AgentRegistrarError(
        "invalid_config",
        "each scope must be a non-empty token with no whitespace",
      );
    }
    if (!scopes.includes(value)) scopes.push(value);
  }
  return scopes;
}

function normalizeSigningAlgsSupported(input: unknown): string[] | undefined {
  if (input === undefined) return undefined;
  if (!Array.isArray(input) || input.length === 0) {
    throw new AgentRegistrarError(
      "invalid_config",
      "signingAlgsSupported must be a non-empty array of algorithm names",
    );
  }
  const seen = new Set<string>();
  const algs: string[] = [];
  for (const value of input) {
    if (typeof value !== "string" || value.length === 0 || /\s/.test(value)) {
      throw new AgentRegistrarError(
        "invalid_config",
        "each entry in signingAlgsSupported must be a non-empty string with no whitespace",
      );
    }
    if (seen.has(value)) {
      throw new AgentRegistrarError(
        "invalid_config",
        `signingAlgsSupported contains duplicate algorithm: ${value}`,
      );
    }
    seen.add(value);
    algs.push(value);
  }
  return algs;
}

function normalizeTimeout(value: unknown): number {
  if (value === undefined) return 5000;
  if (
    typeof value !== "number" ||
    !Number.isFinite(value) ||
    value < 100 ||
    value > 60_000
  ) {
    throw new AgentRegistrarError(
      "invalid_config",
      "timeoutMs must be between 100 and 60000",
    );
  }
  return Math.floor(value);
}
