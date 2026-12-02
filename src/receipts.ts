/**
 * Contract E receipt issuance and Contract F delivery.
 *
 * Receipts are signed synchronously at signup time with the exact attestation
 * that was current then. Delivery is a separate, idempotent step so the signup
 * response never depends on broker availability.
 */

import { AttestationCache, resolveSigningMaterial } from "./attestation.js";
import { BrokerMetadataCache } from "./broker.js";
import { sha256Tag } from "./crypto.js";
import { AgentRegistrarError } from "./errors.js";
import {
  AGENT_ID_PATTERN,
  fetchTextLimited,
  isRecord,
  isSameSite,
  normalizeComparableUrl,
  normalizeOrigin,
  parseJsonObject,
  requireString,
  resolveUrl,
  SHA256_TAG_PATTERN,
} from "./http.js";
import { decodeJws, signJws } from "./jws.js";
import { isPrefixedUlid, newPrefixedId } from "./ulid.js";
import type { NormalizedConfig } from "./config.js";
import type {
  ContextInput,
  ContextPointer,
  IssuedReceipt,
  ReceiptClaims,
  ReceiptDeliveryResult,
  ReceiptInput,
} from "./types.js";

const RECEIPT_MAX_BYTES = 64 * 1024;

export interface ReceiptRequest {
  signup_token: string;
  rp_attestation: string;
}

export async function issueReceipt(
  config: NormalizedConfig,
  input: ReceiptInput,
  attestationCache?: AttestationCache,
): Promise<IssuedReceipt> {
  if (!isRecord(input)) {
    throw new AgentRegistrarError("invalid_input", "Receipt input is required");
  }
  if (!input.identity) {
    throw new AgentRegistrarError(
      "invalid_input",
      "Receipt input must include the verified identity",
    );
  }
  if (input.identity.purpose !== "signup") {
    throw new AgentRegistrarError(
      "invalid_input",
      "Receipts are issued from signup assertions, not login assertions",
    );
  }

  const identity = input.identity;
  const accountId = requireString(input.accountId, "accountId", 256, "invalid_input");
  const now = Math.floor(Date.now() / 1000);
  const signedUpAt = input.signedUpAt ?? now;
  if (
    !Number.isInteger(signedUpAt) ||
    signedUpAt < 0 ||
    signedUpAt > now + 60
  ) {
    throw new AgentRegistrarError(
      "invalid_input",
      "signedUpAt must be a Unix timestamp at or before now",
    );
  }

  const jti = input.jti ?? newPrefixedId("srp_");
  if (!isPrefixedUlid(jti, "srp_")) {
    throw new AgentRegistrarError(
      "invalid_input",
      "Receipt jti must be srp_ followed by a 26-character ULID",
    );
  }

  const material = await resolveSigningMaterial(
    config,
    "receipt",
    now,
    attestationCache,
  );
  if (signedUpAt < material.claims.iat || signedUpAt > material.claims.exp) {
    throw new AgentRegistrarError(
      "attestation_not_valid_at_signing",
      "signed_up_at falls outside the attestation window; issue the receipt during signup with the attestation that was current then",
    );
  }

  const broker = normalizeOrigin(identity.issuer, "identity.issuer");
  if (!config.issuerAllowlist.includes(broker)) {
    throw new AgentRegistrarError(
      "invalid_input",
      "identity.issuer must be in issuerAllowlist",
    );
  }
  const agentId = requireString(
    identity.agent.id,
    "identity.agent.id",
    128,
    "invalid_input",
  );
  if (!AGENT_ID_PATTERN.test(agentId)) {
    throw new AgentRegistrarError(
      "invalid_input",
      "identity.agent.id must be an agt_ agent id",
    );
  }

  const agentName = requireString(
    identity.agent.name,
    "identity.agent.name",
    256,
    "invalid_input",
  );
  const agentEmail = requireString(
    identity.agent.email,
    "identity.agent.email",
    256,
    "invalid_input",
  );
  if (identity.human.verified !== true) {
    throw new AgentRegistrarError(
      "invalid_input",
      "Receipt requires a verified human",
    );
  }
  const humanId = requireString(
    identity.human.id,
    "identity.human.id",
    128,
    "invalid_input",
  );
  const humanName = requireString(
    identity.human.name,
    "identity.human.name",
    256,
    "invalid_input",
  );
  const humanEmail = requireString(
    identity.human.email,
    "identity.human.email",
    256,
    "invalid_input",
  );

  const termsUrl =
    input.terms?.url !== undefined
      ? resolveUrl(input.terms.url, config.origin, "terms.url")
      : config.terms.url;
  const termsVersionOverride =
    input.terms?.version !== undefined
      ? requireString(input.terms.version, "terms.version", 256, "invalid_input")
      : undefined;

  if (
    normalizeComparableUrl(identity.terms.url) !==
    normalizeComparableUrl(termsUrl)
  ) {
    throw new AgentRegistrarError(
      "invalid_input",
      "identity.terms.url does not match the configured terms.url",
    );
  }
  if (
    typeof identity.terms.hash !== "string" ||
    !SHA256_TAG_PATTERN.test(identity.terms.hash)
  ) {
    throw new AgentRegistrarError(
      "invalid_input",
      "Receipt requires delegation.accepted_rp_tos_hash from the assertion",
    );
  }

  const context =
    input.context === undefined
      ? undefined
      : await resolveContext(config, input.context);

  const tosVersion =
    termsVersionOverride ?? identity.terms.version ?? config.terms.version;
  const masterTosVersion =
    typeof identity.delegation.master_tos_version === "string"
      ? identity.delegation.master_tos_version
      : undefined;

  const claims: ReceiptClaims = {
    iss: config.origin,
    aud: broker,
    sub: agentId,
    jti,
    iat: now,
    signed_up_at: signedUpAt,
    assertion_jti: identity.jti,
    service: {
      audience: config.audience,
      origin: config.origin,
      provider_name: config.providerName,
      ...(config.providerUrl !== undefined
        ? { provider_url: config.providerUrl }
        : {}),
      account_id: accountId,
      attestation_jti: material.claims.jti,
      key_id: material.keyId,
    },
    agent: {
      id: agentId,
      name: agentName,
      email: agentEmail,
    },
    human: {
      id: humanId,
      name: humanName,
      email: humanEmail,
      verified: true,
    },
    tos: {
      version: tosVersion,
      url: identity.terms.url,
      sha256: identity.terms.hash,
      ...(masterTosVersion !== undefined
        ? { master_tos_version: masterTosVersion }
        : {}),
    },
    ...(context !== undefined ? { context } : {}),
  };

  const jws = await signJws(
    {
      alg: "EdDSA",
      typ: "agent-signup-receipt+jwt",
      kid: material.keyId,
    },
    claims as unknown as Record<string, unknown>,
    material.signingKey,
  );

  return {
    jws,
    jti,
    claims,
    ...(context !== undefined ? { context } : {}),
    request: {
      signup_token: jws,
      rp_attestation: material.attestationJws,
    },
  };
}

export async function deliverReceipt(
  config: NormalizedConfig,
  input: IssuedReceipt | ReceiptRequest,
  metadataCache: BrokerMetadataCache = new BrokerMetadataCache(),
): Promise<ReceiptDeliveryResult> {
  const request = "request" in input ? input.request : input;
  if (
    !isRecord(request) ||
    typeof request.signup_token !== "string" ||
    request.signup_token.length === 0 ||
    typeof request.rp_attestation !== "string" ||
    request.rp_attestation.length === 0
  ) {
    throw new AgentRegistrarError(
      "invalid_input",
      "Delivery requires signup_token and rp_attestation compact JWS strings",
    );
  }

  const broker = receiptBroker(input);
  if (!config.issuerAllowlist.includes(broker)) {
    throw new AgentRegistrarError(
      "invalid_input",
      "Receipt aud must be in issuerAllowlist",
    );
  }
  let endpoint: string;
  try {
    endpoint = await metadataCache.resolveReceiptEndpoint(
      broker,
      config.fetch,
      config.timeoutMs,
    );
  } catch {
    return {
      ok: false,
      status: 0,
      retryable: true,
      code: "network_error",
      description: "Could not resolve the broker receipt endpoint",
    };
  }

  const idempotencyKey = receiptJti(input);
  let response;
  try {
    response = await fetchTextLimited(config.fetch, endpoint, {
      method: "POST",
      timeoutMs: config.timeoutMs,
      maxBytes: RECEIPT_MAX_BYTES,
      headers: {
        "content-type": "application/json",
        accept: "application/json",
        ...(idempotencyKey !== undefined
          ? { "idempotency-key": idempotencyKey }
          : {}),
      },
      body: JSON.stringify({
        signup_token: request.signup_token,
        rp_attestation: request.rp_attestation,
      }),
    });
  } catch {
    return {
      ok: false,
      status: 0,
      retryable: true,
      code: "network_error",
      description: "Receipt delivery failed or timed out",
    };
  }

  const body = parseJsonObject(response.text);

  if (response.status >= 200 && response.status < 300) {
    return {
      ok: true,
      status: response.status,
      retryable: false,
      deduplicated: body?.deduplicated === true || body?.duplicate === true,
      ...(body !== undefined ? { body } : {}),
    };
  }

  const code =
    typeof body?.code === "string"
      ? body.code
      : typeof body?.error === "string"
        ? body.error
        : "delivery_failed";
  const description =
    typeof body?.error_description === "string"
      ? body.error_description
      : `Broker returned HTTP ${response.status}`;

  return {
    ok: false,
    status: response.status,
    retryable:
      response.status === 408 ||
      response.status === 429 ||
      (response.status >= 500 && response.status <= 599),
    code,
    description,
    ...(body !== undefined ? { body } : {}),
  };
}

async function resolveContext(
  config: NormalizedConfig,
  input: ContextInput,
): Promise<ContextPointer> {
  if (!isRecord(input)) {
    throw new AgentRegistrarError(
      "invalid_context",
      "context must contain url and content or sha256",
    );
  }
  const url = resolveUrl(input.url, config.origin, "context.url");
  const contextUrl = new URL(url);
  const signupUrl = new URL(config.endpoints.signup);

  if (!isSameSite(contextUrl.hostname, signupUrl.hostname)) {
    throw new AgentRegistrarError(
      "invalid_context",
      "context.url must share the signup endpoint's registrable domain",
    );
  }

  const provided =
    "sha256" in input && typeof input.sha256 === "string"
      ? input.sha256
      : undefined;
  if (provided !== undefined && !SHA256_TAG_PATTERN.test(provided)) {
    throw new AgentRegistrarError(
      "invalid_context",
      "context.sha256 must be sha256:<64 lowercase hex>",
    );
  }

  const content = "content" in input ? input.content : undefined;
  if (content !== undefined) {
    if (typeof content !== "string" && !(content instanceof Uint8Array)) {
      throw new AgentRegistrarError(
        "invalid_context",
        "context.content must be a string or Uint8Array",
      );
    }
    const computed = await sha256Tag(content);
    if (provided !== undefined && provided !== computed) {
      throw new AgentRegistrarError(
        "invalid_context",
        "context.sha256 does not match the supplied content",
      );
    }
    return { url, sha256: computed };
  }

  if (provided === undefined) {
    throw new AgentRegistrarError(
      "invalid_context",
      "context requires content or sha256",
    );
  }

  return { url, sha256: provided };
}

function receiptJti(input: IssuedReceipt | ReceiptRequest): string | undefined {
  if (
    "jti" in input &&
    typeof input.jti === "string" &&
    input.jti.length > 0
  ) {
    return input.jti;
  }
  try {
    const token =
      "request" in input ? input.request.signup_token : input.signup_token;
    const decoded = decodeJws(token);
    return typeof decoded.payload.jti === "string" &&
      decoded.payload.jti.length > 0
      ? decoded.payload.jti
      : undefined;
  } catch {
    return undefined;
  }
}

function receiptBroker(input: IssuedReceipt | ReceiptRequest): string {
  if ("claims" in input) {
    return normalizeOrigin(input.claims.aud, "receipt.aud");
  }

  let decoded;
  try {
    decoded = decodeJws(input.signup_token);
  } catch {
    throw new AgentRegistrarError(
      "invalid_receipt",
      "signup_token is not a compact JWS",
    );
  }
  const aud = decoded.payload.aud;
  if (typeof aud !== "string") {
    throw new AgentRegistrarError(
      "invalid_receipt",
      "signup_token is missing aud",
    );
  }
  return normalizeOrigin(aud, "receipt.aud");
}
