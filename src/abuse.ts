/**
 * Contract D.2 authenticated abuse reporting.
 *
 * A report is a five-minute signed statement. It uses a current attestation
 * and a key with the `abuse` purpose. The broker decides whether the report
 * has verified standing based on a linked, provider-signed signup receipt.
 */

import { AttestationCache, resolveSigningMaterial } from "./attestation.js";
import { BrokerMetadataCache } from "./broker.js";
import { AgentRegistrarError } from "./errors.js";
import {
  AGENT_ID_PATTERN,
  fetchTextLimited,
  isRecord,
  normalizeOrigin,
  parseJsonObject,
} from "./http.js";
import { signJws } from "./jws.js";
import { isPrefixedUlid, newPrefixedId } from "./ulid.js";
import type { NormalizedConfig } from "./config.js";
import type {
  AbuseReportInput,
  AbuseReportResult,
  AbuseVerificationStatus,
} from "./types.js";

const ASSERTION_JTI_PATTERN = /^jti_[A-Za-z0-9_-]{1,64}$/;
const ABUSE_MAX_BYTES = 64 * 1024;

export async function reportAbuse(
  config: NormalizedConfig,
  input: AbuseReportInput,
  metadataCache: BrokerMetadataCache = new BrokerMetadataCache(),
  attestationCache?: AttestationCache,
): Promise<AbuseReportResult> {
  if (!isRecord(input)) {
    throw new AgentRegistrarError(
      "invalid_input",
      "Abuse report input is required",
    );
  }

  const agentId = input.identity?.agent.id ?? input.agentId;
  const brokerRaw = input.identity?.issuer ?? input.broker;
  if (typeof agentId !== "string" || !AGENT_ID_PATTERN.test(agentId)) {
    throw new AgentRegistrarError(
      "invalid_input",
      "Abuse report requires an agt_ agent id",
    );
  }
  if (typeof brokerRaw !== "string") {
    throw new AgentRegistrarError(
      "invalid_input",
      "Abuse report requires the human broker origin",
    );
  }
  const broker = normalizeOrigin(brokerRaw, "broker");
  if (!config.issuerAllowlist.includes(broker)) {
    throw new AgentRegistrarError(
      "invalid_input",
      "Abuse report broker must be in issuerAllowlist",
    );
  }

  if (typeof input.reason !== "string") {
    throw new AgentRegistrarError(
      "invalid_input",
      "Abuse report requires a reason",
    );
  }
  const reason = input.reason.trim();
  if (reason.length === 0 || reason.length > 500) {
    throw new AgentRegistrarError(
      "invalid_input",
      "Abuse report reason must be 1-500 characters",
    );
  }

  const jti = input.jti ?? newPrefixedId("abr_");
  if (!isPrefixedUlid(jti, "abr_")) {
    throw new AgentRegistrarError(
      "invalid_input",
      "Abuse report jti must be abr_ followed by a 26-character ULID",
    );
  }

  const evidence: {
    assertion_jti?: string;
    signup_token_jti?: string;
  } = {};

  const assertionJti = input.assertionJti ?? input.identity?.jti;
  if (assertionJti !== undefined) {
    if (!ASSERTION_JTI_PATTERN.test(assertionJti)) {
      throw new AgentRegistrarError(
        "invalid_input",
        "assertionJti must be a jti_ assertion id",
      );
    }
    evidence.assertion_jti = assertionJti;
  }

  if (input.signupTokenJti !== undefined) {
    if (!isPrefixedUlid(input.signupTokenJti, "srp_")) {
      throw new AgentRegistrarError(
        "invalid_input",
        "signupTokenJti must be srp_ followed by a 26-character ULID",
      );
    }
    evidence.signup_token_jti = input.signupTokenJti;
  }

  const now = Math.floor(Date.now() / 1000);
  const material = await resolveSigningMaterial(
    config,
    "abuse",
    now,
    attestationCache,
  );

  const claims = {
    iss: config.origin,
    aud: broker,
    jti,
    iat: now,
    exp: now + 300,
    agent_id: agentId,
    reason,
    ...(Object.keys(evidence).length > 0 ? { evidence } : {}),
  };

  const report = await signJws(
    {
      alg: "EdDSA",
      typ: "agent-rp-abuse+jwt",
      kid: material.keyId,
    },
    claims,
    material.signingKey,
  );

  let endpoint: string;
  try {
    endpoint = await metadataCache.resolveAbuseEndpoint(
      broker,
      config.fetch,
      config.timeoutMs,
    );
  } catch {
    return {
      ok: false,
      status: 0,
      code: "network_error",
      description: "Could not resolve the broker abuse endpoint",
      retryable: true,
    };
  }

  let response;
  try {
    response = await fetchTextLimited(config.fetch, endpoint, {
      method: "POST",
      timeoutMs: config.timeoutMs,
      maxBytes: ABUSE_MAX_BYTES,
      headers: {
        "content-type": "application/json",
        accept: "application/json",
      },
      body: JSON.stringify({
        rp_attestation: material.attestationJws,
        report,
      }),
    });
  } catch {
    return {
      ok: false,
      status: 0,
      code: "network_error",
      description: "Abuse report delivery failed or timed out",
      retryable: true,
    };
  }

  const body = parseJsonObject(response.text);

  if (response.status >= 200 && response.status < 300) {
    const caseId = typeof body?.case_id === "string" ? body.case_id : undefined;
    const reportJti =
      typeof body?.report_jti === "string"
        ? body.report_jti
        : typeof body?.jti === "string"
          ? body.jti
          : jti;
    const verificationStatus =
      body?.verification_status === "verified" ||
      body?.verification_status === "unverified"
        ? (body.verification_status as AbuseVerificationStatus)
        : undefined;
    const deduplicated =
      body?.deduplicated === true || body?.duplicate === true;
    const agentSuspended =
      typeof body?.agent_suspended === "boolean"
        ? body.agent_suspended
        : typeof body?.suspended === "boolean"
          ? body.suspended
          : undefined;
    const humanNotified =
      typeof body?.human_notified === "boolean"
        ? body.human_notified
        : undefined;

    return {
      ok: true,
      status: response.status,
      ...(caseId !== undefined ? { caseId } : {}),
      reportJti,
      ...(verificationStatus !== undefined ? { verificationStatus } : {}),
      deduplicated,
      ...(agentSuspended !== undefined ? { agentSuspended } : {}),
      ...(humanNotified !== undefined ? { humanNotified } : {}),
      body: body ?? {},
    };
  }

  const code =
    typeof body?.code === "string"
      ? body.code
      : typeof body?.error === "string"
        ? body.error
        : "report_failed";
  const description =
    typeof body?.error_description === "string"
      ? body.error_description
      : `Broker returned HTTP ${response.status}`;

  return {
    ok: false,
    status: response.status,
    code,
    description,
    retryable:
      response.status === 408 ||
      response.status === 429 ||
      (response.status >= 500 && response.status <= 599),
    ...(body !== undefined ? { body } : {}),
  };
}
