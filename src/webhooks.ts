/**
 * Inbound provider webhook verification.
 *
 * Verifies the raw body before parsing, enforces the +/- 300 second replay
 * window, and supports two secrets during rotation. The returned event keeps
 * the wire envelope and adds the stable delivery id for deduplication.
 */

import {
  concatBytes,
  hexToBytes,
  hmacSha256,
  timingSafeEqual,
  utf8,
  utf8Decode,
} from "./crypto.js";
import { AgentRegistrarError } from "./errors.js";
import {
  isRecord,
  protocolErrorResponse,
  readTextLimited,
} from "./http.js";
import type {
  KnownWebhookEvent,
  UnknownWebhookEvent,
  WebhookEvent,
  WebhookHeaders,
  WebhookInput,
  WebhookOptions,
  WebhookParseResult,
  WebhookVerifyInput,
} from "./types.js";

const DEFAULT_TOLERANCE_SECONDS = 300;
const MAX_WEBHOOK_BYTES = 1024 * 1024;

const KNOWN_EVENT_TYPES = new Set([
  "agent.status_changed",
  "abuse.case.updated",
  "service.health_changed",
  "signup.confirmed",
  "signup.conflict",
  "attestation.expiring",
  "attestation.status_changed",
  "webhook.test",
]);

export async function verifyWebhookSignature(
  input: WebhookVerifyInput,
): Promise<boolean> {
  if (typeof input.signature !== "string" || input.signature.trim().length === 0) {
    return false;
  }

  const timestamp = parseTimestamp(input.timestamp);
  if (timestamp === null) return false;

  const tolerance = input.toleranceSeconds ?? DEFAULT_TOLERANCE_SECONDS;
  if (
    !Number.isFinite(tolerance) ||
    tolerance < 0
  ) {
    return false;
  }

  const now = Math.floor((input.now?.() ?? Date.now()) / 1000);
  if (Math.abs(now - timestamp) > tolerance) return false;

  const secrets = (
    Array.isArray(input.secret) ? input.secret : [input.secret]
  ).filter(
    (secret): secret is string =>
      typeof secret === "string" && secret.length > 0,
  );
  if (secrets.length === 0) return false;

  const candidates = parseSignatures(input.signature);
  if (candidates.length === 0) return false;

  const rawBody =
    typeof input.rawBody === "string" ? utf8(input.rawBody) : input.rawBody;
  const message = concatBytes([utf8(`${timestamp}.`), rawBody]);

  let matched = 0;
  for (const secret of secrets) {
    const expected = await hmacSha256(secret, message);
    for (const candidate of candidates) {
      matched |= timingSafeEqual(expected, candidate) ? 1 : 0;
    }
  }
  return matched === 1;
}

export async function parseWebhook(
  input: WebhookInput,
  options: WebhookOptions,
): Promise<WebhookParseResult> {
  let rawBodyForVerify: string | Uint8Array;
  let rawBody: string;
  let headers: WebhookHeaders;

  if (isRequestLike(input)) {
    if (!input.headers || typeof input.headers.get !== "function") {
      return fail(
        "invalid_webhook",
        "Expected a Request with text() and headers",
      );
    }
    headers = input.headers;
    if (input.body !== null && input.body !== undefined) {
      try {
        rawBody = await readTextLimited(input, MAX_WEBHOOK_BYTES);
      } catch (error) {
        if (
          error instanceof AgentRegistrarError &&
          error.code === "response_too_large"
        ) {
          return fail("invalid_webhook", "Webhook body is too large");
        }
        return fail("invalid_webhook", "Could not read the raw request body");
      }
    } else {
      try {
        rawBody = await input.text();
      } catch {
        return fail("invalid_webhook", "Could not read the raw request body");
      }
      if (utf8(rawBody).byteLength > MAX_WEBHOOK_BYTES) {
        return fail("invalid_webhook", "Webhook body is too large");
      }
    }
    rawBodyForVerify = rawBody;
  } else if (isRawWebhookInput(input)) {
    const byteLength =
      typeof input.rawBody === "string"
        ? utf8(input.rawBody).byteLength
        : input.rawBody.byteLength;
    if (byteLength > MAX_WEBHOOK_BYTES) {
      return fail("invalid_webhook", "Webhook body is too large");
    }
    rawBodyForVerify = input.rawBody;
    rawBody =
      typeof input.rawBody === "string"
        ? input.rawBody
        : utf8Decode(input.rawBody);
    headers = input.headers;
  } else {
    return fail(
      "invalid_webhook",
      "Expected a Request or { rawBody, headers }",
    );
  }

  const valid = await verifyWebhookSignature({
    rawBody: rawBodyForVerify,
    timestamp: readHeader(headers, "x-agentregistrar-timestamp"),
    signature: readHeader(headers, "x-agentregistrar-signature"),
    secret: options.secret,
    toleranceSeconds: options.toleranceSeconds,
    now: options.now,
  });
  if (!valid) {
    return fail(
      "invalid_webhook",
      "Webhook signature or timestamp is invalid",
    );
  }

  const deliveryId =
    readHeader(headers, "x-agentregistrar-delivery-id") ?? "";
  if (deliveryId.length === 0) {
    return fail("invalid_webhook", "Webhook delivery id is missing");
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(rawBody);
  } catch {
    return fail("invalid_webhook", "Webhook body is not JSON");
  }
  if (!isRecord(parsed)) {
    return fail("invalid_webhook", "Webhook body must be a JSON object");
  }

  const { id, type, api_version, created_at, provider_id, data } = parsed;
  if (
    typeof id !== "string" ||
    typeof type !== "string" ||
    typeof api_version !== "string" ||
    typeof created_at !== "string" ||
    typeof provider_id !== "string" ||
    !isRecord(data)
  ) {
    return fail("invalid_webhook", "Webhook envelope is malformed");
  }

  const eventHeader = readHeader(headers, "x-agentregistrar-event");
  if (eventHeader !== null && eventHeader !== type) {
    return fail(
      "invalid_webhook",
      "Webhook event header does not match the body",
    );
  }

  const event = {
    id,
    type,
    api_version,
    created_at,
    provider_id,
    data,
    deliveryId,
  } as WebhookEvent;

  if (!KNOWN_EVENT_TYPES.has(type)) {
    // Forward compatible: a new event type is still authentic and deliverable.
    return {
      ok: true,
      known: false,
      event: event as UnknownWebhookEvent,
      deliveryId,
      rawBody,
    };
  }

  return {
    ok: true,
    known: true,
    event: event as KnownWebhookEvent,
    deliveryId,
    rawBody,
  };
}

function isRequestLike(input: WebhookInput): input is Request {
  return (
    typeof input === "object" &&
    input !== null &&
    typeof (input as Request).text === "function" &&
    "headers" in input
  );
}

function isRawWebhookInput(
  input: WebhookInput,
): input is { rawBody: string | Uint8Array; headers: WebhookHeaders } {
  return (
    isRecord(input) &&
    (typeof input.rawBody === "string" || input.rawBody instanceof Uint8Array) &&
    typeof input.headers === "object" &&
    input.headers !== null &&
    !Array.isArray(input.headers)
  );
}

function readHeader(headers: WebhookHeaders, name: string): string | null {
  if (typeof (headers as { get?: unknown }).get === "function") {
    return (headers as { get(name: string): string | null }).get(name);
  }
  const target = name.toLowerCase();
  for (const [key, value] of Object.entries(
    headers as Record<string, string | string[] | undefined>,
  )) {
    if (key.toLowerCase() !== target) continue;
    if (typeof value === "string") return value;
    if (Array.isArray(value)) return value[0] ?? null;
    return null;
  }
  return null;
}

function parseTimestamp(value: string | number | null | undefined): number | null {
  if (typeof value === "number") {
    return Number.isInteger(value) && value >= 0 ? value : null;
  }
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  if (!/^\d{1,15}$/.test(trimmed)) return null;
  const parsed = Number(trimmed);
  return Number.isSafeInteger(parsed) ? parsed : null;
}

function parseSignatures(header: string): Uint8Array[] {
  const signatures: Uint8Array[] = [];
  for (const part of header.split(",")) {
    const trimmed = part.trim();
    if (!trimmed.startsWith("v1=")) continue;
    const decoded = hexToBytes(trimmed.slice(3));
    if (decoded !== null) signatures.push(decoded);
  }
  return signatures;
}

function fail(code: string, description: string): WebhookParseResult {
  return {
    ok: false,
    status: 400,
    code,
    description,
    response: protocolErrorResponse(400, code, description),
  };
}
