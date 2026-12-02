/**
 * URL validation and bounded HTTP helpers.
 *
 * The broker and issuer calls are deliberately conservative: HTTPS only
 * (localhost is the documented development exception), no redirects, a short
 * timeout, and a response size cap.
 */

import { AgentRegistrarError } from "./errors.js";

export interface FetchTextResult {
  status: number;
  ok: boolean;
  text: string;
  headers: Headers;
}

export interface FetchJsonResult extends FetchTextResult {
  json: unknown;
}

export interface BoundedFetchOptions {
  timeoutMs?: number;
  maxBytes?: number;
  headers?: Record<string, string>;
  method?: string;
  body?: string;
}

const DEFAULT_TIMEOUT_MS = 5000;
const DEFAULT_MAX_BYTES = 64 * 1024;

export const AGENT_ID_PATTERN = /^agt_[A-Za-z0-9_-]{1,64}$/;
export const SHA256_TAG_PATTERN = /^sha256:[0-9a-f]{64}$/;

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export function requireString(
  value: unknown,
  field: string,
  maxLength: number,
  code = "invalid_config",
): string {
  if (
    typeof value !== "string" ||
    value.trim().length === 0 ||
    value.length > maxLength
  ) {
    throw new AgentRegistrarError(
      code,
      `${field} must be a non-empty string of at most ${maxLength} characters`,
    );
  }
  return value;
}

export function parseJsonObject(
  text: string,
): Record<string, unknown> | undefined {
  if (text.length === 0) return undefined;
  try {
    const parsed = JSON.parse(text);
    return isRecord(parsed) ? parsed : undefined;
  } catch {
    return undefined;
  }
}

export function isLocalhost(hostname: string): boolean {
  return (
    hostname === "localhost" ||
    hostname === "127.0.0.1" ||
    hostname === "[::1]" ||
    hostname === "::1"
  );
}

export function normalizeOrigin(value: unknown, field: string): string {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new AgentRegistrarError(
      "invalid_config",
      `${field} must be a non-empty absolute origin`,
    );
  }
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new AgentRegistrarError(
      "invalid_config",
      `${field} must be an absolute URL`,
    );
  }
  if (url.protocol !== "https:" && !(url.protocol === "http:" && isLocalhost(url.hostname))) {
    throw new AgentRegistrarError(
      "invalid_config",
      `${field} must use https (http is allowed only for localhost)`,
    );
  }
  if (url.username || url.password) {
    throw new AgentRegistrarError(
      "invalid_config",
      `${field} must not contain credentials`,
    );
  }
  if ((url.pathname && url.pathname !== "/") || url.search || url.hash) {
    throw new AgentRegistrarError(
      "invalid_config",
      `${field} must be an origin with no path, query, or fragment`,
    );
  }
  return url.origin;
}

export function tryNormalizeOrigin(value: unknown): string | undefined {
  try {
    return normalizeOrigin(value, "origin");
  } catch {
    return undefined;
  }
}

export function resolveUrl(
  value: unknown,
  base: string,
  field: string,
): string {
  if (typeof value !== "string" || value.trim().length === 0) {
    throw new AgentRegistrarError(
      "invalid_config",
      `${field} must be a non-empty absolute or root-relative URL`,
    );
  }
  let url: URL;
  try {
    url = new URL(value, base);
  } catch {
    throw new AgentRegistrarError(
      "invalid_config",
      `${field} must be an absolute or root-relative URL`,
    );
  }
  if (url.protocol !== "https:" && !(url.protocol === "http:" && isLocalhost(url.hostname))) {
    throw new AgentRegistrarError(
      "invalid_config",
      `${field} must use https (http is allowed only for localhost)`,
    );
  }
  if (url.username || url.password) {
    throw new AgentRegistrarError(
      "invalid_config",
      `${field} must not contain credentials`,
    );
  }
  return url.toString();
}

/** Compare URLs the way the protocol does for terms: trailing slashes only. */
export function normalizeComparableUrl(value: string): string {
  return value.replace(/\/+$/, "");
}

const MULTI_LABEL_SUFFIXES = new Set([
  "ac.in",
  "ac.jp",
  "ac.uk",
  "co.id",
  "co.il",
  "co.in",
  "co.jp",
  "co.ke",
  "co.kr",
  "co.nz",
  "co.th",
  "co.uk",
  "co.za",
  "com.ar",
  "com.au",
  "com.br",
  "com.cn",
  "com.co",
  "com.eg",
  "com.hk",
  "com.mx",
  "com.my",
  "com.ng",
  "com.pe",
  "com.ph",
  "com.pk",
  "com.sa",
  "com.sg",
  "com.tr",
  "com.tw",
  "com.ua",
  "com.vn",
  "edu.au",
  "edu.hk",
  "edu.sg",
  "edu.tw",
  "fly.dev",
  "github.io",
  "gitlab.io",
  "go.jp",
  "gov.au",
  "gov.hk",
  "gov.in",
  "gov.jp",
  "gov.sg",
  "gov.tw",
  "gov.uk",
  "herokuapp.com",
  "net.au",
  "net.in",
  "net.nz",
  "ne.jp",
  "netlify.app",
  "onrender.com",
  "or.jp",
  "org.au",
  "org.in",
  "org.nz",
  "org.uk",
  "pages.dev",
  "railway.app",
  "vercel.app",
  "workers.dev",
]);

function siteOf(hostname: string): string {
  const host = hostname.toLowerCase().replace(/\.$/, "");
  if (host === "localhost" || /^[0-9.]+$/.test(host) || host.includes(":")) {
    return host;
  }
  const labels = host.split(".");
  if (labels.length <= 2) return host;
  const lastTwo = labels.slice(-2).join(".");
  const suffixLength = MULTI_LABEL_SUFFIXES.has(lastTwo) ? 3 : 2;
  if (labels.length <= suffixLength) return host;
  return labels.slice(-suffixLength).join(".");
}

/**
 * A conservative same-site check used for `provider_url` and `context.url`.
 * The broker is the final authority; this exists to catch the common mistake
 * of pointing a guide at a CDN or an unrelated domain.
 */
export function isSameSite(left: string, right: string): boolean {
  return siteOf(left) === siteOf(right);
}

export function isSameOrSubdomain(child: string, parent: string): boolean {
  const childHost = child.toLowerCase().replace(/\.$/, "");
  const parentHost = parent.toLowerCase().replace(/\.$/, "");
  return childHost === parentHost || childHost.endsWith(`.${parentHost}`);
}

export async function fetchTextLimited(
  fetchImpl: typeof fetch,
  url: string,
  options: BoundedFetchOptions = {},
): Promise<FetchTextResult> {
  const controller = new AbortController();
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetchImpl(url, {
      method: options.method ?? "GET",
      headers: options.headers,
      body: options.body,
      redirect: "manual",
      signal: controller.signal,
    });
    const text = await readTextLimited(
      response,
      options.maxBytes ?? DEFAULT_MAX_BYTES,
    );
    return {
      status: response.status,
      ok: response.ok,
      text,
      headers: response.headers,
    };
  } catch (error) {
    if (error instanceof AgentRegistrarError) throw error;
    throw new AgentRegistrarError(
      "fetch_failed",
      `Request to ${url} failed or timed out`,
    );
  } finally {
    clearTimeout(timer);
  }
}

export async function fetchJsonLimited(
  fetchImpl: typeof fetch,
  url: string,
  options: BoundedFetchOptions = {},
): Promise<FetchJsonResult> {
  const result = await fetchTextLimited(fetchImpl, url, {
    ...options,
    headers: {
      Accept: "application/json",
      ...options.headers,
    },
  });

  let json: unknown;
  if (result.text.length > 0) {
    try {
      json = JSON.parse(result.text);
    } catch {
      json = undefined;
    }
  }

  return { ...result, json };
}

export async function readTextLimited(
  response: { body: ReadableStream<Uint8Array> | null },
  maxBytes: number,
): Promise<string> {
  if (!response.body) return "";

  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        throw new AgentRegistrarError(
          "response_too_large",
          `Response exceeded ${maxBytes} bytes`,
        );
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const combined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return new TextDecoder().decode(combined);
}

export function jsonResponse(
  body: Record<string, unknown>,
  status: number,
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "content-type": "application/json; charset=utf-8",
      "cache-control": "no-store",
    },
  });
}

export function protocolErrorResponse(
  status: number,
  code: string,
  description: string,
  retryable = false,
): Response {
  return jsonResponse(
    { error: code, error_description: description, retryable },
    status,
  );
}
