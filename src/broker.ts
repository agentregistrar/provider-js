/**
 * Contract I broker metadata resolution and caching.
 *
 * Resolves `/.well-known/agent-broker.json` once per broker and caches both the
 * Contract F signup receipt endpoint and Contract D.2 abuse reporting endpoint.
 */

import {
  fetchJsonLimited,
  isLocalhost,
  isRecord,
  tryNormalizeOrigin,
} from "./http.js";

const ENDPOINT_TTL_MS = 15 * 60 * 1000;
const FALLBACK_TTL_MS = 60 * 1000;
const METADATA_MAX_BYTES = 64 * 1024;
const DEFAULT_SIGNING_ALGS = ["EdDSA"] as const;

interface CachedEndpoint {
  endpoint: string;
  expiresAt: number;
}

interface CachedSigningAlgs {
  algs: string[];
  expiresAt: number;
}

interface CachedBrokerMetadata {
  receipt: CachedEndpoint;
  abuse: CachedEndpoint;
  signingAlgs: CachedSigningAlgs;
}

export class BrokerMetadataCache {
  readonly #entries = new Map<string, CachedBrokerMetadata>();
  readonly #inFlight = new Map<string, Promise<CachedBrokerMetadata>>();

  async resolveReceiptEndpoint(
    broker: string,
    fetchImpl: typeof fetch,
    timeoutMs: number,
  ): Promise<string> {
    const cached = this.#entries.get(broker);
    if (cached && Date.now() < cached.receipt.expiresAt) {
      return cached.receipt.endpoint;
    }
    const entry = await this.#fetchAndCache(broker, fetchImpl, timeoutMs);
    return entry.receipt.endpoint;
  }

  async resolveAbuseEndpoint(
    broker: string,
    fetchImpl: typeof fetch,
    timeoutMs: number,
  ): Promise<string> {
    const cached = this.#entries.get(broker);
    if (cached && Date.now() < cached.abuse.expiresAt) {
      return cached.abuse.endpoint;
    }
    const entry = await this.#fetchAndCache(broker, fetchImpl, timeoutMs);
    return entry.abuse.endpoint;
  }

  async resolveSigningAlgs(
    broker: string,
    fetchImpl: typeof fetch,
    timeoutMs: number,
  ): Promise<string[]> {
    const cached = this.#entries.get(broker);
    if (cached && Date.now() < cached.signingAlgs.expiresAt) {
      return [...cached.signingAlgs.algs];
    }
    const entry = await this.#fetchAndCache(broker, fetchImpl, timeoutMs);
    return [...entry.signingAlgs.algs];
  }

  clear(): void {
    this.#entries.clear();
    this.#inFlight.clear();
  }

  #fetchAndCache(
    broker: string,
    fetchImpl: typeof fetch,
    timeoutMs: number,
  ): Promise<CachedBrokerMetadata> {
    const existing = this.#inFlight.get(broker);
    if (existing) return existing;

    let promise!: Promise<CachedBrokerMetadata>;
    promise = (async (): Promise<CachedBrokerMetadata> => {
      const fallbackReceipt = `${broker}/api/broker/signup-receipt`;
      const fallbackAbuse = `${broker}/api/broker/report-abuse`;
      const now = Date.now();

      let receipt: CachedEndpoint = {
        endpoint: fallbackReceipt,
        expiresAt: now + FALLBACK_TTL_MS,
      };
      let abuse: CachedEndpoint = {
        endpoint: fallbackAbuse,
        expiresAt: now + FALLBACK_TTL_MS,
      };
      let signingAlgs: CachedSigningAlgs = {
        algs: [...DEFAULT_SIGNING_ALGS],
        expiresAt: now + FALLBACK_TTL_MS,
      };

      try {
        const response = await fetchJsonLimited(
          fetchImpl,
          `${broker}/.well-known/agent-broker.json`,
          { timeoutMs, maxBytes: METADATA_MAX_BYTES },
        );
        if (
          response.ok &&
          isRecord(response.json) &&
          tryNormalizeOrigin(response.json.issuer) === broker
        ) {
          const finishedAt = Date.now();
          const receiptCandidate =
            typeof response.json.signup_receipt_endpoint === "string"
              ? validateEndpoint(response.json.signup_receipt_endpoint)
              : undefined;
          receipt = {
            endpoint: receiptCandidate ?? fallbackReceipt,
            expiresAt:
              finishedAt +
              (receiptCandidate !== undefined ? ENDPOINT_TTL_MS : FALLBACK_TTL_MS),
          };

          const abuseCandidate =
            typeof response.json.abuse_endpoint === "string"
              ? validateEndpoint(response.json.abuse_endpoint)
              : undefined;
          abuse = {
            endpoint: abuseCandidate ?? fallbackAbuse,
            expiresAt:
              finishedAt +
              (abuseCandidate !== undefined ? ENDPOINT_TTL_MS : FALLBACK_TTL_MS),
          };

          const signingAlgsCandidate = validateSigningAlgs(
            response.json.signing_algs_supported,
          );
          signingAlgs = {
            algs: signingAlgsCandidate ?? [...DEFAULT_SIGNING_ALGS],
            expiresAt:
              finishedAt +
              (signingAlgsCandidate !== undefined
                ? ENDPOINT_TTL_MS
                : FALLBACK_TTL_MS),
          };
        }
      } catch {
        // Fall back to the fixed Contract F and Contract D.2 paths.
      }

      const entry: CachedBrokerMetadata = { receipt, abuse, signingAlgs };
      if (this.#inFlight.get(broker) === promise) {
        this.#entries.set(broker, entry);
      }
      return entry;
    })().finally(() => {
      if (this.#inFlight.get(broker) === promise) {
        this.#inFlight.delete(broker);
      }
    });

    this.#inFlight.set(broker, promise);
    return promise;
  }
}

function validateEndpoint(value: string): string | undefined {
  try {
    const url = new URL(value);
    if (
      url.protocol !== "https:" &&
      !(url.protocol === "http:" && isLocalhost(url.hostname))
    ) {
      return undefined;
    }
    if (url.username || url.password || url.hash) return undefined;
    return url.toString();
  } catch {
    return undefined;
  }
}

function validateSigningAlgs(value: unknown): string[] | undefined {
  if (!Array.isArray(value) || value.length === 0) return undefined;
  const seen = new Set<string>();
  const algs: string[] = [];
  for (const item of value) {
    if (typeof item !== "string" || item.length === 0 || /\s/.test(item)) {
      return undefined;
    }
    if (seen.has(item)) return undefined;
    seen.add(item);
    algs.push(item);
  }
  return algs;
}
