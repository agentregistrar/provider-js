/**
 * The provider-facing client.
 *
 * One instance per service, constructed once and reused. All caches (JWKS,
 * broker metadata, and attestations) live on the instance and are safe to
 * share across requests.
 */

import { reportAbuse } from "./abuse.js";
import { AttestationCache } from "./attestation.js";
import { BrokerMetadataCache } from "./broker.js";
import { normalizeConfig, type NormalizedConfig } from "./config.js";
import { sha256Tag } from "./crypto.js";
import { buildDiscovery } from "./discovery.js";
import { AgentRegistrarError } from "./errors.js";
import {
  jsonResponse,
  requireString,
  resolveUrl,
  SHA256_TAG_PATTERN,
} from "./http.js";
import {
  deliverReceipt,
  issueReceipt,
  type ReceiptRequest,
} from "./receipts.js";
import type {
  AbuseReportInput,
  AbuseReportResult,
  AgentRegistrarConfig,
  AuthorizationInput,
  ClientWebhookOptions,
  ClientWebhookVerifyInput,
  DiscoveryDocument,
  IssuedReceipt,
  Purpose,
  ReceiptDeliveryResult,
  ReceiptInput,
  TermsCheckResult,
  TermsOverride,
  VerifiedIdentity,
  VerifyConfig,
  VerifyResult,
  WebhookInput,
  WebhookParseResult,
} from "./types.js";
import { JwksCache, verifyAssertion, verifySignupTerms } from "./verify.js";
import { parseWebhook, verifyWebhookSignature } from "./webhooks.js";

export interface VerifyOptions {
  purpose?: Purpose;
  now?: () => number;
  terms?: TermsOverride;
  /**
   * When `false` on signup verification, skips failing with `409 tos_hash_mismatch`
   * so callers can run a `jti` idempotency lookup first and then call
   * `verifyTerms()` for new signups. Defaults to `true`.
   */
  checkTerms?: boolean;
}

export class AgentRegistrar {
  readonly #config: NormalizedConfig;
  readonly #jwks = new JwksCache();
  readonly #brokerMetadata = new BrokerMetadataCache();
  readonly #attestations = new AttestationCache();
  #resolvedTermsSha256?: string;

  readonly receipts: {
    issue(input: ReceiptInput): Promise<IssuedReceipt>;
    deliver(
      input: IssuedReceipt | ReceiptRequest,
    ): Promise<ReceiptDeliveryResult>;
  };

  readonly abuse: {
    report(input: AbuseReportInput): Promise<AbuseReportResult>;
  };

  readonly webhooks: {
    parse(
      input: WebhookInput,
      options?: ClientWebhookOptions,
    ): Promise<WebhookParseResult>;
    verify(input: ClientWebhookVerifyInput): Promise<boolean>;
  };

  constructor(config: AgentRegistrarConfig) {
    this.#config = normalizeConfig(config);

    this.receipts = {
      issue: (input) =>
        issueReceipt(this.#config, input, this.#attestations),
      deliver: (input) =>
        deliverReceipt(this.#config, input, this.#brokerMetadata),
    };

    this.abuse = {
      report: (input) =>
        reportAbuse(
          this.#config,
          input,
          this.#brokerMetadata,
          this.#attestations,
        ),
    };

    this.webhooks = {
      parse: async (input, options = {}) => {
        const secret = await this.#resolveWebhookSecret(options.secret);
        return parseWebhook(input, {
          secret,
          toleranceSeconds: options.toleranceSeconds,
          now: options.now,
        });
      },
      verify: async (input) => {
        const secret = await this.#resolveWebhookSecret(input.secret);
        return verifyWebhookSignature({ ...input, secret });
      },
    };
  }

  /** Build the identity-only discovery document. Serve it as JSON. */
  discovery(overrides?: {
    terms?: { url?: string; version?: string };
  }): DiscoveryDocument {
    return buildDiscovery(this.#config, overrides);
  }

  /** Build the identity-only discovery HTTP response. */
  discoveryResponse(overrides?: {
    terms?: { url?: string; version?: string };
  }): Response {
    return new Response(JSON.stringify(this.discovery(overrides)), {
      status: 200,
      headers: {
        "content-type": "application/json; charset=utf-8",
        "cache-control": "public, max-age=60",
        "access-control-allow-origin": "*",
      },
    });
  }

  /** Verify an assertion from a Request, Headers, header value, or token. */
  async verify(
    input: AuthorizationInput,
    options: VerifyOptions = {},
  ): Promise<VerifyResult> {
    const terms = await this.#resolveTerms(options.terms);

    return verifyAssertion(
      input,
      this.#verifyConfig(
        options.purpose,
        options.now,
        options.checkTerms,
        terms,
      ),
      this.#jwks,
    );
  }

  /** Verify a signup assertion. Rejects login assertions. */
  verifySignup(
    input: AuthorizationInput,
    options: Omit<VerifyOptions, "purpose"> = {},
  ): Promise<VerifyResult> {
    return this.verify(input, { ...options, purpose: "signup" });
  }

  /**
   * Verify that a previously verified signup identity accepted the current
   * configured (or overridden) terms URL and optional SHA-256 hash.
   *
   * Pair with `verifySignup(request, { checkTerms: false })` when performing
   * `jti`-first idempotency lookups before enforcing current terms on new signups.
   */
  async verifyTerms(
    identity: VerifiedIdentity,
    terms?: TermsOverride,
  ): Promise<TermsCheckResult> {
    const resolved = await this.#resolveTerms(terms);
    return verifySignupTerms(identity, {
      url: resolved.termsUrl,
      ...(resolved.termsSha256 !== undefined
        ? { sha256: resolved.termsSha256 }
        : {}),
    });
  }

  /**
   * Verify a login assertion. Rejects signup assertions and assertions with
   * no `purpose`. Check `identity.terms.current` after the account lookup.
   */
  verifyLogin(
    input: AuthorizationInput,
    options: Omit<VerifyOptions, "purpose"> = {},
  ): Promise<VerifyResult> {
    return this.verify(input, { ...options, purpose: "login" });
  }

  /** Build a standard `409 terms_reacceptance_required` response. */
  termsReacceptanceRequired(
    description?: string,
    terms?: { url?: string; version?: string },
  ): Response {
    const expectedVersion =
      terms?.version !== undefined
        ? requireString(terms.version, "terms.version", 256, "invalid_input")
        : this.#config.terms.version;
    const termsUrl =
      terms?.url !== undefined
        ? resolveUrl(terms.url, this.#config.origin, "terms.url")
        : this.#config.terms.url;
    return this.error("terms_reacceptance_required", 409, {
      expected_terms_version: expectedVersion,
      terms_url: termsUrl,
      error_description: description ?? "Terms of Service have been updated.",
    });
  }

  /**
   * Build a consistent error response for provider-specific outcomes such as
   * `account_not_found`, `human_action_required`, or
   * `terms_reacceptance_required`.
   */
  error(
    code: string,
    status = 400,
    details: Record<string, unknown> = {},
  ): Response {
    return jsonResponse({ retryable: false, ...details, error: code }, status);
  }

  /** The normalized current terms, useful for `terms_reacceptance_required`. */
  get terms(): { url: string; version: string; sha256?: string } {
    return {
      url: this.#config.terms.url,
      version: this.#config.terms.version,
      ...(this.#config.terms.sha256 !== undefined
        ? { sha256: this.#config.terms.sha256 }
        : {}),
    };
  }

  /** The normalized signup/login endpoints. */
  get endpoints(): { signup: string; login?: string } {
    return { ...this.#config.endpoints };
  }

  /** Clear the JWKS, broker metadata, and attestation caches. */
  clearCaches(): void {
    this.#jwks.clear();
    this.#brokerMetadata.clear();
    this.#attestations.clear();
  }

  async #resolveTermsSha256(): Promise<string | undefined> {
    if (this.#resolvedTermsSha256 !== undefined) {
      return this.#resolvedTermsSha256;
    }
    if (this.#config.terms.content !== undefined) {
      const computed = await sha256Tag(this.#config.terms.content);
      if (
        this.#config.terms.sha256 !== undefined &&
        this.#config.terms.sha256 !== computed
      ) {
        throw new AgentRegistrarError(
          "invalid_config",
          "terms.sha256 does not match terms.content",
        );
      }
      this.#resolvedTermsSha256 = computed;
      return computed;
    }
    return this.#config.terms.sha256;
  }

  async #resolveWebhookSecret(
    override?: string | string[],
  ): Promise<string | string[]> {
    if (override !== undefined) return override;
    const configured = this.#config.webhookSecret;
    if (configured === undefined) {
      throw new AgentRegistrarError(
        "missing_webhook_secret",
        "webhooks.parse requires options.secret or config.webhookSecret",
      );
    }
    const resolved =
      typeof configured === "function" ? await configured() : configured;
    const valid =
      (typeof resolved === "string" && resolved.length > 0) ||
      (Array.isArray(resolved) &&
        resolved.length > 0 &&
        resolved.every((s) => typeof s === "string" && s.length > 0));
    if (!valid) {
      throw new AgentRegistrarError(
        "missing_webhook_secret",
        "config.webhookSecret resolved to an invalid secret",
      );
    }
    return resolved;
  }

  async #resolveTerms(termsOverride?: TermsOverride): Promise<{
    termsUrl: string;
    termsVersion: string;
    termsSha256: string | undefined;
  }> {
    const termsUrl =
      termsOverride?.url !== undefined
        ? resolveUrl(termsOverride.url, this.#config.origin, "terms.url")
        : this.#config.terms.url;
    const termsVersion =
      termsOverride?.version !== undefined
        ? requireString(
            termsOverride.version,
            "terms.version",
            256,
            "invalid_input",
          )
        : this.#config.terms.version;

    let termsSha256: string | undefined;
    if (termsOverride?.sha256 !== undefined) {
      if (!SHA256_TAG_PATTERN.test(termsOverride.sha256)) {
        throw new AgentRegistrarError(
          "invalid_input",
          "terms.sha256 must be sha256:<64 lowercase hex>",
        );
      }
      termsSha256 = termsOverride.sha256;
    } else if (
      termsOverride?.url !== undefined ||
      termsOverride?.version !== undefined
    ) {
      termsSha256 = undefined;
    } else {
      termsSha256 = await this.#resolveTermsSha256();
    }

    return { termsUrl, termsVersion, termsSha256 };
  }

  #verifyConfig(
    purpose: Purpose | undefined,
    now: (() => number) | undefined,
    checkTerms: boolean | undefined,
    terms: {
      termsUrl: string;
      termsVersion: string;
      termsSha256: string | undefined;
    },
  ): VerifyConfig {
    return {
      issuerAllowlist: this.#config.issuerAllowlist,
      audience: this.#config.audience,
      requiredScopes: this.#config.scopes,
      termsUrl: terms.termsUrl,
      termsVersion: terms.termsVersion,
      ...(terms.termsSha256 !== undefined
        ? { termsSha256: terms.termsSha256 }
        : {}),
      ...(purpose !== undefined ? { purpose } : {}),
      ...(checkTerms !== undefined ? { checkTerms } : {}),
      ...(now !== undefined ? { now } : {}),
      fetch: this.#config.fetch,
      timeoutMs: this.#config.timeoutMs,
    };
  }
}
