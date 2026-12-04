/**
 * Discovery document construction.
 *
 * The builder keeps the document identity-only by construction: no catalog,
 * SKU, provisioning, or credential fields. `tos:accept` is always present.
 */

import type { NormalizedConfig } from "./config.js";
import { requireString, resolveUrl } from "./http.js";
import type { DiscoveryDocument } from "./types.js";

export function buildDiscovery(
  config: NormalizedConfig,
  overrides?: { terms?: { url?: string; version?: string } },
): DiscoveryDocument {
  const termsUrl =
    overrides?.terms?.url !== undefined
      ? resolveUrl(overrides.terms.url, config.origin, "terms.url")
      : config.terms.url;
  const termsVersion =
    overrides?.terms?.version !== undefined
      ? requireString(
          overrides.terms.version,
          "terms.version",
          256,
          "invalid_input",
        )
      : config.terms.version;

  return {
    protocol: "agent-identity-protocol",
    protocol_version: "2.0",
    audience: config.audience,
    provider_name: config.providerName,
    issuer_allowlist: [...config.issuerAllowlist],
    required_scopes: [...config.scopes],
    ...(config.signingAlgsSupported !== undefined
      ? { signing_algs_supported: [...config.signingAlgsSupported] }
      : {}),
    terms: {
      version: termsVersion,
      url: termsUrl,
    },
    endpoints: {
      agent_signup: config.endpoints.signup,
      ...(config.endpoints.login !== undefined
        ? { agent_login: config.endpoints.login }
        : {}),
    },
    ...(config.providerUrl !== undefined
      ? { provider_url: config.providerUrl }
      : {}),
    ...(config.contact !== undefined ? { contact: config.contact } : {}),
    ...(config.spec !== undefined ? { spec: config.spec } : {}),
    ...(config.updatedAt !== undefined
      ? { updated_at: config.updatedAt }
      : {}),
    ...(config.extensions !== undefined
      ? { extensions: config.extensions }
      : {}),
    ...(config.attestation !== undefined
      ? { attestation: { ...config.attestation } }
      : {}),
  };
}
