import { describe, expect, it } from "vitest";
import {
  AgentRegistrar,
  JwksCache,
  SUPPORTED_SIGNING_ALGS,
  hashDocument,
  verifyWebhookSignature,
} from "../src/index.js";
import { decodeJws, signJws } from "../src/jws.js";
import { hmacSha256, utf8 } from "../src/crypto.js";

const BROKER_ORIGIN = "https://broker.example";
const PROVIDER_ORIGIN = "https://provider.example";
const AUDIENCE = "provider-example";
const TERMS_TEXT = "Example Terms of Service v2026.1";

async function generateEd25519Key(kid: string) {
  const pair = (await crypto.subtle.generateKey("Ed25519", true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const privateJwk = (await crypto.subtle.exportKey(
    "jwk",
    pair.privateKey,
  )) as JsonWebKey & { x: string; d: string };
  const publicJwk = (await crypto.subtle.exportKey(
    "jwk",
    pair.publicKey,
  )) as JsonWebKey & { x: string };

  return {
    kid,
    privateJwk: { ...privateJwk, kid, alg: "EdDSA" },
    publicJwk: {
      kty: "OKP" as const,
      crv: "Ed25519" as const,
      alg: "EdDSA" as const,
      use: "sig" as const,
      kid,
      x: publicJwk.x,
    },
  };
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

describe("@agentregistrar/provider AIP v0.5.0", () => {
  it("builds a conformant AIP discovery document and hashes terms", async () => {
    expect(SUPPORTED_SIGNING_ALGS).toEqual(["EdDSA"]);
    expect(new JwksCache()).toBeInstanceOf(JwksCache);

    const termsHash = await hashDocument(TERMS_TEXT);
    expect(termsHash).toMatch(/^sha256:[0-9a-f]{64}$/);

    const registrar = new AgentRegistrar({
      origin: PROVIDER_ORIGIN,
      audience: AUDIENCE,
      providerName: "Example Provider",
      issuerAllowlist: [BROKER_ORIGIN],
      terms: { url: "/terms", version: "2026.1", content: TERMS_TEXT },
      endpoints: { signup: "/api/signup/agent", login: "/api/login/agent" },
    });

    const doc = registrar.discovery();
    expect(doc.audience).toBe(AUDIENCE);
    expect(doc.endpoints.agent_signup).toBe(`${PROVIDER_ORIGIN}/api/signup/agent`);
    expect(doc.endpoints.agent_login).toBe(`${PROVIDER_ORIGIN}/api/login/agent`);
    expect(doc.terms.url).toBe(`${PROVIDER_ORIGIN}/terms`);
    expect(doc.required_scopes).toContain("tos:accept");

    const response = registrar.discoveryResponse();
    expect(response.status).toBe(200);
    expect(response.headers.get("access-control-allow-origin")).toBe("*");
  });

  it("verifies an Ed25519 agent-id+jwt signup assertion and rejects non-AIP typ values", async () => {
    const brokerKey = await generateEd25519Key("broker_k1");
    const termsHash = await hashDocument(TERMS_TEXT);
    const now = Math.floor(Date.now() / 1000);

    const mockFetch: typeof fetch = async (input) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url === `${BROKER_ORIGIN}/.well-known/jwks.json`) {
        return new Response(JSON.stringify({ keys: [brokerKey.publicJwk] }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response("not found", { status: 404 });
    };

    const registrar = new AgentRegistrar({
      origin: PROVIDER_ORIGIN,
      audience: AUDIENCE,
      providerName: "Example Provider",
      issuerAllowlist: [BROKER_ORIGIN],
      terms: { url: "/terms", version: "2026.1", sha256: termsHash },
      endpoints: { signup: "/api/signup/agent" },
      fetch: mockFetch,
    });

    const assertionPayload = {
      iss: BROKER_ORIGIN,
      sub: "agt_01j9exampleagent0000000001",
      aud: AUDIENCE,
      iat: now - 10,
      exp: now + 290,
      jti: "ast_01j9examplejti00000000001",
      purpose: "signup",
      human: { id: "hum_01j9examplehuman00000001", verified: true },
      agent: {
        id: "agt_01j9exampleagent0000000001",
        email: "agent@agents.broker.example",
      },
      delegation: {
        scopes: ["tos:accept"],
        accepted_rp_tos_url: `${PROVIDER_ORIGIN}/terms`,
        accepted_rp_tos_version: "2026.1",
        accepted_rp_tos_hash: termsHash,
        master_tos_version: "2026-01",
      },
    };

    const validJwt = await signJws(
      { alg: "EdDSA", typ: "agent-id+jwt", kid: brokerKey.kid },
      assertionPayload,
      brokerKey.privateJwk,
    );

    const verified = await registrar.verifySignup(`Bearer ${validJwt}`, {
      now: () => now * 1000,
    });
    expect(verified.ok).toBe(true);
    if (verified.ok) {
      expect(verified.agent.id).toBe("agt_01j9exampleagent0000000001");
      expect(verified.human.id).toBe("hum_01j9examplehuman00000001");
      expect(verified.terms.hash).toBe(termsHash);
    }

    // Non-AIP JWT typ values (e.g. oauth-wag+jwt / at+jwt) must be rejected.
    const nonAipJwt = await signJws(
      { alg: "EdDSA", typ: "oauth-wag+jwt", kid: brokerKey.kid },
      assertionPayload,
      brokerKey.privateJwk,
    );
    const rejected = await registrar.verifySignup(`Bearer ${nonAipJwt}`, {
      now: () => now * 1000,
    });
    expect(rejected.ok).toBe(false);
    if (!rejected.ok) {
      expect(rejected.status).toBe(401);
    }
  });

  it("issues a signed Contract E signup receipt bound to the provider attestation", async () => {
    const brokerKey = await generateEd25519Key("broker_k1");
    const rpKey = await generateEd25519Key("rp_k1");
    const termsHash = await hashDocument(TERMS_TEXT);
    const now = Math.floor(Date.now() / 1000);

    const attestationJws = await signJws(
      { alg: "EdDSA", typ: "agent-rp-attestation+jwt", kid: brokerKey.kid },
      {
        iss: BROKER_ORIGIN,
        sub: "rp_01j9examplerp0000000000001",
        aud: "agent-identity-protocol",
        jti: "rpa_01j90000000000000000000001",
        iat: now - 60,
        exp: now - 60 + 86_400,
        rp: {
          id: "rp_01j9examplerp0000000000001",
          origin: PROVIDER_ORIGIN,
          audience: AUDIENCE,
          name: "Example Provider",
        },
        keys: [
          {
            kid: rpKey.kid,
            kty: "OKP",
            crv: "Ed25519",
            alg: "EdDSA",
            x: rpKey.publicJwk.x,
            purposes: ["receipt", "abuse"],
          },
        ],
      },
      brokerKey.privateJwk,
    );

    const mockFetch: typeof fetch = async (input) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url === `${BROKER_ORIGIN}/.well-known/jwks.json`) {
        return new Response(JSON.stringify({ keys: [brokerKey.publicJwk] }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      }
      return new Response("not found", { status: 404 });
    };

    const registrar = new AgentRegistrar({
      origin: PROVIDER_ORIGIN,
      audience: AUDIENCE,
      providerName: "Example Provider",
      issuerAllowlist: [BROKER_ORIGIN],
      terms: { url: "/terms", version: "2026.1", sha256: termsHash },
      endpoints: { signup: "/api/signup/agent" },
      receipts: {
        key: rpKey.privateJwk,
        attestation: attestationJws,
      },
      fetch: mockFetch,
    });

    const signupJwt = await signJws(
      { alg: "EdDSA", typ: "agent-id+jwt", kid: brokerKey.kid },
      {
        iss: BROKER_ORIGIN,
        sub: "agt_01j90000000000000000000001",
        aud: AUDIENCE,
        iat: now - 10,
        exp: now + 290,
        jti: "ast_01j90000000000000000000002",
        purpose: "signup",
        human: {
          id: "hum_01j90000000000000000000001",
          name: "Ada Lovelace",
          email: "ada@example.com",
          verified: true,
        },
        agent: {
          id: "agt_01j90000000000000000000001",
          name: "Example Agent",
          email: "agent@agents.broker.example",
        },
        delegation: {
          scopes: ["tos:accept"],
          accepted_rp_tos_url: `${PROVIDER_ORIGIN}/terms`,
          accepted_rp_tos_version: "2026.1",
          accepted_rp_tos_hash: termsHash,
        },
      },
      brokerKey.privateJwk,
    );

    const verified = await registrar.verifySignup(`Bearer ${signupJwt}`, {
      now: () => now * 1000,
    });
    expect(verified.ok).toBe(true);
    if (!verified.ok) return;

    const receipt = await registrar.receipts.issue({
      identity: verified,
      accountId: "acct_123",
      signedUpAt: now,
    });
    const decoded = decodeJws(receipt.jws);
    expect(decoded.header.typ).toBe("agent-signup-receipt+jwt");
    expect(decoded.header.alg).toBe("EdDSA");
    expect(decoded.header.kid).toBe(rpKey.kid);
    expect(receipt.request.rp_attestation).toBe(attestationJws);
  });

  it("verifies HMAC-SHA256 webhook signatures within the replay window", async () => {
    const secret = "whsec_test_secret_123";
    const now = Math.floor(Date.now() / 1000);
    const rawBody = JSON.stringify({
      type: "webhook.test",
      data: { ping: true },
    });
    const sigBytes = await hmacSha256(secret, utf8(`${now}.${rawBody}`));
    const signature = `v1=${bytesToHex(sigBytes)}`;

    const valid = await verifyWebhookSignature({
      rawBody,
      timestamp: String(now),
      signature,
      secret,
      now: () => now * 1000,
    });
    expect(valid).toBe(true);

    const invalid = await verifyWebhookSignature({
      rawBody,
      timestamp: String(now),
      signature: "v1=" + "00".repeat(32),
      secret,
      now: () => now * 1000,
    });
    expect(invalid).toBe(false);
  });
});
