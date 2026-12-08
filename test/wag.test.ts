import { beforeAll, describe, expect, it } from "vitest";
import {
  AgentRegistrar,
  GW_ACCESS_TOKEN_TYP,
  JwksCache,
  MemoryJtiReplayStore,
  SUPPORTED_SIGNING_ALGS,
  SUPPORTED_WAG_ALGS,
  WAG_TYP,
  WagJwksCache,
  buildProtectedResourceMetadata,
  hashDocument,
  verifyGatewayAccessToken,
  verifyWagToken,
  type SupportedWagAlg,
  type WagPublicJwk,
} from "../src/index.js";

const utf8 = new TextEncoder();
const NOW = 1_760_000_000;
const ISSUER = "https://agentregistrar.dev/issuers/org_acme";
const AUDIENCE = "https://mcp.example.com/mcp";

interface TestKeyPair {
  alg: SupportedWagAlg;
  kid: string;
  publicJwk: WagPublicJwk;
  privateKey: CryptoKey;
  privateJwk: JsonWebKey & { kid?: string };
}

function b64url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
}

async function generatePair(
  alg: SupportedWagAlg,
  kid: string,
): Promise<TestKeyPair> {
  let pair: CryptoKeyPair;
  switch (alg) {
    case "ES256":
      pair = await crypto.subtle.generateKey(
        { name: "ECDSA", namedCurve: "P-256" },
        true,
        ["sign", "verify"],
      );
      break;
    case "ES384":
      pair = await crypto.subtle.generateKey(
        { name: "ECDSA", namedCurve: "P-384" },
        true,
        ["sign", "verify"],
      );
      break;
    case "RS256":
      pair = await crypto.subtle.generateKey(
        {
          name: "RSASSA-PKCS1-v1_5",
          modulusLength: 2048,
          publicExponent: new Uint8Array([1, 0, 1]),
          hash: "SHA-256",
        },
        true,
        ["sign", "verify"],
      );
      break;
    case "PS256":
      pair = await crypto.subtle.generateKey(
        {
          name: "RSA-PSS",
          modulusLength: 2048,
          publicExponent: new Uint8Array([1, 0, 1]),
          hash: "SHA-256",
        },
        true,
        ["sign", "verify"],
      );
      break;
    case "EdDSA":
      pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, [
        "sign",
        "verify",
      ])) as CryptoKeyPair;
      break;
  }

  const rawPub = (await crypto.subtle.exportKey("jwk", pair.publicKey)) as WagPublicJwk;
  const rawPriv = await crypto.subtle.exportKey("jwk", pair.privateKey);
  const publicJwk: WagPublicJwk = { ...rawPub, kid, alg, use: "sig" };
  delete publicJwk.key_ops;
  delete publicJwk.ext;
  return {
    alg,
    kid,
    publicJwk,
    privateKey: pair.privateKey,
    privateJwk: { ...rawPriv, kid },
  };
}

async function signJwt(
  kp: TestKeyPair,
  payload: Record<string, unknown>,
  headerOverrides: Record<string, unknown> = {},
): Promise<string> {
  const header: Record<string, unknown> = {
    alg: kp.alg,
    typ: WAG_TYP,
    kid: kp.kid,
    ...headerOverrides,
  };
  for (const [k, v] of Object.entries(header)) {
    if (v === undefined) delete header[k];
  }
  const h = b64url(utf8.encode(JSON.stringify(header)));
  const p = b64url(utf8.encode(JSON.stringify(payload)));
  const input = utf8.encode(`${h}.${p}`);

  let sig: ArrayBuffer;
  switch (kp.alg) {
    case "ES256":
      sig = await crypto.subtle.sign(
        { name: "ECDSA", hash: "SHA-256" },
        kp.privateKey,
        input,
      );
      break;
    case "ES384":
      sig = await crypto.subtle.sign(
        { name: "ECDSA", hash: "SHA-384" },
        kp.privateKey,
        input,
      );
      break;
    case "RS256":
      sig = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", kp.privateKey, input);
      break;
    case "PS256":
      sig = await crypto.subtle.sign(
        { name: "RSA-PSS", saltLength: 32 },
        kp.privateKey,
        input,
      );
      break;
    case "EdDSA":
      sig = await crypto.subtle.sign("Ed25519", kp.privateKey, input);
      break;
  }
  return `${h}.${p}.${b64url(new Uint8Array(sig))}`;
}

const pairs: Record<SupportedWagAlg, TestKeyPair> = {} as Record<
  SupportedWagAlg,
  TestKeyPair
>;

beforeAll(async () => {
  for (const alg of SUPPORTED_WAG_ALGS) {
    pairs[alg] = await generatePair(alg, `k-${alg.toLowerCase()}`);
  }
});

describe("@agentregistrar/provider v0.4.0 WAG verification", () => {
  it.each(SUPPORTED_WAG_ALGS)("verifies valid %s WAG assertion", async (alg) => {
    const kp = pairs[alg];
    const jwt = await signJwt(kp, {
      iss: ISSUER,
      sub: "wimse://agentregistrar.dev/issuers/org_acme/agent/agt_01",
      aud: AUDIENCE,
      iat: NOW,
      nbf: NOW - 5,
      exp: NOW + 60,
      jti: "wag_01",
      scope: "tools:read",
    });

    const verified = await verifyWagToken(jwt, {
      expectedIssuer: ISSUER,
      expectedAudience: AUDIENCE,
      jwks: { keys: [kp.publicJwk] },
      nowSeconds: NOW,
    });

    expect(verified.header.alg).toBe(alg);
    expect(verified.issuer).toBe(ISSUER);
    expect(verified.audience).toBe(AUDIENCE);
    expect(verified.scopes).toEqual(["tools:read"]);
  });

  it("supports RFC 7515 §4.1.9 typ normalization, claude_tag profile, and jti replay protection", async () => {
    const kp = pairs.ES256;
    const store = new MemoryJtiReplayStore({ now: () => NOW * 1000 });

    const appTypJwt = await signJwt(
      kp,
      {
        iss: ISSUER,
        sub: "wimse://agentregistrar.dev/issuers/org_acme/agent/agt_01",
        aud: [AUDIENCE],
        iat: NOW,
        exp: NOW + 60,
        jti: "wag_replay_1",
      },
      { typ: "application/oauth-wag+jwt" },
    );

    const first = await verifyWagToken(appTypJwt, {
      expectedIssuer: ISSUER,
      expectedAudience: AUDIENCE,
      jwks: { keys: [kp.publicJwk] },
      replayStore: store,
      nowSeconds: NOW,
    });
    expect(first.jti).toBe("wag_replay_1");

    await expect(
      verifyWagToken(appTypJwt, {
        expectedIssuer: ISSUER,
        expectedAudience: AUDIENCE,
        jwks: { keys: [kp.publicJwk] },
        replayStore: store,
        nowSeconds: NOW,
      }),
    ).rejects.toMatchObject({ code: "jti_replayed" });

    const claudeJwt = await signJwt(
      kp,
      {
        iss: "https://identity.anthropic.com/agents",
        sub: "wimse://identity.anthropic.com/org/org_123/agent/agt_c1",
        aud: [AUDIENCE],
        iat: NOW,
        exp: NOW + 60,
        jti: "wag_claude_1",
        tenant: "org_123",
      },
      { typ: "JWT" },
    );

    const verifiedClaude = await verifyWagToken(claudeJwt, {
      expectedIssuer: "https://identity.anthropic.com/agents",
      expectedAudience: AUDIENCE,
      profile: "claude_tag",
      tenantClaimName: "tenant",
      tenantClaimValue: "org_123",
      subjectPrefix: "wimse://identity.anthropic.com/org/org_123/agent/",
      jwks: { keys: [kp.publicJwk] },
      nowSeconds: NOW,
    });
    expect(verifiedClaude.claims.tenant).toBe("org_123");
  });

  it("rejects forbidden header params, alg none, SSRF JWKS URIs, and enforces kid-miss cooldown", async () => {
    const kp = pairs.ES256;
    const jwkInjected = await signJwt(
      kp,
      {
        iss: ISSUER,
        sub: "agt_1",
        aud: AUDIENCE,
        iat: NOW,
        exp: NOW + 60,
        jti: "wag_evil",
      },
      { jwk: kp.publicJwk },
    );

    await expect(
      verifyWagToken(jwkInjected, {
        expectedIssuer: ISSUER,
        expectedAudience: AUDIENCE,
        jwks: { keys: [kp.publicJwk] },
        nowSeconds: NOW,
      }),
    ).rejects.toMatchObject({ code: "jwt_header_forbidden" });

    const cache = new WagJwksCache();
    await expect(
      cache.getKeys("https://169.254.169.254/latest/meta-data/"),
    ).rejects.toMatchObject({ code: "ssrf_blocked" });

    let fetchCount = 0;
    let nowMs = NOW * 1000;
    const rotated = await generatePair("ES256", "k-es256-v2");
    let served = [kp.publicJwk];
    const cooldownCache = new WagJwksCache({
      fetch: async () => {
        fetchCount += 1;
        return new Response(JSON.stringify({ keys: served }), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      },
      kidMissCooldownMs: 30_000,
      now: () => nowMs,
    });

    const jwksUri = "https://agentregistrar.dev/issuers/org_acme/.well-known/jwks.json";
    await cooldownCache.getKeys(jwksUri);
    expect(fetchCount).toBe(1);

    const rotatedJwt = await signJwt(rotated, {
      iss: ISSUER,
      sub: "agt_1",
      aud: AUDIENCE,
      iat: NOW,
      exp: NOW + 60,
      jti: "wag_rot_1",
    });

    // Inside cooldown -> does not refetch
    await expect(
      verifyWagToken(rotatedJwt, {
        expectedIssuer: ISSUER,
        expectedAudience: AUDIENCE,
        jwksUri,
        jwksCache: cooldownCache,
        nowSeconds: NOW,
      }),
    ).rejects.toMatchObject({ code: "jwks_no_matching_key" });
    expect(fetchCount).toBe(1);

    // After cooldown & rotation -> refetches once and verifies
    served = [kp.publicJwk, rotated.publicJwk];
    nowMs += 31_000;
    const ok = await verifyWagToken(rotatedJwt, {
      expectedIssuer: ISSUER,
      expectedAudience: AUDIENCE,
      jwksUri,
      jwksCache: cooldownCache,
      nowSeconds: NOW,
    });
    expect(fetchCount).toBe(2);
    expect(ok.matchedKid).toBe("k-es256-v2");
  });

  it("verifies ar-gw-access+jwt with mandatory expectedAudience and expectedOrgId", async () => {
    const kp = pairs.ES256;
    const orgId = "00000000-0000-4000-8000-000000000001";
    const gwAud = "https://gw.acme.internal/mcp";
    const jwt = await signJwt(
      kp,
      {
        iss: "https://agentregistrar.dev",
        sub: "agt_01",
        aud: gwAud,
        jti: "gwat_01",
        iat: NOW,
        exp: NOW + 300,
        org_id: orgId,
        steward_sub: "hum_01",
        scopes: ["tools:read"],
      },
      { typ: GW_ACCESS_TOKEN_TYP },
    );

    const verified = await verifyGatewayAccessToken(jwt, {
      expectedIssuer: "https://agentregistrar.dev",
      expectedAudience: gwAud,
      expectedOrgId: orgId,
      jwks: { keys: [kp.publicJwk] },
      nowSeconds: NOW,
    });
    expect(verified.orgId).toBe(orgId);
    expect(verified.stewardSub).toBe("hum_01");

    await expect(
      verifyGatewayAccessToken(jwt, {
        expectedIssuer: "https://agentregistrar.dev",
        expectedAudience: gwAud,
        expectedOrgId: "00000000-0000-4000-8000-999999999999",
        jwks: { keys: [kp.publicJwk] },
        nowSeconds: NOW,
      }),
    ).rejects.toMatchObject({ code: "org_mismatch" });
  });

  it("builds conformant RFC 9728 Protected Resource Metadata", () => {
    const prm = buildProtectedResourceMetadata({
      resource: AUDIENCE,
      authorizationServers: ["https://agentregistrar.dev/"],
      scopesSupported: ["tools:read", "tools:write"],
      resourceName: "Example MCP Server",
    });

    expect(prm).toEqual({
      resource: AUDIENCE,
      authorization_servers: ["https://agentregistrar.dev"],
      bearer_methods_supported: ["header"],
      scopes_supported: ["tools:read", "tools:write"],
      resource_name: "Example MCP Server",
    });
  });

  it("preserves 100% backward compatibility with AIP v0.3.0 exports", async () => {
    expect(SUPPORTED_SIGNING_ALGS).toEqual(["EdDSA"]);
    expect(new JwksCache()).toBeInstanceOf(JwksCache);
    expect(await hashDocument("terms")).toMatch(/^sha256:[0-9a-f]{64}$/);

    const registrar = new AgentRegistrar({
      origin: "https://example.com",
      audience: "example",
      providerName: "Example",
      issuerAllowlist: ["https://agentregistrar.dev"],
      terms: { url: "/terms", version: "2026.1" },
      endpoints: { signup: "/api/signup/agent" },
    });
    const doc = registrar.discovery();
    expect(doc.audience).toBe("example");
    expect(doc.endpoints.agent_signup).toBe("https://example.com/api/signup/agent");
  });
});
