/**
 * Minimal compact-JWS support for the token shapes this package signs or
 * verifies: Contract A assertions, Contract E receipts, and Contract D.2 abuse
 * reports.
 *
 * Deliberately narrow: compact serialization only, supported signing
 * algorithms only (`SUPPORTED_SIGNING_ALGS`), no `jku`, `jwk`, or `x5u`
 * handling. Key selection always happens outside this module from a pinned JWKS
 * or attestation.
 */

import {
  base64urlDecode,
  base64urlEncode,
  importEd25519PrivateKey,
  importEd25519PublicKey,
  signEd25519,
  utf8,
  utf8Decode,
  verifyEd25519,
} from "./crypto.js";
import { AgentRegistrarError } from "./errors.js";
import { isRecord } from "./http.js";

export const SUPPORTED_SIGNING_ALGS = ["EdDSA"] as const;
export type SupportedSigningAlg = (typeof SUPPORTED_SIGNING_ALGS)[number];

export function isSupportedSigningAlg(
  alg: unknown,
): alg is SupportedSigningAlg {
  return (
    typeof alg === "string" &&
    (SUPPORTED_SIGNING_ALGS as readonly string[]).includes(alg)
  );
}

export interface JwsHeader {
  alg: string;
  typ?: string;
  kid?: string;
  [key: string]: unknown;
}

export interface DecodedJws {
  header: JwsHeader;
  payload: Record<string, unknown>;
  signingInput: Uint8Array;
  signature: Uint8Array;
}

interface SigningAlgorithmHandler {
  isPublicJwk(jwk: JsonWebKey): boolean;
  sign(privateJwk: JsonWebKey, signingInput: Uint8Array): Promise<Uint8Array>;
  verify(
    publicJwk: JsonWebKey,
    signature: Uint8Array,
    signingInput: Uint8Array,
  ): Promise<boolean>;
}

const BASE64URL_PART = /^[A-Za-z0-9_-]+$/;
const BASE64URL_X = /^[A-Za-z0-9_-]{43}$/;

function isEd25519PublicJwk(jwk: JsonWebKey): boolean {
  return (
    isRecord(jwk) &&
    jwk.kty === "OKP" &&
    jwk.crv === "Ed25519" &&
    typeof jwk.x === "string" &&
    BASE64URL_X.test(jwk.x) &&
    jwk.d === undefined &&
    (jwk.alg === undefined || jwk.alg === "EdDSA") &&
    (jwk.use === undefined || jwk.use === "sig")
  );
}

const SIGNING_ALGORITHMS: Record<SupportedSigningAlg, SigningAlgorithmHandler> =
  {
    EdDSA: {
      isPublicJwk: isEd25519PublicJwk,
      async sign(privateJwk, signingInput) {
        if (privateJwk.alg !== undefined && privateJwk.alg !== "EdDSA") {
          throw new AgentRegistrarError(
            "signing_failed",
            "Private JWK alg does not match EdDSA",
          );
        }
        const key = await importEd25519PrivateKey(privateJwk);
        return signEd25519(key, signingInput);
      },
      async verify(publicJwk, signature, signingInput) {
        if (signature.byteLength !== 64 || !isEd25519PublicJwk(publicJwk)) {
          return false;
        }
        const key = await importEd25519PublicKey(publicJwk);
        return verifyEd25519(key, signature, signingInput);
      },
    },
  };

export function decodeJws(token: string): DecodedJws {
  if (typeof token !== "string") {
    throw new AgentRegistrarError("invalid_jws", "JWS must be a string");
  }
  const parts = token.split(".");
  if (parts.length !== 3) {
    throw new AgentRegistrarError(
      "invalid_jws",
      "JWS must have three compact segments",
    );
  }
  for (const part of parts) {
    if (part.length === 0 || !BASE64URL_PART.test(part)) {
      throw new AgentRegistrarError(
        "invalid_jws",
        "JWS segments must be non-empty base64url",
      );
    }
  }

  let header: unknown;
  let payload: unknown;
  try {
    header = JSON.parse(utf8Decode(base64urlDecode(parts[0])));
    payload = JSON.parse(utf8Decode(base64urlDecode(parts[1])));
  } catch {
    throw new AgentRegistrarError("invalid_jws", "JWS JSON is malformed");
  }

  if (!isRecord(header) || !isRecord(payload)) {
    throw new AgentRegistrarError(
      "invalid_jws",
      "JWS header and payload must be JSON objects",
    );
  }

  return {
    header: header as JwsHeader,
    payload,
    signingInput: utf8(`${parts[0]}.${parts[1]}`),
    signature: base64urlDecode(parts[2]),
  };
}

export async function signJws(
  header: JwsHeader,
  payload: Record<string, unknown>,
  privateJwk: JsonWebKey,
): Promise<string> {
  const alg = header.alg;
  if (!isSupportedSigningAlg(alg)) {
    throw new AgentRegistrarError(
      "signing_failed",
      `Unsupported JWS signing algorithm: ${String(alg)}`,
    );
  }

  const encodedHeader = base64urlEncode(utf8(JSON.stringify(header)));
  const encodedPayload = base64urlEncode(utf8(JSON.stringify(payload)));
  const signingInput = utf8(`${encodedHeader}.${encodedPayload}`);

  let signature: Uint8Array;
  try {
    signature = await SIGNING_ALGORITHMS[alg].sign(privateJwk, signingInput);
  } catch (error) {
    if (error instanceof AgentRegistrarError) throw error;
    throw new AgentRegistrarError(
      "signing_failed",
      `Unable to sign with the configured ${alg} key`,
    );
  }

  return `${encodedHeader}.${encodedPayload}.${base64urlEncode(signature)}`;
}

export async function verifyJwsSignature(
  decoded: DecodedJws,
  publicJwk: JsonWebKey,
): Promise<boolean> {
  const alg = decoded.header.alg;
  if (!isSupportedSigningAlg(alg)) return false;
  if (publicJwk.alg !== undefined && publicJwk.alg !== alg) return false;
  try {
    return await SIGNING_ALGORITHMS[alg].verify(
      publicJwk,
      decoded.signature,
      decoded.signingInput,
    );
  } catch {
    return false;
  }
}
