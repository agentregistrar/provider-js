/**
 * Minimal compact-JWS support for the two Ed25519 token shapes this package
 * signs or verifies: Contract A assertions and Contract E receipts.
 *
 * Deliberately narrow: compact serialization only, EdDSA only, no `jku`,
 * `jwk`, or `x5u` handling. Key selection always happens outside this module
 * from a pinned JWKS or attestation.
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

const BASE64URL_PART = /^[A-Za-z0-9_-]+$/;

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
  const encodedHeader = base64urlEncode(utf8(JSON.stringify(header)));
  const encodedPayload = base64urlEncode(utf8(JSON.stringify(payload)));
  const signingInput = utf8(`${encodedHeader}.${encodedPayload}`);

  let signature: Uint8Array;
  try {
    const key = await importEd25519PrivateKey(privateJwk);
    signature = await signEd25519(key, signingInput);
  } catch {
    throw new AgentRegistrarError(
      "signing_failed",
      "Unable to sign with the configured Ed25519 key",
    );
  }

  return `${encodedHeader}.${encodedPayload}.${base64urlEncode(signature)}`;
}

export async function verifyJwsSignature(
  decoded: DecodedJws,
  publicJwk: JsonWebKey,
): Promise<boolean> {
  if (decoded.signature.byteLength !== 64) return false;
  try {
    const key = await importEd25519PublicKey(publicJwk);
    return await verifyEd25519(key, decoded.signature, decoded.signingInput);
  } catch {
    return false;
  }
}
