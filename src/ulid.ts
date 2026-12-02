/**
 * Lowercase Crockford base32 ULIDs, as required by Contract E (`srp_`) and
 * Contract D.2 (`abr_`).
 *
 * Standard 48-bit timestamp (10 chars) + 80-bit randomness (16 chars), with
 * the protocol's lowercase alphabet. No dependency, no monotonicity state.
 */

import { randomBytes } from "./crypto.js";

const ALPHABET = "0123456789abcdefghjkmnpqrstvwxyz";

export function ulid(now: number = Date.now()): string {
  return encodeTime(Math.floor(now), 10) + encodeBase32(randomBytes(10));
}

function encodeTime(time: number, length: number): string {
  let value = time;
  let out = "";
  for (let i = 0; i < length; i += 1) {
    out = ALPHABET[value % 32] + out;
    value = Math.floor(value / 32);
  }
  return out;
}

function encodeBase32(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let out = "";
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += ALPHABET[(value << (5 - bits)) & 31];
  }
  return out;
}

export function newPrefixedId(
  prefix: "srp_" | "abr_",
  now?: number,
): string {
  return `${prefix}${ulid(now)}`;
}

export function isPrefixedUlid(
  value: unknown,
  prefix: "srp_" | "abr_",
): value is string {
  return (
    typeof value === "string" &&
    new RegExp(`^${prefix}[0-9a-hjkmnp-tv-z]{26}$`).test(value)
  );
}
