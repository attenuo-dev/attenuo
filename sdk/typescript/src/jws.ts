/**
 * The signature of a delegation or approval token, checked against a JWKS (ADR-0047).
 *
 * The kind of a key fixes its algorithm: an Ed25519 key checks `EdDSA`, a P-256 key `ES256`. The
 * `alg` of a token can make it fail and never chooses how a key is used, and no key is ever read
 * from the token. The Rust verifier has the same rules for keys, algorithms and
 * signatures.
 */

import { b64urlStrict } from "./b64.js";
import { VerificationError } from "./errors.js";

/** A signature algorithm of the tokens: `EdDSA` with an Ed25519 key, `ES256` with a P-256 key. */
export type TokenAlgorithm = "EdDSA" | "ES256";

const ALGORITHMS: readonly TokenAlgorithm[] = ["EdDSA", "ES256"];
const KEY_NAMES = { EdDSA: "Ed25519", ES256: "P-256" } as const;

export interface Jwks {
  keys?: Array<{
    kty?: string;
    crv?: string;
    kid?: string;
    alg?: string;
    use?: string;
    x?: string;
    y?: string;
  }>;
}

type Check = (signature: Uint8Array, message: Uint8Array) => Promise<boolean>;

/** A key of a JWKS that cannot be used; the message says why. */
class UnusableKey extends Error {}

/** `(n - 1) / 2` for the order `n` of P-256: the highest `S` of an accepted signature. */
const P256_HALF_ORDER = 0x7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8n;

/**
 * The y coordinates (sign bit cleared) of the Ed25519 points of small order that are
 * canonically encoded, in hex.
 */
const SMALL_ORDER_Y = new Set([
  "00".repeat(32),
  "01" + "00".repeat(31),
  "ec" + "ff".repeat(30) + "7f",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
]);

function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * Whether `raw` is an Ed25519 public key no honest signer has: a point of small order (either
 * sign bit), or a y coordinate that is not reduced (y at least 2^255 - 19). Under such a key
 * some signatures verify for every message, so a verifier refuses it.
 * @internal
 */
export function isWeakEd25519Key(raw: Uint8Array): boolean {
  const y = Uint8Array.from(raw);
  y[31] = y[31]! & 0x7f;
  const notReduced = y[31] === 0x7f && y.subarray(1, 31).every((b) => b === 0xff) && y[0]! >= 0xed;
  return notReduced || SMALL_ORDER_Y.has(hex(y));
}

/** A value of a header or a key for a message: a text as it is, of anything else the type. */
function shown(value: unknown): string {
  return typeof value === "string" ? JSON.stringify(value) : value === null ? "null" : typeof value;
}

/** The algorithms a caller accepts. Throws `TypeError` unless they are one or more of the two. */
function checkAlgorithms(algorithms: unknown): readonly TokenAlgorithm[] {
  const known = (a: unknown) => (ALGORITHMS as readonly unknown[]).includes(a);
  if (!Array.isArray(algorithms) || algorithms.length === 0 || !algorithms.every(known)) {
    throw new TypeError(
      `algorithms must be an array of one or more of ${ALGORITHMS.join(", ")}, got ${JSON.stringify(algorithms)}`,
    );
  }
  return algorithms as TokenAlgorithm[];
}

function algorithmOf(jwk: Record<string, unknown>): TokenAlgorithm | undefined {
  if (jwk.kty === "OKP" && jwk.crv === "Ed25519") return "EdDSA";
  if (jwk.kty === "EC" && jwk.crv === "P-256") return "ES256";
  return undefined;
}

function coordinate(jwk: Record<string, unknown>, name: string): Uint8Array {
  const text = jwk[name];
  const raw = typeof text === "string" ? b64urlStrict(text) : undefined;
  if (!raw) throw new UnusableKey(`JWK ${name} is not base64url without padding`);
  if (raw.length !== 32) throw new UnusableKey(`JWK ${name} is ${raw.length} bytes, expected 32`);
  return raw;
}

/**
 * The check for signatures by `jwk`, a key of the kind of `algorithm`. Rejects with
 * `UnusableKey` when the key cannot be used.
 * @internal
 */
export async function readKey(
  jwk: Record<string, unknown>,
  algorithm: TokenAlgorithm,
): Promise<Check> {
  for (const [name, expected] of [
    ["alg", algorithm],
    ["use", "sig"],
  ] as const) {
    if (jwk[name] !== undefined && jwk[name] !== expected) {
      throw new UnusableKey(`JWK ${name} is ${shown(jwk[name])}, expected "${expected}"`);
    }
  }
  const x = coordinate(jwk, "x");
  if (algorithm === "EdDSA") {
    if (isWeakEd25519Key(x)) {
      throw new UnusableKey("JWK x is a point of small order or not canonically encoded");
    }
    const key = await crypto.subtle.importKey("raw", buffer(x), "Ed25519", false, ["verify"]);
    return (signature, message) =>
      crypto.subtle.verify("Ed25519", key, buffer(signature), buffer(message));
  }

  const point = Uint8Array.from([4, ...x, ...coordinate(jwk, "y")]);
  const curve = { name: "ECDSA", namedCurve: "P-256" };
  const key = await crypto.subtle.importKey("raw", point, curve, false, ["verify"]).catch(() => {
    throw new UnusableKey("JWK x and y are not a point on P-256");
  });
  return async (signature, message) => {
    // Whoever sees a signature can compute the one with the other S, and both would verify.
    if (BigInt(`0x${hex(signature.subarray(32))}`) > P256_HALF_ORDER) return false;
    const algorithm = { name: "ECDSA", hash: "SHA-256" };
    return crypto.subtle.verify(algorithm, key, buffer(signature), buffer(message));
  };
}

/** `bytes` in a buffer of its own, as WebCrypto's types ask for. */
function buffer(bytes: Uint8Array): Uint8Array<ArrayBuffer> {
  return Uint8Array.from(bytes);
}

/**
 * Check the signature of `jwt`, whose decoded header is `header`, against `jwks`.
 *
 * With a `kid`, the key is the first usable one of that `kid`, and the token's `alg` must be that
 * key's algorithm. Without one, each usable key of the token's `alg` is tried. Rejects with
 * `VerificationError`.
 */
export async function checkSignature(
  jwt: string,
  header: Record<string, unknown>,
  jwks: Jwks,
  algorithms: readonly TokenAlgorithm[] = ALGORITHMS,
): Promise<void> {
  const allowed = checkAlgorithms(algorithms);
  const parts = jwt.split(".").map(b64urlStrict);
  const signature = parts[2];
  if (parts.length !== 3 || parts.includes(undefined) || !signature) {
    throw new VerificationError("a part of the JWT is not base64url without padding");
  }
  // JSON has no `undefined`: a null `kid` is none, as in the Rust verifier.
  const kid = header.kid ?? undefined;
  const alg = allowed.find((a) => a === header.alg);
  if (!alg) {
    const expected = ALGORITHMS.filter((a) => allowed.includes(a)).join(" or ");
    throw new VerificationError(`unsupported alg ${shown(header.alg)}, expected ${expected}`);
  }
  if (kid !== undefined && typeof kid !== "string") {
    throw new VerificationError(`kid is ${shown(kid)}, not a string`);
  }

  const listed: unknown = jwks.keys;
  const checks: Check[] = [];
  let problem = "";
  for (const entry of Array.isArray(listed) ? (listed as unknown[]) : []) {
    if (typeof entry !== "object" || entry === null) continue;
    const jwk = entry as Record<string, unknown>;
    const algorithm = algorithmOf(jwk);
    if (!algorithm || (kid === undefined ? algorithm !== alg : jwk.kid !== kid)) continue;
    let check: Check;
    try {
      check = await readKey(jwk, algorithm);
    } catch (e) {
      problem ||= `: ${(e as Error).message}`;
      continue;
    }
    if (algorithm !== alg) {
      throw new VerificationError(
        `alg is "${alg}", but the key with kid ${JSON.stringify(kid)} is for "${algorithm}"`,
      );
    }
    checks.push(check);
    if (kid !== undefined) break;
  }
  if (checks.length === 0) {
    const named = kid === undefined ? "" : ` with kid ${JSON.stringify(kid)}`;
    throw new VerificationError(`JWKS has no ${KEY_NAMES[alg]} key${named} to use${problem}`);
  }
  if (signature.length !== 64) {
    throw new VerificationError(`the signature is ${signature.length} bytes, expected 64`);
  }
  const message = new TextEncoder().encode(jwt.slice(0, jwt.lastIndexOf(".")));
  for (const check of checks) {
    if (await check(signature, message)) return;
  }
  throw new VerificationError("signature does not match the server's key");
}
