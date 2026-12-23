/**
 * Delegation tokens: decoding without verification, and local Ed25519 verification.
 *
 * A delegation token is a compact JWS (`typ` `attenuo+jwt`, `alg` `EdDSA`) whose claims carry
 * the delegation `chain`: the originating user and one hop per agent, each with its
 * capabilities, expiry and lease id. `decodeToken` reads those claims and checks nothing. Use
 * `verifyToken` (or `client.inspect(jwt, { verify: true })`) to check the signature against the
 * server's JWKS.
 */

import { type Capability } from "./capability.js";
import { AttenuoError, VerificationError } from "./errors.js";

/** Header and claim `typ` of a delegation token. */
export const TOKEN_TYPE = "attenuo+jwt";

export interface User {
  subject: string;
  issuer: string;
  authenticatedAt: Date;
  attributes: Record<string, unknown>;
}

export interface Hop {
  agent: string;
  capabilities: Capability[];
  issuedAt: Date;
  expiresAt: Date;
  lease: string;
}

/** Who the chain is for, and each agent that acted for them (root first). */
export interface Chain {
  user: User;
  hops: Hop[];
}

export interface Jwks {
  keys?: Array<{ kty?: string; crv?: string; kid?: string; x?: string }>;
}

/** Parse an RFC 3339 timestamp, including the 9-digit fractions the server writes. */
export function parseTime(text: string): Date {
  const t = text.trim().replace(/\.(\d+)/, (_m, d: string) => `.${d.slice(0, 3).padEnd(3, "0")}`);
  const ms = Date.parse(t);
  if (Number.isNaN(ms)) throw new AttenuoError(`not a timestamp: ${text}`);
  return new Date(ms);
}

export function b64urlDecode(part: string): Uint8Array<ArrayBuffer> {
  if (!/^[A-Za-z0-9_-]*$/.test(part)) throw new AttenuoError("not base64url");
  const b64 = part.replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** Strict unpadded base64url: no padding, no stray characters, no non-zero trailing bits. */
export function b64urlStrict(text: string): Uint8Array | undefined {
  if (!/^[A-Za-z0-9_-]*$/.test(text) || text.length % 4 === 1) return undefined;
  let raw: Uint8Array;
  try {
    raw = b64urlDecode(text);
  } catch {
    return undefined;
  }
  let binary = "";
  for (const b of raw) binary += String.fromCharCode(b);
  const again = btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  return again === text ? raw : undefined;
}

function decodeJsonPart(part: string): Record<string, unknown> {
  let v: unknown;
  try {
    v = JSON.parse(new TextDecoder().decode(b64urlDecode(part)));
  } catch (e) {
    if (e instanceof AttenuoError) throw e;
    throw new AttenuoError(`JWT is not JSON: ${(e as Error).message}`);
  }
  if (typeof v !== "object" || v === null || Array.isArray(v)) {
    throw new AttenuoError("JWT header and payload must be JSON objects");
  }
  return v as Record<string, unknown>;
}

type Json = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any

function chainFromJson(obj: Json): Chain {
  const u = obj.originating_user as Json;
  const user: User = {
    subject: u.subject,
    issuer: u.issuer,
    authenticatedAt: parseTime(u.authenticated_at),
    attributes: { ...(u.attributes ?? {}) },
  };
  const hops = (obj.hops as Json[]).map((h): Hop => ({
    agent: h.agent,
    capabilities: h.capabilities as Capability[],
    issuedAt: parseTime(h.issued_at),
    expiresAt: parseTime(h.expires_at),
    lease: h.lease,
  }));
  return { user, hops };
}

/** A delegation token plus what it says. Decoded claims are untrusted unless `verified`. */
export class Token {
  /** The compact JWT. Not enumerable, so logging or serializing a `Token` does not print it. */
  declare readonly jwt: string;

  constructor(
    jwt: string,
    /** Lease of the last hop. Revoke it to stop this agent and everything delegated from it. */
    readonly lease: string,
    readonly expiresAt: Date,
    readonly chain: Chain,
    readonly claims: Record<string, unknown>,
    readonly header: Record<string, unknown>,
    /** True only when produced by `verifyToken` / `inspect(..., { verify: true })`. */
    readonly verified = false,
  ) {
    Object.defineProperty(this, "jwt", { value: jwt, enumerable: false });
  }

  /** The JWT, so `Bearer ${token}` works. */
  toString(): string {
    return this.jwt;
  }

  /** The originating user's subject. */
  get subject(): string {
    return this.chain.user.subject;
  }

  /** The agent this token was issued to (the last hop). */
  get agent(): string {
    return this.chain.hops[this.chain.hops.length - 1]!.agent;
  }

  get agents(): string[] {
    return this.chain.hops.map((h) => h.agent);
  }

  get capabilities(): Capability[] {
    return this.chain.hops[this.chain.hops.length - 1]!.capabilities;
  }

  /** Seconds until the token expires (negative once it has). */
  get expiresIn(): number {
    return (this.expiresAt.getTime() - Date.now()) / 1000;
  }

  /**
   * `cnf.jkt`: thumbprint of the key the token is bound to (DPoP), or undefined for a bearer
   * token. A bound token is accepted only with proofs by that key.
   */
  get dpopJkt(): string | undefined {
    const cnf = this.claims.cnf as { jkt?: unknown } | undefined;
    return typeof cnf === "object" && cnf !== null && typeof cnf.jkt === "string"
      ? cnf.jkt
      : undefined;
  }

  /**
   * The MCP endpoints (RFC 8707 resources) the token is bound to: the members of `aud` after the
   * audience. Empty for a token bound to none, whose `aud` is a string; it is accepted at every
   * endpoint.
   */
  get resources(): string[] {
    const aud = this.claims.aud;
    if (!Array.isArray(aud)) return [];
    return aud.slice(1).filter((r): r is string => typeof r === "string");
  }
}

/** The JWT of a `Token` or a string, trimmed. */
export function bearer(token: Token | string | undefined, fallback?: Token | string): string {
  const chosen = token ?? fallback;
  if (chosen === undefined) {
    throw new TypeError("no token: pass one, or give the client a default `token` option");
  }
  return typeof chosen === "string" ? chosen.trim() : chosen.jwt;
}

/** Decode a delegation token. **Nothing is verified**: this is whatever the sender wrote. */
export function decodeToken(jwt: string, lease?: string): Token {
  const raw = jwt.trim();
  const parts = raw.split(".");
  if (parts.length !== 3) throw new AttenuoError("not a JWT: expected three dot-separated parts");
  const header = decodeJsonPart(parts[0]!);
  const claims = decodeJsonPart(parts[1]!);
  let chain: Chain;
  let exp: Date;
  try {
    chain = chainFromJson(claims.chain as Json);
    const e = Number(claims.exp);
    if (!Number.isFinite(e)) throw new TypeError("exp");
    exp = new Date(e * 1000);
  } catch (e) {
    const what = e instanceof AttenuoError ? e.message : (e as Error).message;
    throw new AttenuoError(`payload is not an attenuo delegation token (bad or missing ${what})`);
  }
  if (chain.hops.length === 0) throw new AttenuoError("token chain has no hops");
  return new Token(
    raw,
    lease ?? chain.hops[chain.hops.length - 1]!.lease,
    exp,
    chain,
    claims,
    header,
  );
}

/** `act` nests the current agent outermost; return root first. */
function actAgents(act: unknown): string[] {
  const out: string[] = [];
  let cur = act;
  while (typeof cur === "object" && cur !== null) {
    const o = cur as Record<string, unknown>;
    out.push(String(o.sub));
    cur = o.act;
  }
  return out.reverse();
}

export interface VerifyOptions {
  issuer?: string;
  audience?: string;
  /** Seconds since the epoch; defaults to the current time. */
  now?: number;
  /**
   * The canonical URL of the MCP endpoint the token is used at (`<public_url>/mcp/<server>`). A
   * token bound to RFC 8707 resources is refused unless this is one of them, exactly; a token
   * bound to none passes with or without it.
   */
  resource?: string;
  /**
   * Accept a token bound to resources without checking them. Only for a caller that checks
   * `Token.resources` itself.
   */
  ignoreResources?: boolean;
}

/** Most RFC 8707 resources one token may be bound to, as the server allows. */
export const MAX_RESOURCES = 64;
/** Longest resource, in UTF-8 bytes, as the server allows. */
export const MAX_RESOURCE_BYTES = 2048;

/**
 * Throw `TypeError` unless `resources` is within the server's bounds: at most `MAX_RESOURCES`,
 * each a non-empty string of at most `MAX_RESOURCE_BYTES` UTF-8 bytes.
 */
export function checkResources(resources: readonly unknown[]): asserts resources is string[] {
  if (resources.length > MAX_RESOURCES) {
    throw new TypeError(`at most ${MAX_RESOURCES} resources, got ${resources.length}`);
  }
  for (const r of resources) {
    if (typeof r !== "string" || r === "") {
      throw new TypeError("resource must be non-empty strings");
    }
    if (new TextEncoder().encode(r).length > MAX_RESOURCE_BYTES) {
      throw new TypeError(`resource is over ${MAX_RESOURCE_BYTES} bytes`);
    }
  }
}

/**
 * Check that `alg` is `EdDSA` and the Ed25519 signature of `jwt` verifies under the JWKS key its
 * `kid` names (the first Ed25519 key without a `kid`). Throws `VerificationError`.
 */
export async function checkEd25519Signature(
  jwt: string,
  header: Record<string, unknown>,
  jwks: Jwks,
): Promise<void> {
  if (header.alg !== "EdDSA") {
    throw new VerificationError(`unsupported alg ${JSON.stringify(header.alg)}, expected EdDSA`);
  }
  const kid = header.kid;
  const keys = (jwks.keys ?? []).filter(
    (k) => k.kty === "OKP" && k.crv === "Ed25519" && (kid === undefined || k.kid === kid),
  );
  const key = keys[0];
  if (!key) {
    throw new VerificationError(
      `JWKS has no Ed25519 key${kid === undefined ? "" : ` with kid ${JSON.stringify(kid)}`}`,
    );
  }
  const [head, payload, sig] = jwt.split(".") as [string, string, string];
  let ok: boolean;
  try {
    const raw = b64urlDecode(key.x ?? "");
    if (raw.length !== 32) throw new VerificationError(`JWK x is ${raw.length} bytes, expected 32`);
    const pub = await crypto.subtle.importKey("raw", raw, "Ed25519", false, ["verify"]);
    ok = await crypto.subtle.verify(
      "Ed25519",
      pub,
      b64urlDecode(sig),
      new TextEncoder().encode(`${head}.${payload}`),
    );
  } catch (e) {
    if (e instanceof VerificationError) throw e;
    throw new VerificationError(`bad JWKS key or signature: ${(e as Error).message}`);
  }
  if (!ok) throw new VerificationError("signature does not match the server's key");
}

/**
 * The audience of `aud`: the string itself, or the first member of an array whose other members
 * are the token's resources (RFC 8707, sorted and once each, as the server writes them; they are
 * ASCII URLs, so code-unit order is byte order), with no resources for a string. Throws
 * `VerificationError` for an array that is not that, a one-member array included.
 */
function audienceOf(aud: unknown): [unknown, string[]] {
  if (!Array.isArray(aud)) return [aud, []];
  if (aud.length === 0 || !aud.every((a) => typeof a === "string" && a !== "")) {
    throw new VerificationError("missing aud claim");
  }
  if (aud.length === 1) {
    throw new VerificationError(
      "aud is an array of one member; an unbound token's aud is a string",
    );
  }
  const [first, ...resources] = aud as string[];
  if (resources.includes(first!) || resources.some((r, i) => i > 0 && resources[i - 1]! >= r)) {
    throw new VerificationError("aud resources are not sorted and unique");
  }
  try {
    checkResources(resources);
  } catch (e) {
    throw new VerificationError(`aud resources: ${(e as Error).message}`);
  }
  return [first, resources];
}

/**
 * Verify `jwt` against a JWKS document and return the decoded, verified token.
 *
 * Checks: `alg` is `EdDSA`, the Ed25519 signature (key chosen by `kid` when the header has one,
 * else the first Ed25519 key), `typ`, `exp`, `iss`/`aud` (see below), and that `sub` and `act`
 * agree with `chain`. `typ` must be exactly `attenuo+jwt` both in the header and in the claims, so
 * another kind of JWT signed with the same key is refused. A token bound to MCP endpoints has an
 * array `aud`: the audience first, then its `Token.resources`; `audience` pins the first member.
 * Such a token is refused unless `resource` names one of its resources (or `ignoreResources` is
 * set by a caller that checks them itself). Rejects with `VerificationError` when a check fails or
 * `jwt` cannot be read as a delegation token.
 *
 * **Issuer and audience are checked only when you pass them.** With `issuer` the `iss` claim
 * must equal it, and with `audience` the audience must equal it. Without them the claims only
 * have to be present, so any token signed by a key in `jwks` passes, whatever server or audience
 * it was issued for. Pass both in production.
 *
 * **Not checked:** `nbf` and `iat` (only `exp` is compared with the clock, `now`), the detached
 * `ou_sig` over the user block, the chain's own rules (each hop's expiry, and that each hop
 * narrows the one before it), and the header's `crit`. The server checks all of them on every
 * request.
 */
export async function verifyToken(
  jwt: string,
  jwks: Jwks,
  opts: VerifyOptions = {},
): Promise<Token> {
  let tok: Token;
  try {
    tok = decodeToken(jwt);
  } catch (e) {
    if (e instanceof AttenuoError) throw new VerificationError(e.message);
    throw e;
  }
  await checkEd25519Signature(jwt.trim(), tok.header, jwks);

  if (tok.header.typ !== TOKEN_TYPE) {
    throw new VerificationError(
      `header typ is ${JSON.stringify(tok.header.typ)}, expected ${JSON.stringify(TOKEN_TYPE)}`,
    );
  }
  const c = tok.claims;
  if (c.typ !== TOKEN_TYPE) {
    throw new VerificationError(`unexpected token type ${JSON.stringify(c.typ)}`);
  }
  if (Number(c.exp) <= (opts.now ?? Date.now() / 1000))
    throw new VerificationError("token expired");
  const [aud, resources] = audienceOf(c.aud);
  for (const [claim, got, want] of [
    ["iss", c.iss, opts.issuer],
    ["aud", aud, opts.audience],
  ] as const) {
    if (typeof got !== "string") throw new VerificationError(`missing ${claim} claim`);
    if (want !== undefined && got !== want) {
      throw new VerificationError(
        `${claim} is ${JSON.stringify(got)}, expected ${JSON.stringify(want)}`,
      );
    }
  }
  if (resources.length > 0 && !opts.ignoreResources) {
    if (opts.resource === undefined) {
      throw new VerificationError(
        "token is bound to resources; pass resource (the endpoint's URL), or ignoreResources to check Token.resources yourself",
      );
    }
    if (!resources.includes(opts.resource)) {
      throw new VerificationError(
        `token is not bound to resource ${JSON.stringify(opts.resource)}`,
      );
    }
  }
  if (c.sub !== tok.chain.user.subject) {
    throw new VerificationError("sub does not match the chain's originating user");
  }
  const acted = actAgents(c.act);
  const agents = tok.agents;
  if (acted.length !== agents.length || acted.some((a, i) => a !== agents[i])) {
    throw new VerificationError("act does not match the chain's agents");
  }
  return new Token(tok.jwt, tok.lease, tok.expiresAt, tok.chain, tok.claims, tok.header, true);
}
