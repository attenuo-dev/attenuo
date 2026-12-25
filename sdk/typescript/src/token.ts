/**
 * Delegation tokens: decoding without verification, and local verification.
 *
 * A delegation token is a compact JWS (`typ` `attenuo+jwt`, `alg` `EdDSA` or `ES256`) whose claims
 * carry the delegation `chain`: the originating user and one hop per agent, each with its
 * capabilities, expiry and lease id. `decodeToken` reads those claims and checks nothing. Use
 * `verifyToken` (or `client.inspect(jwt, { verify: true })`) to check the signature against the
 * server's JWKS.
 */

import { b64urlDecode } from "./b64.js";
import { type Capability } from "./capability.js";
import { AttenuoError, VerificationError } from "./errors.js";
import { checkSignature, type Jwks, type TokenAlgorithm } from "./jws.js";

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

/** Parse an RFC 3339 timestamp, including the 9-digit fractions the server writes. */
export function parseTime(text: string): Date {
  const t = text.trim().replace(/\.(\d+)/, (_m, d: string) => `.${d.slice(0, 3).padEnd(3, "0")}`);
  const ms = Date.parse(t);
  if (Number.isNaN(ms)) throw new AttenuoError(`not a timestamp: ${text}`);
  return new Date(ms);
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
  /** Seconds since the epoch, a finite number; defaults to the current time. */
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
  /**
   * The signature algorithms to accept, by default both `EdDSA` (Ed25519 keys) and `ES256` (P-256
   * keys). `["EdDSA"]` accepts Ed25519 alone. Anything else in it, or none at all, is a
   * `TypeError`.
   */
  algorithms?: readonly TokenAlgorithm[];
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
 * The time to compare with, in seconds: `now`, or the clock's without one. Throws `TypeError`
 * for a `now` that is not a finite number, such as the `NaN` of a date that was not read: no
 * time is before or after `NaN`. That is a mistake of the caller, so it is found before a token
 * is read.
 */
export function clock(now: number | undefined): number {
  const current = now ?? Date.now() / 1000;
  if (!Number.isFinite(current)) {
    throw new TypeError("now must be a finite number of seconds since the epoch");
  }
  return current;
}

/**
 * Verify `jwt` against a JWKS document and return the decoded, verified token.
 *
 * Checks: the signature, by an Ed25519 key (`EdDSA`) or a P-256 key (`ES256`) of `jwks`, `typ`,
 * `exp`, `iss`/`aud` (see below), and that `sub` and `act` agree with `chain`. `typ` must be
 * exactly `attenuo+jwt` both in the header and in the claims, so another kind of JWT signed with
 * the same key is refused. A token bound to MCP endpoints has an array `aud`: the audience first,
 * then its `Token.resources`; `audience` pins the first member. Such a token is refused unless
 * `resource` names one of its resources (or `ignoreResources` is set by a caller that checks them
 * itself). Rejects with `VerificationError` when a check fails or `jwt` cannot be read as a
 * delegation token, and with `TypeError` when `now` is not a finite number.
 *
 * **Key and algorithm.** The kind of a key fixes its algorithm. The header's `kid` names the key,
 * and `alg` must be the algorithm of that key; without a `kid`, each key of the header's `alg` is
 * tried. A key in `jwks` that cannot be used is skipped: of another kind, with an `alg` or `use`
 * for something else, or malformed. The three parts of `jwt` must be base64url without padding,
 * spelled in the one canonical way. `algorithms` narrows what is accepted.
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
  const now = clock(opts.now);
  let tok: Token;
  try {
    tok = decodeToken(jwt);
  } catch (e) {
    if (e instanceof AttenuoError) throw new VerificationError(e.message);
    throw e;
  }
  await checkSignature(jwt.trim(), tok.header, jwks, opts.algorithms);

  if (tok.header.typ !== TOKEN_TYPE) {
    throw new VerificationError(
      `header typ is ${JSON.stringify(tok.header.typ)}, expected ${JSON.stringify(TOKEN_TYPE)}`,
    );
  }
  const c = tok.claims;
  if (c.typ !== TOKEN_TYPE) {
    throw new VerificationError(`unexpected token type ${JSON.stringify(c.typ)}`);
  }
  if (Number(c.exp) <= now) throw new VerificationError("token expired");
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
