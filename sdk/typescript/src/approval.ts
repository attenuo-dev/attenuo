/**
 * Signed approval tokens: offline verification for an external PEP (output labelling,
 * ADR-0009).
 *
 * When an approval is granted, the server's answer carries `approval_token`: a compact JWS with
 * header `typ` `attenuo-approval+jwt`, signed with the issuer key that signs delegation tokens
 * (same `kid`, same JWKS). Its claims bind it to one call of one hop of one run: `iss`, `aud`;
 * `sub` (the approver) and `by` (`user` or `operator`); `chain_id` and `lease` (the run and the
 * calling hop); `ch` (the call hash, {@link callHash}); `iat`, `exp`, `jti` (the approval id);
 * and `cnf.jkt` when the request that asked for the approval proved the hop's DPoP key, or
 * `cnf.x5t#S256` when it showed the TLS client certificate the hop's token is bound to
 * (ADR-0027); never both.
 *
 * An agent retries the call with the token in `params._meta["dev.attenuo/approval"]`
 * ({@link META_APPROVAL_KEY}); `AttenuoClient.callToolWithApproval` does this. The server's
 * approval record is what makes it single use: {@link verifyApprovalToken} proves the grant was
 * made, not that it has not been used.
 */

import { b64urlDecode } from "./b64.js";
import { VerificationError } from "./errors.js";
import { canonicalize } from "./jcs.js";
import { checkSignature, type Jwks, type TokenAlgorithm } from "./jws.js";
import { clock } from "./token.js";

/** Header `typ` of an approval token. */
export const APPROVAL_TOKEN_TYPE = "attenuo-approval+jwt";

/** The `params._meta` key that carries an approval token on a retried call. */
export const META_APPROVAL_KEY = "dev.attenuo/approval";

/** The verified claims of an approval token. */
export interface ApprovalClaims {
  /** `jti`. */
  approvalId: string;
  /** `sub`: the user's subject, or `urn:attenuo:admin` for an operator. */
  approver: string;
  /** `user` or `operator`. */
  by: string;
  chainId: string;
  lease: string;
  /** `ch`. */
  callHash: string;
  issuedAt: Date;
  expiresAt: Date;
  /** `cnf.jkt`, or `undefined` unless the hop's token is DPoP-bound. */
  jkt: string | undefined;
  /** `cnf.x5t#S256`, or `undefined` unless the hop's token is certificate-bound. */
  x5tS256: string | undefined;
  issuer: string;
  audience: string;
  raw: Record<string, unknown>;
}

/** What {@link verifyApprovalToken} checks besides the signature, `typ` and `exp`. */
export interface ApprovalVerifyOptions {
  /** The call's delegation run. */
  chainId?: string;
  /** The calling hop's lease. */
  lease?: string;
  /** The call hash ({@link callHash}). */
  callHash?: string;
  /**
   * The calling hop's key thumbprint. `null` for a bearer hop (the token must carry no `cnf`);
   * leave it out to skip the check.
   */
  jkt?: string | null;
  /**
   * The calling hop's TLS client certificate thumbprint (`cnf.x5t#S256`), with the rules of
   * `jkt`. Give at most one of `jkt` and `x5tS256`.
   */
  x5tS256?: string | null;
  issuer?: string;
  audience?: string;
  /** Seconds since the epoch, a finite number (default: the clock). */
  now?: number;
  /** The signature algorithms to accept, as for `verifyToken`. */
  algorithms?: readonly TokenAlgorithm[];
}

/**
 * The hash an approval is bound to: SHA-256, hex, of the RFC 8785 canonical JSON of
 * `{server, tool, arguments}`, as the server computes it (`ToolCall::call_hash`). `_meta` is not
 * an argument and is never part of it.
 */
export async function callHash(
  server: string,
  tool: string,
  args: Record<string, unknown> = {},
): Promise<string> {
  const bytes = new TextEncoder().encode(canonicalize({ server, tool, arguments: args }));
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join("");
}

function decodePart(part: string, what: string): Record<string, unknown> {
  let v: unknown;
  try {
    v = JSON.parse(new TextDecoder().decode(b64urlDecode(part)));
  } catch (e) {
    throw new VerificationError(`approval token ${what} is not JSON: ${(e as Error).message}`);
  }
  if (typeof v !== "object" || v === null || Array.isArray(v)) {
    throw new VerificationError(`approval token ${what} is not an object`);
  }
  return v as Record<string, unknown>;
}

function seconds(v: unknown, claim: string): Date {
  if (typeof v !== "number" || !Number.isInteger(v)) {
    throw new VerificationError(`missing or non-integer ${claim} claim`);
  }
  return new Date(v * 1000);
}

/**
 * Verify an approval token offline against the issuer's JWKS and return its claims: the
 * signature (the key and `algorithms` are as in `verifyToken`), header `typ`, `exp` against
 * `now`, and each option that is given. `cnf` must hold exactly one of `jkt` and `x5t#S256`.
 * Throws `VerificationError` on any failure, and `TypeError` when both `jkt` and `x5tS256` are
 * given, `now` is not a finite number or `algorithms` is not one or both of the two.
 */
export async function verifyApprovalToken(
  token: string,
  jwks: Jwks,
  opts: ApprovalVerifyOptions = {},
): Promise<ApprovalClaims> {
  if (opts.jkt !== undefined && opts.x5tS256 !== undefined) {
    throw new TypeError("pass at most one of jkt and x5tS256");
  }
  const now = clock(opts.now);
  const jwt = token.trim();
  const parts = jwt.split(".");
  if (parts.length !== 3) {
    throw new VerificationError("not a JWT: expected three dot-separated parts");
  }
  const header = decodePart(parts[0] as string, "header");
  const claims = decodePart(parts[1] as string, "payload");
  await checkSignature(jwt, header, jwks, opts.algorithms);
  if (header.typ !== APPROVAL_TOKEN_TYPE) {
    throw new VerificationError(
      `typ is ${JSON.stringify(header.typ)}, expected ${JSON.stringify(APPROVAL_TOKEN_TYPE)}`,
    );
  }
  const expiresAt = seconds(claims.exp, "exp");
  if (expiresAt.getTime() / 1000 <= now) {
    throw new VerificationError("approval token expired");
  }
  const s: Record<string, string> = {};
  for (const claim of ["iss", "aud", "sub", "by", "chain_id", "lease", "ch", "jti"]) {
    const v = claims[claim];
    if (typeof v !== "string") throw new VerificationError(`missing ${claim} claim`);
    s[claim] = v;
  }
  const cnf = claims.cnf;
  let jkt: string | undefined;
  let x5tS256: string | undefined;
  if (cnf !== undefined) {
    const obj =
      typeof cnf === "object" && cnf !== null && !Array.isArray(cnf)
        ? (cnf as Record<string, unknown>)
        : {};
    const members = Object.keys(obj);
    const only = members.length === 1 ? members[0] : undefined;
    const value = only === undefined ? undefined : obj[only];
    if (only === "jkt" && typeof value === "string") {
      jkt = value;
    } else if (only === "x5t#S256" && typeof value === "string") {
      x5tS256 = value;
    } else {
      throw new VerificationError("cnf must hold exactly one of jkt and x5t#S256");
    }
  }
  const checks: [string, string | undefined][] = [
    ["iss", opts.issuer],
    ["aud", opts.audience],
    ["chain_id", opts.chainId],
    ["lease", opts.lease],
    ["ch", opts.callHash],
  ];
  for (const [claim, want] of checks) {
    if (want !== undefined && s[claim] !== want) {
      throw new VerificationError(
        `${claim} is ${JSON.stringify(s[claim])}, expected ${JSON.stringify(want)}`,
      );
    }
  }
  // Exact kind and value: `null` expects no `cnf` at all.
  for (const [member, want, got] of [
    ["jkt", opts.jkt, jkt],
    ["x5t#S256", opts.x5tS256, x5tS256],
  ] as const) {
    if (want === undefined) continue;
    if (want === null && cnf !== undefined) {
      throw new VerificationError(`cnf is ${JSON.stringify(cnf)}, expected none`);
    }
    if (want !== null && got !== want) {
      throw new VerificationError(
        `cnf.${member} is ${JSON.stringify(got ?? null)}, expected ${JSON.stringify(want)}`,
      );
    }
  }
  return {
    approvalId: s.jti as string,
    approver: s.sub as string,
    by: s.by as string,
    chainId: s.chain_id as string,
    lease: s.lease as string,
    callHash: s.ch as string,
    issuedAt: seconds(claims.iat, "iat"),
    expiresAt,
    jkt,
    x5tS256,
    issuer: s.iss as string,
    audience: s.aud as string,
    raw: claims,
  };
}
