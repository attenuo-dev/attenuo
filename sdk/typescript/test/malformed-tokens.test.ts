/**
 * Good tokens, cut anywhere and changed anywhere, also past the signature: both verifiers answer
 * with `VerificationError` and nothing else, and `decodeToken` with `AttenuoError`.
 */

import { beforeAll, describe, expect, it } from "vitest";
import {
  AttenuoError,
  decodeToken,
  VerificationError,
  verifyApprovalToken,
  verifyToken,
  type Jwks,
} from "../src/index.js";
import { b64, Signer } from "./helpers.js";

let key: CryptoKey;
let jwks: Jwks;
beforeAll(async () => {
  const pair = (await crypto.subtle.generateKey("Ed25519", true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const raw = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  key = pair.privateKey;
  jwks = { keys: [{ kty: "OKP", crv: "Ed25519", kid: "k1", x: b64(raw) }] };
});

/** A token with these two texts as they are, by the trusted key. */
async function signed(header: Uint8Array | string, payload: Uint8Array | string): Promise<string> {
  const message = `${b64(header)}.${b64(payload)}`;
  const signature = await crypto.subtle.sign("Ed25519", key, new TextEncoder().encode(message));
  return `${message}.${b64(new Uint8Array(signature))}`;
}

async function delegation(): Promise<string[]> {
  const caps = [
    {
      server: "github",
      tool: "read",
      constraints: { repo: { op: "prefix", value: "a/" }, n: { op: "range", value: { min: 1 } } },
      limits: { calls: 3, sum: { arg: "amount", max: 10 } },
    },
  ];
  const claims = { aud: ["attenuo", "https://a.test/mcp/x"], cnf: { jkt: "k" } };
  return parts(await (await Signer.create()).mint({ agents: ["planner", "coder"], caps, claims }));
}

async function approval(): Promise<string[]> {
  const claims = { by: "user", chain_id: "c", lease: "l", ch: "h", cnf: { jkt: "k" } };
  const header = { typ: "attenuo-approval+jwt" };
  return parts(await (await Signer.create()).mint({ header, claims }));
}

function parts(jwt: string): string[] {
  return jwt
    .split(".")
    .slice(0, 2)
    .map((part) => Buffer.from(part, "base64url").toString());
}

/** The same numbers in every run (mulberry32). */
function numbers(seed: number): (below: number) => number {
  let a = seed;
  return (below) => {
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) % below;
  };
}

describe.each([
  {
    kind: "delegation",
    texts: delegation,
    verify: (jwt: string): Promise<unknown> => verifyToken(jwt, jwks, { ignoreResources: true }),
  },
  {
    kind: "approval",
    texts: approval,
    verify: (jwt: string): Promise<unknown> => verifyApprovalToken(jwt, jwks),
  },
])("a malformed $kind token", ({ texts, verify }) => {
  let header: string;
  let payload: string;
  let good: string;
  beforeAll(async () => {
    [header, payload] = (await texts()) as [string, string];
    good = await signed(header, payload);
  });

  /** Whether `jwt` verifies. Any error but a `VerificationError` fails the test. */
  async function accepted(jwt: string): Promise<boolean> {
    try {
      decodeToken(jwt);
    } catch (e) {
      expect(e).toBeInstanceOf(AttenuoError);
    }
    try {
      await verify(jwt);
      return true;
    } catch (e) {
      expect(e).toBeInstanceOf(VerificationError);
      return false;
    }
  }

  it("is refused when it is cut anywhere", async () => {
    expect(await accepted(good)).toBe(true);
    for (let end = 0; end < good.length; end++) {
      expect(await accepted(good.slice(0, end))).toBe(false);
      expect(await accepted(good.slice(end + 1))).toBe(false);
    }
  });

  it("sets off no other error with a character changed", async () => {
    const below = numbers(1);
    for (let at = 0; at < good.length; at++) {
      for (const set of ["AZaz09-_", ".=+/ \n\0é\ud800"]) {
        await accepted(good.slice(0, at) + set[below(set.length)] + good.slice(at + 1));
      }
    }
  });

  it("sets off no other error past the signature", async () => {
    const below = numbers(2);
    const set = Buffer.from('0123456789[]{}",:-.eE\\ntf ');
    let verified = 0;
    for (let round = 0; round < 6000; round++) {
      const changed = [Buffer.from(header), Buffer.from(payload)] as [Buffer, Buffer];
      const which = below(4) === 0 ? 0 : 1;
      for (let n = below(3); n >= 0; n--) {
        const part = changed[which];
        const at = below(part.length);
        const way = below(4);
        if (way < 2) part[at] = set[below(set.length)]!;
        else if (way === 2) part[at]! ^= 1 << below(8);
        else
          changed[which] = Buffer.concat([part.subarray(0, at), part.subarray(at + 1 + below(8))]);
      }
      if (await accepted(await signed(...changed))) verified++;
    }
    // Some changes hit what is not read or not checked, so the loop did get past the signature.
    expect(verified).toBeGreaterThan(50);
  });

  it("is refused with a claim nested deeply", async () => {
    const deep = "[".repeat(300_000) + "]".repeat(300_000);
    for (const text of [deep, "[".repeat(300_000), '{"a":'.repeat(100_000)]) {
      expect(await accepted(await signed(text, payload))).toBe(false);
      expect(await accepted(await signed(header, text))).toBe(false);
    }
  });
});
