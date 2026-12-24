// The tokens in testdata/es256-tokens that the Rust verifier and both SDKs read (ADR-0047).

import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { beforeAll, describe, expect, it } from "vitest";
import {
  AttenuoClient,
  VerificationError,
  verifyApprovalToken,
  verifyToken,
  type Jwks,
  type TokenAlgorithm,
} from "../src/index.js";
import { readKey } from "../src/jws.js";
import { b64, Signer } from "./helpers.js";

interface Case {
  name: string;
  kind: "delegation" | "approval";
  jwks: string;
  token: string[];
  refused: string | null;
}

const DIR = fileURLToPath(new URL("../../../testdata/es256-tokens/", import.meta.url));
// The files are in the repository and not in the package.
const present = existsSync(DIR);
const read = (name: string) => JSON.parse(readFileSync(DIR + name, "utf8"));
const vectors: {
  now: number;
  issuer: string;
  audience: string;
  jwks: Record<string, Jwks>;
  cases: Case[];
} = present ? read("tokens.json") : { now: 0, issuer: "", audience: "", jwks: {}, cases: [] };

/** What is wrong with a token, in the words of the file. */
function refusal(error: unknown): string {
  expect(error).toBeInstanceOf(VerificationError);
  const { message } = error as Error;
  if (message.startsWith("JWKS has no ")) return "key";
  if (/base64url|three dot-separated parts/.test(message)) return "form";
  if (/^(unsupported alg|alg is) /.test(message)) return "alg";
  if (/^(signature does not match|the signature is) /.test(message)) return "signature";
  throw error;
}

function verify(c: Case, options: object = {}, kind = c.kind): Promise<unknown> {
  const { now, issuer, audience } = vectors;
  const opts = { now, issuer, audience, ...options };
  const check = kind === "approval" ? verifyApprovalToken : verifyToken;
  return check(c.token.join("."), vectors.jwks[c.jwks]!, opts);
}

const algorithmOf = (c: Case): TokenAlgorithm =>
  JSON.parse(Buffer.from(c.token[0]!, "base64url").toString()).alg;

describe.skipIf(!present)("the shared tokens", () => {
  const accepted = vectors.cases.filter((c) => c.refused === null);

  it.each(vectors.cases.map((c) => [c.name, c] as const))("%s", async (_name, c) => {
    const verdict = await verify(c).then(() => null, refusal);
    expect(verdict).toBe(c.refused);
  });

  it("narrows what is accepted with `algorithms`", async () => {
    expect(new Set(accepted.map(algorithmOf))).toEqual(new Set(["EdDSA", "ES256"]));
    for (const c of accepted) {
      const alg = algorithmOf(c);
      const other = alg === "EdDSA" ? "ES256" : "EdDSA";
      await verify(c, { algorithms: [alg] });
      await verify(c, { algorithms: [other, alg] });
      await expect(verify(c, { algorithms: [other] }), c.name).rejects.toThrow(
        `unsupported alg "${alg}", expected ${other}`,
      );
    }
  });

  it("takes only the two names in `algorithms`", async () => {
    for (const kind of ["delegation", "approval"]) {
      const c = accepted.find((c) => c.kind === kind)!;
      for (const algorithms of [
        [],
        "EdDSA",
        ["none"],
        ["EdDSA", "HS256"],
        ["es256"],
        [null],
        null,
      ]) {
        await expect(verify(c, { algorithms }), String(algorithms)).rejects.toThrow(TypeError);
      }
    }
  });

  it("takes neither token for the other", async () => {
    for (const c of accepted) {
      const other = c.kind === "approval" ? "delegation" : "approval";
      await expect(verify(c, {}, other), c.name).rejects.toThrow(VerificationError);
    }
  });

  it("passes `algorithms` on from `inspect`", async () => {
    const c = accepted.find((c) => c.kind === "delegation" && algorithmOf(c) === "ES256")!;
    const client = new AttenuoClient("http://ob.test", {
      fetch: async () => Response.json(vectors.jwks[c.jwks]),
    });
    await expect(
      client.inspect(c.token.join("."), { verify: true, algorithms: ["EdDSA"] }),
    ).rejects.toThrow(/unsupported alg/);
  });

  it("gives the Wycheproof signatures their verdicts, but for the higher S", async () => {
    const half = 0x7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8n;
    const file = read("wycheproof/ecdsa_secp256r1_sha256_p1363_test.json");
    let [valid, high] = [0, 0];
    for (const group of file.testGroups) {
      const point = Buffer.from(group.publicKey.uncompressed, "hex");
      const jwk = { x: b64(point.subarray(1, 33)), y: b64(point.subarray(33)) };
      const check = await readKey(jwk, "ES256");
      for (const test of group.tests) {
        const signature = Buffer.from(test.sig, "hex");
        if (signature.length !== 64) {
          // Refused before the key sees it: `checkSignature` compares the length.
          expect(test.result).toBe("invalid");
          continue;
        }
        const message = Buffer.from(test.msg, "hex");
        const s = BigInt(`0x${test.sig.slice(64)}`);
        const isValid = test.result === "valid";
        if (isValid) valid += 1;
        if (isValid && s > half) {
          high += 1;
          const low = (2n * half + 1n - s).toString(16).padStart(64, "0");
          const other = Buffer.from(test.sig.slice(0, 64) + low, "hex");
          expect(await check(other, message), `tcId ${test.tcId}`).toBe(true);
        }
        expect(await check(signature, message), `tcId ${test.tcId}`).toBe(isValid && s <= half);
      }
    }
    expect(valid).toBe(173);
    expect(high).toBeGreaterThan(50);
  });
});

describe("the key of a token", () => {
  let signer: Signer;
  beforeAll(async () => {
    signer = await Signer.create();
  });

  it("refuses a header member of another type", async () => {
    await verifyToken(await signer.mint({ header: { kid: null } }), signer.jwks);
    for (const alg of [undefined, null, 7, ["EdDSA"], {}]) {
      const jwt = await signer.mint({ header: { alg } });
      await expect(verifyToken(jwt, signer.jwks)).rejects.toThrow(/unsupported alg/);
    }
    for (const kid of [7, ["k1"], {}, false]) {
      const jwt = await signer.mint({ header: { kid } });
      await expect(verifyToken(jwt, signer.jwks)).rejects.toThrow(/not a string/);
    }
  });

  it("refuses a header nested as deep as JSON goes", async () => {
    const [, payload, signature] = (await signer.mint()).split(".");
    const deep = "[".repeat(5000) + "]".repeat(5000);
    for (const header of [`{"alg":${deep}}`, `{"alg":"EdDSA","kid":${deep}}`]) {
      const jwt = `${b64(header)}.${payload}.${signature}`;
      await expect(verifyToken(jwt, signer.jwks)).rejects.toBeInstanceOf(VerificationError);
    }
  });

  it("finds none in a JWKS of another shape", async () => {
    const jwt = await signer.mint();
    for (const jwks of [
      {},
      { keys: null },
      { keys: "k1" },
      { keys: {} },
      { keys: [null, 1, []] },
    ]) {
      await expect(verifyToken(jwt, jwks as unknown as Jwks)).rejects.toThrow(
        /JWKS has no Ed25519 key/,
      );
    }
  });

  it("says why it cannot be used", async () => {
    for (const [edit, says] of [
      [{ alg: "ES256" }, 'JWK alg is "ES256", expected "EdDSA"'],
      [{ use: "enc" }, 'JWK use is "enc", expected "sig"'],
      [{ x: undefined }, "JWK x is not base64url"],
      [{ x: b64(new Uint8Array(31)) }, "JWK x is 31 bytes, expected 32"],
      [{ x: b64(new Uint8Array(32)) }, "JWK x is a point of small order"],
    ] as const) {
      const jwks = { keys: [{ ...signer.jwks.keys[0], ...edit }] } as Jwks;
      await expect(verifyToken(await signer.mint(), jwks)).rejects.toThrow(
        `no Ed25519 key with kid "k1" to use: ${says}`,
      );
    }
  });
});
