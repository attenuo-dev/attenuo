import { beforeAll, describe, expect, it } from "vitest";
import { decodeToken, AttenuoError, Token, VerificationError, verifyToken } from "../src/index.js";
import { b64, Signer } from "./helpers.js";

let signer: Signer;
beforeAll(async () => {
  signer = await Signer.create();
});

describe("decodeToken", () => {
  it("reads the chain and hides the jwt", async () => {
    const jwt = await signer.mint({ agents: ["assistant", "coder"] });
    const tok = decodeToken(jwt);
    expect(tok.agents).toEqual(["assistant", "coder"]);
    expect(tok.agent).toBe("coder");
    expect(tok.subject).toBe("alice");
    expect(tok.lease).toBe("lease-1");
    expect(tok.verified).toBe(false);
    expect(tok.capabilities).toEqual([{ server: "github", tool: "*" }]);
    expect(tok.expiresIn).toBeGreaterThan(800);
    expect(tok.chain.user.authenticatedAt.toISOString()).toBe("2026-10-23T09:00:00.500Z");
    expect(String(tok)).toBe(jwt);
    expect(JSON.stringify(tok)).not.toContain(jwt);
    expect(Object.keys(tok)).not.toContain("jwt");
    expect(tok).toBeInstanceOf(Token);
  });

  it("prefers the lease the server reported", async () => {
    expect(decodeToken(await signer.mint(), "lease-x").lease).toBe("lease-x");
  });

  it("rejects garbage", () => {
    expect(() => decodeToken("a.b")).toThrow(AttenuoError);
    expect(() => decodeToken("a.b.c")).toThrow(AttenuoError);
    const notToken = `${b64("{}")}.${b64('{"exp":1}')}.${b64("x")}`;
    expect(() => decodeToken(notToken)).toThrow(/not an attenuo delegation token/);
  });
});

describe("verifyToken", () => {
  it("accepts a good token and marks it verified", async () => {
    const jwt = await signer.mint({ agents: ["assistant", "coder"] });
    const tok = await verifyToken(jwt, signer.jwks, {
      issuer: "http://ob.test",
      audience: "attenuo",
    });
    expect(tok.verified).toBe(true);
    expect(tok.agents).toEqual(["assistant", "coder"]);
  });

  it("rejects a flipped signature", async () => {
    const [h, p, s] = (await signer.mint()).split(".") as [string, string, string];
    const bad = `${h}.${p}.${(s[0] === "A" ? "B" : "A") + s.slice(1)}`;
    await expect(verifyToken(bad, signer.jwks)).rejects.toThrow(VerificationError);
  });

  it("rejects a tampered payload", async () => {
    const [h, , s] = (await signer.mint()).split(".") as [string, string, string];
    const other = (await signer.mint({ subject: "mallory" })).split(".")[1]!;
    await expect(verifyToken(`${h}.${other}.${s}`, signer.jwks)).rejects.toThrow(/signature/);
  });

  it("rejects another key, a wrong kid and an empty JWKS", async () => {
    const jwt = await signer.mint();
    const other = await Signer.create();
    await expect(verifyToken(jwt, other.jwks)).rejects.toThrow(/signature/);
    const wrongKid = { keys: [{ ...signer.jwks.keys[0]!, kid: "other" }] };
    await expect(verifyToken(jwt, wrongKid)).rejects.toThrow(/kid/);
    await expect(verifyToken(jwt, { keys: [] })).rejects.toThrow(/no Ed25519 key/);
  });

  it("rejects a short key", async () => {
    const jwks = { keys: [{ ...signer.jwks.keys[0]!, x: b64("short") }] };
    await expect(verifyToken(await signer.mint(), jwks)).rejects.toThrow(/32/);
  });

  it("rejects wrong alg, typ, expiry, issuer and audience", async () => {
    await expect(
      verifyToken(await signer.mint({ header: { alg: "HS256" } }), signer.jwks),
    ).rejects.toThrow(/alg/);
    await expect(
      verifyToken(await signer.mint({ claims: { typ: "JWT" } }), signer.jwks),
    ).rejects.toThrow(/type/);
    await expect(verifyToken(await signer.mint({ expDelta: -5 }), signer.jwks)).rejects.toThrow(
      /expired/,
    );
    const jwt = await signer.mint();
    await expect(verifyToken(jwt, signer.jwks, { issuer: "http://evil" })).rejects.toThrow(/iss/);
    await expect(verifyToken(jwt, signer.jwks, { audience: "other" })).rejects.toThrow(/aud/);
  });

  it("accepts only the header typ of a delegation token (RFC-0001 section 4)", async () => {
    const good = await signer.mint({ header: { typ: "attenuo+jwt" } });
    expect((await verifyToken(good, signer.jwks)).verified).toBe(true);
    for (const typ of [
      "JWT",
      undefined, // left out of the JSON
      null,
      3,
      "",
      ["attenuo+jwt"],
      "ATTENUO+JWT",
      "Attenuo+JWT",
      "application/attenuo+jwt",
      "attenuo+jwt ",
      " attenuo+jwt",
      "attenuo-approval+jwt",
      "at+jwt",
      "dpop+jwt",
    ]) {
      const refused = verifyToken(await signer.mint({ header: { typ } }), signer.jwks);
      await expect(refused, String(typ)).rejects.toBeInstanceOf(VerificationError);
      await expect(refused, String(typ)).rejects.toThrow(/^header typ is /);
    }
  });

  it("checks the signature before the header typ", async () => {
    const other = await Signer.create();
    await expect(
      verifyToken(await signer.mint({ header: { typ: "JWT" } }), other.jwks),
    ).rejects.toThrow(/signature/);
  });

  it("rejects what is no delegation token with one error", async () => {
    const noChain = await signer.mint({ claims: { chain: undefined } });
    for (const jwt of ["", "a.b", "a.b.c", "e30.e30.e30", noChain]) {
      await expect(verifyToken(jwt, signer.jwks), jwt).rejects.toBeInstanceOf(VerificationError);
    }
  });

  it("checks the typ claim under the right header", async () => {
    for (const typ of ["JWT", undefined, null, 3, "ATTENUO+JWT", "attenuo-approval+jwt"]) {
      const refused = verifyToken(
        await signer.mint({ header: { typ: "attenuo+jwt" }, claims: { typ } }),
        signer.jwks,
      );
      await expect(refused, String(typ)).rejects.toBeInstanceOf(VerificationError);
      await expect(refused, String(typ)).rejects.toThrow(/unexpected token type/);
    }
  });

  it("rejects sub or act that disagree with the chain", async () => {
    await expect(
      verifyToken(await signer.mint({ claims: { sub: "bob" } }), signer.jwks),
    ).rejects.toThrow(/sub/);
    await expect(
      verifyToken(await signer.mint({ claims: { act: { sub: "intruder" } } }), signer.jwks),
    ).rejects.toThrow(/act/);
  });

  // The server signs it with the same key and issuer. It is refused with a fitting `aud`.
  it("refuses the statement for a token broker (ADR-0046)", async () => {
    const opts = { issuer: "http://ob.test", audience: "attenuo" };
    const typ = "attenuo-user+jwt";
    const statement = await signer.mint({
      expDelta: 60,
      header: { typ },
      claims: {
        typ: undefined,
        ou_sig: undefined,
        chain: undefined,
        sub_id: { format: "iss_sub", iss: "https://idp.example", sub: "alice" },
      },
    });
    await expect(verifyToken(statement, signer.jwks, opts)).rejects.toThrow(VerificationError);
    // The type alone is enough: everything else here is a good token's.
    const typed = await signer.mint({ header: { typ }, claims: { typ } });
    await expect(verifyToken(typed, signer.jwks, opts)).rejects.toThrow(
      /^header typ is "attenuo-user\+jwt"/,
    );
  });

  it("reads an aud array: the audience, then the resources (ADR-0032)", async () => {
    const files = "https://a.example/mcp/files";
    const gh = "https://a.example/mcp/github";
    const bound = await signer.mint({ claims: { aud: ["attenuo", files, gh] } });
    const tok = await verifyToken(bound, signer.jwks, { audience: "attenuo", resource: gh });
    expect(tok.verified).toBe(true);
    expect(tok.resources).toEqual([files, gh]);
    expect((await verifyToken(await signer.mint(), signer.jwks)).resources).toEqual([]);
    await expect(
      verifyToken(await signer.mint({ claims: { aud: [gh, "attenuo"] } }), signer.jwks, {
        audience: "attenuo",
      }),
    ).rejects.toThrow(/aud/);
    const many = Array.from(
      { length: 65 },
      (_, i) => `https://r.example/${String(i).padStart(3, "0")}`,
    );
    for (const bad of [
      [],
      ["attenuo"],
      ["attenuo", gh, files],
      ["attenuo", gh, gh],
      ["attenuo", "attenuo"],
      ["attenuo", ""],
      ["attenuo", 3],
      3,
      ["attenuo", ...many],
      ["attenuo", `https://r.example/${"a".repeat(2048)}`],
    ]) {
      await expect(
        verifyToken(await signer.mint({ claims: { aud: bad } }), signer.jwks, {
          ignoreResources: true,
        }),
      ).rejects.toThrow(/aud/);
    }
    const at = await signer.mint({ claims: { aud: ["attenuo", ...many.slice(0, 64)] } });
    expect((await verifyToken(at, signer.jwks, { ignoreResources: true })).resources).toHaveLength(
      64,
    );
  });

  it("refuses a bound token unless it names the resource (ADR-0032)", async () => {
    const gh = "https://a.example/mcp/github";
    const bound = await signer.mint({ claims: { aud: ["attenuo", gh] } });
    await expect(verifyToken(bound, signer.jwks)).rejects.toThrow(/bound to resources/);
    for (const other of ["https://a.example/mcp/files", `${gh}/`, gh.toUpperCase()]) {
      await expect(verifyToken(bound, signer.jwks, { resource: other })).rejects.toThrow(
        /not bound to resource/,
      );
    }
    expect((await verifyToken(bound, signer.jwks, { resource: gh })).resources).toEqual([gh]);
    expect((await verifyToken(bound, signer.jwks, { ignoreResources: true })).verified).toBe(true);
    const unbound = await signer.mint();
    expect((await verifyToken(unbound, signer.jwks, { resource: gh })).verified).toBe(true);
    expect((await verifyToken(unbound, signer.jwks)).verified).toBe(true);
  });

  it("uses an injected clock", async () => {
    const jwt = await signer.mint();
    const far = Date.now() / 1000 + 10_000;
    await expect(verifyToken(jwt, signer.jwks, { now: far })).rejects.toThrow(/expired/);
  });

  it("refuses a now that is not a finite number, before it reads the token", async () => {
    for (const now of [NaN, Infinity, -Infinity, "1", new Date()] as number[]) {
      for (const jwt of [await signer.mint(), "not-a-token"]) {
        const err = await verifyToken(jwt, signer.jwks, { now }).catch((e: unknown) => e);
        expect(err, String(now)).toBeInstanceOf(TypeError);
        expect(String(err)).toMatch(/now must be a finite number/);
      }
    }
  });
});
