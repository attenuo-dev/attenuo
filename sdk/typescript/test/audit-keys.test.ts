/** `auditKeys()`: the document of the audit keys, and the JWKS of a server from before it. */

import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  ApiError,
  AttenuoClient,
  AttenuoError,
  TransportError,
  TransportTimeoutError,
  verifyExport,
  type FetchLike,
} from "../src/index.js";
import { jsonResponse } from "./helpers.js";

const DOCUMENT = "/.well-known/attenuo-audit-keys.json";
const JWKS = "/.well-known/jwks.json";
const FORMAT = "attenuo-audit-keys-v1";

const golden = (name: string) =>
  readFileSync(new URL(`../../../testdata/audit-retention/${name}`, import.meta.url), "utf8");
const jwks = JSON.parse(golden("jwks.json")) as { keys: unknown[] };
const document = (keys: unknown[], authorities: unknown[] = []) => ({
  format: FORMAT,
  keys,
  authorities,
});

/** A client whose server answers each path as given (404 for the rest), and the paths asked. */
function server(answers: Record<string, () => Response>, base = "http://ob.test") {
  const asked: string[] = [];
  const fetch: FetchLike = async (input) => {
    const path = new URL(input).pathname;
    asked.push(path);
    return answers[path]?.() ?? new Response(null, { status: 404 });
  };
  return { ob: new AttenuoClient(base, { fetch }), asked };
}

describe("auditKeys", () => {
  it("returns the document whole, and it verifies an export", async () => {
    const body = document(jwks.keys);
    const { ob, asked } = server({ [DOCUMENT]: () => jsonResponse(body) });
    const keys = await ob.auditKeys();
    expect(keys).toEqual(body);
    expect(asked).toEqual([DOCUMENT]);
    const report = await verifyExport(golden("archive-1.jsonl"), { checkpointPublicKeys: keys });
    expect(report.ok).toBe(true);
  });

  it("takes no authority for a key of checkpoints", async () => {
    const { ob } = server({ [DOCUMENT]: () => jsonResponse(document([], jwks.keys)) });
    const report = await verifyExport(golden("archive-1.jsonl"), {
      checkpointPublicKeys: await ob.auditKeys(),
    });
    expect(report.ok).toBe(false);
    expect(report.badCheckpoints.length).toBeGreaterThan(0);
  });

  it("asks the JWKS of a server from before the document", async () => {
    const { ob, asked } = server({ [JWKS]: () => jsonResponse(jwks) });
    expect(await ob.auditKeys()).toEqual(jwks);
    expect(asked).toEqual([DOCUMENT, JWKS]);
  });

  it("asks below the path of a tenant's client", async () => {
    const answers = { [`/t/acme${JWKS}`]: () => jsonResponse(jwks) };
    const { ob, asked } = server(answers, "http://ob.test/t/acme");
    await ob.auditKeys();
    expect(asked).toEqual([`/t/acme${DOCUMENT}`, `/t/acme${JWKS}`]);
  });

  const text = (body: string) => () => new Response(body, { status: 200 });
  const fails = (error: Error) => (): Response => {
    throw error;
  };
  it.each([
    ["503", () => jsonResponse({ error: "not_leader", code: "not_leader" }, 503), ApiError],
    ["500", () => new Response(null, { status: 500 }), ApiError],
    ["401", () => new Response(null, { status: 401 }), ApiError],
    ["a cut body", text('{"format": "attenuo-audit'), AttenuoError],
    ["not JSON", text("<html></html>"), AttenuoError],
    ["an array", () => jsonResponse([]), AttenuoError],
    ["no keys", () => jsonResponse({ format: FORMAT }), AttenuoError],
    [
      "another format",
      () => jsonResponse({ format: "attenuo-audit-keys-v2", keys: [] }),
      AttenuoError,
    ],
    ["no format", () => jsonResponse(jwks), AttenuoError],
    [
      "a redirect",
      () => jsonResponse({}, 302, { location: `https://elsewhere.test${DOCUMENT}` }),
      ApiError,
    ],
    ["no answer", fails(new TypeError("fetch failed")), TransportError],
    ["a timeout", fails(new DOMException("timed out", "TimeoutError")), TransportTimeoutError],
  ])("throws on %s and does not ask the JWKS", async (_, answer, error) => {
    const { ob, asked } = server({ [DOCUMENT]: answer, [JWKS]: () => jsonResponse(jwks) });
    await expect(ob.auditKeys()).rejects.toThrow(error);
    expect(asked).toEqual([DOCUMENT]);
  });

  it("wants a JWKS from the older server", async () => {
    const { ob } = server({ [JWKS]: () => jsonResponse({ error: "no" }) });
    await expect(ob.auditKeys()).rejects.toThrow(/no JWKS/);
  });
});
