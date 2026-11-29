/**
 * `discoverResource`: the RFC 8707 `resource` of an MCP endpoint, from its challenge and its
 * RFC 9728 metadata. Everything the network says is untrusted, so most cases here are answers
 * that must not be used: another resource, another origin, a redirect, too many bytes, no JSON.
 */

import { describe, expect, it } from "vitest";
import {
  AttenuoClient,
  DEFAULT_MAX_METADATA_BYTES,
  MAX_CHALLENGE_LENGTH,
  ResourceDiscoveryError,
  discoverResource,
  metadataUrl,
  parseChallenges,
  type FetchLike,
} from "../src/index.js";
import { Signer, jsonResponse, tokenResponse } from "./helpers.js";

const BASE = "https://attenuo.example";
const ENDPOINT = `${BASE}/mcp/github`;
const META = `${BASE}/.well-known/oauth-protected-resource/mcp/github`;

/** attenuo's 401 on `/mcp/github`, as the proxy sends it (two fields). */
function attenuo401(): Response {
  const headers = new Headers();
  headers.append("www-authenticate", `Bearer realm="attenuo", resource_metadata="${META}"`);
  headers.append("www-authenticate", `DPoP algs="EdDSA ES256", resource_metadata="${META}"`);
  return new Response(null, { status: 401, headers });
}

function challenge401(value: string): Response {
  return new Response(null, { status: 401, headers: { "www-authenticate": value } });
}

function doc(resource: unknown = ENDPOINT, extra: Record<string, unknown> = {}): Response {
  return jsonResponse({ resource, ...extra });
}

interface Request {
  url: string;
  init: RequestInit;
}

function recorder(handler: (url: string) => Response | Promise<Response>) {
  const requests: Request[] = [];
  const fetch: FetchLike = async (url, init) => {
    requests.push({ url, init: init ?? {} });
    return handler(url);
  };
  return { fetch, requests };
}

async function refusal(p: Promise<unknown>): Promise<ResourceDiscoveryError> {
  try {
    await p;
  } catch (e) {
    expect(e).toBeInstanceOf(ResourceDiscoveryError);
    return e as ResourceDiscoveryError;
  }
  throw new Error("expected a ResourceDiscoveryError");
}

function syncRefusal(f: () => unknown): ResourceDiscoveryError {
  try {
    f();
  } catch (e) {
    expect(e).toBeInstanceOf(ResourceDiscoveryError);
    return e as ResourceDiscoveryError;
  }
  throw new Error("expected a ResourceDiscoveryError");
}

describe("parseChallenges", () => {
  it("reads attenuo's two challenges", () => {
    expect(parseChallenges(attenuo401().headers.get("www-authenticate")!)).toEqual([
      { scheme: "Bearer", params: { realm: "attenuo", resource_metadata: META } },
      { scheme: "DPoP", params: { algs: "EdDSA ES256", resource_metadata: META } },
    ]);
  });

  it("reads several challenges in one field, quoted strings and any case", () => {
    const field =
      'Basic realm="a, b", BEARER Realm=attenuo, Error="invalid_token", ' +
      'error_description="say \\"no\\", twice", RESOURCE_METADATA="https://h/m" , ' +
      "Negotiate dG9rZW4=, , dpop algs=ES256";
    const got = parseChallenges(field);
    expect(got.map((c) => c.scheme)).toEqual(["Basic", "BEARER", "Negotiate", "dpop"]);
    expect(got[0]!.params).toEqual({ realm: "a, b" });
    expect(got[1]!.params).toEqual({
      realm: "attenuo",
      error: "invalid_token",
      error_description: 'say "no", twice',
      resource_metadata: "https://h/m",
    });
    expect(got[2]).toEqual({ scheme: "Negotiate", params: {}, token68: "dG9rZW4=" });
    expect(got[3]!.params).toEqual({ algs: "ES256" });
    expect(parseChallenges("Bearer realm")).toEqual([
      { scheme: "Bearer", params: {}, token68: "realm" },
    ]);
    expect(parseChallenges("Bearer")).toEqual([{ scheme: "Bearer", params: {} }]);
    expect(parseChallenges(["Basic YQ==", "Bearer realm=x"])).toEqual([
      { scheme: "Basic", params: {}, token68: "YQ==" },
      { scheme: "Bearer", params: { realm: "x" } },
    ]);
  });

  it("does not let a parameter name reach the object prototype", () => {
    const [c] = parseChallenges('Bearer __proto__="x", constructor=y');
    expect(Object.keys(c!.params)).toEqual(["__proto__", "constructor"]);
    expect(c!.params["__proto__"]).toBe("x");
    expect(Object.getPrototypeOf(c!.params)).toBeNull();
    expect(({} as Record<string, unknown>)["x"]).toBeUndefined();
    // Without the parameter, nothing comes from a prototype.
    const [plain] = parseChallenges('Bearer realm="a"');
    expect(plain!.params["constructor"]).toBeUndefined();
    expect(plain!.params["toString"]).toBeUndefined();
  });

  it.each([
    'Bearer realm="attenuo', // unterminated
    'Bearer realm="a", realm="b"', // a parameter twice
    'Bearer realm="a", =x', // a parameter with no name
    'Bearer realm="a" resource_metadata="b"', // no comma
    'Bearer realm="a\x01"', // a control character
    '="x"', // no scheme
    "Bearer realm=a b=c d",
  ])("refuses the malformed field %j", (field) => {
    expect(syncRefusal(() => parseChallenges(field)).reason).toBe("malformed_challenge");
  });

  it("refuses values longer than the limit together", () => {
    const half = `Bearer realm="${"x".repeat(MAX_CHALLENGE_LENGTH / 2)}"`;
    expect(syncRefusal(() => parseChallenges([half, half])).reason).toBe("malformed_challenge");
  });
});

describe("metadataUrl", () => {
  it("takes the URL from the challenge or the well-known path", () => {
    expect(metadataUrl(ENDPOINT, attenuo401().headers.get("www-authenticate"))).toBe(META);
    expect(metadataUrl(ENDPOINT, `DPoP algs="ES256", resource_metadata="${META}"`)).toBe(META);
    for (const header of [
      undefined,
      null,
      'Bearer realm="attenuo"',
      `Basic resource_metadata="${BASE}/x"`,
    ]) {
      expect(metadataUrl(ENDPOINT, header)).toBe(META);
    }
    expect(metadataUrl(BASE)).toBe(`${BASE}/.well-known/oauth-protected-resource`);
    expect(metadataUrl(`${BASE}/`)).toBe(`${BASE}/.well-known/oauth-protected-resource`);
  });

  it.each([
    [
      `Bearer resource_metadata="${META}", DPoP resource_metadata="${BASE}/other"`,
      "conflicting_metadata",
    ],
    ['Bearer resource_metadata="https://evil.example/m"', "cross_origin_metadata"],
    ['Bearer resource_metadata="https://attenuo.example:8443/m"', "cross_origin_metadata"],
    ['Bearer resource_metadata="http://attenuo.example/m"', "insecure_metadata_url"],
    ['Bearer resource_metadata="https://user@attenuo.example/m"', "invalid_metadata_url"],
    ['Bearer resource_metadata="/relative"', "invalid_metadata_url"],
    ['Bearer resource_metadata="javascript:alert(1)"', "invalid_metadata_url"],
    ['Bearer resource_metadata="https:attenuo.example/m"', "invalid_metadata_url"],
    ['Bearer resource_metadata="https://attenuo.example/m#x"', "invalid_metadata_url"],
    ['Bearer resource_metadata="https://attenuo.example/é"', "invalid_metadata_url"],
  ])("refuses %j", (header, reason) => {
    expect(syncRefusal(() => metadataUrl(ENDPOINT, header)).reason).toBe(reason);
  });

  it("lifts only the rule an opt-out names", () => {
    const other = 'Bearer resource_metadata="https://meta.example/m"';
    expect(metadataUrl(ENDPOINT, other, { allowOtherOrigin: true })).toBe("https://meta.example/m");
    const plain = "http://attenuo.internal:8080";
    expect(syncRefusal(() => metadataUrl(`${plain}/mcp/github`)).reason).toBe(
      "insecure_metadata_url",
    );
    expect(metadataUrl(`${plain}/mcp/github`, undefined, { allowHttp: true })).toBe(
      `${plain}/.well-known/oauth-protected-resource/mcp/github`,
    );
    const elsewhere = 'Bearer resource_metadata="http://x.internal/m"';
    expect(
      syncRefusal(() => metadataUrl(`${plain}/mcp/github`, elsewhere, { allowHttp: true })).reason,
    ).toBe("cross_origin_metadata");
  });

  it.each(["127.0.0.1:8080", "[::1]:8080", "localhost:8080"])(
    "accepts http:// on the loopback host %s",
    (host) => {
      expect(metadataUrl(`http://${host}/mcp/github`)).toBe(
        `http://${host}/.well-known/oauth-protected-resource/mcp/github`,
      );
    },
  );

  it.each([
    "attenuo.example/mcp/github",
    "ftp://attenuo.example/mcp/github",
    `${ENDPOINT}?x=1`,
    `${ENDPOINT}#frag`,
    "https://user:pw@attenuo.example/mcp/github",
    "https://attenuo.example:99999/mcp/github",
    "https://attenuo.example/mcp/git hub",
    "",
  ])("refuses the endpoint %j", (endpoint) => {
    expect(syncRefusal(() => metadataUrl(endpoint)).reason).toBe("invalid_endpoint");
  });
});

describe("discoverResource", () => {
  it("returns the resource of attenuo's document", async () => {
    const rec = recorder(() => doc(ENDPOINT, { authorization_servers: [BASE] }));
    expect(await discoverResource(ENDPOINT, { response: attenuo401(), fetch: rec.fetch })).toBe(
      ENDPOINT,
    );
    expect(rec.requests).toHaveLength(1);
    const { url, init } = rec.requests[0]!;
    expect(url).toBe(META);
    expect(init.method).toBe("GET");
    expect(init.redirect).toBe("manual");
    expect(init.credentials).toBe("omit");
    expect(init.signal).toBeInstanceOf(AbortSignal);
    const headers = new Headers(init.headers);
    expect(headers.get("accept")).toBe("application/json");
    expect(headers.has("authorization")).toBe(false);
    // From the well-known URL, and from header values.
    const plain = recorder(() => doc());
    expect(await discoverResource(ENDPOINT, { fetch: plain.fetch })).toBe(ENDPOINT);
    expect(plain.requests[0]!.url).toBe(META);
    const values = recorder(() => doc());
    expect(
      await discoverResource(ENDPOINT, {
        wwwAuthenticate: [`Bearer resource_metadata="${META}"`],
        fetch: values.fetch,
      }),
    ).toBe(ENDPOINT);
  });

  const big = "x".repeat(DEFAULT_MAX_METADATA_BYTES + 10);
  it.each<[string, () => Response, string]>([
    [
      "another origin's resource",
      () => doc("https://evil.example/mcp/github"),
      "metadata_resource_mismatch",
    ],
    ["another endpoint", () => doc(`${BASE}/mcp/files`), "metadata_resource_mismatch"],
    ["a trailing slash", () => doc(`${ENDPOINT}/`), "metadata_resource_mismatch"],
    ["another letter case", () => doc(ENDPOINT.toUpperCase()), "metadata_resource_mismatch"],
    ["a number", () => doc(5), "metadata_invalid"],
    ["null", () => doc(null), "metadata_invalid"],
    ["an array", () => jsonResponse([ENDPOINT]), "metadata_invalid"],
    [
      "a member twice",
      () => new Response(`{"resource":"https://evil.example/x","resource":"${ENDPOINT}"}`),
      "metadata_invalid",
    ],
    ["HTML", () => new Response("<html>hello</html>"), "metadata_not_json"],
    [
      "bytes that are not UTF-8",
      () => new Response(new Uint8Array([0xff, 0xfe, 0x7b, 0x7d])),
      "metadata_not_json",
    ],
    ["deep nesting", () => new Response("[".repeat(60_000)), "metadata_not_json"],
    ["an oversized body", () => doc(ENDPOINT, { pad: big }), "metadata_too_large"],
    [
      "an oversized content-length",
      () =>
        new Response("{}", {
          headers: { "content-length": String(DEFAULT_MAX_METADATA_BYTES + 1) },
        }),
      "metadata_too_large",
    ],
    [
      "a redirect",
      () => new Response(null, { status: 302, headers: { location: "https://evil.example/doc" } }),
      "metadata_redirect",
    ],
    ["a 404", () => new Response(null, { status: 404 }), "metadata_status"],
    ["a 202", () => jsonResponse({ resource: ENDPOINT }, 202), "metadata_status"],
    ["a 204", () => new Response(null, { status: 204 }), "metadata_status"],
    ["a 500 with a good body", () => jsonResponse({ resource: ENDPOINT }, 500), "metadata_status"],
  ])("does not use %s", async (_name, answer, reason) => {
    const rec = recorder(answer);
    const e = await refusal(
      discoverResource(ENDPOINT, { response: attenuo401(), fetch: rec.fetch }),
    );
    expect(e.reason).toBe(reason);
    expect(rec.requests).toHaveLength(1);
    // The message never quotes the document body.
    expect(e.message).not.toContain("xxxx");
    expect(e.message).not.toContain("<html>");
  });

  it("treats an opaque redirect (a browser's manual mode) as a redirect", async () => {
    const opaque = new Response(null, { status: 200 });
    Object.defineProperty(opaque, "type", { value: "opaqueredirect" });
    Object.defineProperty(opaque, "status", { value: 0 });
    const rec = recorder(() => opaque);
    expect((await refusal(discoverResource(ENDPOINT, { fetch: rec.fetch }))).reason).toBe(
      "metadata_redirect",
    );
  });

  it("refuses a challenge to another origin before any request", async () => {
    const evil = 'Bearer resource_metadata="https://evil.example/m"';
    const rec = recorder(() => doc());
    const e = await refusal(
      discoverResource(ENDPOINT, { response: challenge401(evil), fetch: rec.fetch }),
    );
    expect(e.reason).toBe("cross_origin_metadata");
    expect(rec.requests).toEqual([]);
    // Opted out: fetched, and the document must still name the endpoint.
    expect(
      await discoverResource(ENDPOINT, {
        response: challenge401(evil),
        fetch: rec.fetch,
        allowOtherOrigin: true,
      }),
    ).toBe(ENDPOINT);
    expect(rec.requests[0]!.url).toBe("https://evil.example/m");
    const lying = recorder(() => doc("https://evil.example/mcp/github"));
    const mismatch = await refusal(
      discoverResource(ENDPOINT, {
        response: challenge401(evil),
        fetch: lying.fetch,
        allowOtherOrigin: true,
      }),
    );
    expect(mismatch.reason).toBe("metadata_resource_mismatch");
  });

  it("turns transport failures and timeouts into metadata_unreachable", async () => {
    const refuse: FetchLike = () => Promise.reject(new TypeError("fetch failed"));
    expect((await refusal(discoverResource(ENDPOINT, { fetch: refuse }))).reason).toBe(
      "metadata_unreachable",
    );
    const hang: FetchLike = (_url, init) =>
      new Promise((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => reject(init.signal!.reason));
      });
    const started = Date.now();
    const e = await refusal(discoverResource(ENDPOINT, { fetch: hang, timeoutMs: 50 }));
    expect(e.reason).toBe("metadata_unreachable");
    expect(e.message).toContain("TimeoutError");
    expect(Date.now() - started).toBeLessThan(5000);
  });

  it("keeps one deadline even when fetch ignores its signal", async () => {
    // One byte every 20 ms for 4 s, from a fetch that never looks at the signal.
    let sent = 0;
    const drip: FetchLike = () => {
      const body = new ReadableStream<Uint8Array>({
        async pull(c) {
          await new Promise((r) => setTimeout(r, 20));
          if (++sent > 200) c.close();
          else c.enqueue(new Uint8Array([0x20]));
        },
      });
      return Promise.resolve(new Response(body));
    };
    const started = Date.now();
    const e = await refusal(discoverResource(ENDPOINT, { fetch: drip, timeoutMs: 200 }));
    expect(e.reason).toBe("metadata_unreachable");
    expect(Date.now() - started).toBeLessThan(1500);
    expect(sent).toBeLessThan(100);
  });

  it("cancels the body at the deadline when fetch ignores its signal", async () => {
    let cancelled = false;
    const drip: FetchLike = () =>
      Promise.resolve(
        new Response(
          new ReadableStream<Uint8Array>({
            async pull(c) {
              await new Promise((r) => setTimeout(r, 20));
              c.enqueue(new Uint8Array([0x20]));
            },
            cancel() {
              cancelled = true;
            },
          }),
        ),
      );
    const e = await refusal(discoverResource(ENDPOINT, { fetch: drip, timeoutMs: 100 }));
    expect(e.reason).toBe("metadata_unreachable");
    await new Promise((r) => setTimeout(r, 50));
    expect(cancelled).toBe(true);
  });

  it("cancels a body over the limit", async () => {
    let cancelled = false;
    const big: FetchLike = () =>
      Promise.resolve(
        new Response(
          new ReadableStream<Uint8Array>({
            pull(c) {
              c.enqueue(new Uint8Array(4096));
            },
            cancel() {
              cancelled = true;
            },
          }),
        ),
      );
    const e = await refusal(discoverResource(ENDPOINT, { fetch: big, maxBytes: 10_000 }));
    expect(e.reason).toBe("metadata_too_large");
    await new Promise((r) => setTimeout(r, 10));
    expect(cancelled).toBe(true);
  });

  it("times out a body that stops arriving", async () => {
    const stalled: FetchLike = (_url, init) => {
      const body = new ReadableStream<Uint8Array>({
        start(c) {
          c.enqueue(new TextEncoder().encode('{"resource":'));
          init?.signal?.addEventListener("abort", () => c.error(init.signal!.reason));
        },
      });
      return Promise.resolve(new Response(body));
    };
    const e = await refusal(discoverResource(ENDPOINT, { fetch: stalled, timeoutMs: 50 }));
    expect(e.reason).toBe("metadata_unreachable");
  });

  it("cuts a streamed body without a length at the limit", async () => {
    // 4 MiB at most, so a regression fails here instead of running out of memory.
    let sent = 0;
    const endless: FetchLike = () => {
      const enc = new TextEncoder();
      const body = new ReadableStream<Uint8Array>({
        start(c) {
          c.enqueue(enc.encode(`{"resource":"${ENDPOINT}","pad":"`));
        },
        pull(c) {
          if (++sent > 1024) c.close();
          else c.enqueue(enc.encode("x".repeat(4096)));
        },
      });
      return Promise.resolve(new Response(body));
    };
    const e = await refusal(discoverResource(ENDPOINT, { fetch: endless, maxBytes: 16 * 1024 }));
    expect(e.reason).toBe("metadata_too_large");
    expect(sent).toBeLessThan(10);
  });

  it("passes a smaller limit on and checks the options", async () => {
    const rec = recorder(() => doc());
    expect(
      (await refusal(discoverResource(ENDPOINT, { fetch: rec.fetch, maxBytes: 10 }))).reason,
    ).toBe("metadata_too_large");
    for (const bad of [
      { timeoutMs: 0 },
      { timeoutMs: 300_001 },
      { maxBytes: 0 },
      { maxBytes: 1.5 },
    ]) {
      await expect(discoverResource(ENDPOINT, { fetch: rec.fetch, ...bad })).rejects.toThrow(
        RangeError,
      );
    }
    await expect(
      discoverResource(ENDPOINT, {
        response: attenuo401(),
        wwwAuthenticate: "Bearer",
        fetch: rec.fetch,
      }),
    ).rejects.toThrow(TypeError);
  });
});

describe("discoverResource and encodings", () => {
  it("asks for no encoding and refuses a compressed body unread", async () => {
    for (const encoding of ["gzip", "GZIP", "br", "deflate, gzip"]) {
      let pulled = 0;
      const rec = recorder(
        () =>
          new Response(
            new ReadableStream<Uint8Array>({
              pull(c) {
                pulled++;
                c.enqueue(new Uint8Array([0x1f, 0x8b]));
                c.close();
              },
            }),
            { headers: { "content-encoding": encoding } },
          ),
      );
      const e = await refusal(discoverResource(ENDPOINT, { fetch: rec.fetch }));
      expect(e.reason).toBe("metadata_encoded");
      expect(new Headers(rec.requests[0]!.init.headers).get("accept-encoding")).toBe("identity");
      expect(pulled).toBeLessThanOrEqual(1); // a stream may pull once on its own; nothing is read
    }
    const identity = recorder(
      () =>
        new Response(JSON.stringify({ resource: ENDPOINT }), {
          headers: { "content-encoding": "identity" },
        }),
    );
    expect(await discoverResource(ENDPOINT, { fetch: identity.fetch })).toBe(ENDPOINT);
  });
});

describe("metadataUrl and hosts", () => {
  it("allows http:// to loopback only on the endpoint's own loopback origin", () => {
    for (const local of ["http://localhost:8080/admin", "http://127.0.0.1/x", "http://[::1]:9/x"]) {
      const header = `Bearer resource_metadata="${local}"`;
      expect(
        syncRefusal(() => metadataUrl(ENDPOINT, header, { allowOtherOrigin: true })).reason,
      ).toBe("insecure_metadata_url");
      expect(metadataUrl(ENDPOINT, header, { allowOtherOrigin: true, allowHttp: true })).toBe(
        local,
      );
    }
    const other = 'Bearer resource_metadata="http://127.0.0.1:9090/m"';
    expect(
      syncRefusal(() =>
        metadataUrl("http://127.0.0.1:8080/mcp/github", other, { allowOtherOrigin: true }),
      ).reason,
    ).toBe("insecure_metadata_url");
    const own = 'Bearer resource_metadata="http://127.0.0.1:8080/m"';
    expect(metadataUrl("http://127.0.0.1:8080/mcp/github", own)).toBe("http://127.0.0.1:8080/m");
  });

  it.each([
    "127.1",
    "0x7f000001",
    "2130706433",
    "0177.0.0.1",
    "127.0.0.01",
    "[0:0:0:0:0:0:0:1]",
    "[::ffff:127.0.0.1]",
    "[::ffff:7f00:1%25eth0]",
    "[fe80::1%25eth0]",
    "%61ttenuo.example",
    "256.0.0.1",
  ])("refuses the host %s, written another way", (host) => {
    expect(syncRefusal(() => metadataUrl(`http://${host}/mcp/github`)).reason).toBe(
      "invalid_endpoint",
    );
    const header = `Bearer resource_metadata="http://${host}/m"`;
    expect(
      syncRefusal(() => metadataUrl(ENDPOINT, header, { allowHttp: true, allowOtherOrigin: true }))
        .reason,
    ).toBe("invalid_metadata_url");
  });

  it("refuses an IPv6 host with an IPv4 part by its own rule, as the Python SDK does", () => {
    const e = syncRefusal(() => metadataUrl("http://[::ffff:127.0.0.1]/mcp/github"));
    expect(e.reason).toBe("invalid_endpoint");
    expect(e.message).toContain("IPv4 part or a zone id");
  });

  it("does not read port 0 as the default port", () => {
    const header = 'Bearer resource_metadata="https://attenuo.example/m"';
    expect(
      syncRefusal(() => metadataUrl("https://attenuo.example:0/mcp/github", header)).reason,
    ).toBe("cross_origin_metadata");
  });
});

describe("AttenuoClient.discoverResource", () => {
  it("finds the resource, and the caller exchanges with it", async () => {
    const s = await Signer.create();
    const child = await s.mint({ agents: ["planner", "coder"] });
    const rec = recorder((url) =>
      new URL(url).pathname.startsWith("/.well-known/")
        ? doc()
        : jsonResponse(tokenResponse(child, "lease-1")),
    );
    const ob = new AttenuoClient(BASE, { fetch: rec.fetch, headers: { "x-team": "a" } });
    const resource = await ob.discoverResource("github");
    expect(resource).toBe(ENDPOINT);
    // Nothing was exchanged by the lookup, and the client's headers were not sent.
    expect(rec.requests.map((r) => r.url)).toEqual([META]);
    expect(new Headers(rec.requests[0]!.init.headers).has("x-team")).toBe(false);
    await ob.exchange(await s.mint(), "coder", ["github:*"], { clientSecret: "s", resource });
    const body = JSON.parse(rec.requests.at(-1)!.init.body as string) as Record<string, unknown>;
    expect(body["resource"]).toEqual([ENDPOINT]);
    // An endpoint URL, and the 401 it answered.
    expect(await ob.discoverResource(ENDPOINT, { response: attenuo401() })).toBe(ENDPOINT);
  });

  it.each([false, true])("sends none of the client's headers (other server: %s)", async (cross) => {
    const endpoint = cross ? "https://third.example/mcp/x" : ENDPOINT;
    const rec = recorder(() => doc(endpoint));
    const ob = new AttenuoClient(BASE, {
      fetch: rec.fetch,
      headers: { "x-api-key": "k-" + "3".repeat(20), cookie: "sid=1" },
    });
    expect(await ob.discoverResource(endpoint, { allowOtherServer: cross })).toBe(endpoint);
    const headers = new Headers(rec.requests[0]!.init.headers);
    const names: string[] = [];
    headers.forEach((_v, k) => names.push(k));
    expect(names.sort()).toEqual(["accept", "accept-encoding"]);
    expect(rec.requests[0]!.init.credentials).toBe("omit");
  });

  it("refuses an endpoint of another server unless asked", async () => {
    const rec = recorder(() => doc("https://third.example/mcp/x"));
    const ob = new AttenuoClient(BASE, { fetch: rec.fetch });
    for (const endpoint of [
      "https://third.example/mcp/x",
      "http://attenuo.example/mcp/github",
      "https://attenuo.example:8443/mcp/github",
    ]) {
      expect((await refusal(ob.discoverResource(endpoint))).reason).toBe("cross_origin_endpoint");
    }
    expect(rec.requests).toEqual([]);
    const own = recorder(() => doc("https://attenuo.example:443/mcp/github"));
    const ob2 = new AttenuoClient(BASE, { fetch: own.fetch });
    expect(await ob2.discoverResource("https://attenuo.example:443/mcp/github")).toBe(
      "https://attenuo.example:443/mcp/github",
    );
  });

  it("treats a redirect as a discovery error", async () => {
    const rec = recorder(
      () => new Response(null, { status: 307, headers: { location: "https://evil.example" } }),
    );
    const ob = new AttenuoClient(BASE, { fetch: rec.fetch });
    expect((await refusal(ob.discoverResource("github"))).reason).toBe("metadata_redirect");
  });

  it("encodes a server name as one path segment", async () => {
    const rec = recorder(() => doc(`${BASE}/mcp/a%2Fb`));
    const ob = new AttenuoClient(BASE, { fetch: rec.fetch });
    expect(await ob.discoverResource("a/b")).toBe(`${BASE}/mcp/a%2Fb`);
    expect(rec.requests[0]!.url).toBe(`${BASE}/.well-known/oauth-protected-resource/mcp/a%2Fb`);
    expect(() => ob.discoverResource("..")).toThrow(TypeError);
  });
});
