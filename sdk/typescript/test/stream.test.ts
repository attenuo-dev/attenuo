/** Streamed `tools/call` answers: the SSE parser and `callToolStream`. */

import { describe, expect, it } from "vitest";
import {
  ApprovalRequiredError,
  AttenuoClient,
  AttenuoError,
  DEFAULT_MAX_EVENT_BYTES,
  DeniedError,
  RpcError,
  SseParser,
  type StreamEvent,
  TransportTimeoutError,
  UnauthorizedError,
} from "../src/index.js";
import { isEventStream, parseRpcAnswer, parseRpcBody, rpcBodyText } from "../src/wire.js";
import { jsonResponse, mockFetch } from "./helpers.js";

const URL_ = "http://ob.test";
type Json = Record<string, unknown>;
const SSE = { "content-type": "text/event-stream" };
const enc = new TextEncoder();

function event(msg: unknown, id?: string): string {
  return `${id === undefined ? "" : `id: ${id}\n`}event: message\ndata: ${JSON.stringify(msg)}\n\n`;
}

const progress = (n: number) => ({
  jsonrpc: "2.0",
  method: "notifications/progress",
  params: { progressToken: "t", progress: n, total: 2 },
});

const result = (text: string, id: number = 1) => ({
  jsonrpc: "2.0",
  id,
  result: { content: [{ type: "text", text }], isError: false },
});

const CUT_ID = "0b7c2f5e-9a41-4d3e-8f6a-2c1d5e7f9a30";
const CUT = {
  jsonrpc: "2.0",
  id: null,
  error: {
    code: -32001,
    message: "attenuo: unauthorized: stream ended: lease_revoked",
    data: { reason: "lease_revoked", decision_id: CUT_ID },
  },
};

function sse(body: string, headers: Record<string, string> = {}): Response {
  return new Response(body, { status: 200, headers: { ...SSE, ...headers } });
}

async function collect(it: AsyncIterable<StreamEvent>): Promise<StreamEvent[]> {
  const out: StreamEvent[] = [];
  for await (const ev of it) out.push(ev);
  return out;
}

async function collectUntilError(
  it: AsyncIterable<StreamEvent>,
): Promise<{ seen: StreamEvent[]; err: unknown }> {
  const seen: StreamEvent[] = [];
  try {
    for await (const ev of it) seen.push(ev);
  } catch (err) {
    return { seen, err };
  }
  throw new Error(`no error; got ${seen.length} events`);
}

function parseAll(body: Uint8Array, chunk?: number, limit = 1 << 20): [string, unknown][] {
  const p = new SseParser(limit);
  const out: [string, unknown][] = [];
  const step = chunk ?? Math.max(body.length, 1);
  for (let i = 0; i < body.length; i += step) {
    for (const e of p.feed(body.subarray(i, i + step))) out.push([e.data, e.lastEventId]);
  }
  p.close();
  return out;
}

const bytes = (...parts: (string | number[])[]) =>
  new Uint8Array(parts.flatMap((p) => (typeof p === "string" ? [...enc.encode(p)] : p)));

describe("SseParser", () => {
  it.each([undefined, 1, 2, 3, 7])(
    "handles line ends, comments, fields and split reads (chunk %s)",
    (chunk) => {
      const body = bytes(
        [0xef, 0xbb, 0xbf],
        ": a comment\r\n",
        "event: message\r\nid: 1\r\ndata: one\r\n\r\n", // CRLF
        "data: two\rdata:three\r\r", // CR, and no space after the colon
        "retry: 10\nid: 7\ndata:  four\nunknown: x\ndata\n\n", // LF; `data` with no colon
        "\n\n", // empty events dispatch nothing
        "id: 8\ndata: dropped, no blank line",
      );
      expect(parseAll(body, chunk)).toEqual([
        ["one", "1"],
        ["two\nthree", "1"], // the last event id carries over
        [" four\n", "7"],
      ]);
    },
  );

  it("counts a last line ended by a lone CR", () => {
    expect(parseAll(bytes("data: x\r\r"))).toEqual([["x", undefined]]);
    expect(parseAll(bytes("data: x\r"))).toEqual([]);
  });

  it("ignores an id with NUL", () => {
    expect(parseAll(bytes("id: 1\n\ndata: a\nid: b\0c\n\n"))).toEqual([["a", "1"]]);
  });

  it("refuses an oversized event", () => {
    const small = `data: ${"x".repeat(50)}\n\n`;
    expect(parseAll(bytes(small.repeat(3)), 5, 64)).toEqual(
      Array(3).fill(["x".repeat(50), undefined]),
    );
    expect(() =>
      parseAll(bytes(`data: ${"x".repeat(30)}\ndata: ${"y".repeat(30)}\n\n`), undefined, 64),
    ).toThrow(/over 64 bytes/);
    // A single line that never ends is refused as soon as it passes the limit.
    const p = new SseParser(64);
    expect(() => {
      for (let i = 0; i < 10; i++) Array.from(p.feed(bytes(`data: ${"z".repeat(10)}`)));
    }).toThrow(/over 64 bytes/);
  });

  it("refuses non-UTF-8", () => {
    expect(() => parseAll(bytes("data: ", [0xff], "\n\n"))).toThrow(/UTF-8/);
  });

  it("defaults to the proxy's bound", () => {
    expect(DEFAULT_MAX_EVENT_BYTES).toBe(16 * 1024 * 1024);
  });
});

describe("callToolStream", () => {
  it("yields progress, then the result, on the request callTool sends", async () => {
    const body = event(progress(1), "e1") + event(progress(2), "e2") + event(result("done"), "e3");
    const { fetch, calls } = mockFetch(() => sse(body, { "x-attenuo-decision-id": "dec-1" }));
    const ob = new AttenuoClient(URL_, { fetch });
    const events = await collect(
      ob.callToolStream(
        "TOK",
        "github",
        "read_file",
        { repo: "a/b" },
        { sessionId: "sess", approvalToken: "appr" },
      ),
    );
    const c = calls[0]!;
    expect(c.url.pathname).toBe("/mcp/github");
    expect(c.method).toBe("POST");
    expect(c.headers.get("authorization")).toBe("Bearer TOK");
    expect(c.headers.get("accept")).toBe("application/json, text/event-stream");
    expect(c.headers.get("mcp-session-id")).toBe("sess");
    expect(c.body).toEqual({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: {
        name: "read_file",
        arguments: { repo: "a/b" },
        _meta: { "dev.attenuo/approval": "appr" },
      },
    });
    expect(events.map((e) => e.method)).toEqual([
      "notifications/progress",
      "notifications/progress",
      undefined,
    ]);
    expect(events.slice(0, 2).map((e) => (e.message.params as Json).progress)).toEqual([1, 2]);
    expect(events.map((e) => e.lastEventId)).toEqual(["e1", "e2", "e3"]);
    expect(events.map((e) => e.isFinal)).toEqual([false, false, true]);
    expect(events.every((e) => e.decisionId === "dec-1")).toBe(true);
    expect(events[2]!.result?.text).toBe("done");
    expect(events[2]!.result?.decisionId).toBe("dec-1");
  });

  it("throws DeniedError when the proxy cuts the stream", async () => {
    const { fetch } = mockFetch(() =>
      sse(event(progress(1)) + event(CUT), { "x-attenuo-decision-id": "d" }),
    );
    const { seen, err } = await collectUntilError(
      new AttenuoClient(URL_, { fetch }).callToolStream("TOK", "github", "read_file"),
    );
    expect(seen.map((e) => e.method)).toEqual(["notifications/progress"]);
    expect(err).toBeInstanceOf(DeniedError);
    expect((err as DeniedError).reason).toBe("lease_revoked");
    expect((err as DeniedError).decisionId).toBe(CUT_ID);
    expect(String(err)).toMatch(/stream ended/);
  });

  it("a cut without a record has no decision id", async () => {
    const cut = { ...CUT, error: { ...CUT.error, data: { reason: "token_expired" } } };
    const { fetch } = mockFetch(() => sse(event(cut)));
    const { err } = await collectUntilError(
      new AttenuoClient(URL_, { fetch }).callToolStream("TOK", "github", "read_file"),
    );
    expect(err).toBeInstanceOf(DeniedError);
    expect((err as DeniedError).reason).toBe("token_expired");
    expect((err as DeniedError).decisionId).toBeUndefined();
  });

  it.each([
    "token_expired",
    "lease_revoked",
    "lease_expired",
    "lease_unknown",
    "chain_not_issued",
    "lease_error",
    "unauthorized",
  ])("a cut with the reason %s is a DeniedError", async (reason) => {
    const cut = { ...CUT, error: { ...CUT.error, data: { reason, decision_id: CUT_ID } } };
    const { fetch } = mockFetch(() => sse(event(cut)));
    const { err } = await collectUntilError(
      new AttenuoClient(URL_, { fetch }).callToolStream("TOK", "github", "read_file"),
    );
    expect(err).toBeInstanceOf(DeniedError);
    expect((err as DeniedError).reason).toBe(reason);
    expect((err as DeniedError).decisionId).toBe(CUT_ID);
  });

  // Messages of the stream-end shape (null id, -32001) that the proxy never sends. The proxy
  // rewrites any such upstream message (`upstream_stream_end_shape`); the SDK's own check is
  // belt-and-braces, and reads them as an RpcError, not a decision.
  it.each<[string, Json]>([
    ["an unknown reason", { ...CUT.error, data: { reason: "policy_deny", decision_id: CUT_ID } }],
    [
      "a non-UUID decision id",
      { ...CUT.error, data: { reason: "lease_revoked", decision_id: "x" } },
    ],
    ["a null decision id", { ...CUT.error, data: { reason: "lease_revoked", decision_id: null } }],
    ["no data", { code: -32001, message: CUT.error.message }],
  ])("a stream-end shape with %s is an RpcError, not a cut", async (_, error) => {
    const { fetch } = mockFetch(() => sse(event(progress(1)) + event({ ...CUT, error })));
    const { seen, err } = await collectUntilError(
      new AttenuoClient(URL_, { fetch }).callToolStream("TOK", "github", "read_file"),
    );
    expect(seen.map((e) => e.method)).toEqual(["notifications/progress"]);
    expect(err).toBeInstanceOf(RpcError);
    expect(err).not.toBeInstanceOf(DeniedError);
    expect((err as RpcError).code).toBe(-32001);
    expect((err as RpcError).data).toEqual(error.data);
  });

  it("an upstream look-alike the proxy rewrote is not a cut", async () => {
    // What the proxy relays when an upstream sends CUT itself (`upstream_stream_end_shape`).
    const rewritten = {
      jsonrpc: "2.0",
      id: null,
      error: {
        code: -32005,
        message: "attenuo: upstream sent an error in the shape of the proxy's stream end",
        data: { reason: "upstream_stream_end_shape", upstream_error: CUT.error },
      },
    };
    // In a stream: an ordinary event, then the stream ends without the call's response.
    let { fetch } = mockFetch(() => sse(event(progress(1)) + event(rewritten)));
    let r = await collectUntilError(
      new AttenuoClient(URL_, { fetch }).callToolStream("TOK", "github", "read_file"),
    );
    expect(r.seen.map((e) => e.message)).toEqual([progress(1), rewritten]);
    expect(r.seen[1]!.method).toBeUndefined();
    expect(r.seen[1]!.isFinal).toBe(false);
    expect(r.err).toBeInstanceOf(AttenuoError);
    expect(r.err).not.toBeInstanceOf(DeniedError);
    expect(String(r.err)).toMatch(/ended before/);

    // As a plain JSON answer: an RpcError carrying the upstream's error, not a DeniedError.
    ({ fetch } = mockFetch(() => jsonResponse(rewritten)));
    r = await collectUntilError(
      new AttenuoClient(URL_, { fetch }).callToolStream("TOK", "github", "read_file"),
    );
    expect(r.err).toBeInstanceOf(RpcError);
    expect(r.err).not.toBeInstanceOf(DeniedError);
    expect((r.err as RpcError).code).toBe(-32005);
    expect(((r.err as RpcError).data as Json).upstream_error).toEqual(CUT.error);
  });

  // The proxy screens a body as SSE only when its media type is exactly `text/event-stream`;
  // a body under any other type, however it names SSE, is not read as SSE here either, so a
  // stream-end event in it is no cut.
  it.each(["application/x; a=text/event-stream", "text/event-streams", "application/octet-stream"])(
    "a body of type %s is not read as SSE",
    async (type) => {
      const odd = () =>
        new Response(event(CUT), {
          status: 200,
          headers: { "content-type": type, "x-attenuo-decision-id": CUT_ID },
        });
      let { fetch } = mockFetch(odd);
      const r = await collectUntilError(
        new AttenuoClient(URL_, { fetch }).callToolStream("TOK", "github", "read_file"),
      );
      expect(r.err).toBeInstanceOf(AttenuoError);
      expect(r.err).not.toBeInstanceOf(DeniedError);
      expect(r.err).not.toBeInstanceOf(UnauthorizedError);
      ({ fetch } = mockFetch(odd));
      const err = await new AttenuoClient(URL_, { fetch })
        .callTool("TOK", "github", "read_file")
        .catch((e: unknown) => e);
      expect(err).toBeInstanceOf(AttenuoError);
      expect(err).not.toBeInstanceOf(UnauthorizedError);
      expect(String(err)).toMatch(/no JSON-RPC response/);
    },
  );

  it("frames an SSE body as the proxy frames it", () => {
    // A bare CR ends a line, and CR CR an event, as the proxy reads them: the two halves of
    // this message are two events the proxy screened apart, and neither is a message.
    const split = 'data: {"jsonrpc":"2.0","id":null,\r\r"error":{"code":-32001,"message":"m"}}\n\n';
    expect(parseRpcBody(split, true)).toBeUndefined();
    // CR, LF and CRLF line ends in one body; a `data` line with no colon is an empty line of
    // data.
    const mixed = 'data: {"jsonrpc":"2.0",\rdata\r\ndata: "id":1,"result":{"a":2}}\r\r';
    expect(parseRpcBody(mixed, true)).toEqual({ jsonrpc: "2.0", id: 1, result: { a: 2 } });
  });

  it("drops one leading byte order mark, as the proxy does, and no more", async () => {
    // A second mark starts the first field's name, which is then no field: the stream-end
    // shape behind it is not read, by the streaming parser or by `rpcBodyText` and
    // `parseRpcBody`. (`Response.text()` in Node drops two marks, so it is not used.)
    const end = {
      jsonrpc: "2.0",
      id: null,
      error: { code: -32001, message: "m", data: { reason: "lease_revoked" } },
    };
    const bom = [0xef, 0xbb, 0xbf];
    const body = enc.encode(`data: ${JSON.stringify(end)}\n\n`);
    for (const [boms, read] of [
      [0, true],
      [1, true],
      [2, false],
      [3, false],
    ] as const) {
      const bytes = new Uint8Array([...Array<number[]>(boms).fill(bom).flat(), ...body]);
      for (const chunk of [undefined, 1, 2, 4]) {
        expect(parseAll(bytes, chunk).length > 0, `${boms} ${chunk}`).toBe(read);
      }
      const text = await rpcBodyText(new Response(bytes, { headers: SSE }));
      expect(parseRpcBody(text, true) !== undefined, `${boms}`).toBe(read);
    }
    // A mark that opens a later event is not dropped.
    const later = new Uint8Array([...bom, ...enc.encode("data: 1\n\n"), ...bom, ...body]);
    expect(parseAll(later)).toEqual([["1", undefined]]);
    expect(parseRpcBody(await rpcBodyText(new Response(later)), true)).toBeUndefined();
    // Through `callTool`: behind one mark the proxy's cut is read; behind two it is no message.
    for (const [boms, cut] of [
      [1, true],
      [2, false],
    ] as const) {
      const { fetch } = mockFetch(
        () =>
          new Response(
            new Uint8Array([
              ...Array<number[]>(boms).fill(bom).flat(),
              ...enc.encode(`data: ${JSON.stringify(CUT)}\n\n`),
            ]),
            {
              status: 200,
              headers: { ...SSE, "x-attenuo-decision-id": CUT_ID },
            },
          ),
      );
      const err = await new AttenuoClient(URL_, { fetch })
        .callTool("TOK", "github", "read_file")
        .catch((e: unknown) => e);
      expect(err instanceof UnauthorizedError, `${boms}`).toBe(cut);
      expect(err).toBeInstanceOf(AttenuoError);
    }
  });

  it("reads a body as an answer only under application/json or text/event-stream", async () => {
    const answer = JSON.stringify(result("planted"));
    const types = ["text/plain", "application/octet-stream", "application/jsonx", "text/json"];
    for (const t of [...types, undefined]) {
      expect(parseRpcAnswer(answer, t, 1), `${t}`).toBeUndefined();
    }
    for (const t of ["application/json", " Application/JSON ; charset=utf-8"]) {
      expect(parseRpcAnswer(answer, t, 1)).toEqual(result("planted"));
    }
    // Through `callTool`, `202` and `200`: a planted answer under another type is no answer.
    for (const status of [200, 202]) {
      for (const t of [...types, undefined]) {
        const headers: Record<string, string> = t === undefined ? {} : { "content-type": t };
        const { fetch } = mockFetch(() => new Response(answer, { status, headers }));
        const err = await new AttenuoClient(URL_, { fetch })
          .callTool("TOK", "github", "read_file")
          .catch((e: unknown) => e);
        expect(err, `${status} ${t}`).toBeInstanceOf(AttenuoError);
        expect(String(err)).toMatch(/no JSON-RPC response/);
      }
    }
  });

  it("refuses a JSON body that opens with a byte order mark, as the proxy does", async () => {
    const answer = JSON.stringify(result("x"));
    expect(parseRpcBody("\ufeff" + answer, false, 1)).toBeUndefined();
    expect(parseRpcBody(answer, false, 1)).toEqual(result("x"));
    const bytes = new Uint8Array([0xef, 0xbb, 0xbf, ...enc.encode(answer)]);
    const { fetch } = mockFetch(
      () => new Response(bytes, { headers: { "content-type": "application/json" } }),
    );
    const err = await new AttenuoClient(URL_, { fetch })
      .callTool("TOK", "github", "read_file")
      .catch((e: unknown) => e);
    expect(err).toBeInstanceOf(AttenuoError);
  });

  it("reads SSE by its exact media type, in any case and with parameters", () => {
    for (const t of ["text/event-stream", " TEXT/Event-Stream ; charset=utf-8"]) {
      expect(isEventStream(t)).toBe(true);
    }
    for (const t of [
      "application/x; a=text/event-stream",
      "text/event-streams",
      "application/json",
      "",
      null,
      undefined,
    ]) {
      expect(isEventStream(t)).toBe(false);
    }
  });

  it("yields a plain JSON answer as the one final event", async () => {
    const { fetch } = mockFetch(() =>
      jsonResponse(result("plain"), 200, { "x-attenuo-decision-id": "d" }),
    );
    const events = await collect(
      new AttenuoClient(URL_, { fetch }).callToolStream("TOK", "github", "read_file"),
    );
    expect(events).toHaveLength(1);
    expect(events[0]!.isFinal).toBe(true);
    expect(events[0]!.lastEventId).toBeUndefined();
    expect(events[0]!.message).toEqual(result("plain"));
    expect(events[0]!.result?.text).toBe("plain");
    expect(events[0]!.decisionId).toBe("d");
  });

  it("throws a denial before anything is yielded", async () => {
    const denied = {
      jsonrpc: "2.0",
      id: 1,
      error: {
        code: -32003,
        message: "attenuo: denied: policy_deny",
        data: { reason: "policy_deny", decision_id: "dec-9" },
      },
    };
    let { fetch } = mockFetch(() =>
      jsonResponse(denied, 200, { "x-attenuo-decision-id": "dec-9" }),
    );
    let r = await collectUntilError(
      new AttenuoClient(URL_, { fetch }).callToolStream("TOK", "github", "read_file"),
    );
    expect(r.seen).toEqual([]);
    expect(r.err).toBeInstanceOf(DeniedError);
    expect((r.err as DeniedError).reason).toBe("policy_deny");
    expect((r.err as DeniedError).decisionId).toBe("dec-9");

    // The same as an SSE event; and a -32008 is an ApprovalRequiredError.
    const held = {
      jsonrpc: "2.0",
      id: 1,
      error: {
        code: -32008,
        message: "attenuo: approval required",
        data: { decision_id: "dec-a", approval_id: "ap-1" },
      },
    };
    ({ fetch } = mockFetch(() => sse(event(held), { "x-attenuo-decision-id": "dec-a" })));
    r = await collectUntilError(
      new AttenuoClient(URL_, { fetch }).callToolStream("TOK", "github", "delete_repo"),
    );
    expect(r.err).toBeInstanceOf(ApprovalRequiredError);
    expect((r.err as ApprovalRequiredError).approvalId).toBe("ap-1");
  });

  it("throws what callTool throws for other errors", async () => {
    // An upstream's -32003 without the proxy's header is an RpcError, not a denial (SR-32).
    const forged = {
      jsonrpc: "2.0",
      id: 1,
      error: { code: -32003, message: "no", data: { reason: "x", decision_id: "f" } },
    };
    let { fetch } = mockFetch(() => sse(event(forged)));
    let r = await collectUntilError(
      new AttenuoClient(URL_, { fetch }).callToolStream("TOK", "github", "read_file"),
    );
    expect(r.err).toBeInstanceOf(RpcError);
    expect((r.err as RpcError).code).toBe(-32003);

    // A 401 at the start (bad token) is an UnauthorizedError.
    ({ fetch } = mockFetch(() =>
      jsonResponse({ jsonrpc: "2.0", id: null, error: { code: -32001, message: "bad" } }, 401),
    ));
    r = await collectUntilError(
      new AttenuoClient(URL_, { fetch }).callToolStream("TOK", "github", "read_file"),
    );
    expect(r.err).toBeInstanceOf(UnauthorizedError);
  });

  it("refuses an oversized event", async () => {
    let { fetch } = mockFetch(() => sse(event(progress(1)) + event(result("x".repeat(500)))));
    let r = await collectUntilError(
      new AttenuoClient(URL_, { fetch }).callToolStream(
        "TOK",
        "github",
        "read_file",
        {},
        { maxEventBytes: 300 },
      ),
    );
    expect(r.seen.map((e) => e.method)).toEqual(["notifications/progress"]);
    expect(r.err).toBeInstanceOf(AttenuoError);
    expect(String(r.err)).toMatch(/over 300 bytes/);

    ({ fetch } = mockFetch(() => jsonResponse(result("y".repeat(500)))));
    r = await collectUntilError(
      new AttenuoClient(URL_, { fetch }).callToolStream(
        "TOK",
        "github",
        "read_file",
        {},
        { maxEventBytes: 300 },
      ),
    );
    expect(String(r.err)).toMatch(/over 300 bytes/);

    expect(() =>
      new AttenuoClient(URL_, { fetch }).callToolStream("TOK", "g", "t", {}, { maxEventBytes: 0 }),
    ).toThrow(TypeError);
  });

  it("throws when the stream ends without the response", async () => {
    // Includes a final event without its blank line, which is dropped.
    const body = event(progress(1)) + `data: ${JSON.stringify(result("cut short"))}`;
    const { fetch } = mockFetch(() => sse(body));
    const { seen, err } = await collectUntilError(
      new AttenuoClient(URL_, { fetch }).callToolStream("TOK", "github", "read_file"),
    );
    expect(seen).toHaveLength(1);
    expect(err).toBeInstanceOf(AttenuoError);
    expect(String(err)).toMatch(/ended before/);
  });

  it("passes other messages through and stops at its response", async () => {
    const request = { jsonrpc: "2.0", id: "srv-1", method: "sampling/createMessage", params: {} };
    const body =
      event(request) +
      event(result("for another", 99)) +
      event(result("mine")) +
      event(progress(9));
    const { fetch } = mockFetch(() => sse(body));
    const events = await collect(
      new AttenuoClient(URL_, { fetch }).callToolStream("TOK", "github", "read_file"),
    );
    expect(events.map((e) => e.message.id)).toEqual(["srv-1", 99, 1]);
    expect(events[2]!.result?.text).toBe("mine");
  });

  it("takes only its own numeric id as the answer, as the proxy matches it", async () => {
    // Written as raw text: `true` and `"1"` are not request 1; `1.0` is.
    const answer = (id: string, text: string) =>
      `data: {"jsonrpc":"2.0","id":${id},"result":{"content":[{"type":"text","text":"${text}"}]}}\n\n`;
    const body =
      answer("true", "bool") +
      answer('"1"', "string") +
      answer("1.0", "mine") +
      answer("1", "late");
    const { fetch } = mockFetch(() => sse(body));
    const events = await collect(
      new AttenuoClient(URL_, { fetch }).callToolStream("TOK", "github", "read_file"),
    );
    expect(events.map((e) => e.message.id)).toEqual([true, "1", 1]);
    expect(events.map((e) => e.isFinal)).toEqual([false, false, true]);
    expect(events[2]!.result?.text).toBe("mine");
  });

  // An error that names no request. The proxy records it as text of the upstream before it
  // relays it, or sends a `label_error` in its place (JSON) or nothing (an event).
  const noId = { jsonrpc: "2.0", error: { code: -32000, message: "stray" } };
  const strays: [string, unknown][] = [
    ["a null id", { ...noId, id: null }],
    ["no id", noId],
  ];

  it.each(strays)("does not end the stream on an error with %s", async (_, stray) => {
    const { fetch } = mockFetch(() => sse(event(stray) + event(result("mine"))));
    const events = await collect(
      new AttenuoClient(URL_, { fetch }).callToolStream("TOK", "github", "read_file"),
    );
    expect(events.map((e) => e.isFinal)).toEqual([false, true]);
    expect(events[0]!.message).toEqual(stray);
    expect(events[1]!.result?.text).toBe("mine");
  });

  it.each(strays)("throws an error with %s as the upstream's own", async (_, stray) => {
    const answers = [
      () => jsonResponse(stray),
      () => sse(event(stray)),
      () => sse(event(stray) + event(result("mine"))),
    ];
    for (const answer of answers) {
      const { fetch } = mockFetch(answer);
      const err = await new AttenuoClient(URL_, { fetch })
        .callTool("TOK", "github", "read_file")
        .catch((e: unknown) => e);
      expect(err).toBeInstanceOf(RpcError);
      expect(err).not.toBeInstanceOf(DeniedError);
      expect((err as RpcError).code).toBe(-32000);
      expect((err as RpcError).message).toContain("stray");
    }
  });

  it("throws for what stands in for a withheld error without an id", async () => {
    const denial = {
      jsonrpc: "2.0",
      id: 1,
      error: {
        code: -32003,
        message: "attenuo: denied: label_error",
        data: { reason: "label_error", decision_id: CUT_ID },
      },
    };
    const json = mockFetch(() => jsonResponse(denial, 200, { "x-attenuo-decision-id": CUT_ID }));
    const err = await new AttenuoClient(URL_, { fetch: json.fetch })
      .callTool("TOK", "github", "read_file")
      .catch((e: unknown) => e);
    expect(err).toBeInstanceOf(DeniedError);
    expect((err as DeniedError).reason).toBe("label_error");
    const empty = mockFetch(() => sse(""));
    await expect(
      new AttenuoClient(URL_, { fetch: empty.fetch }).callTool("TOK", "github", "read_file"),
    ).rejects.toThrow(/no JSON-RPC response/);
  });

  it("throws for a missing token at the call", () => {
    expect(() => new AttenuoClient(URL_).callToolStream(undefined, "github", "read_file")).toThrow(
      /token/,
    );
  });

  it("yields each event as it arrives and closes the body on an early break", async () => {
    const body = enc.encode(event(progress(1)) + event(progress(2)) + event(result("ok")));
    let sent = 0;
    let cancelled = false;
    const stream = () =>
      new ReadableStream<Uint8Array>({
        pull(ctl) {
          if (sent * 5 >= body.length) return ctl.close();
          ctl.enqueue(body.slice(sent * 5, sent * 5 + 5));
          sent++;
        },
        cancel() {
          cancelled = true;
        },
      });
    const { fetch } = mockFetch(() => new Response(stream(), { headers: SSE }));
    const ob = new AttenuoClient(URL_, { fetch });
    const at: number[] = [];
    for await (const ev of ob.callToolStream("TOK", "github", "read_file")) {
      expect(ev.message.jsonrpc).toBe("2.0");
      at.push(sent);
    }
    expect(at).toHaveLength(3);
    expect(at[0]!).toBeLessThan(at[1]!);
    expect(at[1]!).toBeLessThan(at[2]!);

    sent = 0;
    for await (const ev of ob.callToolStream("TOK", "github", "read_file")) {
      expect(ev.method).toBe("notifications/progress");
      break;
    }
    expect(cancelled).toBe(true);
  });

  it("aborts a stream that goes quiet for longer than the timeout", async () => {
    const { fetch } = mockFetch(
      (_seen) =>
        new Response(
          new ReadableStream<Uint8Array>({
            start(ctl) {
              ctl.enqueue(enc.encode(event(progress(1))));
            },
          }),
          { headers: SSE },
        ),
    );
    // The mock ignores the signal, so wire it to the body as fetch would.
    const signalled: typeof fetch = async (input, init) => {
      const res = await fetch(input, init);
      const reader = res.body!.getReader();
      const body = new ReadableStream<Uint8Array>({
        async pull(ctl) {
          const aborted = new Promise<never>((_, fail) =>
            init?.signal?.addEventListener("abort", () => fail(init.signal!.reason), {
              once: true,
            }),
          );
          const { done, value } = await Promise.race([reader.read(), aborted]);
          if (done) ctl.close();
          else ctl.enqueue(value);
        },
      });
      return new Response(body, { headers: res.headers });
    };
    const ob = new AttenuoClient(URL_, { fetch: signalled, timeoutMs: 50 });
    const { seen, err } = await collectUntilError(ob.callToolStream("TOK", "github", "read_file"));
    expect(seen).toHaveLength(1);
    // The client's own timer: a TransportTimeoutError around the abort reason (K-12).
    expect(err).toBeInstanceOf(TransportTimeoutError);
    expect((err as Error).message).toContain("no data within 50ms");
    expect(((err as TransportTimeoutError).cause as Error).name).toBe("TimeoutError");

    // The caller's own abort mid-stream is thrown as it came, not as a timeout.
    const ctl = new AbortController();
    const reason = new DOMException("stop", "AbortError");
    const ob2 = new AttenuoClient(URL_, { fetch: signalled, timeoutMs: 5000 });
    const run = collectUntilError(
      ob2.callToolStream("TOK", "github", "read_file", {}, { signal: ctl.signal }),
    );
    setTimeout(() => ctl.abort(reason), 30);
    const aborted = await run;
    expect(aborted.seen).toHaveLength(1);
    expect(aborted.err).toBe(reason);
  });

  /** A body that sends `head` and then a keep-alive comment every 20 ms until it is aborted. */
  function keepAlives(head: string, closed: { value: boolean }): typeof fetch {
    return async (_input, init) => {
      const signal = init?.signal;
      let tick: ReturnType<typeof setInterval> | undefined;
      const body = new ReadableStream<Uint8Array>({
        start(ctl) {
          ctl.enqueue(enc.encode(head));
          tick = setInterval(() => ctl.enqueue(enc.encode(":\n\n")), 20);
          signal?.addEventListener(
            "abort",
            () => {
              clearInterval(tick);
              closed.value = true;
              ctl.error(signal.reason);
            },
            { once: true },
          );
        },
        cancel() {
          clearInterval(tick);
          closed.value = true;
        },
      });
      return new Response(body, { headers: SSE });
    };
  }

  it("ends a keep-alive-only stream at the deadline sr82", async () => {
    const closed = { value: false };
    // The idle timeout (50 ms) never fires: a keep-alive comes every 20 ms.
    const ob = new AttenuoClient(URL_, {
      fetch: keepAlives(event(progress(1)), closed),
      timeoutMs: 50,
    });
    const start = Date.now();
    const { seen, err } = await collectUntilError(
      ob.callToolStream("TOK", "github", "read_file", {}, { deadlineMs: 200 }),
    );
    const elapsed = Date.now() - start;
    expect(seen).toHaveLength(1);
    expect(err).toBeInstanceOf(AttenuoError);
    expect(err).toBeInstanceOf(TransportTimeoutError);
    expect((err as Error).message).toContain("stream deadline of 200ms elapsed");
    expect(elapsed).toBeGreaterThanOrEqual(190);
    expect(elapsed).toBeLessThan(800);
    expect(closed.value).toBe(true);
  });

  it("leaves a stream that ends before the deadline alone sr82", async () => {
    const { fetch } = mockFetch(() => sse(event(progress(1)) + event(result("ok"))));
    const ob = new AttenuoClient(URL_, { fetch });
    const events = await collect(
      ob.callToolStream("TOK", "github", "read_file", {}, { deadlineMs: 5000 }),
    );
    expect(events).toHaveLength(2);
    expect(events[1]!.result?.text).toBe("ok");
  });

  it("refuses an invalid deadline at the call sr82", () => {
    const ob = new AttenuoClient(URL_, { fetch: mockFetch(() => sse("")).fetch });
    for (const deadlineMs of [0, -1, Number.NaN, Number.POSITIVE_INFINITY, 2 ** 31]) {
      expect(() => ob.callToolStream("TOK", "github", "read_file", {}, { deadlineMs })).toThrow(
        RangeError,
      );
    }
  });
});
