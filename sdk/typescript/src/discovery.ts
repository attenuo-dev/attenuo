/**
 * Find the RFC 8707 `resource` to ask for, from an MCP endpoint's challenge and its RFC 9728
 * metadata (ADR-0031, ADR-0032).
 *
 * attenuo's `401` on `/mcp/<server>` names the endpoint's Protected Resource Metadata in a
 * `resource_metadata` parameter of its `WWW-Authenticate` challenge (RFC 9728 §5.1). The
 * document's `resource` member is the exact value to pass as `resource` to `exchange`, so that
 * the new token is bound to that endpoint.
 *
 * `discoverResource` reads the challenge, fetches the document and checks it, and returns that
 * value. Everything it reads from the network is treated as untrusted: the challenge is parsed
 * as RFC 9110 §11.6.1 says, the metadata URL must be `https://` (or `http://` to a loopback
 * address that is the endpoint's own origin) on the endpoint's origin unless the caller
 * allows otherwise, no redirect is followed, a compressed body is refused, the body is read
 * up to a limit within one deadline, and its `resource` must be the
 * endpoint, byte for byte (RFC 9728 §3.3). It is a helper the caller invokes: no client of the
 * SDK calls it on its own, and nothing here mints, exchanges or replaces a token.
 */

import { AttenuoError } from "./errors.js";
import type { FetchLike } from "./http.js";
import { parseJson } from "./jcs.js";

/** Most bytes read from a metadata document by default. */
export const DEFAULT_MAX_METADATA_BYTES = 64 * 1024;
/** Milliseconds the metadata request may take by default, its answer included. */
export const DEFAULT_DISCOVERY_TIMEOUT_MS = 10_000;
/** Longest `WWW-Authenticate` value read, all fields together, in characters. */
export const MAX_CHALLENGE_LENGTH = 16 * 1024;
const WELL_KNOWN = "/.well-known/oauth-protected-resource";
const SCHEMES = new Set(["bearer", "dpop"]);
const TCHAR = /[!#$%&'*+\-.^_`|~0-9A-Za-z]/;
const TOKEN68 = /[-._~+/0-9A-Za-z]/;

/**
 * The resource could not be found, or what the network said was not used. `reason` is a stable
 * code: `invalid_endpoint`, `cross_origin_endpoint` (from `AttenuoClient.discoverResource`
 * only), `malformed_challenge`, `conflicting_metadata`, `invalid_metadata_url`,
 * `insecure_metadata_url`, `cross_origin_metadata`, `metadata_unreachable`,
 * `metadata_redirect`, `metadata_status`, `metadata_encoded`, `metadata_too_large`,
 * `metadata_not_json`, `metadata_invalid` or `metadata_resource_mismatch`. The message never
 * quotes the document, and quotes from a challenge or a `resource` only a short, escaped part.
 */
export class ResourceDiscoveryError extends AttenuoError {
  constructor(
    readonly reason: string,
    message: string,
  ) {
    super(`${reason}: ${message}`);
  }
}

/** One challenge of a `WWW-Authenticate` field: its scheme as sent, its parameters with names
 * in lower case and values unquoted (an object with no prototype), or its token68. */
export interface Challenge {
  scheme: string;
  params: Record<string, string>;
  token68?: string;
}

function shown(value: string, limit = 120): string {
  return JSON.stringify(value.slice(0, limit)) + (value.length > limit ? "..." : "");
}

class Parser {
  i = 0;
  constructor(readonly s: string) {}

  fail(why: string): ResourceDiscoveryError {
    return new ResourceDiscoveryError(
      "malformed_challenge",
      `WWW-Authenticate ${why} at ${this.i}: ${shown(this.s)}`,
    );
  }

  ws(): void {
    while (this.s[this.i] === " " || this.s[this.i] === "\t") this.i++;
  }

  peek(): string {
    return this.s[this.i] ?? "";
  }

  run(re: RegExp, from = this.i): number {
    let j = from;
    while (j < this.s.length && re.test(this.s[j]!)) j++;
    return j;
  }

  token(): string {
    const start = this.i;
    this.i = this.run(TCHAR);
    return this.s.slice(start, this.i);
  }

  quoted(): string {
    this.i++; // the opening quote
    let out = "";
    while (this.i < this.s.length) {
      let c = this.s[this.i]!;
      if (c === '"') {
        this.i++;
        return out;
      }
      if (c === "\\") {
        this.i++;
        if (this.i >= this.s.length) break;
        c = this.s[this.i]!;
      }
      const code = c.charCodeAt(0);
      if (c !== "\t" && (code < 0x20 || code === 0x7f)) {
        throw this.fail("has a control character in a quoted string");
      }
      out += c;
      this.i++;
    }
    throw this.fail("has an unterminated quoted string");
  }

  /** Is a `name = value` parameter next, and not a new challenge's scheme or a token68? */
  isParamAhead(): boolean {
    let j = this.run(TCHAR);
    if (j === this.i) return false;
    while (this.s[j] === " " || this.s[j] === "\t") j++;
    if (this.s[j] !== "=") return false;
    j++;
    while (this.s[j] === " " || this.s[j] === "\t") j++;
    const next = this.s[j];
    return next !== undefined && (next === '"' || TCHAR.test(next));
  }

  /** Skip one or more list separators; true when there was at least one. */
  comma(): boolean {
    let seen = false;
    for (;;) {
      this.ws();
      if (this.peek() !== ",") return seen;
      this.i++;
      seen = true;
    }
  }

  challenges(): Challenge[] {
    const out: Challenge[] = [];
    this.comma();
    while (this.i < this.s.length) {
      const scheme = this.token();
      if (!scheme) throw this.fail("has no auth-scheme");
      // No prototype: a parameter named `constructor` or `__proto__` is only a parameter.
      const params = Object.create(null) as Record<string, string>;
      let token68: string | undefined;
      const hadSpace = this.peek() === " " || this.peek() === "\t";
      this.ws();
      if (hadSpace && this.peek() !== "" && this.peek() !== ",") {
        if (this.isParamAhead()) {
          for (;;) {
            const name = this.token().toLowerCase();
            this.ws();
            if (this.peek() !== "=") throw this.fail("has a parameter without '='");
            this.i++;
            this.ws();
            const value = this.peek() === '"' ? this.quoted() : this.token();
            if (Object.prototype.hasOwnProperty.call(params, name)) {
              throw this.fail(`repeats the parameter ${JSON.stringify(name)}`);
            }
            params[name] = value;
            const save = this.i;
            if (!this.comma()) {
              if (this.i < this.s.length) throw this.fail("has text after a parameter");
              break;
            }
            if (!this.isParamAhead()) {
              this.i = save;
              this.comma();
              break;
            }
          }
        } else {
          const start = this.i;
          this.i = this.run(TOKEN68);
          while (this.s[this.i] === "=") this.i++;
          token68 = this.s.slice(start, this.i);
          if (!token68) throw this.fail("has neither a token68 nor a parameter");
          if (!this.comma() && this.i < this.s.length) throw this.fail("has text after a token68");
        }
      } else if (!this.comma() && this.i < this.s.length) {
        throw this.fail("has text after an auth-scheme");
      }
      const c: Challenge = { scheme, params };
      if (token68 !== undefined) c.token68 = token68;
      out.push(c);
    }
    return out;
  }
}

/**
 * The challenges in `WWW-Authenticate` field values (one string, or one per field), in order.
 * Throws `ResourceDiscoveryError` `malformed_challenge` for a value that is not RFC 9110
 * `#challenge`, or when the values are longer than `MAX_CHALLENGE_LENGTH` together. A
 * `Headers.get` value, which joins several fields with `, `, parses the same as the fields.
 */
export function parseChallenges(values: string | readonly string[]): Challenge[] {
  const fields = typeof values === "string" ? [values] : [...values];
  if (fields.reduce((n, f) => n + f.length, 0) > MAX_CHALLENGE_LENGTH) {
    throw new ResourceDiscoveryError(
      "malformed_challenge",
      `WWW-Authenticate is longer than ${MAX_CHALLENGE_LENGTH} characters`,
    );
  }
  return fields.flatMap((f) => {
    if (typeof f !== "string") throw new TypeError("WWW-Authenticate values must be strings");
    return new Parser(f).challenges();
  });
}

function namedMetadataUrl(challenges: Challenge[]): string | undefined {
  const urls = new Set<string>();
  for (const c of challenges) {
    const url = c.params["resource_metadata"];
    if (SCHEMES.has(c.scheme.toLowerCase()) && url !== undefined) urls.add(url);
  }
  if (urls.size > 1) {
    throw new ResourceDiscoveryError(
      "conflicting_metadata",
      `the challenges name ${urls.size} different resource_metadata URLs`,
    );
  }
  return [...urls][0];
}

interface Split {
  origin: string;
  host: string;
  scheme: string;
  path: string;
  query: string;
}

/** `url` split, refused with `reason` when it is not an absolute `http(s)` URL of visible
 * ASCII with a host and no userinfo or fragment. */
function split(url: string, what: string, reason: string): Split {
  if (!url || ![...url].every((c) => c.charCodeAt(0) >= 0x21 && c.charCodeAt(0) <= 0x7e)) {
    throw new ResourceDiscoveryError(
      reason,
      `${what} ${shown(url)} is empty or holds a space, a control or non-ASCII`,
    );
  }
  let u: URL;
  try {
    u = new URL(url);
  } catch {
    throw new ResourceDiscoveryError(reason, `${what} ${shown(url)} is not a URL`);
  }
  if ((u.protocol !== "http:" && u.protocol !== "https:") || !u.hostname) {
    throw new ResourceDiscoveryError(reason, `${what} ${shown(url)} is not an http(s) URL`);
  }
  // The WHATWG parser accepts `https:/host` and `https:host`; a URL here has `//`.
  if (!/^https?:\/\//i.test(url)) {
    throw new ResourceDiscoveryError(reason, `${what} ${shown(url)} is not an absolute URL`);
  }
  if (u.username || u.password || url.slice(0, url.indexOf("/", 8) >>> 0).includes("@")) {
    throw new ResourceDiscoveryError(reason, `${what} ${shown(url)} holds userinfo`);
  }
  if (url.includes("#")) {
    throw new ResourceDiscoveryError(reason, `${what} ${shown(url)} has a fragment`);
  }
  // The path as written (the WHATWG parser would resolve `..` and add a `/`).
  const afterScheme = url.indexOf("//") + 2;
  // The host as written. The WHATWG parser rewrites `127.1`, `0x7f000001`, `2130706433`,
  // `%61` and long IPv6 forms; such a host is refused, as the Python SDK refuses it.
  const authorityEnd = url.slice(afterScheme).search(/[/?#]/);
  const authority = url.slice(
    afterScheme,
    authorityEnd < 0 ? url.length : afterScheme + authorityEnd,
  );
  const written = (
    authority.startsWith("[")
      ? authority.slice(0, authority.indexOf("]") + 1)
      : authority.replace(/:[^:]*$/, "")
  ).toLowerCase();
  const bare = written.replace(/^\[|\]$/g, "");
  const problem =
    hostProblem(bare) ?? (written !== u.hostname ? "is not written the one plain way" : undefined);
  if (problem !== undefined) {
    throw new ResourceDiscoveryError(reason, `the host of ${what} ${shown(url)} ${problem}`);
  }
  const slash = url.indexOf("/", afterScheme);
  const queryAt = url.indexOf("?", afterScheme);
  const end = queryAt < 0 ? url.length : queryAt;
  const path = slash < 0 || (queryAt >= 0 && slash > queryAt) ? "" : url.slice(slash, end);
  return {
    origin: u.origin,
    host: u.hostname.replace(/^\[|\]$/g, "").toLowerCase(),
    scheme: u.protocol.slice(0, -1),
    path,
    query: queryAt < 0 ? "" : url.slice(queryAt),
  };
}

const OCTET = "(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])";
const QUAD = new RegExp(`^${OCTET}(\\.${OCTET}){3}$`);

/** Why `host` (lower case, without brackets) is not written the one plain way, as in the
 * Python SDK: a name of letters, digits, `.`, `-` and `_`, a dotted quad when its last label
 * is a number, or an IPv6 address (the URL parser has checked its form). */
function hostProblem(host: string): string | undefined {
  if (host.includes(":")) {
    // An IPv4-mapped form or a zone id: read differently by parsers, refused in both SDKs.
    return host.includes(".") || host.includes("%")
      ? "is an IPv6 address with an IPv4 part or a zone id"
      : undefined;
  }
  if (!/^[a-z0-9._-]+$/.test(host)) {
    return "holds a character that is not a letter, a digit, '.', '-' or '_'";
  }
  const last = host.replace(/\.$/, "").split(".").pop() ?? "";
  if (/^[0-9]+$/.test(last) || last.startsWith("0x")) {
    return QUAD.test(host) ? undefined : "is a number that is not a dotted quad";
  }
  return undefined;
}

/** The loopback hosts, as written: `localhost`, `127.x.y.z` and `::1`. */
/** The origin of `url`, checked as an endpoint is (not exported from the package). */
export function originOf(url: string): string {
  return split(url, "the URL", "invalid_endpoint").origin;
}

function isLoopback(host: string): boolean {
  return host === "localhost" || host === "::1" || (host.startsWith("127.") && QUAD.test(host));
}

/** What the metadata URL may be. */
export interface MetadataUrlOptions {
  /**
   * Accept a metadata URL on another origin than the endpoint's. Default false. With it the
   * endpoint's challenge chooses the host: any `https://` host, internal names included.
   */
  allowOtherOrigin?: boolean;
  /**
   * Accept any `http://` metadata URL. Default false: plain HTTP only to a loopback host
   * that is the endpoint's own origin.
   */
  allowHttp?: boolean;
}

/**
 * The URL of `endpoint`'s Protected Resource Metadata: the `resource_metadata` of its `Bearer`
 * or `DPoP` challenge when `wwwAuthenticate` names one, else the RFC 9728 §3.1 well-known URL
 * built from the endpoint (`https://host/.well-known/oauth-protected-resource/mcp/github`).
 * It must be on the endpoint's origin, and `https://` or `http://` to the endpoint's own
 * loopback origin, unless `opts` allows otherwise. Throws `ResourceDiscoveryError`.
 */
export function metadataUrl(
  endpoint: string,
  wwwAuthenticate?: string | readonly string[] | null,
  opts: MetadataUrlOptions = {},
): string {
  const ep = split(endpoint, "the endpoint", "invalid_endpoint");
  if (ep.query) {
    throw new ResourceDiscoveryError(
      "invalid_endpoint",
      `the endpoint ${shown(endpoint)} has a query`,
    );
  }
  let named =
    wwwAuthenticate === undefined || wwwAuthenticate === null
      ? undefined
      : namedMetadataUrl(parseChallenges(wwwAuthenticate));
  if (named === undefined) {
    const base = endpoint.slice(0, endpoint.length - ep.path.length);
    named = `${base}${WELL_KNOWN}${ep.path === "/" ? "" : ep.path}`;
  }
  const meta = split(named, "the metadata URL", "invalid_metadata_url");
  const ownLoopback = isLoopback(meta.host) && meta.origin === ep.origin;
  if (meta.scheme !== "https" && !opts.allowHttp && !ownLoopback) {
    throw new ResourceDiscoveryError(
      "insecure_metadata_url",
      `the metadata URL ${shown(named)} is not https://, and not http:// to the endpoint's ` +
        "own loopback origin",
    );
  }
  if (meta.origin !== ep.origin && !opts.allowOtherOrigin) {
    throw new ResourceDiscoveryError(
      "cross_origin_metadata",
      `the metadata URL ${shown(named)} is not on the endpoint's origin`,
    );
  }
  return named;
}

/** Options of `discoverResource`. */
export interface DiscoverResourceOptions extends MetadataUrlOptions {
  /** The `401` the endpoint answered; its `WWW-Authenticate` names the metadata. */
  response?: Response;
  /** The `WWW-Authenticate` values instead of `response`, for another HTTP library. */
  wwwAuthenticate?: string | readonly string[];
  /** The fetch to use; defaults to the global `fetch`. Redirects are never followed. */
  fetch?: FetchLike;
  /** How long the request may take, its answer included (default 10000 ms, at most 300000). */
  timeoutMs?: number;
  /** Most bytes read from the document (default 64 KiB, at most 16 MiB). */
  maxBytes?: number;
}

/** `p`, or a rejection once `signal` aborts (a fetch whose body ignores its signal). */
function orAbort<T>(p: Promise<T>, signal: AbortSignal): Promise<T> {
  if (signal.aborted) return Promise.reject(signal.reason as Error);
  return new Promise<T>((resolve, reject) => {
    const onAbort = () => reject(signal.reason as Error);
    signal.addEventListener("abort", onAbort, { once: true });
    p.then(
      (v) => {
        signal.removeEventListener("abort", onAbort);
        resolve(v);
      },
      (e: unknown) => {
        signal.removeEventListener("abort", onAbort);
        reject(e as Error);
      },
    );
  });
}

async function readCapped(
  res: Response,
  url: string,
  maxBytes: number,
  signal: AbortSignal,
): Promise<Uint8Array> {
  const tooLarge = () =>
    new ResourceDiscoveryError(
      "metadata_too_large",
      `the document at ${url} is larger than ${maxBytes} bytes`,
    );
  const length = res.headers.get("content-length");
  if (length !== null && /^\d+$/.test(length) && Number(length) > maxBytes) {
    await res.body?.cancel().catch(() => undefined);
    throw tooLarge();
  }
  if (res.body === null) return new Uint8Array();
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let finished = false;
  try {
    for (;;) {
      const { done, value } = await orAbort(reader.read(), signal);
      if (done) break;
      total += value.byteLength;
      if (total > maxBytes) throw tooLarge();
      chunks.push(value);
    }
    finished = true;
  } finally {
    // Too large, the deadline (even with a fetch that ignores its signal) or a failed read:
    // the stream is cancelled, so its source stops. Not awaited: a source that hangs in its
    // cancel must not hold the caller past the deadline.
    if (!finished) void reader.cancel().catch(() => undefined);
  }
  const out = new Uint8Array(total);
  let at = 0;
  for (const c of chunks) {
    out.set(c, at);
    at += c.byteLength;
  }
  return out;
}

function checkDocument(body: Uint8Array, url: string, endpoint: string): string {
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(body);
  } catch {
    throw new ResourceDiscoveryError("metadata_not_json", `${url} did not answer a JSON document`);
  }
  let doc: unknown;
  try {
    doc = parseJson(text);
  } catch (e) {
    const duplicate = e instanceof Error && e.message.includes("duplicate member");
    throw new ResourceDiscoveryError(
      duplicate ? "metadata_invalid" : "metadata_not_json",
      `${url} did not answer a JSON document with each member once`,
    );
  }
  if (typeof doc !== "object" || doc === null || Array.isArray(doc)) {
    throw new ResourceDiscoveryError("metadata_invalid", `${url} answered JSON that is no object`);
  }
  const resource = (doc as Record<string, unknown>)["resource"];
  if (typeof resource !== "string") {
    throw new ResourceDiscoveryError("metadata_invalid", `the document at ${url} has no resource`);
  }
  if (resource !== endpoint) {
    throw new ResourceDiscoveryError(
      "metadata_resource_mismatch",
      `the document at ${url} names the resource ${shown(resource)}, not the endpoint ` +
        `${shown(endpoint)} (RFC 9728 §3.3)`,
    );
  }
  return resource;
}

/**
 * The `resource` to pass to `exchange` for `endpoint`, the MCP endpoint URL the client calls
 * (`https://attenuo.example.com/mcp/github`).
 *
 * The metadata URL is the one the `Bearer` or `DPoP` challenge of `opts.response` (or
 * `opts.wwwAuthenticate`) names, else the endpoint's well-known URL; see `metadataUrl` for what
 * it must be. The document is fetched with only `Accept` and `Accept-Encoding: identity`
 * sent, no redirect followed and no credentials; a compressed body is refused, at most
 * `maxBytes` are read, and the whole request, its body included, takes at most `timeoutMs`
 * (the body is read against that deadline even when `fetch` ignores its signal). Its
 * `resource` must be `endpoint` byte for byte. Throws `ResourceDiscoveryError` with a
 * `reason` for each failure.
 */
export async function discoverResource(
  endpoint: string,
  opts: DiscoverResourceOptions = {},
): Promise<string> {
  const timeoutMs = opts.timeoutMs ?? DEFAULT_DISCOVERY_TIMEOUT_MS;
  const maxBytes = opts.maxBytes ?? DEFAULT_MAX_METADATA_BYTES;
  if (!(timeoutMs > 0 && timeoutMs <= 300_000)) {
    throw new RangeError("timeoutMs must be more than 0 and at most 300000");
  }
  if (!(Number.isInteger(maxBytes) && maxBytes > 0 && maxBytes <= 16 * 1024 * 1024)) {
    throw new RangeError("maxBytes must be a whole number more than 0 and at most 16 MiB");
  }
  if (opts.response !== undefined && opts.wwwAuthenticate !== undefined) {
    throw new TypeError("pass response or wwwAuthenticate, not both");
  }
  const header =
    opts.response !== undefined
      ? opts.response.headers.get("www-authenticate")
      : opts.wwwAuthenticate;
  const url = metadataUrl(endpoint, header, opts);
  const doFetch: FetchLike = opts.fetch ?? ((input, init) => fetch(input, init));
  const signal = AbortSignal.timeout(timeoutMs);
  let res: Response;
  try {
    res = await doFetch(url, {
      method: "GET",
      headers: { accept: "application/json", "accept-encoding": "identity" },
      redirect: "manual",
      credentials: "omit",
      signal,
    });
  } catch (e) {
    const name = (e as { name?: unknown } | null)?.name;
    throw new ResourceDiscoveryError(
      "metadata_unreachable",
      `GET ${url} failed: ${typeof name === "string" ? name : "error"}`,
    );
  }
  try {
    if (res.type === "opaqueredirect" || (res.status >= 300 && res.status < 400)) {
      throw new ResourceDiscoveryError(
        "metadata_redirect",
        `${url} answered a redirect, which is not followed`,
      );
    }
    if (res.status !== 200) {
      throw new ResourceDiscoveryError("metadata_status", `${url} answered ${res.status}`);
    }
    const encoding = (res.headers.get("content-encoding") ?? "").trim().toLowerCase();
    if (encoding !== "" && encoding !== "identity") {
      throw new ResourceDiscoveryError(
        "metadata_encoded",
        `${url} answered a body with Content-Encoding ${shown(encoding, 40)}; it was asked ` +
          "for none",
      );
    }
    let body: Uint8Array;
    try {
      body = await readCapped(res, url, maxBytes, signal);
    } catch (e) {
      if (e instanceof ResourceDiscoveryError) throw e;
      const name = (e as { name?: unknown } | null)?.name;
      throw new ResourceDiscoveryError(
        "metadata_unreachable",
        `reading ${url} failed: ${typeof name === "string" ? name : "error"}`,
      );
    }
    return checkDocument(body, url, endpoint);
  } finally {
    await res.body?.cancel().catch(() => undefined);
  }
}
