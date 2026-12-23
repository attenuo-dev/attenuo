/**
 * Sealed entries of an audit export, as they are read without the key (ADR-0040 section 2). It
 * follows the Rust `seal::RecordEnvelope::parse` and `sealed_log`: which `record` is an envelope,
 * and which clear records may follow a sealed one.
 */

import { canonicalize, type JsonValue } from "./jcs.js";
import { b64urlStrict } from "./token.js";

type Obj = { [key: string]: JsonValue };

/** First element of the array the entry hash of a sealed entry covers. */
export const ENTRY_HASH_SEALED_VERSION = "attenuo-audit-entry-v3";

const SEALED_RECORD = "attenuo-sealed-record-v1";
const KEY_RECORD_TOOLS = ["encryption.dek_created", "encryption.index_key_created"];
const KEY_UNAVAILABLE_REASON = "encryption_key_unavailable";
const REVOKE_TOOL = "admin.lease.revoke";
const KINDS = [
  "decision",
  "exchange",
  "root_token",
  "lease_renew",
  "lease_revoke",
  "admin",
  "tool_result",
  "approval_request",
  "approval_grant",
  "search",
];
const STRINGS = [
  "at",
  "ct",
  "decision",
  "dek",
  "id",
  "ix",
  "kind",
  "nonce",
  "reason",
  "sealed",
  "server",
  "subject",
  "tool",
];
const LISTS = ["agents", "leases"];
const OPTIONAL = ["chain_id", "tenant"];
const KEY_ID = /^[A-Za-z0-9_-]{1,64}$/;
const TAG = /^t1:[0-9a-f]{32}$/;
const HEX_64 = /^[0-9a-f]{64}$/;
const UUID = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
const BACKEND = /^[a-z0-9-]{1,32}$/;
const NODE = /^[!-~]{1,64}\/[0-9a-f]{32}$/;
const ADMIN = /^urn:attenuo:admin(?::[A-Za-z0-9._:-]{1,256})?$/;
const TIME =
  /^(\d{4})-(\d{2})-(\d{2})T([01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{0,8}[1-9])?(?:Z|[+-](?:[01]\d|2[0-3]):[0-5]\d)$/;

/** A string without half of a surrogate pair, which has no canonical JSON. */
const isStr = (v: unknown): v is string => typeof v === "string" && !/\p{Surrogate}/u.test(v);
const isStrings = (v: unknown): v is string[] => Array.isArray(v) && v.every(isStr);

/** `text` is a time as a record writes it: RFC 3339, `Z` for UTC, no zero ending its fraction. */
function isTime(text: string): boolean {
  const m = TIME.exec(text);
  if (m === null || /[+-]00:00$/.test(text)) return false;
  const [year, month, day] = [Number(m[1]), Number(m[2]), Number(m[3])];
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31][month - 1];
  return days !== undefined && day >= 1 && day <= days;
}

/** The `record` of an entry is sealed: it has a member `sealed`, whatever that holds. */
export const isSealed = (record: Obj): boolean => Object.hasOwn(record, "sealed");

/**
 * Why a `record` with a member `sealed` is not an envelope, or undefined. `isTenant` says whether
 * a text is the name of a tenant or of the platform chain.
 */
export function envelopeProblem(
  record: Obj,
  isTenant: (name: string) => boolean,
): string | undefined {
  if (record.sealed !== SEALED_RECORD) return "unknown sealed format";
  const known = [...STRINGS, ...LISTS, ...OPTIONAL];
  const formed =
    Object.keys(record).every((k) => known.includes(k)) &&
    STRINGS.every((k) => Object.hasOwn(record, k) && isStr(record[k])) &&
    LISTS.every((k) => Object.hasOwn(record, k) && isStrings(record[k])) &&
    OPTIONAL.every((k) => !Object.hasOwn(record, k) || isStr(record[k]));
  const bad = (what: string): string => `not a sealed envelope: ${what}`;
  if (!formed) return bad("members");
  const r = record as { [key: string]: string } & { agents: string[] };
  const { dek = "", ix = "", nonce = "", ct = "", id = "", at = "" } = r;
  if (!KEY_ID.test(dek) || !KEY_ID.test(ix)) return bad("key id");
  if (r.tenant !== undefined && !isTenant(r.tenant)) return bad("tenant");
  const tags = [r.subject, r.server, r.tool, ...r.agents];
  if (!tags.every((t) => t !== undefined && TAG.test(t))) return bad("tag");
  if (b64urlStrict(nonce)?.length !== 12) return bad("nonce");
  if ((b64urlStrict(ct)?.length ?? 0) < 16) return bad("ciphertext");
  if (!UUID.test(id)) return bad("id");
  if (!isTime(at)) return bad("at");
  if (!KINDS.includes(r.kind as string)) return bad("kind");
  if (r.decision !== "allow" && r.decision !== "deny") return bad("decision");
  return undefined;
}

/** Whether member `name` of `o` is an unsigned integer that was written as one. */
type UintAt = (o: Obj, name: string) => boolean;

/** A key record's `encryption` member has every member a key's record has, each of its form. */
function isKeyInfo(v: JsonValue | undefined, uintAt: UintAt): v is Obj {
  if (typeof v !== "object" || v === null || Array.isArray(v)) return false;
  const text = (x: JsonValue | undefined, form: RegExp): boolean => isStr(x) && form.test(x);
  const ref = v.kek_ref;
  return (
    Object.keys(v).length === 8 &&
    text(v.key_id, KEY_ID) &&
    text(v.commitment, HEX_64) &&
    text(v.kek_backend, BACKEND) &&
    isStr(ref) &&
    ref !== "" &&
    [...ref].length <= 512 &&
    !ref.includes("\0") &&
    uintAt(v, "kek_version") &&
    (v.kek_version as number) >= 1 &&
    (v.kek_version as number) < 2 ** 32 &&
    text(v.node, NODE) &&
    uintAt(v, "epoch") &&
    isStr(v.made_at) &&
    isTime(v.made_at)
  );
}

/**
 * Whether the clear `record` may follow a sealed entry: the record of a data key or an index key
 * taken into use, or a denial or an operator's lease revocation recorded while the key was
 * unavailable, each member for member. Its `tenant` is not looked at here. `sha256Hex` hashes a
 * text; `uintAt` says whether a member was written as an unsigned integer (not `1.0`).
 */
export async function mayFollowSealed(
  record: Obj,
  sha256Hex: (text: string) => Promise<string>,
  uintAt: UintAt,
): Promise<boolean> {
  const { id, at, kind, tool, chain_id: chainId, leases, encryption } = record;
  const subject = record.originating_subject;
  if (!isStr(id) || !UUID.test(id) || !isStr(at) || !isTime(at)) return false;
  if (!uintAt(record, "chain_depth")) return false;
  const byAdmin = isStr(subject) && ADMIN.test(subject);
  let want: Obj = {
    id,
    at,
    agents: [],
    chain_depth: 0,
    chain_digest: "",
    leases: [],
    server: "",
    tool: "",
    arguments_digest: "",
    originating_subject: "",
  };
  if (encryption !== undefined) {
    if (!isKeyInfo(encryption, uintAt) || !byAdmin || !KEY_RECORD_TOOLS.includes(tool as string)) {
      return false;
    }
    want = {
      ...want,
      kind: "admin",
      decision: "allow",
      reason: "admin_action",
      originating_subject: subject,
      server: "attenuo",
      tool: tool as string,
      chain_digest: await sha256Hex("null"),
      arguments_digest: await sha256Hex(canonicalize(encryption)),
      encryption,
    };
  } else {
    if (!isStrings(leases)) return false;
    want.leases = leases;
    if (record.decision === "deny") {
      if (!KINDS.includes(kind as string)) return false;
      want = { ...want, kind: kind as string, decision: "deny", reason: KEY_UNAVAILABLE_REASON };
      if (chainId !== undefined) {
        if (!isStr(chainId)) return false;
        want.chain_id = chainId;
      }
    } else {
      if (!byAdmin) return false;
      want = {
        ...want,
        kind: "lease_revoke",
        decision: "allow",
        reason: "admin_action",
        originating_subject: subject,
        server: "attenuo",
        tool: REVOKE_TOOL,
      };
    }
  }
  if (Object.hasOwn(record, "tenant")) want.tenant = record.tenant as JsonValue;
  return canonicalize(record) === canonicalize(want);
}
