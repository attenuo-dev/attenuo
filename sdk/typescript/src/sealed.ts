/**
 * Sealed entries of an audit export, as they are read without the key (ADR-0040 section 2). It
 * follows the Rust `seal::RecordEnvelope::parse` and `sealed_log`: which `record` is an envelope,
 * which clear records may stand in a sealed log, and from which record on a log is sealed.
 */

import { canonicalize, type JsonValue } from "./jcs.js";
import { b64urlStrict } from "./b64.js";

type Obj = { [key: string]: JsonValue };

/** First element of the array the entry hash of a sealed entry covers. */
export const ENTRY_HASH_SEALED_VERSION = "attenuo-audit-entry-v3";

const SEALED_RECORD = "attenuo-sealed-record-v1";
const ENABLE_TOOL = "encryption.enable";
/** The tools of the record of a key taken into use. */
const KEY_RECORD_TOOLS = ["encryption.dek_created", "encryption.index_key_created"];
/** The tools of the records about an outage of the keys, which have the form of a key record. */
const KEY_STATE_TOOLS = [
  "encryption.key_unreachable",
  "encryption.key_withdrawn",
  "encryption.key_restored",
];
/** The tool of the record that every key was wrapped again, which has that form too. */
const REWRAP_TOOL = "encryption.rewrap";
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
const OPERATOR = /^urn:attenuo:admin:[a-z0-9._-]{1,64}$/;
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
type Sha256Hex = (text: string) => Promise<string>;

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
 * The members every clear record has that this module makes again, with the id and the time of
 * `record` and the rest empty; undefined when no such record can be `record`.
 */
function plainStart(record: Obj, uintAt: UintAt): Obj | undefined {
  const { id, at } = record;
  if (!isStr(id) || !UUID.test(id) || !isStr(at) || !isTime(at)) return undefined;
  if (!uintAt(record, "chain_depth")) return undefined;
  return {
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
}

/** The members of an allowed admin record of the server with `tool`. */
const adminAction = async (
  tool: string,
  subject: string,
  argumentsDigest: string,
  sha256Hex: Sha256Hex,
): Promise<Obj> => ({
  kind: "admin",
  decision: "allow",
  reason: "admin_action",
  originating_subject: subject,
  server: "attenuo",
  tool,
  chain_digest: await sha256Hex("null"),
  arguments_digest: argumentsDigest,
});

/**
 * Whether the clear `record` may stand in a sealed log: the record of a data key or an index key
 * taken into use, one of the three about an outage of the keys, the one that they were wrapped again,
 * or a denial or an operator's lease revocation recorded while the key was unavailable, each member
 * for member. Its `tenant` is not looked at here. `sha256Hex` hashes a text; `uintAt` says whether a member was written as an
 * unsigned integer (not `1.0`).
 */
export async function mayFollowSealed(
  record: Obj,
  sha256Hex: Sha256Hex,
  uintAt: UintAt,
): Promise<boolean> {
  const { kind, tool, chain_id: chainId, leases, encryption } = record;
  const subject = record.originating_subject;
  let want = plainStart(record, uintAt);
  if (want === undefined) return false;
  const byAdmin = isStr(subject) && ADMIN.test(subject);
  if (encryption !== undefined) {
    const known = [...KEY_RECORD_TOOLS, ...KEY_STATE_TOOLS, REWRAP_TOOL].includes(tool as string);
    if (!isKeyInfo(encryption, uintAt) || !byAdmin || !known) return false;
    const digest = await sha256Hex(canonicalize(encryption));
    const action = await adminAction(tool as string, subject, digest, sha256Hex);
    want = { ...want, ...action, encryption };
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

/**
 * Whether `record` says that the encryption of its log was turned on, member for member but for the
 * digest of its arguments. Only the default chain has such a record.
 */
async function isEnableRecord(record: Obj, sha256Hex: Sha256Hex, uintAt: UintAt): Promise<boolean> {
  const { originating_subject: subject, arguments_digest: digest } = record;
  const start = plainStart(record, uintAt);
  if (start === undefined || !isStr(subject) || !OPERATOR.test(subject) || !isStr(digest)) {
    return false;
  }
  const want = { ...start, ...(await adminAction(ENABLE_TOOL, subject, digest, sha256Hex)) };
  return canonicalize(record) === canonicalize(want);
}

/**
 * Whether a log is sealed from `record` on, so that no clear record may come after it but the ones
 * `mayFollowSealed` takes: it is sealed, or a clear record that a log has only since its encryption
 * was turned on: the record of that, or of a key taken into use.
 */
export async function endsClearRecords(
  record: Obj,
  sha256Hex: Sha256Hex,
  uintAt: UintAt,
): Promise<boolean> {
  if (isSealed(record)) return true;
  if (record.tool === ENABLE_TOOL) return isEnableRecord(record, sha256Hex, uintAt);
  const ofKey = KEY_RECORD_TOOLS.includes(record.tool as string);
  return ofKey && (await mayFollowSealed(record, sha256Hex, uintAt));
}
