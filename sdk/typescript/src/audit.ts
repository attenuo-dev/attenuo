/**
 * Offline verification of an audit export.
 *
 * `verifyExport` re-checks a file written by `attenuo audit export` (or
 * `AdminClient.auditExport`) with nothing but the public keys of the audit log: the SHA-256
 * hash chain over RFC 8785 canonical JSON, the range the header declares, and the Ed25519
 * checkpoint signatures. It follows the Rust `verify_export_with` (`attenuo audit verify
 * --file`) rule for rule, so a file gets the same verdict, and the same `firstBadSeq`, in both.
 *
 * `crossCheck` adds the SR-21 comparison with checkpoints the server shipped off the host
 * (`[audit.sink]`), the Rust `cross_check` (`attenuo audit verify --file --checkpoints`) rule for
 * rule: a checkpoint signed again after it was shipped, one deleted from the export, two
 * different shipped copies for one seq, and a shipped copy that does not verify are reported
 * with the same `seq` and reason in both. The same file holds the signed anchors of the prunes
 * (`attenuo-shipped-anchor-v1`), and `crossCheck` checks them as the Rust `cross_check_anchors`
 * does, into the report's `anchors`: each must verify, the anchor of the boundary right before
 * the export's start must be the one in its header, and an anchor that says entries the export
 * still holds were pruned means the log was rewound. The report's `ok` covers both checks.
 *
 * An export taken after a prune starts at the first retained entry, and its header carries the
 * prune's signed `anchor`. `verifyExport` checks the anchor's signature, that the file starts
 * right after it, and the prune record when it is in the file, then reports `fromAnchor` and
 * `prunedThrough`, as the Rust check does. `verifyExports` verifies several files, oldest first
 * (the archives of the prunes, then the retained export), and checks that they link into one
 * log, as `attenuo audit verify --file a --file b` does.
 *
 * An export of the default chain has a header of format `attenuo-audit-export-v2`. An export of
 * a tenant's chain or of the platform chain has one of format `attenuo-audit-export-v3`, whose
 * `chain` member names the chain and its form. An export of any chain whose range holds a sealed
 * entry has one of format `attenuo-audit-export-v4`, with a `chain` member when the chain is not
 * the default one; no released server writes it yet. Say which chain you expect with `tenant` or
 * `platform`: a file of another chain throws `ExportError`. So does an opened copy of a log
 * (`attenuo audit export --open`, format `attenuo-audit-opened-v1`), which is a copy to read and
 * no evidence. A chain imported from another store
 * starts with a section that store signed, in the version 1 formats, and goes on with the
 * tenant's own rows, in the version 2 formats. Nothing signs the header, so give the source
 * store's keys apart (`sourcePublicKeys`) and say where the import ended (`importedThrough`).
 *
 * An entry may be sealed: its `record` is an envelope that holds what the record says as
 * ciphertext. Its hash, its link, its clear header and the checkpoints over it are checked
 * without the key, and `sealedEntries` counts such entries. What is sealed in them is not
 * checked. After a sealed entry only the few clear records that say nothing of a call may
 * follow; any other clear entry there fails the chain walk. The same holds after the record that
 * the log's encryption was turned on, and after the record of a key taken into use, which come
 * before the first sealed entry. In an imported chain this starts again at the tenant's
 * `tenant.import` record, where the header's `v2_from_seq` says that the tenant's own entries start:
 * what is before it is the source's. The second entry with the record id of a sealed one fails the
 * walk too, in every chain: a sealed record is in a log once. `verifyExports` looks for that in all
 * its files together, since a server cannot see that an entry is the copy of one it has pruned.
 *
 * A file that fails verification gives a report with `ok: false`; a file that cannot be read as
 * an export at all (no header, the wrong format, a filtered export, a line that is not JSON)
 * throws `ExportError`.
 *
 * Differences from the Rust check. The record is hashed as it appears in the file, and the members
 * of a record in the clear are not checked for their names and types (Rust reports a member it
 * does not know as a break). Duplicate object members are refused, as there. Integers beyond 2^53 are not
 * handled (a `seq` that large is refused with `ExportError`).
 */

import { AttenuoError } from "./errors.js";
import {
  canonicalize,
  parseJson,
  parseJsonValues,
  type FractionMarks,
  type JsonValue,
} from "./jcs.js";
import {
  endsClearRecords,
  ENTRY_HASH_SEALED_VERSION,
  envelopeProblem,
  isSealed,
  mayFollowSealed,
} from "./sealed.js";
import { b64urlStrict } from "./b64.js";
import { isWeakEd25519Key } from "./jws.js";

export { ENTRY_HASH_SEALED_VERSION };

/** First element of the array the entry hash covers. */
export const ENTRY_HASH_VERSION = "attenuo-audit-entry-v2";
/**
 * `prev_hash` of the first entry of the default chain and of an imported chain. The chain of a
 * tenant started on the server, and the platform chain, start from a hash of their name.
 */
export const GENESIS_HASH = "0".repeat(64);
/** Value of the header's `format` member in an export of the default chain. */
export const EXPORT_FORMAT = "attenuo-audit-export-v2";
/**
 * Value of the header's `format` member in an export of a tenant's chain or of the platform
 * chain. Its `chain` member names the chain and its form.
 */
export const EXPORT_FORMAT_V3 = "attenuo-audit-export-v3";
/**
 * Value of the header's `format` member in an export of any chain whose range holds a sealed
 * entry. It has a `chain` member when the chain is not the default one. No released server writes
 * it yet.
 */
export const EXPORT_FORMAT_V4 = "attenuo-audit-export-v4";
/** The `format` of an opened copy (`attenuo audit export --open`), which is no export. */
const OPENED_FORMAT = "attenuo-audit-opened-v1";
/** Value of a shipped checkpoint's `format` member. */
export const SHIPPED_FORMAT = "attenuo-shipped-checkpoint-v1";
/** The tool of a prune's own audit record. */
export const PRUNE_TOOL = "admin.audit.prune";
/**
 * The tool of the record of an import: the first of an imported chain's own rows, and its twin in
 * the platform chain.
 */
export const TENANT_IMPORT_TOOL = "tenant.import";
/**
 * The tool of the records written when tenancy is turned on: one in the default chain, two in the
 * platform chain. Their `tenancy` member ties the two chains.
 */
export const TENANCY_ENABLE_TOOL = "tenancy.enable";
/**
 * Value of a shipped anchor's `format` member: the envelope of a prune's signed anchor, which the
 * sink ships with the checkpoints (ADR-0015). `parseShipped` skips these lines and
 * `parseShippedAnchors` reads them.
 */
export const SHIPPED_ANCHOR_FORMAT = "attenuo-shipped-anchor-v1";
const CHECKPOINT_CONTEXT = "attenuo-checkpoint-v1";
const ANCHOR_CONTEXT = "attenuo-audit-anchor-v1";
const CHECKPOINT_CONTEXT_V2 = "attenuo-checkpoint-v2";
const ANCHOR_CONTEXT_V2 = "attenuo-audit-anchor-v2";
const GENESIS_V2 = "attenuo-genesis-v2";
const DEFAULT_TENANT = "default";
const PLATFORM = "platform";
/** The highest seq an imported section may end at. */
const IMPORTED_HEAD_MAX = 2 ** 48;
const TENANT_REFUSED =
  "the cross-check takes the default chain only; a tenant's chain is checked with its chain " +
  "form and with the keys of its imported section marked as the source's";

/** The input is not an audit export this version can verify. */
export class ExportError extends AttenuoError {}

export interface BadCheckpoint {
  seq: number;
  reason: string;
}

/** A prune anchor that failed verification. */
export interface BadAnchor {
  /** The `through_seq` the anchor claims. */
  throughSeq: number;
  reason: string;
}

/** Why the files given to `verifyExports` do not form one log. */
export interface LinkProblem {
  /** Index of the earlier file, from 0, in the order given. */
  earlier: number;
  /**
   * Index of the later file: the next one, but for a record id that is on two entries, which may
   * be in any two files, or both in one (`later` is `earlier` then).
   */
  later: number;
  reason: string;
}

/** The verdict of `verifyExports`. */
export interface ExportsReport {
  /** Every file verifies and all of them link. */
  ok: boolean;
  /** Each file's own report, in the order given. */
  files: ExportReport[];
  /** Each pair of files that does not link. */
  links: LinkProblem[];
  /** The first file starts at seq 1 with the genesis `prev_hash`. */
  fromGenesis: boolean;
  /**
   * The first file starts right after the valid prune anchor in its header: the archives of the
   * earlier prunes are not among the files.
   */
  fromAnchor: boolean;
  /** The first file's anchor `through_seq` when `fromAnchor` is set. */
  prunedThrough: number | undefined;
}

/** The chain a file was verified as: a tenant's, or the platform's. */
export interface ExportChain {
  /** The tenant's name, or `platform`. */
  tenant: string;
  /** 2 for a chain started on the server, 1 for one imported from another store. */
  genesisVersion: number;
  /**
   * The seq right before the chain's first row: 0, or for an import of a pruned log the last seq
   * that was pruned.
   */
  baseSeq: number;
  /** The first of the tenant's own rows. The rows before it are the imported section. */
  v2FromSeq: number;
  /**
   * The signatures of the file prove this form. The file verified, and for a chain started on the
   * server it starts at the chain's genesis and holds a checkpoint. For an imported chain it holds
   * a checkpoint of the tenant's own keys at or past `v2FromSeq`, and it starts at seq 1 with
   * `baseSeq` 0 or right after an anchor of the source store through `baseSeq`. Files that link
   * into one log in `verifyExports` prove it together. When it is false, the form is only what the
   * header says, and nothing signs the header.
   */
  formSigned: boolean;
}

/** The verdict on an export (the fields of the Rust `ExportReport`). */
export interface ExportReport {
  /** Every check passed (and, unless `allowUnsignedTail`, every entry is countersigned). */
  ok: boolean;
  /** Entries examined, including the first bad one. */
  entries: number;
  /** Seq of the first entry that fails the chain walk (undefined if the chain is intact). */
  firstBadSeq: number | undefined;
  /** Checkpoints in the file. */
  checkpoints: number;
  /** Highest seq with a valid checkpoint. */
  lastSignedSeq: number | undefined;
  /** Entries after `lastSignedSeq`, covered by the hash chain only. */
  unsignedTail: number;
  badCheckpoints: BadCheckpoint[];
  /** Seq of the first and last entry in the file. */
  firstSeq: number | undefined;
  lastSeq: number | undefined;
  /** The file starts at seq 1 with the genesis `prev_hash` of its chain. */
  fromGenesis: boolean;
  /** Entries of the header's range are missing from the start or end of the file. */
  truncated: boolean;
  /** Entries whose seq is outside the header's `from..=to`. */
  outsideRange: number;
  /** Failed only because of an unsigned tail that `allowUnsignedTail` did not accept. */
  unsignedTailRejected: boolean;
  /**
   * Failed because the file holds no entry and `allowEmpty` did not accept that. A file whose
   * header names entries it does not hold is `truncated` instead, with or without it.
   */
  emptyRejected: boolean;
  /**
   * The header carries a prune anchor whose signature verifies, and the file starts right after
   * it (its first entry is `through_seq + 1` with `prev_hash` equal to `through_hash`): the
   * entries before were pruned through the server.
   */
  fromAnchor: boolean;
  /** The anchor's `through_seq` when the walk started from a valid header anchor. */
  prunedThrough: number | undefined;
  /** Anchors in the header (0 or 1). */
  anchors: number;
  /** The header's anchor, when it does not verify or does not fit the file. */
  badAnchors: BadAnchor[];
  /** The chain the file was verified as; absent for the default chain. */
  chain?: ExportChain;
  /**
   * Of the entries that hold together, how many are sealed; absent when there is none. What is
   * sealed in them was not checked: that needs the key.
   */
  sealedEntries?: number;
}

/** One parsed line of a shipped-checkpoint file. */
export interface ShippedLine {
  /** 1-based line number in the file. */
  line: number;
  /** The checkpoint's members. */
  checkpoint: CheckpointFields;
  /** Set when the line was an envelope that does not match its own checkpoint. */
  inconsistency: string | undefined;
}

/** The members of a checkpoint. */
export interface CheckpointFields {
  seq: number;
  head_hash: string;
  at: string;
  kid: string;
  signature: string;
  /** The tenant a version 2 checkpoint names; absent in version 1. */
  tenant?: string;
}

/** A shipped checkpoint the export disagrees with, or one that is unusable. */
export interface ShippedMismatch {
  seq: number;
  /** Line of the shipped file. */
  line: number;
  reason: string;
}

/** The members of a signed prune anchor (a missing optional member is `null`). */
export interface AnchorFields {
  through_seq: number;
  through_hash: string;
  prune_seq: number;
  prune_entry_hash: string;
  previous_through_seq: number | null;
  archive_sha256: string | null;
  at: string;
  kid: string;
  signature: string;
  /** The tenant a version 2 anchor names; absent in version 1. */
  tenant?: string;
}

/** One shipped prune anchor (`attenuo-shipped-anchor-v1`) of a shipped file. */
export interface ShippedAnchor {
  /** 1-based line number in the file. */
  line: number;
  /** The signed anchor. */
  anchor: AnchorFields;
  /** The envelope's `format`, `kid`, `signature` and `anchor_sha256`, as shipped. */
  format: string;
  kid: string;
  signature: string;
  anchorSha256: string;
  /** `[server] public_url` of the server that signed it, when set. */
  publicUrl: string | undefined;
}

/** The shipped-anchor part of `crossCheck` (the fields of the Rust `AnchorCheckReport`). */
export interface AnchorCheckReport {
  /** Anchor lines in the shipped file. */
  shipped: number;
  /**
   * Shipped anchors whose prune record lies at or before the export's end: the export was taken
   * after that prune, so it must account for it (checked).
   */
  checked: number;
  /** Of those, the ones the export accounts for. */
  matched: number;
  /**
   * Shipped anchors whose prune record is past the export's end (an archive, or an export taken
   * before that prune): not checked.
   */
  beyondRange: number;
  /**
   * Each shipped anchor the export does not account for, or that is unusable; `seq` is the
   * anchor's `through_seq`. Also the header's own anchor (`line` 0) when the shipped file does
   * not hold it.
   */
  mismatches: ShippedMismatch[];
  /** No mismatches. */
  ok: boolean;
}

/**
 * The verdict of `crossCheck` (the fields of the Rust `CrossCheckReport`, and the shipped anchors
 * in `anchors`).
 */
export interface CrossCheckReport {
  /** Lines in the shipped file. */
  shipped: number;
  /** Shipped checkpoints whose seq lies in the export header's `from..=to` (checked). */
  inRange: number;
  /** Of those, the ones the export agrees with. */
  matched: number;
  /**
   * Shipped checkpoints past the export's range: counted, and not checked unless `expectHead`
   * says that the export is to run to the head of the log; each is a mismatch then.
   */
  beyondRange: number;
  /** Highest seq in the shipped file. */
  lastShippedSeq: number | undefined;
  /** In the order of the shipped file; the first is the first offending seq. */
  mismatches: ShippedMismatch[];
  /** No mismatches here and none in `anchors`. */
  ok: boolean;
  /**
   * Shipped checkpoints before the export's range: not checked against its entries. The one at
   * the header anchor's `through_seq` is checked against the anchor.
   */
  belowRange: number;
  /** The shipped prune anchors of the same file, checked against the export. */
  anchors: AnchorCheckReport;
}

/** An export to verify. */
export type ExportSource =
  /** The export text: JSON Lines, or the single-object JSON form. */
  | string
  | Uint8Array
  /** Lines (each `string` or UTF-8 `Uint8Array`, with or without the trailing newline). */
  | Iterable<string | Uint8Array>
  /** A file to read (Node.js). */
  | { path: string };

/** The options of `crossCheck`. */
export interface CrossCheckOptions extends Pick<VerifyExportOptions, "checkpointPublicKeys"> {
  /**
   * The export is to run to the head of the log, so a shipped item that shows a longer log is a
   * mismatch, and so is a shipped file with no checkpoint of an entry. An export that starts after
   * the newest shipped checkpoint has to follow it. Collect the shipped copies first and export
   * after that: a checkpoint signed in between is past the export's end too. Default false.
   */
  expectHead?: boolean;
}

export interface VerifyExportOptions {
  /**
   * A JWK Set (`{ keys: [...] }`) or a map of `kid` to the raw 32-byte Ed25519 public key or its
   * base64url `x`. The JWK Set to pass is the server's `/.well-known/attenuo-audit-keys.json`, as
   * `AttenuoClient.auditKeys()` returns it or saved to a file: the JWKS lacks the keys that are
   * kept for the audit log only.
   */
  checkpointPublicKeys: { keys: unknown[] } | Record<string, Uint8Array | string>;
  /**
   * Accept entries after the last valid checkpoint, which only the hash chain covers (an export
   * taken while the log was ahead of its newest checkpoint). Default false.
   */
  allowUnsignedTail?: boolean;
  /**
   * Accept an export with no entry (of a log that has none yet, or of a range past its head).
   * Without it such a file fails: it holds no entry, so it shows nothing of what the log
   * holds. Default false.
   */
  allowEmpty?: boolean;
  /**
   * The tenant whose chain the file must be of. With neither this nor `platform`, the file must be
   * of the default chain. A file whose header names another chain throws `ExportError`.
   */
  tenant?: string;
  /** The file must be of the platform chain. Default false. */
  platform?: boolean;
  /**
   * For a chain imported from another store, that store's keys, in either form of
   * `checkpointPublicKeys`. They vouch for the imported section only, and the tenant's own keys for
   * the rows after it only. Give it with `importedThrough`.
   */
  sourcePublicKeys?: VerifyExportOptions["checkpointPublicKeys"];
  /**
   * The last seq that was imported. A header that ends the imported section at another seq throws
   * `ExportError`. Give it with `sourcePublicKeys`.
   */
  importedThrough?: number;
}

type Obj = { [key: string]: JsonValue };
interface Entry extends Obj {
  seq: number;
  prev_hash: string;
  entry_hash: string;
  record: Obj;
}
interface Checkpoint extends Obj {
  seq: number;
  head_hash: string;
  at: string;
  kid: string;
  signature: string;
  tenant: string | null;
}
interface Anchor extends Obj {
  through_seq: number;
  through_hash: string;
  prune_seq: number;
  prune_entry_hash: string;
  previous_through_seq: number | null;
  archive_sha256: string | null;
  at: string;
  kid: string;
  signature: string;
  tenant: string | null;
}
interface Parsed {
  header: Obj;
  entries: Entry[];
  checkpoints: Checkpoint[];
}

const enc = new TextEncoder();

async function sha256Hex(text: string): Promise<string> {
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(text)));
  return Array.from(d, (b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * SHA-256 (hex) of the RFC 8785 canonical JSON of
 * `["attenuo-audit-entry-v2", seq, prevHash, record]`, or of
 * `["attenuo-audit-entry-v3", seq, prevHash, record]` when `record` is sealed (it has a member
 * `sealed`).
 */
export function entryHash(seq: number, prevHash: string, record: unknown): Promise<string> {
  const version =
    isObj(record) && isSealed(record) ? ENTRY_HASH_SEALED_VERSION : ENTRY_HASH_VERSION;
  return sha256Hex(canonicalize([version, seq, prevHash, record]));
}

/**
 * Verify an audit export offline. Strict like `attenuo audit verify --file`: the header is
 * required, entries outside its `from..=to` fail, a file short of that range fails, and so do
 * entries after the last valid checkpoint unless `allowUnsignedTail` is set. A file with no entry
 * fails unless `allowEmpty` is set.
 */
export async function verifyExport(
  source: ExportSource,
  opts: VerifyExportOptions,
): Promise<ExportReport> {
  const name = expectedChain(opts);
  const keys = await trust(opts, name);
  const parsed = parse(await readText(source));
  const chain = chainOf(parsed.header, name, keys);
  return verifyParsed(parsed, chain, keys, {
    allowUnsignedTail: opts.allowUnsignedTail === true,
    allowEmpty: opts.allowEmpty === true,
  });
}

/**
 * Verify several exports, oldest first, as one log: `attenuo audit verify --file a --file b`.
 * Each file is verified strictly on its own (`allowUnsignedTail` applies to the last file
 * only), then each file and the next must link: both hold entries, the seqs are contiguous, the
 * later file's first `prev_hash` is the earlier file's last entry hash, the earlier file has a
 * checkpoint at its last seq naming that hash, and an anchor in the later file's header, if
 * present, names the earlier file's end, and no entry is in the clear after `encryption.enable`,
 * the record of a key taken into use or a sealed entry of an earlier file, but the few records
 * that may be (in an imported chain this starts again at its `tenant.import` record). Over all the
 * files, the record id of a sealed entry is on no other entry; the first entry of each file that
 * repeats one is reported.
 * `fromGenesis` and `fromAnchor` say where the set starts: neither is set when the first file
 * starts at a later seq without an anchor, so entries before it are not covered. The options apply
 * to every file, and the files must name one chain in one form.
 *
 * Throws `ExportError` for an empty list, and for a bare string or `Uint8Array` (pass an array
 * of sources).
 */
export async function verifyExports(
  sources: Iterable<ExportSource>,
  opts: VerifyExportOptions,
): Promise<ExportsReport> {
  const given: unknown = sources;
  if (
    typeof given === "string" ||
    given instanceof Uint8Array ||
    typeof given !== "object" ||
    given === null ||
    !(Symbol.iterator in given)
  ) {
    throw new ExportError("verifyExports takes an array of exports, not one export");
  }
  const list = [...sources];
  if (list.length === 0) throw new ExportError("verifyExports needs at least one export");
  const name = expectedChain(opts);
  const keys = await trust(opts, name);
  const parsed: Parsed[] = [];
  for (const src of list) parsed.push(parse(await readText(src)));
  const chains = parsed.map((p) => chainOf(p.header, name, keys));
  const files: ExportReport[] = [];
  for (const [i, p] of parsed.entries()) {
    files.push(
      await verifyParsed(p, chains[i] as Chain, keys, {
        allowUnsignedTail: opts.allowUnsignedTail === true && i === parsed.length - 1,
        allowEmpty: opts.allowEmpty === true,
      }),
    );
  }
  const links = await linkProblems(parsed, chains);
  // Files that link are one log of one form, so what one of them proves holds for all.
  if (links.length === 0 && formSigned(chains[0] as Chain, files)) {
    for (const f of files) if (f.chain !== undefined) f.chain.formSigned = true;
  }
  const first = files[0] as ExportReport;
  return {
    ok: files.every((f) => f.ok) && links.length === 0,
    files,
    links,
    fromGenesis: first.fromGenesis,
    fromAnchor: first.fromAnchor,
    prunedThrough: first.prunedThrough,
  };
}

/**
 * Whether the signatures of `files`, one file or several that link into one log, prove the form of
 * `chain` (`ExportChain.formSigned`).
 */
function formSigned(chain: Chain, files: readonly ExportReport[]): boolean {
  const signed = Math.max(...files.map((f) => f.lastSignedSeq ?? -1));
  const first = files[0] as ExportReport;
  if (signed < 0 || !files.every((f) => f.ok)) return false;
  // An imported chain's own rows could pass as a window of a native chain.
  if (!isImported(chain)) return first.fromGenesis;
  // An anchor in the imported section counts only when a key of the source signed it.
  const base = chain.baseSeq === 0 ? first.fromGenesis : first.prunedThrough === chain.baseSeq;
  return base && signed >= chain.v2FromSeq;
}

async function linkProblems(parsed: Parsed[], chains: Chain[]): Promise<LinkProblem[]> {
  const out: LinkProblem[] = [];
  let sealed = false;
  for (let i = 0; i + 1 < parsed.length; i++) {
    const a = parsed[i] as Parsed;
    const b = parsed[i + 1] as Parsed;
    const fail = (reason: string): void => {
      out.push({ earlier: i, later: i + 1, reason });
    };
    const aName = formName(a.header);
    const bName = formName(b.header);
    if (aName !== bName) {
      fail(
        `the files are of different chains or forms: the earlier names ${aName}, the later ` +
          bName,
      );
    }
    for (const e of a.entries) sealed = await sealedAfter(chains[i] as Chain, sealed, e);
    const clear = sealed ? await clearAfter(chains[i + 1] as Chain, b.entries) : undefined;
    if (clear !== undefined) {
      fail(
        "the log is encrypted from an earlier file on, and the later file's entry at seq " +
          `${clear.seq} is in the clear`,
      );
    }
    const last = a.entries[a.entries.length - 1];
    const first = b.entries[0];
    if (last === undefined || first === undefined) {
      fail(
        last === undefined
          ? "the earlier file holds no entries"
          : "the later file holds no entries",
      );
      continue;
    }
    if (last.seq + 1 !== first.seq) {
      fail(
        `the seqs are not contiguous: the earlier file ends at seq ${last.seq}, the later one ` +
          `starts at seq ${first.seq}`,
      );
    } else if (first.prev_hash !== last.entry_hash) {
      fail(
        `the later file's first entry (seq ${first.seq}) does not link to the earlier file's ` +
          `last (its prev_hash is not the entry hash at seq ${last.seq})`,
      );
    }
    const cp = a.checkpoints.find((c) => c.seq === last.seq);
    if (cp === undefined) {
      fail(`the earlier file does not end at a checkpoint: none at its last seq ${last.seq}`);
    } else if (cp.head_hash !== last.entry_hash) {
      fail(
        `the earlier file's checkpoint at its last seq ${last.seq} names another hash than ` +
          "its entry",
      );
    }
    const an = b.header.anchor as Anchor | undefined | null;
    if (an && (an.through_seq !== last.seq || an.through_hash !== last.entry_hash)) {
      fail(
        `the later file's header anchor is through seq ${an.through_seq}, not the earlier ` +
          `file's end at seq ${last.seq} and its hash`,
      );
    }
  }
  out.push(...repeatedIds(parsed.map((p) => p.entries)));
  return out;
}

/**
 * The record id `id` in the spelling the server writes (lower case, with dashes), from any
 * spelling of a UUID; `undefined` for what is none.
 */
function canonicalId(id: unknown): string | undefined {
  if (typeof id !== "string") return undefined;
  const digits = id
    .toLowerCase()
    .replace(/^urn:uuid:/, "")
    .replace(/^\{+|\}+$/g, "")
    .replaceAll("-", "");
  if (!/^[0-9a-f]{32}$/.test(digits)) return undefined;
  return digits.replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, "$1-$2-$3-$4-$5");
}

/**
 * The record ids that are on a sealed entry, each with whether an entry with it was passed. An id
 * that is only on entries in the clear is not looked at.
 */
class SealedIds {
  readonly #passed = new Map<string, boolean>();

  constructor(files: Entry[][]) {
    for (const entries of files) {
      for (const e of entries) {
        if (isSealed(e.record)) this.#passed.set(e.record.id as string, false);
      }
    }
  }

  /**
   * Whether a sealed entry is among the entries and the record id of `e` is not written as the
   * server writes one: such an id could hide that it is the sealed one's.
   */
  otherSpelling(e: Entry): boolean {
    const id = e.record.id;
    return this.#passed.size > 0 && (id === undefined || canonicalId(id) !== id);
  }

  /**
   * Whether `e` has the record id of an entry passed before, one of all that have the id being
   * sealed. Asked of every entry once, in order.
   */
  repeats(e: Entry): boolean {
    const id = canonicalId(e.record.id);
    const passed = id === undefined ? undefined : this.#passed.get(id);
    if (id === undefined || passed === undefined) return false;
    this.#passed.set(id, true);
    return passed;
  }
}

/**
 * The first entry of each file whose record id an entry before it has too, one of all that have
 * the id being sealed.
 */
function repeatedIds(files: Entry[][]): LinkProblem[] {
  const ids = new SealedIds(files);
  const out: LinkProblem[] = [];
  for (const [later, entries] of files.entries()) {
    // Every entry is asked: the later files need to know which ids were passed.
    const again = entries.filter((e) => ids.repeats(e))[0];
    if (again === undefined) continue;
    const id = canonicalId(again.record.id);
    const has = (e: Entry): boolean => canonicalId(e.record.id) === id;
    const earlier = files.findIndex((f) => f.some(has));
    const seq = files[earlier]?.find(has)?.seq;
    const places =
      earlier === later
        ? `seq ${seq} and seq ${again.seq} of the file`
        : `seq ${seq} of the earlier file and seq ${again.seq} of the later one`;
    const reason = `the record id ${String(id)} of a sealed entry is on two entries: ${places}`;
    out.push({ earlier, later, reason });
  }
  return out;
}

async function verifyParsed(
  parsed: Parsed,
  chain: Chain,
  keys: Keys,
  accept: { allowUnsignedTail: boolean; allowEmpty: boolean },
): Promise<ExportReport> {
  const { header, entries, checkpoints: cps } = parsed;
  const from = header.from as number;
  const to = header.to as number;
  checkBoundary(chain, entries);
  checkBase(chain, header, entries);

  const first = entries[0];
  const lastEntry = entries[entries.length - 1];
  const firstSeq = first?.seq;
  const lastSeq = lastEntry?.seq;
  const genesisHash = await genesisHashOf(chain);
  const fromGenesis = firstSeq === 1 && first?.prev_hash === genesisHash;
  // An anchor in the header: checked here, and the walk starts where it says.
  const anchor = (header.anchor ?? undefined) as Anchor | undefined;
  const badAnchors: BadAnchor[] = [];
  if (anchor !== undefined) {
    let reason =
      versionProblem(chain, anchor.through_seq, anchor.tenant) ??
      (await verifyAnchor(anchor, keys)) ??
      importedByOwnKey(chain, keys, anchor.through_seq, anchor.kid);
    if (reason === undefined && anchor.through_seq + 1 !== from) {
      reason =
        `the header's anchor is through seq ${anchor.through_seq}, but the export starts at ` +
        `${from}`;
    }
    if (reason === undefined) {
      const rec = entries.find((e) => e.seq === anchor.prune_seq);
      if (rec !== undefined) reason = await checkPruneRecord(anchor, rec);
    }
    if (reason !== undefined) badAnchors.push({ throughSeq: anchor.through_seq, reason });
  }
  const startAnchor = badAnchors.length === 0 ? anchor : undefined;
  const genesis = startAnchor === undefined && firstSeq === 1;
  const fromAnchor =
    startAnchor !== undefined &&
    first !== undefined &&
    first.seq === startAnchor.through_seq + 1 &&
    first.prev_hash === startAnchor.through_hash;
  const lo = firstSeq ?? 0;
  const hi = lastSeq ?? 0;
  const inside = cps.filter((c) => c.seq >= lo && c.seq <= hi);

  // Hash chain.
  const wanted = new Set(inside.map((c) => c.seq));
  const okHashes = new Map<number, string>();
  let count = 0;
  let okCount = 0;
  let lastOk: number | undefined;
  let firstBad: number | undefined;
  let sealedCount = 0;
  let clearEnded = false;
  const sealedIds = new SealedIds([entries]);
  let expectedSeq = startAnchor === undefined ? 1 : startAnchor.through_seq + 1;
  let expectedPrev = startAnchor === undefined ? genesisHash : startAnchor.through_hash;
  for (const [i, e] of entries.entries()) {
    count++;
    if (i === 0 && !genesis && startAnchor === undefined) {
      expectedSeq = e.seq;
      expectedPrev = e.prev_hash;
    }
    const good =
      e.seq === expectedSeq &&
      e.prev_hash === expectedPrev &&
      namesItsChain(chain, e) &&
      (await hashMatches(e)) &&
      (!clearEnded || (await mayFollow(e)) || startsOwnSection(chain, e)) &&
      !sealedIds.otherSpelling(e) &&
      !sealedIds.repeats(e);
    if (!good) {
      firstBad = e.seq;
      break;
    }
    lastOk = e.seq;
    okCount++;
    if (isSealed(e.record)) sealedCount++;
    clearEnded = await sealedAfter(chain, clearEnded, e);
    if (wanted.has(e.seq)) okHashes.set(e.seq, e.entry_hash);
    expectedSeq = e.seq + 1;
    expectedPrev = e.entry_hash;
  }
  const chainOk = firstBad === undefined;

  // Checkpoints inside the entry window must match an entry hash.
  let bad: BadCheckpoint[] = [];
  let lastSigned: number | undefined;
  for (const cp of [...inside].sort((a, b) => a.seq - b.seq)) {
    const reason = await verifyCheckpointIn(chain, cp, keys);
    if (reason !== undefined) {
      bad.push({ seq: cp.seq, reason });
      continue;
    }
    const actual = cp.seq === 0 ? (genesis ? genesisHash : undefined) : okHashes.get(cp.seq);
    if (actual !== undefined && actual === cp.head_hash) {
      lastSigned = lastSigned === undefined ? cp.seq : Math.max(lastSigned, cp.seq);
    } else if (actual !== undefined) {
      bad.push({ seq: cp.seq, reason: "head hash differs from the log at that seq" });
    } else if (chainOk && (lastOk === undefined || cp.seq > lastOk)) {
      bad.push({ seq: cp.seq, reason: "log ends before this checkpoint (truncated)" });
    }
  }
  // Outside the window the signature is still checked.
  for (const cp of cps) {
    if (cp.seq < lo || cp.seq > hi) {
      const reason = await verifyCheckpointIn(chain, cp, keys);
      if (reason !== undefined) bad.push({ seq: cp.seq, reason });
    }
  }
  // Only a key of the source store vouches for the imported section of an imported chain.
  for (const cp of cps) {
    const reason = importedByOwnKey(chain, keys, cp.seq, cp.kid);
    if (reason !== undefined) {
      bad = bad.filter((b) => b.seq !== cp.seq);
      bad.push({ seq: cp.seq, reason });
    }
  }
  // A source's key never signs past the imported section, so a valid checkpoint at or above the
  // first of the tenant's own rows is one of the tenant's.
  const v2From = chain.v2FromSeq;
  const holdsBoundary =
    firstSeq !== undefined && lastSeq !== undefined && firstSeq <= v2From && v2From <= lastSeq;
  if (isImported(chain) && holdsBoundary && (lastSigned === undefined || lastSigned < v2From)) {
    bad.push({
      seq: v2From,
      reason:
        `no checkpoint signed by a key of the tenant's own covers seq ${v2From}, the first of ` +
        `${describeChain(chain)}'s own rows (its \`${TENANT_IMPORT_TOOL}\` record): where the ` +
        "imported section ends must be vouched for by the tenant's own key, not by the export's " +
        "header",
    });
  }

  let unsignedTail = 0;
  if (lastOk !== undefined && lastSigned !== undefined) {
    unsignedTail = Math.max(lastOk - lastSigned, 0);
  } else if (lastOk !== undefined) {
    unsignedTail = okCount;
  }

  const truncated =
    firstSeq !== undefined && lastSeq !== undefined
      ? firstSeq !== from || lastSeq < to
      : to >= from && to > 0;
  const outsideRange = entries.filter((e) => e.seq < from || e.seq > to).length;
  const unsignedTailRejected = unsignedTail > 0 && !accept.allowUnsignedTail;
  // With no entry the file shows nothing of what the log holds.
  const emptyRejected = entries.length === 0 && !truncated && !accept.allowEmpty;
  const ok =
    chainOk &&
    bad.length === 0 &&
    badAnchors.length === 0 &&
    !truncated &&
    outsideRange === 0 &&
    !unsignedTailRejected &&
    !emptyRejected;
  const report: ExportReport = {
    ok,
    entries: count,
    firstBadSeq: firstBad,
    checkpoints: cps.length,
    lastSignedSeq: lastSigned,
    unsignedTail,
    badCheckpoints: bad,
    firstSeq,
    lastSeq,
    fromGenesis,
    truncated,
    outsideRange,
    unsignedTailRejected,
    emptyRejected,
    fromAnchor,
    prunedThrough: startAnchor?.through_seq,
    anchors: anchor === undefined ? 0 : 1,
    badAnchors,
    ...(chain.tenant === undefined
      ? {}
      : {
          chain: {
            tenant: chain.tenant,
            genesisVersion: chain.genesisVersion,
            baseSeq: chain.baseSeq,
            v2FromSeq: chain.v2FromSeq,
            formSigned: false,
          },
        }),
  };
  if (sealedCount > 0) report.sealedEntries = sealedCount;
  if (report.chain !== undefined) report.chain.formSigned = formSigned(chain, [report]);
  return report;
}

const CP_FIELDS = ["seq", "head_hash", "at", "kid", "signature", "tenant"] as const;

/** The `tenant` member of a checkpoint or an anchor, when it names one. */
const tenantMember = (v: { tenant?: string | null }): { tenant?: string } =>
  typeof v.tenant === "string" ? { tenant: v.tenant } : {};

function checkpointFields(c: Checkpoint): CheckpointFields {
  return {
    seq: c.seq,
    head_hash: c.head_hash,
    at: c.at,
    kid: c.kid,
    signature: c.signature,
    ...tenantMember(c),
  };
}

const sameCheckpoint = (a: CheckpointFields, b: CheckpointFields): boolean =>
  CP_FIELDS.every((k) => a[k] === b[k]);

/**
 * Parse a JSONL file of shipped checkpoints (`[audit.sink]` file output).
 *
 * A line is the sink's envelope (`format`, `checkpoint`, `kid`, `signature`,
 * `checkpoint_sha256`) or a bare checkpoint (an export's `checkpoint` line, or
 * `GET /admin/audit/checkpoint` saved by an operator's own job). Blank lines are skipped, and
 * so are values that have an `anchor` member and the format `attenuo-shipped-anchor-v1` (the
 * signed anchor of a prune, which the sink ships with the checkpoints; `parseShippedAnchors`
 * reads them). Anything else throws `ExportError`. An envelope that disagrees with its own
 * checkpoint is not an error here: the line carries `inconsistency` and `crossCheck` reports it.
 * A checkpoint envelope relabelled with the anchor format is such a disagreement.
 */
export async function parseShipped(source: ExportSource): Promise<ShippedLine[]> {
  return shippedLines(await readText(source));
}

async function shippedLines(text: string): Promise<ShippedLine[]> {
  const out: ShippedLine[] = [];
  for (const [n, raw] of text.split("\n").entries()) {
    const line = raw.endsWith("\r") ? raw.slice(0, -1) : raw;
    if (isBlank(line)) continue;
    const where = `shipped checkpoints, line ${n + 1}`;
    for (const obj of lineValues(line, where)) {
      if (!isObj(obj)) throw new ExportError(`${where}: not a JSON object`);
      // As Rust: only a value with an `anchor` member and the anchor format is an anchor line.
      if ("anchor" in obj && obj.format === SHIPPED_ANCHOR_FORMAT) continue;
      if ("checkpoint" in obj) {
        need(obj, where, { format: "str", kid: "str", signature: "str", checkpoint_sha256: "str" });
        checkPublicUrl(obj, where);
        if (!isObj(obj.checkpoint))
          throw new ExportError(`${where}: \`checkpoint\` must be an object`);
        const cp = checkpointFields(toCheckpoint(obj.checkpoint, where));
        out.push({ line: n + 1, checkpoint: cp, inconsistency: await inconsistency(obj, cp) });
      } else {
        const { type, ...rest } = obj;
        if (type !== undefined && type !== "checkpoint") {
          throw new ExportError(`${where}: not a checkpoint line (type ${JSON.stringify(type)})`);
        }
        const objMarks = FRACTIONS.get(obj);
        if (objMarks !== undefined) FRACTIONS.set(rest, objMarks);
        out.push({
          line: n + 1,
          checkpoint: checkpointFields(toCheckpoint(rest, where)),
          inconsistency: undefined,
        });
      }
    }
  }
  return out;
}

/** The JSON values of one line: usually one, or several objects written back to back. */
function lineValues(line: string, where: string): JsonValue[] {
  try {
    return parseJsonValues(line, FRACTIONS);
  } catch (e) {
    throw new ExportError(`${where}: ${(e as Error).message}`);
  }
}

function checkPublicUrl(obj: Obj, where: string): void {
  if (
    obj.public_url !== undefined &&
    obj.public_url !== null &&
    typeof obj.public_url !== "string"
  ) {
    throw new ExportError(`${where}: \`public_url\` must be a string`);
  }
}

/**
 * Every shipped prune anchor of a shipped file: the values of a line that have an `anchor`
 * member, with their 1-based line number. Other lines are skipped. Objects written back to back
 * on one line (S3 objects joined with `cat`, which adds no newline) are each read.
 *
 * Throws `ExportError` naming the line when a line cannot be read, since it may hold an anchor
 * (it is not JSON, has an object with a member twice, or is nested too deeply), or when a value
 * with an `anchor` member is not a shipped anchor (a member missing or of the wrong type). An
 * envelope that disagrees with its anchor is not an error here: `crossCheck` reports it.
 */
export async function parseShippedAnchors(source: ExportSource): Promise<ShippedAnchor[]> {
  return shippedAnchors(await readText(source));
}

function shippedAnchors(text: string): ShippedAnchor[] {
  const out: ShippedAnchor[] = [];
  for (const [n, raw] of text.split("\n").entries()) {
    const line = raw.endsWith("\r") ? raw.slice(0, -1) : raw;
    if (isBlank(line)) continue;
    const where = `shipped anchors, line ${n + 1}`;
    for (const obj of lineValues(line, where)) {
      if (!isObj(obj) || !("anchor" in obj)) continue;
      need(obj, where, { format: "str", kid: "str", signature: "str", anchor_sha256: "str" });
      checkPublicUrl(obj, where);
      checkAnchor(obj.anchor, `${where}: anchor`);
      out.push({
        line: n + 1,
        anchor: anchorFields(obj.anchor as Anchor),
        format: obj.format as string,
        kid: obj.kid as string,
        signature: obj.signature as string,
        anchorSha256: obj.anchor_sha256 as string,
        publicUrl: typeof obj.public_url === "string" ? obj.public_url : undefined,
      });
    }
  }
  return out;
}

function anchorFields(a: Anchor): AnchorFields {
  return {
    through_seq: a.through_seq,
    through_hash: a.through_hash,
    prune_seq: a.prune_seq,
    prune_entry_hash: a.prune_entry_hash,
    previous_through_seq: a.previous_through_seq ?? null,
    archive_sha256: a.archive_sha256 ?? null,
    at: a.at,
    kid: a.kid,
    signature: a.signature,
    ...tenantMember(a),
  };
}

const ANCHOR_FIELDS = [
  "through_seq",
  "through_hash",
  "prune_seq",
  "prune_entry_hash",
  "previous_through_seq",
  "archive_sha256",
  "at",
  "kid",
  "signature",
  "tenant",
] as const;

const sameAnchor = (a: AnchorFields, b: AnchorFields): boolean =>
  ANCHOR_FIELDS.every((k) => a[k] === b[k]);

async function inconsistency(env: Obj, cp: CheckpointFields): Promise<string | undefined> {
  if (env.format !== SHIPPED_FORMAT) return `unsupported format \`${String(env.format)}\``;
  if (env.kid !== cp.kid || env.signature !== cp.signature) {
    return "`kid` or `signature` differs from the checkpoint's own";
  }
  if (env.checkpoint_sha256 !== (await sha256Hex(canonicalize(cp)))) {
    return "`checkpoint_sha256` does not match the checkpoint";
  }
  return undefined;
}

/**
 * Compare an audit export with checkpoints shipped off the host (SR-21).
 *
 * A signed checkpoint proves the log prefix `1..=seq` hashed to `head_hash`, but it is signed
 * with the server's own key: someone who holds the host and that key can rewrite the log and
 * sign fresh checkpoints, and the export then verifies. A copy of the original checkpoint that
 * already left the host (the checkpoint sink) is what they cannot change.
 *
 * For each shipped checkpoint inside the export's declared range:
 *
 * - it must verify against the keys (a forged shipped copy would otherwise be trusted);
 * - the export must hold a checkpoint at that seq, identical in every member: a different one
 *   was **signed again after shipping**, none at all means it was **deleted**;
 * - the export's entry at that seq must hash to the shipped `head_hash`.
 *
 * Two different shipped checkpoints for one seq are reported too, and so is an envelope whose
 * `kid`, `signature` or `checkpoint_sha256` disagrees with its checkpoint. This does not
 * replace `verifyExport`: run both.
 *
 * The shipped prune anchors of the same file are checked too, into `anchors`. The export's entry at
 * the seq of a prune's record, when it holds one, must hash to the anchor's `prune_entry_hash`.
 *
 * With `expectHead` a shipped checkpoint past the export's end is a mismatch (it must verify too),
 * and so is a prune anchor whose prune record is past it. So is a shipped file with no checkpoint
 * of an entry, since nothing in it shows how far the log ran. An export with no entry ends at seq
 * 0, whatever range its header names, so every shipped checkpoint of an entry is past its end. An
 * export that starts after the newest shipped checkpoint has to follow it: its header holds the
 * anchor of the prune before it, or its first entry links to the one that checkpoint signs.
 *
 * The check takes the default chain only. An export of a tenant's chain or of the platform chain
 * throws `ExportError`. A checkpoint or an anchor that names a tenant, in either file, is a
 * mismatch.
 */
export async function crossCheck(
  exportSource: ExportSource,
  shippedSource: ExportSource,
  opts: CrossCheckOptions,
): Promise<CrossCheckReport> {
  const expectHead = opts.expectHead === true;
  const keys: Keys = { own: await loadKeys(opts.checkpointPublicKeys), source: new Map() };
  const { header, entries, checkpoints } = parse(await readText(exportSource));
  if (header.chain !== undefined && header.chain !== null) {
    throw new ExportError(`the export is of ${formName(header)}: ${TENANT_REFUSED}`);
  }
  const ofATenant = exportOfATenant(header, checkpoints);
  const shippedText = await readText(shippedSource);
  const shipped = await shippedLines(shippedText);
  const anchors = await checkAnchors(
    header,
    entries,
    shippedAnchors(shippedText),
    keys,
    expectHead,
  );
  if (ofATenant !== undefined) {
    anchors.mismatches.unshift(ofATenant);
    anchors.ok = false;
  }
  const { from, to } = rangeOf(header, entries, expectHead);
  const headerAnchor = (header.anchor ?? undefined) as Anchor | undefined;
  const exported = new Map(checkpoints.map((c) => [c.seq, checkpointFields(c)]));
  const entryHashes = new Map(entries.map((e) => [e.seq, e.entry_hash]));
  const firstBySeq = new Map<number, ShippedLine>();
  const mismatches: ShippedMismatch[] = ofATenant === undefined ? [] : [ofATenant];
  // One at seq 0 is of the empty log: it shows no entry.
  if (expectHead && shipped.every((s) => s.checkpoint.seq === 0)) {
    mismatches.push({
      seq: to,
      line: 0,
      reason:
        "the shipped file holds no checkpoint of an entry, so nothing shows that the export runs " +
        "to the head of the log",
    });
  }
  let inRange = 0;
  let matched = 0;
  let beyond = 0;
  let below = 0;
  for (const s of shipped) {
    const cp = s.checkpoint;
    const fail = (reason: string): void => {
      mismatches.push({ seq: cp.seq, line: s.line, reason });
    };
    if (cp.tenant !== undefined) {
      fail(`the shipped checkpoint names tenant \`${cp.tenant}\`: ${TENANT_REFUSED}`);
      continue;
    }
    if (s.inconsistency !== undefined) {
      fail(`shipped envelope is inconsistent: ${s.inconsistency}`);
      continue;
    }
    const prev = firstBySeq.get(cp.seq);
    if (prev === undefined) {
      firstBySeq.set(cp.seq, s);
    } else if (!sameCheckpoint(prev.checkpoint, cp)) {
      fail(
        "the sink holds two different checkpoints for this seq " +
          `(lines ${prev.line} and ${s.line}): ` +
          "the seq was signed again after the first was shipped",
      );
      continue;
    } // else: a retried delivery, same content
    if (cp.seq > to) {
      beyond++;
      // Once for a checkpoint that was delivered twice.
      if (expectHead && prev === undefined) {
        const why = await verifyCheckpoint(cp, keys);
        fail(
          why !== undefined
            ? `shipped checkpoint does not verify: ${why}`
            : `it is past the export's end at seq ${to}, and the export is to run to the head of ` +
                "the log: the export is cut short or older than this checkpoint, or the log is " +
                "shorter than what was shipped",
        );
      }
      continue;
    }
    if (cp.seq < from && !(cp.seq === 0 && from <= 1)) {
      below++;
      if (headerAnchor !== undefined && headerAnchor.through_seq === cp.seq) {
        const why = await verifyCheckpoint(cp, keys);
        if (why !== undefined) {
          fail(`shipped checkpoint does not verify: ${why}`);
        } else if (cp.head_hash !== headerAnchor.through_hash) {
          fail(
            "the shipped checkpoint at the anchor's through_seq names another hash than the " +
              "anchor (history rewritten before the prune)",
          );
        }
      }
      continue;
    }
    inRange++;
    const why = await verifyCheckpoint(cp, keys);
    if (why !== undefined) {
      fail(`shipped checkpoint does not verify: ${why}`);
      continue;
    }
    const problems: string[] = [];
    const e = exported.get(cp.seq);
    if (e === undefined) {
      problems.push("the export has no checkpoint at this seq (deleted after shipping)");
    } else if (!sameCheckpoint(e, cp)) {
      const diff = (["head_hash", "signature", "at", "kid"] as const).filter((k) => e[k] !== cp[k]);
      problems.push(
        "RE-SIGNED after shipping: the export's checkpoint at this seq differs in " +
          diff.join(", "),
      );
    }
    if (cp.seq > 0) {
      const h = entryHashes.get(cp.seq);
      if (h === undefined) {
        problems.push("the export has no entry at this seq");
      } else if (h !== cp.head_hash) {
        problems.push(
          "the export's entry at this seq does not hash to the shipped head_hash " +
            "(history rewritten after shipping)",
        );
      }
    }
    if (problems.length === 0) matched++;
    else fail(problems.join("; "));
  }
  const first = entries[0];
  let newest: ShippedLine | undefined;
  for (const s of firstBySeq.values()) {
    if (newest === undefined || s.checkpoint.seq > newest.checkpoint.seq) newest = s;
  }
  if (expectHead && first !== undefined && newest !== undefined) {
    const reason = await newestBefore(header, first, newest.checkpoint, keys);
    if (reason !== undefined) {
      mismatches.push({ seq: newest.checkpoint.seq, line: newest.line, reason });
    }
  }
  return {
    shipped: shipped.length,
    inRange,
    matched,
    beyondRange: beyond,
    lastShippedSeq: lastShippedSeq(shipped),
    mismatches,
    ok: mismatches.length === 0 && anchors.ok,
    belowRange: below,
    anchors,
  };
}

/**
 * Why an export that starts with the entry `first` and is to run to the head of the log does not go
 * on from `cp`, the newest shipped checkpoint. `undefined` when that is not before the export's
 * start (it is compared there) or is at seq 0 (it is of no entry), or when something ties the start
 * to the log it is of: the header's own anchor, which has to be among the shipped ones, or a first
 * entry that links to the one the checkpoint signs.
 */
async function newestBefore(
  header: Obj,
  first: Entry,
  cp: CheckpointFields,
  keys: Keys,
): Promise<string | undefined> {
  const from = header.from as number;
  if (cp.seq >= from || cp.seq === 0) return undefined;
  const anchor = (header.anchor ?? undefined) as Anchor | undefined;
  if (anchor !== undefined && anchor.through_seq + 1 === from) return undefined;
  if (cp.seq + 1 === from && first.prev_hash === cp.head_hash) {
    const why = await verifyCheckpoint(cp, keys);
    return why === undefined ? undefined : `shipped checkpoint does not verify: ${why}`;
  }
  return (
    `it is the newest one shipped, the export starts after it, at seq ${from}, and nothing ties ` +
    "that start to it: an export that is to run to the head of the log holds the newest shipped " +
    "checkpoint, or its first entry follows the one that checkpoint signs"
  );
}

/**
 * The first and the last seq of an export, as its header names them. One that is to run to the head
 * of the log and holds no entry ends at seq 0: its header is not signed, and nothing in the file
 * bears out the range it names.
 */
function rangeOf(header: Obj, entries: Entry[], expectHead: boolean): { from: number; to: number } {
  const to = expectHead && entries.length === 0 ? 0 : (header.to as number);
  return { from: header.from as number, to };
}

/** A mismatch at line 0 when a checkpoint or the header anchor of the export names a tenant. */
function exportOfATenant(header: Obj, checkpoints: Checkpoint[]): ShippedMismatch | undefined {
  const signed = checkpoints.map((c) => ({ seq: c.seq, ...tenantMember(c) }));
  const anchor = (header.anchor ?? undefined) as Anchor | undefined;
  if (anchor !== undefined) signed.push({ seq: anchor.through_seq, ...tenantMember(anchor) });
  const named = signed.find((s) => s.tenant !== undefined);
  if (named === undefined) return undefined;
  const reason = `the export names tenant \`${named.tenant}\`: ${TENANT_REFUSED}`;
  return { seq: named.seq, line: 0, reason };
}

/** The Rust `cross_check_anchors_with`, rule for rule. */
async function checkAnchors(
  header: Obj,
  entries: Entry[],
  shipped: ShippedAnchor[],
  keys: Keys,
  expectHead: boolean,
): Promise<AnchorCheckReport> {
  const { from, to } = rangeOf(header, entries, expectHead);
  const lastEntry = entries[entries.length - 1];
  const last = lastEntry === undefined ? to : Math.max(lastEntry.seq, to);
  const end = lastEntry?.seq;
  const rawHeaderAnchor = (header.anchor ?? undefined) as Anchor | undefined;
  const headerAnchor = rawHeaderAnchor === undefined ? undefined : anchorFields(rawHeaderAnchor);
  const mismatches: ShippedMismatch[] = [];
  let checked = 0;
  let matched = 0;
  let beyond = 0;
  const entryHashes = new Map(entries.map((e) => [e.seq, e.entry_hash]));
  const firstByThrough = new Map<number, ShippedAnchor>();
  let headerSeen = false;
  for (const s of shipped) {
    const a = s.anchor;
    const through = a.through_seq;
    const fail = (reason: string): void => {
      mismatches.push({ seq: through, line: s.line, reason });
    };
    if (a.tenant !== undefined) {
      fail(`the shipped anchor names tenant \`${a.tenant}\`: ${TENANT_REFUSED}`);
      continue;
    }
    if (s.format !== SHIPPED_ANCHOR_FORMAT) {
      fail(`shipped envelope is inconsistent: unsupported format \`${s.format}\``);
      continue;
    }
    if (s.kid !== a.kid || s.signature !== a.signature) {
      fail("shipped envelope is inconsistent: `kid` or `signature` differs from the anchor's own");
      continue;
    }
    if (s.anchorSha256 !== (await sha256Hex(canonicalize(a)))) {
      fail("shipped envelope is inconsistent: `anchor_sha256` does not match the anchor");
      continue;
    }
    const why = await verifyAnchor(a as Anchor, keys);
    if (why !== undefined) {
      fail(`shipped anchor does not verify: ${why}`);
      continue;
    }
    const prev = firstByThrough.get(through);
    if (prev !== undefined) {
      if (!sameAnchor(prev.anchor, a)) {
        fail(
          "the sink holds two different anchors for this boundary " +
            `(lines ${prev.line} and ${s.line}): the log was pruned through this seq twice`,
        );
      }
      continue; // else: a retried delivery, same content, counted once
    }
    firstByThrough.set(through, s);
    // The boundary right before the export's start: its header's anchor, wherever the export
    // ends.
    const atStart = through + 1 === from;
    const pastEnd = a.prune_seq > last;
    const pastTheHead =
      `the record of this prune is at seq ${a.prune_seq}, past the export's end at seq ${last}, ` +
      "and the export is to run to the head of the log: the export is cut short or older than " +
      "this prune, or the log is shorter than what was shipped";
    if (pastEnd && !atStart) {
      // An archive ends at its prune's boundary; a boundary strictly inside the export says the
      // export holds entries that a later prune removed.
      if (through >= from && through <= last && through !== end) {
        checked++;
        fail(
          `the shipped prune through seq ${through} (its record at seq ${a.prune_seq} is past ` +
            `this export's end at seq ${last}) has its boundary inside this export: the export ` +
            "was taken before that prune, or the log was rewound to before it; check an export " +
            "taken now",
        );
        continue;
      }
      beyond++;
      if (expectHead) fail(pastTheHead);
      continue;
    }
    checked++;
    // The export holds the record of this prune: it is the one the anchor signs.
    const held = entryHashes.get(a.prune_seq);
    const anotherRecord = held !== undefined && held !== a.prune_entry_hash;
    const notThatRecord =
      `the export's entry at seq ${a.prune_seq} is not the record of this prune that the shipped ` +
      "anchor signs (history rewritten after shipping)";
    if (through + 1 < from) {
      if (anotherRecord) fail(notThatRecord);
      else matched++;
    } else if (atStart) {
      headerSeen = true;
      if (headerAnchor === undefined) {
        fail(
          "the export starts right after this shipped anchor's boundary, but its header " +
            "carries no anchor",
        );
      } else if (sameAnchor(headerAnchor, a)) {
        if (pastEnd && expectHead) fail(pastTheHead);
        else if (anotherRecord) fail(notThatRecord);
        else matched++;
      } else {
        fail("the export's header carries another anchor for this boundary than the one shipped");
      }
    } else {
      fail(
        `REWOUND: the shipped anchor says the log was pruned through seq ${through}, but the ` +
          `export holds entries from seq ${from} (a restored backup, or the anchor row removed)`,
      );
    }
  }
  if (headerAnchor !== undefined && !headerSeen) {
    mismatches.push({
      seq: headerAnchor.through_seq,
      line: 0,
      reason:
        "the export's header anchor is not in the shipped file (it was not shipped, or the " +
        "file is incomplete)",
    });
  }
  return {
    shipped: shipped.length,
    checked,
    matched,
    beyondRange: beyond,
    mismatches,
    ok: mismatches.length === 0,
  };
}

/** Whether `e` may stand in a sealed log: it is sealed, or one of the clear records that may. */
async function mayFollow(e: Entry): Promise<boolean> {
  return isSealed(e.record) || (await mayFollowSealed(e.record, sha256Hex, uintAt));
}

/**
 * Whether `e` is the entry that the tenant's own section of an imported chain starts with: at the
 * chain's `v2FromSeq`, in the clear, and that tenant's `tenant.import` record. No entry of any other
 * chain is. The entries before it are the source's.
 */
function startsOwnSection(chain: Chain, e: Entry): boolean {
  const r = e.record;
  return (
    isImported(chain) &&
    e.seq === chain.v2FromSeq &&
    !isSealed(r) &&
    r.kind === "admin" &&
    r.server === "attenuo" &&
    r.tool === TENANT_IMPORT_TOOL &&
    r.reason === "admin_action" &&
    r.tenant === chain.tenant
  );
}

/**
 * Whether `chain` is sealed past its entry `e`, when it is `sealed` before it: from the first entry
 * that `endsClearRecords`, in an imported chain since the tenant's own section started.
 */
async function sealedAfter(chain: Chain, sealed: boolean, e: Entry): Promise<boolean> {
  if (startsOwnSection(chain, e)) return false;
  return sealed || (await endsClearRecords(e.record, sha256Hex, uintAt));
}

/**
 * The first of `entries`, a file of `chain` that follows a sealed one, that may not be in the clear.
 * Not past where the tenant's own section starts: from there the walk of the file itself says what
 * may be.
 */
async function clearAfter(chain: Chain, entries: Entry[]): Promise<Entry | undefined> {
  for (const e of entries) {
    if (startsOwnSection(chain, e)) return undefined;
    if (!(await mayFollow(e))) return e;
  }
  return undefined;
}

async function hashMatches(e: Entry): Promise<boolean> {
  try {
    return (await entryHash(e.seq, e.prev_hash, e.record)) === e.entry_hash;
  } catch {
    return false;
  }
}

// ---- chains --------------------------------------------------------------------------------

/** The chain a file is verified as, in the form its header gives. */
interface Chain {
  /** Undefined for the default chain. */
  tenant: string | undefined;
  genesisVersion: number;
  baseSeq: number;
  v2FromSeq: number;
}

const isImported = (chain: Chain): boolean =>
  chain.tenant !== undefined && chain.genesisVersion === 1;

const describeChain = (chain: Chain): string =>
  chain.tenant === undefined ? "the default chain" : `the chain of tenant \`${chain.tenant}\``;

/** The `prev_hash` of the entry at seq 1. */
async function genesisHashOf(chain: Chain): Promise<string> {
  if (chain.tenant === undefined || isImported(chain)) return GENESIS_HASH;
  return sha256Hex(canonicalize([GENESIS_V2, chain.tenant]));
}

/**
 * The tenant a record, a checkpoint or an anchor at `seq` names: none in the default chain and in
 * an imported section.
 */
const tenantAt = (chain: Chain, seq: number): string | undefined =>
  isImported(chain) && seq < chain.v2FromSeq ? undefined : chain.tenant;

/** Why `name` is not a tenant's name, or undefined. */
function nameProblem(name: string): string | undefined {
  if (name === DEFAULT_TENANT || name === PLATFORM)
    return `the tenant name \`${name}\` is reserved`;
  if (name.startsWith("attenuo")) return "tenant names that start with `attenuo` are reserved";
  if (!/^[a-z][a-z0-9-]{0,39}$/.test(name)) {
    return "a tenant name is 1 to 40 characters of a-z, 0-9 and `-`, and starts with a letter";
  }
  return undefined;
}

/** The name of the chain the caller asks for; undefined for the default chain. */
function expectedChain(opts: VerifyExportOptions): string | undefined {
  const { tenant, platform }: { tenant?: unknown; platform?: unknown } = opts;
  if (platform !== undefined && typeof platform !== "boolean") {
    throw new ExportError("`platform` must be a boolean");
  }
  if (tenant !== undefined && typeof tenant !== "string") {
    throw new ExportError("`tenant` must be a string");
  }
  if (platform === true) {
    if (tenant !== undefined) throw new ExportError("give `tenant` or `platform`, not both");
    return PLATFORM;
  }
  if (tenant === undefined || tenant === DEFAULT_TENANT) return undefined;
  const problem = nameProblem(tenant);
  if (problem !== undefined) throw new ExportError(`\`tenant\`: ${problem}`);
  return tenant;
}

const CHAIN_FIELDS = ["tenant", "genesis_version", "base_seq", "v2_from_seq"];

/** The `chain` member of a header, checked: a name and a form a store can hold. */
function headerChain(c: unknown): Chain {
  if (!isObj(c)) throw new ExportError("header: `chain` must be an object");
  for (const member of Object.keys(c)) {
    if (!CHAIN_FIELDS.includes(member)) {
      throw new ExportError(`header chain: unknown member \`${member}\``);
    }
  }
  need(c, "header chain", {
    tenant: "str",
    genesis_version: "uint",
    base_seq: "uint",
    v2_from_seq: "uint",
  });
  const tenant = c.tenant as string;
  const genesisVersion = c.genesis_version as number;
  const baseSeq = c.base_seq as number;
  const v2FromSeq = c.v2_from_seq as number;
  const problem = tenant === PLATFORM ? undefined : nameProblem(tenant);
  if (problem !== undefined) throw new ExportError(`the header's chain \`${tenant}\`: ${problem}`);
  const native = genesisVersion === 2 && baseSeq === 0 && v2FromSeq === 1;
  const imported =
    genesisVersion === 1 && baseSeq < v2FromSeq - 1 && v2FromSeq - 1 <= IMPORTED_HEAD_MAX;
  if (!native && !imported) {
    throw new ExportError(`the header's ${formText(c)} is not the form of a chain`);
  }
  if (imported && tenant === PLATFORM) {
    throw new ExportError("the platform chain is never an imported chain");
  }
  return { tenant, genesisVersion, baseSeq, v2FromSeq };
}

const formText = (c: Obj): string =>
  `genesis_version ${String(c.genesis_version)}, base_seq ${String(c.base_seq)}, ` +
  `v2_from_seq ${String(c.v2_from_seq)}`;

/** The chain a checked header names, with its form. */
function formName(header: Obj): string {
  const c = header.chain;
  if (!isObj(c)) return "the default chain";
  return `the chain \`${String(c.tenant)}\` in the form ${formText(c)}`;
}

/**
 * The chain `name` in the form the header gives. A header that names another chain is refused, and
 * so is one that ends the imported section where the caller does not.
 */
function chainOf(header: Obj, name: string | undefined, keys: Keys): Chain {
  let chain: Chain = { tenant: name, genesisVersion: 2, baseSeq: 0, v2FromSeq: 1 };
  if (header.chain !== undefined && header.chain !== null) {
    chain = headerChain(header.chain);
    if (chain.tenant !== name) {
      const expected = name === undefined ? "the default chain" : `the chain \`${name}\``;
      const how = chain.tenant === PLATFORM ? "platform: true" : `tenant: "${chain.tenant}"`;
      throw new ExportError(
        `the export is of the chain \`${chain.tenant}\`, not of ${expected} it was to be ` +
          `verified as (verify it as that chain's: ${how})`,
      );
    }
  } else if (name !== undefined && header.format === EXPORT_FORMAT_V4) {
    throw new ExportError(
      `a header of format \`${EXPORT_FORMAT_V4}\` without a \`chain\` member is of the default ` +
        `chain, not of ${describeChain(chain)} it is to be verified as`,
    );
  }
  if (keys.importedThrough !== undefined) {
    if (!isImported(chain)) {
      throw new ExportError(
        `the header gives ${describeChain(chain)} as a chain that is not imported, so ` +
          "`sourcePublicKeys` vouches for nothing in it",
      );
    }
    const ends = chain.v2FromSeq - 1;
    if (ends !== keys.importedThrough) {
      throw new ExportError(
        `the header says the imported section of ${describeChain(chain)} ends at seq ${ends}, ` +
          `and \`importedThrough\` says ${keys.importedThrough}: the header is not signed, so ` +
          "the source's keys vouch only for the section you state",
      );
    }
  }
  return chain;
}

/**
 * The first of an imported chain's own rows is its `tenant.import` record. Another record there
 * means the header gives a form that is not the chain's.
 */
function checkBoundary(chain: Chain, entries: Entry[]): void {
  if (!isImported(chain)) return;
  const e = entries.find((x) => x.seq === chain.v2FromSeq);
  if (e === undefined) return;
  if (!startsOwnSection(chain, e)) {
    throw new ExportError(
      `the entry at seq ${e.seq}, where the export's header says ${describeChain(chain)}'s own ` +
        `rows start, is not the tenant's \`${TENANT_IMPORT_TOOL}\` record: the header gives a ` +
        "form that is not the chain's",
    );
  }
}

/**
 * The rows of an imported chain start right after `base_seq`, and an anchor of its imported section
 * is through `base_seq`. The store never prunes inside that section, so anything else means the
 * header gives a form that is not the chain's.
 */
function checkBase(chain: Chain, header: Obj, entries: Entry[]): void {
  if (!isImported(chain)) return;
  const below = entries.find((e) => e.seq <= chain.baseSeq);
  if (below !== undefined) {
    throw new ExportError(
      `the export holds an entry at seq ${below.seq}, and its header says the rows of ` +
        `${describeChain(chain)} start after seq ${chain.baseSeq}: the header gives a form that ` +
        "is not the chain's",
    );
  }
  const through = ((header.anchor ?? undefined) as Anchor | undefined)?.through_seq;
  if (through !== undefined && through < chain.v2FromSeq && through !== chain.baseSeq) {
    throw new ExportError(
      `the header's anchor is through seq ${through}, in the imported section of ` +
        `${describeChain(chain)}, and the header says its rows start after seq ` +
        `${chain.baseSeq}: the header gives a form that is not the chain's`,
    );
  }
}

/**
 * Whether the record names the tenant its chain has at that seq, or none where the chain has none.
 */
function namesItsChain(chain: Chain, e: Entry): boolean {
  const want = tenantAt(chain, e.seq);
  return want === undefined ? !Object.hasOwn(e.record, "tenant") : e.record.tenant === want;
}

/**
 * Why a checkpoint or an anchor at `seq` that names `tenant` (none: version 1) is not one of
 * `chain`, or undefined.
 */
function versionProblem(
  chain: Chain,
  seq: number,
  named: string | null | undefined,
): string | undefined {
  const want = tenantAt(chain, seq);
  const tenant = named ?? undefined;
  if (want === tenant) return undefined;
  if (want === undefined) {
    return chain.tenant === undefined
      ? `a version 2 signature of tenant \`${tenant}\` is not one of the default chain`
      : `a version 2 signature of tenant \`${tenant}\` at seq ${seq} is not one of the imported ` +
          `section of the chain of tenant \`${chain.tenant}\`, which is version 1`;
  }
  if (tenant === undefined) {
    return `a version 1 signature is not one of the chain of tenant \`${want}\``;
  }
  return `a signature of tenant \`${tenant}\` is not one of the chain of tenant \`${want}\``;
}

/**
 * Why a checkpoint or an anchor in the imported section, signed by a key that is not given as the
 * source's, does not count, or undefined.
 */
function importedByOwnKey(chain: Chain, keys: Keys, seq: number, kid: string): string | undefined {
  if (!isImported(chain) || seq >= chain.v2FromSeq || !keys.own.has(kid)) return undefined;
  return (
    `seq ${seq} is in the imported section of ${describeChain(chain)} (below seq ` +
    `${chain.v2FromSeq}), and the key \`${kid}\` that signed it is not given as a key of the ` +
    "source store: only the source's keys vouch for what the source held"
  );
}

// ---- parsing -------------------------------------------------------------------------------

async function readText(src: ExportSource): Promise<string> {
  const dec = new TextDecoder("utf-8", { fatal: true });
  try {
    if (typeof src === "string") return src;
    if (src instanceof Uint8Array) return dec.decode(src);
    if ("path" in src) {
      const { readFile } = await import("node:fs/promises");
      return dec.decode(await readFile(src.path));
    }
    let out = "";
    for (const line of src) {
      const s = typeof line === "string" ? line : dec.decode(line);
      out += s.endsWith("\n") ? s : `${s}\n`;
    }
    return out;
  } catch (e) {
    throw new ExportError(`cannot read the export: ${(e as Error).message}`);
  }
}

const isObj = (v: unknown): v is Obj => typeof v === "object" && v !== null && !Array.isArray(v);
const isUint = (v: unknown): v is number =>
  typeof v === "number" && Number.isSafeInteger(v) && v >= 0 && !Object.is(v, -0);

/**
 * Where the parsed shipped and export data wrote a number with a fraction or an exponent. Rust
 * reads these fields as `u64` and refuses `10.0` or `1e1`, and so does Python. A double alone
 * cannot tell them from `10`.
 */
const FRACTIONS: FractionMarks = new WeakMap();

/** `o[name]` is an unsigned integer written as one (not `10.0` or `1e1`). */
const uintAt = (o: Obj, name: string): boolean =>
  isUint(o[name]) && FRACTIONS.get(o)?.has(name) !== true;

/**
 * The characters Rust's `str::trim` strips (Unicode White_Space), which decide a blank line in
 * the Rust readers. JavaScript's `trim` strips another set (it adds U+FEFF and leaves U+0085),
 * so the readers use this one.
 */
const RUST_WS =
  "\\t\\n\\v\\f\\r \\u0085\\u00a0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000";
const RUST_BLANK = new RegExp(`^[${RUST_WS}]*$`);
const RUST_WS_START = new RegExp(`^[${RUST_WS}]+`);

/** A blank line, as Rust's `line.trim().is_empty()` decides it. */
export const isBlank = (line: string): boolean => RUST_BLANK.test(line);

/** The largest `seq` of the shipped lines, found by a loop: a spread can overflow the stack. */
export function lastShippedSeq(lines: readonly ShippedLine[]): number | undefined {
  let last: number | undefined;
  for (const s of lines) {
    if (last === undefined || s.checkpoint.seq > last) last = s.checkpoint.seq;
  }
  return last;
}

function need(o: Obj, where: string, spec: Record<string, "uint" | "str">): void {
  for (const [name, kind] of Object.entries(spec)) {
    const v = o[name];
    if (kind === "uint" ? !uintAt(o, name) : typeof v !== "string") {
      throw new ExportError(
        `${where}: \`${name}\` must be ${kind === "uint" ? "a non-negative integer" : "a string"}`,
      );
    }
  }
}

function parseLine(text: string, where: string): JsonValue {
  try {
    return parseJson(text, FRACTIONS);
  } catch (e) {
    throw new ExportError(`${where}: ${(e as Error).message}`);
  }
}

/** Refuse the header of an opened copy, before anything else is read of the file. */
function refuseOpened(header: unknown): void {
  if (isObj(header) && header.format === OPENED_FORMAT) {
    throw new ExportError(
      `this file is an opened copy of an audit log (\`${OPENED_FORMAT}\`, written by \`attenuo ` +
        "audit export --open`): a copy to read, with its sealed records in the clear. It is no " +
        "evidence, so it cannot be verified, linked or imported. Take an export without `--open`",
    );
  }
}

function parse(text: string): Parsed {
  let header: Obj | undefined;
  const entries: Entry[] = [];
  const checkpoints: Checkpoint[] = [];
  let whole: JsonValue | undefined;
  if (text.replace(RUST_WS_START, "").startsWith("{")) {
    try {
      whole = parseJson(text, FRACTIONS);
    } catch {
      whole = undefined;
    }
  }
  if (isObj(whole) && !("type" in whole)) {
    refuseOpened(whole.header);
    if (whole.header !== undefined) header = whole.header as Obj;
    const rawEntries = whole.entries ?? [];
    const rawCps = whole.checkpoints ?? [];
    if (!Array.isArray(rawEntries) || !Array.isArray(rawCps)) {
      throw new ExportError("`entries` and `checkpoints` must be arrays");
    }
    rawEntries.forEach((e, i) => entries.push(toEntry(e, `entries[${i}]`)));
    rawCps.forEach((c, i) => checkpoints.push(toCheckpoint(c, `checkpoints[${i}]`)));
  } else {
    for (const [n, raw] of text.split("\n").entries()) {
      const line = raw.endsWith("\r") ? raw.slice(0, -1) : raw;
      if (isBlank(line)) continue;
      const where = `line ${n + 1}`;
      const obj = parseLine(line, where);
      if (!isObj(obj)) throw new ExportError(`${where}: not a JSON object`);
      const kind = obj.type;
      if (kind === "header") {
        if (header !== undefined) throw new ExportError(`${where}: second header`);
        refuseOpened(obj);
        header = obj;
      } else if (kind === "entry") {
        entries.push(toEntry(obj, where));
      } else if (kind === "checkpoint") {
        checkpoints.push(toCheckpoint(obj, where));
      } else {
        throw new ExportError(`${where}: unknown line type ${JSON.stringify(kind)}`);
      }
    }
  }
  if (header === undefined) {
    throw new ExportError(
      "the export has no header line; the header declares the range of entries the file holds",
    );
  }
  return { header: checkHeader(header, entries), entries, checkpoints };
}

function checkHeader(h: unknown, entries: Entry[]): Obj {
  if (!isObj(h)) throw new ExportError("the header must be an object");
  need(h, "header", { format: "str", exported_at: "str", from: "uint", to: "uint" });
  if (h.format === "attenuo-audit-export-v1") {
    throw new ExportError(
      "export format `attenuo-audit-export-v1` was written by an earlier attenuo whose entry " +
        `hashes were not RFC 8785 canonical; this version verifies only \`${EXPORT_FORMAT}\`, ` +
        `\`${EXPORT_FORMAT_V3}\` and \`${EXPORT_FORMAT_V4}\` (export the log again with this version)`,
    );
  }
  const named = h.chain !== undefined && h.chain !== null;
  if (h.format === EXPORT_FORMAT) {
    if (named) {
      throw new ExportError(
        `a header of format \`${EXPORT_FORMAT}\` (the default chain's) has no \`chain\` member; ` +
          `an export of another chain is of format \`${EXPORT_FORMAT_V3}\``,
      );
    }
  } else if (h.format === EXPORT_FORMAT_V3) {
    if (!named) {
      throw new ExportError(
        `a header of format \`${EXPORT_FORMAT_V3}\` names its chain in a \`chain\` member, and ` +
          "this one has none",
      );
    }
    headerChain(h.chain);
  } else if (h.format === EXPORT_FORMAT_V4) {
    // Without one it is the default chain's.
    if (named) headerChain(h.chain);
  } else {
    throw new ExportError(
      `unsupported export format \`${String(h.format)}\` (expected \`${EXPORT_FORMAT}\`, ` +
        `\`${EXPORT_FORMAT_V3}\` or \`${EXPORT_FORMAT_V4}\`)`,
    );
  }
  const sealed = entries.find((e) => isSealed(e.record));
  if (sealed !== undefined && h.format !== EXPORT_FORMAT_V4) {
    throw new ExportError(
      `the entry at seq ${sealed.seq} is sealed, and a file of format \`${h.format}\` holds no ` +
        "sealed entry: an export of a range with one is of format " +
        `\`${EXPORT_FORMAT_V4}\``,
    );
  }
  if (h.filter !== undefined && h.filter !== null) {
    throw new ExportError(
      "the export is filtered (its header has a `filter`), so its hash chain has gaps and " +
        "nothing proves it is complete; verify an export taken without kind, chain_id, tool " +
        "or decision filters, then filter that",
    );
  }
  if (h.anchor !== undefined && h.anchor !== null) checkAnchor(h.anchor);
  return h;
}

function checkAnchor(a: unknown, where = "header anchor"): void {
  if (!isObj(a)) {
    throw new ExportError(
      where === "header anchor"
        ? "header: `anchor` must be an object"
        : `${where}: must be an object`,
    );
  }
  need(a, where, {
    through_seq: "uint",
    through_hash: "str",
    prune_seq: "uint",
    prune_entry_hash: "str",
    at: "str",
    kid: "str",
    signature: "str",
  });
  const prev = a.previous_through_seq;
  if (prev !== undefined && prev !== null && !uintAt(a, "previous_through_seq")) {
    throw new ExportError(
      `${where}: \`previous_through_seq\` must be a non-negative integer or null`,
    );
  }
  const digest = a.archive_sha256;
  if (digest !== undefined && digest !== null && typeof digest !== "string") {
    throw new ExportError(`${where}: \`archive_sha256\` must be a string or null`);
  }
  checkTenantType(a, where);
}

function checkTenantType(o: Obj, where: string): void {
  if (o.tenant !== undefined && o.tenant !== null && typeof o.tenant !== "string") {
    throw new ExportError(`${where}: \`tenant\` must be a string or null`);
  }
}

function toEntry(e: unknown, where: string): Entry {
  if (!isObj(e)) throw new ExportError(`${where}: not a JSON object`);
  need(e, where, { seq: "uint", prev_hash: "str", entry_hash: "str" });
  if (!isObj(e.record)) throw new ExportError(`${where}: \`record\` must be an object`);
  if (isSealed(e.record)) {
    const isTenant = (name: string): boolean =>
      name === PLATFORM || nameProblem(name) === undefined;
    const problem = envelopeProblem(e.record, isTenant);
    if (problem !== undefined) throw new ExportError(`${where}: ${problem}`);
  }
  return e as Entry;
}

function toCheckpoint(c: unknown, where: string): Checkpoint {
  if (!isObj(c)) throw new ExportError(`${where}: not a JSON object`);
  need(c, where, { seq: "uint", head_hash: "str", at: "str", kid: "str", signature: "str" });
  checkTenantType(c, where);
  return c as Checkpoint;
}

// ---- checkpoints ---------------------------------------------------------------------------

function rawKey(kid: string, v: unknown): Uint8Array {
  const raw = typeof v === "string" ? b64urlStrict(v) : v instanceof Uint8Array ? v : undefined;
  if (raw === undefined || raw.length !== 32) {
    throw new ExportError(`key \`${kid}\`: an Ed25519 public key is 32 bytes (raw, or base64url)`);
  }
  // Under a key of small order some signatures verify for every message.
  if (isWeakEd25519Key(raw)) {
    throw new ExportError(
      `key \`${kid}\`: a point of small order or not canonically encoded, refused`,
    );
  }
  return raw;
}

/** The DER prefix of an Ed25519 SubjectPublicKeyInfo; the raw 32-byte key follows it. */
const SPKI_ED25519 = Uint8Array.from([
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
]);

/**
 * The server's `kid` of a raw 32-byte Ed25519 public key: the base64url (no padding) of the
 * first 16 bytes of the SHA-256 of its SubjectPublicKeyInfo DER.
 * @internal
 */
export async function keyId(raw: Uint8Array): Promise<string> {
  const spki = new Uint8Array(SPKI_ED25519.length + raw.length);
  spki.set(SPKI_ED25519);
  spki.set(raw, SPKI_ED25519.length);
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", spki)).slice(0, 16);
  let binary = "";
  for (const b of digest) binary += String.fromCharCode(b);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** The keys a file is checked with. */
interface Keys {
  /** The chain's own keys. */
  own: Map<string, Uint8Array>;
  /** The keys of the store an imported chain came from: they vouch for its imported section. */
  source: Map<string, Uint8Array>;
  /** The last imported seq, as the caller states it; set when source keys are given. */
  importedThrough?: number;
}

/** The keys the caller gives, with the source store's keys apart. */
async function trust(opts: VerifyExportOptions, name: string | undefined): Promise<Keys> {
  const own = await loadKeys(opts.checkpointPublicKeys);
  const source = opts.sourcePublicKeys;
  const through: unknown = opts.importedThrough;
  if (source === undefined && through === undefined) return { own, source: new Map() };
  if (source === undefined || through === undefined) {
    throw new ExportError(
      "give `sourcePublicKeys` and `importedThrough` together: the source's keys vouch only for " +
        "the section you state",
    );
  }
  if (!isObj(source)) throw new ExportError("`sourcePublicKeys` must be an object");
  if (!isUint(through)) {
    throw new ExportError("`importedThrough` must be a non-negative integer");
  }
  if (name === undefined || name === PLATFORM) {
    const which = name === undefined ? "the default chain" : "the platform chain";
    throw new ExportError(
      `\`sourcePublicKeys\` vouches for nothing in ${which}: it is never imported`,
    );
  }
  const keys: Keys = { own, source: await loadKeys(source), importedThrough: through };
  const both = [...keys.source.keys()].find((kid) => own.has(kid));
  if (both !== undefined) {
    throw new ExportError(
      `the key \`${both}\` is in both \`checkpointPublicKeys\` and \`sourcePublicKeys\`: a ` +
        "source store's key vouches for the imported section only, so give it in " +
        "`sourcePublicKeys` alone",
    );
  }
  return keys;
}

async function loadKeys(
  src: VerifyExportOptions["checkpointPublicKeys"],
): Promise<Map<string, Uint8Array>> {
  const keys = new Map<string, Uint8Array>();
  const list = (src as { keys?: unknown }).keys;
  if (Array.isArray(list)) {
    for (const k of list) {
      if (!isObj(k) || k.kty !== "OKP" || k.crv !== "Ed25519") continue;
      if (typeof k.kid === "string" && typeof k.x === "string") {
        const raw = rawKey(k.kid, k.x);
        // The server's kid is a digest of the key, so a kid that names another key is a JWKS
        // that was edited, or is not the server's.
        const own = await keyId(raw);
        if (k.kid !== own) {
          throw new ExportError(
            `key \`${k.kid}\`: the kid is not the one of its \`x\` (\`${own}\`)`,
          );
        }
        keys.set(k.kid, raw);
      }
    }
    return keys;
  }
  for (const [kid, v] of Object.entries(src)) keys.set(kid, rawKey(kid, v));
  return keys;
}

/**
 * Undefined when `cp` is of the version and tenant `chain` has at its seq and its signature
 * verifies, else why not.
 */
async function verifyCheckpointIn(
  chain: Chain,
  cp: Checkpoint,
  keys: Keys,
): Promise<string | undefined> {
  return versionProblem(chain, cp.seq, cp.tenant) ?? (await verifyCheckpoint(cp, keys));
}

/**
 * Undefined when the signature verifies, else why not. The payload is the RFC 8785 JSON of `[seq,
 * head_hash, at, kid]`, framed with the checkpoint context. A checkpoint that names a tenant is of
 * version 2: its payload starts with the context and the tenant.
 */
function verifyCheckpoint(
  cp: CheckpointFields | Checkpoint,
  keys: Keys,
): Promise<string | undefined> {
  const members = [cp.seq, cp.head_hash, cp.at, cp.kid];
  return verifySigned(cp, [CHECKPOINT_CONTEXT, CHECKPOINT_CONTEXT_V2], members, keys);
}

/**
 * The anchor's signature: over the RFC 8785 JSON of `[through_seq, through_hash, prune_seq,
 * prune_entry_hash, previous_through_seq, archive_sha256, at, kid]`, framed with the anchor
 * context, with the context and the tenant first when the anchor names one, as in
 * `verifyCheckpoint`.
 */
function verifyAnchor(a: Anchor, keys: Keys): Promise<string | undefined> {
  const members = [
    a.through_seq,
    a.through_hash,
    a.prune_seq,
    a.prune_entry_hash,
    a.previous_through_seq ?? null,
    a.archive_sha256 ?? null,
    a.at,
    a.kid,
  ];
  return verifySigned(a, [ANCHOR_CONTEXT, ANCHOR_CONTEXT_V2], members, keys);
}

/**
 * `undefined` when `e` is the anchor's prune record: at `prune_seq`, hashing to
 * `prune_entry_hash`, an allowed admin record of `PRUNE_TOOL` by the server, whose
 * `arguments_digest` is that of the anchor's values. Of a sealed entry, only that it is an allowed
 * admin record is checked besides the hash, which the anchor's signature covers.
 */
async function checkPruneRecord(a: Anchor, e: Entry): Promise<string | undefined> {
  const r = e.record;
  if (e.seq !== a.prune_seq || e.entry_hash !== a.prune_entry_hash) {
    return "the entry at prune_seq does not hash to prune_entry_hash";
  }
  if (isSealed(r)) {
    return r.kind === "admin" && r.decision === "allow"
      ? undefined
      : "the sealed entry at prune_seq is not an allowed admin record";
  }
  if (
    r.kind !== "admin" ||
    r.tool !== PRUNE_TOOL ||
    r.server !== "attenuo" ||
    r.decision !== "allow"
  ) {
    return `the entry at prune_seq is not an allowed \`${PRUNE_TOOL}\` admin record`;
  }
  const digest = await sha256Hex(
    canonicalize({
      through_seq: a.through_seq,
      through_hash: a.through_hash,
      previous_through_seq: a.previous_through_seq ?? null,
      archive_sha256: a.archive_sha256 ?? null,
    }),
  );
  if (r.arguments_digest !== digest) {
    return "the prune record's arguments digest does not match the anchor";
  }
  return undefined;
}

/**
 * Undefined when the signature of `signed` (a checkpoint or an anchor) verifies, else why not.
 * `contexts` are those of versions 1 and 2, and `members` the rest of the signed array.
 */
async function verifySigned(
  signed: { kid: string; signature: string; tenant?: string | null },
  contexts: readonly [string, string],
  members: JsonValue[],
  keys: Keys,
): Promise<string | undefined> {
  const { kid, signature } = signed;
  const tenant = signed.tenant ?? undefined;
  if (tenant !== undefined && keys.source.has(kid)) {
    return `the key \`${kid}\` is trusted for the imported section only, not for a version 2 payload`;
  }
  const context = tenant === undefined ? contexts[0] : contexts[1];
  const payloadText = canonicalize(tenant === undefined ? members : [context, tenant, ...members]);
  const key = keys.source.get(kid) ?? keys.own.get(kid);
  if (key === undefined) return `unknown signing key \`${kid}\``;
  const sig = b64urlStrict(signature);
  if (sig === undefined) return "signature does not verify";
  const ctx = enc.encode(context);
  const payload = enc.encode(payloadText);
  const msg = new Uint8Array(4 + ctx.length + payload.length);
  new DataView(msg.buffer).setUint32(0, ctx.length);
  msg.set(ctx, 4);
  msg.set(payload, 4 + ctx.length);
  try {
    const pub = await crypto.subtle.importKey(
      "raw",
      key as Uint8Array<ArrayBuffer>,
      "Ed25519",
      false,
      ["verify"],
    );
    return (await crypto.subtle.verify("Ed25519", pub, sig as Uint8Array<ArrayBuffer>, msg))
      ? undefined
      : "signature does not verify";
  } catch {
    return "signature does not verify";
  }
}
