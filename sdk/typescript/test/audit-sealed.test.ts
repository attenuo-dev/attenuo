// Offline verification of sealed entries, without any key. The files are in testdata/sealed-logs.
// The Rust test `sealed_logs` of attenuo-audit writes them, with verdicts.json (what the Rust
// verifier answers for each file and edit) and clear-after-sealed.json (which clear records may
// follow a sealed entry). made-up-logs.json has logs of those records in an order drawn from a
// fixed seed, and what the Rust verifier answers. imported-verdicts.json has the same as
// verdicts.json for chains brought in from an encrypted store. The cases and their names are those of
// sdk/python/tests/test_audit_sealed.py.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  ENTRY_HASH_SEALED_VERSION,
  ENTRY_HASH_VERSION,
  ExportError,
  GENESIS_HASH,
  entryHash,
  verifyExport,
  verifyExports,
  type ExportReport,
} from "../src/index.js";
import { canonicalize } from "../src/jcs.js";

type Obj = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
type Replace = readonly [string, string];

const GOLDEN = fileURLToPath(new URL("../../../testdata/sealed-logs", import.meta.url));
const read = (file: string): string => readFileSync(join(GOLDEN, file), "utf8");
// Without the shared files this file fails to load: a skip would hide that nothing was checked.
const VERDICTS: { cases: Obj[]; sets: Obj[] } = JSON.parse(read("verdicts.json"));
const CASES = VERDICTS.cases;
const SETS = VERDICTS.sets;
const RULE: { cases: Obj[]; entries: Obj[] } = JSON.parse(read("clear-after-sealed.json"));
const MADE_UP: { plain: Obj; sealed: Obj; logs: Obj[] } = JSON.parse(read("made-up-logs.json"));
const JWKS: { keys: unknown[] } = JSON.parse(read("jwks.json"));
const IMPORTED: { chain: string; cases: Obj[] } = JSON.parse(read("imported-verdicts.json"));
const IMPORTED_JWKS: { keys: unknown[] } = JSON.parse(read("imported-jwks.json"));

/**
 * The lines of a file after each replacement (of the first occurrence), without the lines `drop`
 * names, from 1.
 */
function lines(file: string, replace: readonly Replace[] = [], drop: number[] = []): string[] {
  let text = read(file);
  for (const [from, to] of replace) {
    if (!text.includes(from)) throw new Error(`${from} is not in ${file}`);
    text = text.replace(from, () => to);
  }
  return text
    .trimEnd()
    .split("\n")
    .filter((_, i) => !drop.includes(i + 1));
}

/** The report with the Rust field names, `null` for a missing value and no `chain`. */
function asRust(r: ExportReport): Obj {
  const rest: Partial<ExportReport> = { ...r };
  delete rest.chain;
  const snake = (v: unknown): unknown => {
    if (v === undefined) return null;
    if (Array.isArray(v)) return v.map(snake);
    if (typeof v !== "object" || v === null) return v;
    return Object.fromEntries(
      Object.entries(v).map(([k, x]) => [
        k.replace(/[A-Z]/g, (c) => `_${c.toLowerCase()}`),
        snake(x),
      ]),
    );
  };
  return snake(rest) as Obj;
}

describe("the shared verdicts", () => {
  it("the shared files hold every case", () => {
    expect(CASES.length).toBeGreaterThan(80);
    expect(SETS.length).toBeGreaterThan(14);
    expect(RULE.cases.length).toBeGreaterThan(120);
    expect(RULE.cases.filter((c) => c.starts_the_rule === true).length).toBe(12);
    expect(MADE_UP.logs.length).toBe(400);
  });

  it.each(CASES.map((c) => [c.name as string, c] as const))(
    "each shared verdict is the one of the rust verifier: %s",
    async (_, c) => {
      const run = verifyExport(
        lines(c.file as string, c.replace as Replace[], c.drop_lines as number[]),
        {
          checkpointPublicKeys: JWKS,
          allowUnsignedTail: c.allow_unsigned_tail as boolean,
          ...(c.chain === null ? {} : { tenant: c.chain as string }),
        },
      );
      if (c.or_break === true) {
        const ok = await run.then(
          (r) => r.ok,
          (x: unknown) => !(x instanceof ExportError),
        );
        expect(ok).toBe(false);
        return;
      }
      if (c.error !== null) {
        const e: unknown = await run.then(
          () => undefined,
          (x: unknown) => x,
        );
        expect(e).toBeInstanceOf(ExportError);
        // A `null` member is refused by its type here, and by its spelling in Rust.
        const want = c.error as string;
        const same = [
          "not a sealed envelope: ",
          "unknown sealed format",
          "is sealed, and a file of format",
          "without a `chain` member is of the default chain",
          "is an opened copy of an audit log",
        ];
        if (same.some((x) => want.includes(x))) {
          const why = want.replace("invalid audit export: ", "");
          expect((e as Error).message.endsWith(why)).toBe(true);
        }
        return;
      }
      const got = await run;
      expect(asRust(got)).toEqual(c.report);
      expect(got.chain?.tenant ?? null).toBe(c.chain);
    },
  );

  it("an opened copy is refused in the json form too", async () => {
    const header: unknown = JSON.parse(lines("opened.jsonl")[0]!);
    const whole = [JSON.stringify({ header, entries: 3 })];
    const options = { checkpointPublicKeys: JWKS };
    const why = "is an opened copy of an audit log";
    await expect(verifyExport(whole, options)).rejects.toThrow(why);
    await expect(verifyExports([lines("sealed.jsonl"), whole], options)).rejects.toThrow(why);
  });

  it.each(SETS.map((s) => [s.name as string, s] as const))(
    "each shared set of files is judged as in rust: %s",
    async (_, s) => {
      const texts = (s.files as Obj[]).map((f) =>
        lines(f.file as string, f.replace as Replace[], f.drop_lines as number[]),
      );
      const got = await verifyExports(texts, { checkpointPublicKeys: JWKS });
      const reports = got.files.map((f) => ({ ok: f.ok, first_bad_seq: f.firstBadSeq ?? null }));
      expect(reports).toEqual(s.reports);
      expect(got.links).toEqual(s.links);
      const links = s.links as Obj[];
      expect(got.ok).toBe(reports.every((f) => f.ok) && links.length === 0);
    },
  );

  it.each(IMPORTED.cases.map((c) => [c.name as string, c] as const))(
    "each imported chain is judged as in rust: %s",
    async (_, c) => {
      const texts = (c.files as Obj[]).map((f) =>
        lines(f.file as string, f.replace as Replace[], f.drop_lines as number[]),
      );
      const through = c.imported_through as number | null;
      const run = verifyExports(texts, {
        checkpointPublicKeys: IMPORTED_JWKS,
        tenant: IMPORTED.chain,
        ...(through === null ? {} : { sourcePublicKeys: JWKS, importedThrough: through }),
      });
      if (c.error !== null) {
        const e: unknown = await run.then(
          () => undefined,
          (x: unknown) => x,
        );
        expect(e).toBeInstanceOf(ExportError);
        const want = (c.error as string).replace("invalid audit export: ", "");
        expect((e as Error).message).toBe(want);
        return;
      }
      const got = await run;
      const reports = c.reports as Obj[];
      expect(got.files.map(asRust)).toEqual(reports);
      expect(got.files.every((f) => f.chain?.tenant === IMPORTED.chain)).toBe(true);
      expect(got.links).toEqual(c.links);
      const links = c.links as Obj[];
      expect(got.ok).toBe(reports.every((f) => f.ok === true) && links.length === 0);
    },
  );

  it("the shared imported cases are all there", () => {
    const ok = IMPORTED.cases.filter(
      (c) =>
        c.error === null &&
        (c.links as Obj[]).length === 0 &&
        (c.reports as Obj[]).every((r) => r.ok === true),
    );
    expect([ok.length, IMPORTED.cases.length - ok.length]).toEqual([15, 21]);
  });
});

/**
 * Whether a log with `record` right after its last sealed entry holds together. A file with a
 * number beyond 2^53 is refused as a whole.
 */
async function followsASealedEntry(record: Obj): Promise<boolean> {
  const last = RULE.entries.at(-1) as Obj;
  const seq = (last.seq as number) + 1;
  const prev = last.entry_hash as string;
  const entry = {
    seq,
    prev_hash: prev,
    record,
    entry_hash: await entryHash(seq, prev, record),
  };
  const header = { ...(JSON.parse(lines("sealed.jsonl")[0] as string) as Obj), to: seq };
  const text = [header, ...[...RULE.entries, entry].map((e) => ({ type: "entry", ...e }))];
  const run = verifyExport(
    text.map((x) => JSON.stringify(x)),
    { checkpointPublicKeys: JWKS, allowUnsignedTail: true },
  );
  if (!Number.isSafeInteger((record.encryption as Obj | undefined)?.epoch ?? 0)) {
    await expect(run).rejects.toBeInstanceOf(ExportError);
    return false;
  }
  const report = await run;
  expect([undefined, seq]).toContain(report.firstBadSeq);
  expect(report.sealedEntries).toBeGreaterThan(0);
  return report.firstBadSeq === undefined;
}

describe("clear records after a sealed one", () => {
  it.each(RULE.cases.map((c) => [c.name as string, c] as const))(
    "each clear record after a sealed one is judged as in rust: %s",
    async (_, c) => {
      expect(await followsASealedEntry(c.record as Obj)).toBe(c.may_follow);
    },
  );

  // A log of the record and an ordinary clear one: the second is a break after a record of
  // encryption turned on or of a key taken into use, and after no other.
  it.each(RULE.cases.map((c) => [c.name as string, c] as const))(
    "a log is sealed from the records that say so in rust: %s",
    async (_, c) => {
      const plain = JSON.parse(lines("clear-after-sealed.jsonl")[12] as string) as Obj;
      const entries: Obj[] = [];
      let prev = GENESIS_HASH;
      for (const [i, record] of [c.record as Obj, plain.record as Obj].entries()) {
        const hash = await entryHash(i + 1, prev, record);
        entries.push({ type: "entry", seq: i + 1, prev_hash: prev, record, entry_hash: hash });
        prev = hash;
      }
      const header = {
        ...(JSON.parse(lines("clear-after-enable.jsonl")[0] as string) as Obj),
        to: 2,
      };
      const run = verifyExport(
        [header, ...entries].map((x) => JSON.stringify(x)),
        { checkpointPublicKeys: JWKS, allowUnsignedTail: true },
      );
      if (!Number.isSafeInteger(((c.record as Obj).encryption as Obj | undefined)?.epoch ?? 0)) {
        await expect(run).rejects.toBeInstanceOf(ExportError);
        return;
      }
      expect((await run).firstBadSeq).toBe(c.starts_the_rule === true ? 2 : undefined);
    },
  );

  // A log is one file or two. An entry is `plain`, `sealed`, or the number of a case of
  // clear-after-sealed.json. No file has a checkpoint, so each is verified for itself too: an
  // unsigned end is taken of the last file of a log only.
  it("each made-up log is judged as in rust", async () => {
    const own: Record<string, Obj> = { plain: MADE_UP.plain, sealed: MADE_UP.sealed };
    const header = JSON.parse(lines("sealed.jsonl")[0] as string) as Obj;
    for (const log of MADE_UP.logs) {
      let seq = 0;
      let prev = GENESIS_HASH;
      const texts: string[][] = [];
      for (const file of log.files as string[]) {
        const first = seq + 1;
        const entries: string[] = [];
        for (const name of file.split(" ")) {
          const record = own[name] ?? (RULE.cases[Number(name)]?.record as Obj);
          seq += 1;
          const hash = await entryHash(seq, prev, record);
          const entry = { type: "entry", seq, prev_hash: prev, record, entry_hash: hash };
          entries.push(JSON.stringify(entry));
          prev = hash;
        }
        texts.push([JSON.stringify({ ...header, from: first, to: seq }), ...entries]);
      }
      const reports: Obj[] = [];
      for (const text of texts) {
        const f = await verifyExport(text, { checkpointPublicKeys: JWKS, allowUnsignedTail: true });
        reports.push({
          ok: f.ok,
          first_bad_seq: f.firstBadSeq ?? null,
          sealed_entries: f.sealedEntries ?? 0,
        });
      }
      const name = (log.files as string[]).join(" | ");
      expect(reports, name).toEqual(log.reports);
      const whole = await verifyExports(texts, { checkpointPublicKeys: JWKS });
      expect(whole.links, name).toEqual(log.links);
    }
  });

  it("no clear entry follows a sealed one of an earlier file", async () => {
    const archive = lines("sealed-archive.jsonl");
    const whole = await verifyExports([archive, lines("sealed-pruned.jsonl")], {
      checkpointPublicKeys: JWKS,
    });
    expect(whole.ok).toBe(true);
    expect(whole.files.map((f) => f.sealedEntries)).toEqual([1, 3]);
    // A clear entry in a file of its own holds together there, and not after the archive.
    const record = (JSON.parse(lines("clear-after-sealed.jsonl")[12] as string) as Obj)
      .record as Obj;
    expect(record).not.toHaveProperty("sealed");
    const last = JSON.parse(archive[5] as string) as Obj;
    const seq = (last.seq as number) + 1;
    const prev = last.entry_hash as string;
    const later = [
      { ...(JSON.parse(archive[0] as string) as Obj), from: seq, to: seq },
      {
        type: "entry",
        seq,
        prev_hash: prev,
        record,
        entry_hash: await entryHash(seq, prev, record),
      },
    ].map((x) => JSON.stringify(x));
    const report = await verifyExports([archive, later], {
      checkpointPublicKeys: JWKS,
      allowUnsignedTail: true,
    });
    expect(report.files.every((f) => f.ok)).toBe(true);
    expect(report.ok).toBe(false);
    expect(report.links.map((p) => p.reason)).toEqual([
      "the log is encrypted from an earlier file on, and the later file's entry at seq " +
        `${seq} is in the clear`,
    ]);
  });
});

it("the entry hash of a sealed record is of version 3", async () => {
  const entries = lines("sealed.jsonl")
    .slice(1)
    .map((l) => JSON.parse(l) as Obj)
    .filter((e) => e.type === "entry");
  const versions = new Set<string>();
  for (const e of entries) {
    const record = e.record as Obj;
    const version = "sealed" in record ? ENTRY_HASH_SEALED_VERSION : ENTRY_HASH_VERSION;
    versions.add(version);
    const data = canonicalize([version, e.seq, e.prev_hash, record]);
    expect(createHash("sha256").update(data).digest("hex")).toBe(e.entry_hash);
    expect(await entryHash(e.seq as number, e.prev_hash as string, record)).toBe(e.entry_hash);
  }
  expect([...versions]).toEqual(["attenuo-audit-entry-v2", "attenuo-audit-entry-v3"]);
});
