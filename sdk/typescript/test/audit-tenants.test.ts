// Offline verification of the chains of tenants and of the platform chain. The files are in
// testdata/tenant-chains. The Rust test `tenant_exports` of attenuo-audit writes them, and
// verdicts.json with what the Rust verifier answers for each file and edit. The cases and their
// names are those of sdk/python/tests/test_audit_tenants.py.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  EXPORT_FORMAT,
  EXPORT_FORMAT_V3,
  ExportError,
  GENESIS_HASH,
  TENANCY_ENABLE_TOOL,
  TENANT_IMPORT_TOOL,
  crossCheck,
  entryHash,
  parseShipped,
  parseShippedAnchors,
  verifyExport,
  verifyExports,
  type ExportReport,
  type ShippedMismatch,
  type VerifyExportOptions,
} from "../src/index.js";
import { canonicalize, type JsonValue } from "../src/jcs.js";

type Obj = Record<string, any>; // eslint-disable-line @typescript-eslint/no-explicit-any
type Replace = readonly [string, string];
type Options = Partial<VerifyExportOptions>;

const GOLDEN = fileURLToPath(new URL("../../../testdata/tenant-chains", import.meta.url));
const read = (file: string): string => readFileSync(join(GOLDEN, file), "utf8");
// Without the shared files this file fails to load: a skip would hide that nothing was checked.
const CASES: Obj[] = JSON.parse(read("verdicts.json")).cases;
const CHAIN = '"chain":{"base_seq":0,"genesis_version":2,"tenant":"acme","v2_from_seq":1},';

const jwks = (...names: string[]): { keys: unknown[] } => ({
  keys: names.flatMap((n) => JSON.parse(read(`jwks-${n}.json`)).keys as unknown[]),
});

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

const tenant = (file = "tenant.jsonl", ...replace: Replace[]): Promise<ExportReport> =>
  verifyExport(lines(file, replace), { checkpointPublicKeys: jwks("tenant"), tenant: "acme" });

const imported = (
  file = "imported.jsonl",
  replace: Replace[] = [],
  opts: Options & { drop?: number[] } = {},
): Promise<ExportReport> => {
  const { drop, ...rest } = opts;
  return verifyExport(lines(file, replace, drop), {
    checkpointPublicKeys: jwks("tenant"),
    tenant: "acme",
    sourcePublicKeys: jwks("source"),
    importedThrough: 6,
    ...rest,
  });
};

const platform = (...replace: Replace[]): Promise<ExportReport> =>
  verifyExport(lines("platform.jsonl", replace), {
    checkpointPublicKeys: jwks("platform"),
    platform: true,
  });

async function refused(run: Promise<unknown>, why: RegExp | string): Promise<void> {
  const e: unknown = await run.then(
    () => undefined,
    (x: unknown) => x,
  );
  expect(e).toBeInstanceOf(ExportError);
  expect((e as Error).message).toMatch(why);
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
  it.each(CASES.map((c) => [c.name as string, c] as const))(
    "each shared verdict is the one of the rust verifier: %s",
    async (_, c) => {
      const opts: VerifyExportOptions = {
        checkpointPublicKeys: jwks(...(c.keys as string[])),
        allowUnsignedTail: c.allow_unsigned_tail as boolean,
        allowEmpty: c.allow_empty as boolean,
      };
      if (c.chain === "platform") opts.platform = true;
      else if (c.chain !== null) opts.tenant = c.chain as string;
      if (c.source !== null) {
        opts.sourcePublicKeys = jwks(c.source as string);
        opts.importedThrough = c.imported_through as number;
      }
      const run = verifyExport(
        lines(c.file as string, c.replace as Replace[], c.drop_lines as number[]),
        opts,
      );
      if (c.error !== null) {
        await expect(run).rejects.toBeInstanceOf(ExportError);
        return;
      }
      const r = await run;
      expect(asRust(r)).toEqual(c.report);
      expect(r.chain?.tenant ?? null).toBe(c.chain);
    },
  );

  it("the shared verdicts hold every case", () => {
    expect(CASES.length).toBeGreaterThan(50);
  });
});

describe("the chains that verify", () => {
  it("a tenants chain verifies", async () => {
    const r = await tenant();
    expect(r).toMatchObject({ ok: true, fromGenesis: true, lastSignedSeq: 6 });
    expect(r.chain).toEqual({
      tenant: "acme",
      genesisVersion: 2,
      baseSeq: 0,
      v2FromSeq: 1,
      formSigned: true,
    });
  });

  it("an imported chain verifies", async () => {
    let r = await imported();
    expect(r).toMatchObject({ ok: true, fromGenesis: true, lastSignedSeq: 8 });
    const form = { tenant: "acme", genesisVersion: 1, formSigned: true };
    expect(r.chain).toEqual({ ...form, baseSeq: 0, v2FromSeq: 7 });
    r = await imported("imported-pruned.jsonl", [], { importedThrough: 7 });
    expect(r).toMatchObject({ ok: true, fromAnchor: true, prunedThrough: 4 });
    expect(r.chain).toEqual({ ...form, baseSeq: 4, v2FromSeq: 8 });
  });

  it("the platform chain verifies", async () => {
    const r = await platform();
    expect(r).toMatchObject({ ok: true, fromGenesis: true });
    expect(r.chain).toEqual({
      tenant: "platform",
      genesisVersion: 2,
      baseSeq: 0,
      v2FromSeq: 1,
      formSigned: true,
    });
    const records = lines("platform.jsonl").map((l) => (JSON.parse(l).record ?? {}) as Obj);
    expect(records[1]?.tool).toBe(TENANCY_ENABLE_TOOL);
    expect(records[1]?.tenancy.step).toBeTruthy();
    expect(records[2]?.tool).toBe(TENANT_IMPORT_TOOL);
    expect(records.some((x) => "access" in x)).toBe(true);
  });

  it("the default chain verifies with no chain in its report", async () => {
    for (const opts of [{}, { tenant: "default" }]) {
      const r = await verifyExport(lines("default.jsonl"), {
        checkpointPublicKeys: jwks("default"),
        ...opts,
      });
      expect(r.ok).toBe(true);
      expect("chain" in r).toBe(false);
    }
  });

  /** `formSigned` of a file that verified. */
  const signed = (r: ExportReport): boolean | undefined => {
    expect(r.ok).toBe(true);
    return r.chain?.formSigned;
  };

  it("the form is signed only by a file that holds its proof", async () => {
    expect(signed(await tenant())).toBe(true);
    expect(signed(await tenant("tenant-pruned.jsonl"))).toBe(false);
    expect(signed(await imported())).toBe(true);
    const pruned = await imported("imported-pruned.jsonl", [], { importedThrough: 7 });
    expect(signed(pruned)).toBe(true);
    // The source's section alone, and the tenant's rows alone.
    expect(signed(await imported("imported-head.jsonl"))).toBe(false);
    expect(signed(await imported("imported-tail.jsonl"))).toBe(false);
    // A file that fails proves nothing.
    const altered: Replace = ['"session_id":"sess-1"', '"session_id":"sess-9"'];
    for (const r of [
      await tenant("tenant.jsonl", ['"kind":"decision"', '"kind":"other"']),
      await imported("imported.jsonl", [altered]),
      // Its signed rows alone would prove the form, but the last row is not signed.
      await imported("imported.jsonl", [], { drop: [14] }),
    ]) {
      expect([r.ok, r.chain?.formSigned]).toEqual([false, false]);
    }
  });

  it("a file with no checkpoint does not sign its form", async () => {
    const r = await verifyExport(lines("tenant.jsonl", [], [8, 9]), {
      checkpointPublicKeys: jwks("tenant"),
      tenant: "acme",
      allowUnsignedTail: true,
    });
    expect([r.fromGenesis, r.lastSignedSeq]).toEqual([true, undefined]);
    expect(signed(r)).toBe(false);
  });

  it("a base seq the file does not prove is not signed", async () => {
    const window: Replace[] = [
      ['"base_seq":0', '"base_seq":2'],
      ['"from":1', '"from":3'],
    ];
    let r = await imported("imported.jsonl", window, { drop: [2, 3, 10] });
    expect([r.chain?.baseSeq, signed(r)]).toEqual([2, false]);
    r = await tenant("imported-tail.jsonl", ['"base_seq":0', '"base_seq":5']);
    expect([r.chain?.baseSeq, signed(r)]).toEqual([5, false]);
  });

  it("an anchor past the base seq does not prove it", async () => {
    const r = await imported("imported-own-prune.jsonl", [['"base_seq":0', '"base_seq":5']]);
    expect([r.prunedThrough, r.lastSignedSeq, signed(r)]).toEqual([8, 10, false]);
  });

  it("a checkpoint at the import record signs the form", async () => {
    const r = await imported("imported.jsonl", [['"to":8', '"to":7']], { drop: [9, 14] });
    expect([r.lastSignedSeq, signed(r)]).toEqual([7, true]);
  });

  it("an imported tail read as a native chain is not signed", async () => {
    const form = (genesis: number, from: number): string =>
      `"base_seq":0,"genesis_version":${genesis},"tenant":"acme","v2_from_seq":${from}`;
    const r = await tenant("imported-tail.jsonl", [form(1, 7), form(2, 1)]);
    expect([r.lastSignedSeq, signed(r)]).toEqual([8, false]);
  });

  it("rows above the boundary do not sign the form", async () => {
    const from8: Replace[] = [['"from":7', '"from":8']];
    let r = await imported("imported-tail.jsonl", from8, {
      drop: [2, 4, 5],
      allowUnsignedTail: true,
    });
    expect([r.firstSeq, signed(r)]).toEqual([8, false]);
    r = await imported("imported-tail.jsonl", from8, { drop: [2, 4] });
    expect([r.lastSignedSeq, signed(r)]).toEqual([8, false]);
  });

  it("an imported chain verifies after the tenants own prune", async () => {
    const r = await imported("imported-own-prune.jsonl");
    expect([r.fromAnchor, r.prunedThrough, signed(r)]).toEqual([true, 8, false]);
    const both = await verifyExports([lines("imported.jsonl"), lines("imported-own-prune.jsonl")], {
      checkpointPublicKeys: jwks("tenant"),
      tenant: "acme",
      sourcePublicKeys: jwks("source"),
      importedThrough: 6,
    });
    expect(both.ok).toBe(true);
    expect(both.files.map(signed)).toEqual([true, true]);
  });
});

describe("the header", () => {
  it.each([
    ['"tenant":"acme"', '"tenant":"beta"', "is of the chain `beta`, not of the chain `acme`"],
    ['"genesis_version":2', '"genesis_version":1', "is not the form of a chain"],
    ['"base_seq":0', '"base_seq":1', "is not the form of a chain"],
    ['"v2_from_seq":1', '"v2_from_seq":2', "is not the form of a chain"],
  ])("a changed member of a tenants header is refused: %s", async (from, to, why) => {
    await refused(tenant("tenant.jsonl", [from, to]), why);
  });

  it.each([
    ['"tenant":"acme"', '"tenant":"beta"', "is of the chain `beta`, not of the chain `acme`"],
    ['"genesis_version":1', '"genesis_version":2', "is not the form of a chain"],
    ['"base_seq":0', '"base_seq":2', /holds an entry at seq 1, .* start after seq 2/],
    ['"base_seq":0', '"base_seq":6', "is not the form of a chain"],
    ['"v2_from_seq":7', '"v2_from_seq":6', "ends at seq 5, and `importedThrough` says 6"],
    ['"v2_from_seq":7', '"v2_from_seq":8', "ends at seq 7, and `importedThrough` says 6"],
  ])("a changed member of an imported header is refused: %s to %s", async (from, to, why) => {
    await refused(imported("imported.jsonl", [[from, to]]), why);
  });

  it("a base seq that is not the anchors is refused", async () => {
    const at = (base: number): Promise<ExportReport> =>
      imported("imported-pruned.jsonl", [['"base_seq":4', `"base_seq":${base}`]], {
        importedThrough: 7,
      });
    for (const wrong of [0, 3]) {
      await refused(at(wrong), "anchor is through seq 4, in the imported section");
    }
    await refused(at(5), /holds an entry at seq 5, .* start after seq 5/);
  });

  it("a header that moves the import is refused at the import record", async () => {
    for (const v2From of [6, 8]) {
      await refused(
        imported("imported.jsonl", [['"v2_from_seq":7', `"v2_from_seq":${v2From}`]], {
          importedThrough: v2From - 1,
        }),
        "is not the tenant's `tenant.import` record",
      );
    }
  });

  it.each<[string, string, string]>([
    ['"base_seq":0,', "", "`base_seq` must be"],
    ['"genesis_version":2,', "", "`genesis_version` must be"],
    ['"tenant":"acme",', "", "`tenant` must be"],
    [',"v2_from_seq":1', "", "`v2_from_seq` must be"],
    ['"genesis_version":2', '"genesis_version":"2"', "`genesis_version` must be"],
    ['"genesis_version":2', '"genesis_version":true', "`genesis_version` must be"],
    ['"genesis_version":2', '"genesis_version":2.0', "`genesis_version` must be"],
    ['"base_seq":0,', '"base_seq":0,"extra":1,', "unknown member `extra`"],
    [CHAIN, '"chain":[],', "`chain` must be an object"],
    ['"tenant":"acme"', '"tenant":"default"', "reserved"],
    ['"tenant":"acme"', '"tenant":"attenuo-x"', "reserved"],
    ['"tenant":"acme"', '"tenant":"Acme"', "1 to 40 characters"],
    ['"tenant":"acme"', `"tenant":"${"a".repeat(41)}"`, "1 to 40 characters"],
  ])("the chain member is read strictly: %s to %s", async (from, to, why) => {
    await refused(tenant("tenant.jsonl", [from, to]), why);
  });

  it("the platform chain is never an imported chain", async () => {
    await refused(
      platform(['"genesis_version":2', '"genesis_version":1'], ['_seq":1}', '_seq":3}']),
      "never an imported chain",
    );
  });

  it("an imported section ends at a bounded seq", async () => {
    const last = 2 ** 48;
    const ending = (at: number): Promise<ExportReport> =>
      imported("imported-head.jsonl", [['"v2_from_seq":7', `"v2_from_seq":${at + 1}`]], {
        importedThrough: at,
      });
    // At the bound the form is one a store can hold; the file is far from it.
    expect((await ending(last)).chain?.v2FromSeq).toBe(last + 1);
    await refused(ending(last + 1), "is not the form of a chain");
  });

  it("an unknown format is refused", async () => {
    for (const unknown of ["attenuo-audit-export-v5", "attenuo-audit-export-v30", ""]) {
      await refused(
        tenant("tenant.jsonl", [EXPORT_FORMAT_V3, unknown]),
        "unsupported export format",
      );
    }
  });

  it("a tenants export without a header is refused", async () => {
    await refused(
      verifyExport(lines("tenant.jsonl", [], [1]), {
        checkpointPublicKeys: jwks("tenant"),
        tenant: "acme",
      }),
      "no header",
    );
  });

  it("a v3 header without a chain is refused", async () => {
    for (const to of ["", '"chain":null,']) {
      await refused(tenant("tenant.jsonl", [CHAIN, to]), "and this one has none");
    }
  });

  it("a v2 header with a chain is refused", async () => {
    await refused(
      tenant("tenant.jsonl", [EXPORT_FORMAT_V3, EXPORT_FORMAT]),
      "has no `chain` member",
    );
  });

  it("a filtered v3 export is refused", async () => {
    await refused(
      tenant("tenant.jsonl", ['"from":1', '"filter":{"tool":"x"},"from":1']),
      "the export is filtered",
    );
  });

  it("a minus zero is not an unsigned integer", async () => {
    for (const [from, to, why] of [
      ['"base_seq":0', '"base_seq":-0', "`base_seq` must be"],
      ['"from":1', '"from":-0', "`from` must be"],
      ['"seq":1', '"seq":-0', "`seq` must be"],
    ] as const) {
      await refused(tenant("tenant.jsonl", [from, to]), why);
    }
    const cp = (lines("default.jsonl").at(-1) as string).replace('"seq":3', '"seq":-0');
    await refused(parseShipped([cp]), "`seq` must be");
  });

  it("a v3 header on the default chain is refused", async () => {
    const checkpointPublicKeys = jwks("default");
    const v3: Replace = [EXPORT_FORMAT, EXPORT_FORMAT_V3];
    await refused(
      verifyExport(lines("default.jsonl", [v3]), { checkpointPublicKeys }),
      "and this one has none",
    );
    const named = lines("default.jsonl", [v3, ['"exported_at"', `${CHAIN}"exported_at"`]]);
    await refused(verifyExport(named, { checkpointPublicKeys }), "not of the default chain");
    const r = await verifyExport(named, { checkpointPublicKeys, tenant: "acme" });
    expect(r).toMatchObject({ ok: false, firstBadSeq: 1 });
  });

  it.each<[string, Options]>([
    ["tenant.jsonl", {}],
    ["tenant.jsonl", { tenant: "beta" }],
    ["tenant.jsonl", { platform: true }],
    ["platform.jsonl", {}],
    ["platform.jsonl", { tenant: "acme" }],
  ])("a file of another chain than the one asked for is refused: %s %j", async (file, opts) => {
    await refused(
      verifyExport(lines(file), { checkpointPublicKeys: jwks("tenant", "platform"), ...opts }),
      "is of the chain",
    );
  });
});

describe("checkpoints, anchors and records", () => {
  it("a checkpoint signed for another tenant fails", async () => {
    let r = await tenant("tenant-checkpoint-of-another.jsonl");
    expect(r.ok).toBe(false);
    expect(r.badCheckpoints).toEqual([
      { seq: 6, reason: "a signature of tenant `beta` is not one of the chain of tenant `acme`" },
    ]);
    // The tenant is in the signed payload, so the name cannot be changed.
    r = await tenant("tenant-checkpoint-of-another.jsonl", ['"tenant":"beta"', '"tenant":"acme"']);
    expect(r.ok).toBe(false);
    expect(r.badCheckpoints).toEqual([{ seq: 6, reason: "signature does not verify" }]);
  });

  it("a checkpoint of the wrong version for its seq fails", async () => {
    const v1 = "a version 1 signature is not one of the chain of tenant `acme`";
    const why = (r: ExportReport): string[] => r.badCheckpoints.map((b) => b.reason);
    let r = await tenant("tenant-checkpoint-version-1.jsonl");
    expect([r.ok, why(r)]).toEqual([false, [v1]]);
    r = await imported("imported-version-1-after-section.jsonl");
    expect(r.ok).toBe(false);
    expect(why(r)).toContain(v1);
    r = await imported("imported-version-2-in-section.jsonl");
    expect(r.ok).toBe(false);
    expect(why(r)[0]).toContain("imported section");
    r = await verifyExport(
      lines("default.jsonl", [['"signature":', '"tenant":"acme","signature":']]),
      { checkpointPublicKeys: jwks("default") },
    );
    expect(r.ok).toBe(false);
    expect(why(r)[0]).toContain("is not one of the default chain");
  });

  it.each([
    ["tenant-anchor-of-another.jsonl", "a signature of tenant `beta`"],
    ["tenant-anchor-version-1.jsonl", "a version 1 signature"],
  ])("an anchor of another tenant or version fails: %s", async (file, why) => {
    const r = await tenant(file);
    expect(r.ok).toBe(false);
    expect(r.badAnchors[0]?.reason).toContain(why);
  });

  it("a signed text with a lone surrogate fails", async () => {
    const lone = "\\ud800";
    const why = "signature does not verify";
    for (const member of ["head_hash", "at"]) {
      const text = lines("tenant.jsonl");
      const last = text.pop() as string;
      text.push(last.replace(`"${member}":"`, () => `"${member}":"${lone}`));
      const r = await verifyExport(text, { checkpointPublicKeys: jwks("tenant"), tenant: "acme" });
      expect(r.ok).toBe(false);
      expect(r.badCheckpoints).toEqual([{ seq: 6, reason: why }]);
    }
    for (const member of ["through_hash", "at", "prune_entry_hash", "archive_sha256"]) {
      const edit: Replace = [`"${member}":"`, `"${member}":"${lone}`];
      const r = await tenant("tenant-pruned.jsonl", edit);
      expect([r.ok, r.badAnchors[0]?.reason]).toEqual([false, why]);
    }
    // A shipped copy whose digest is of another text.
    const opts = { checkpointPublicKeys: jwks("default") };
    const at = /"at":"[^"]*"/g;
    const cp = shippedCheckpoint(lines("default.jsonl").at(-1) as string);
    let c = await crossCheck(
      lines("default.jsonl"),
      [cp.replace(at, () => `"at":"${lone}"`)],
      opts,
    );
    expect(c.mismatches[0]?.reason).toContain("`checkpoint_sha256` does not match");
    const { anchor } = JSON.parse(lines("imported-pruned.jsonl")[0] as string) as Obj;
    const shipped = shippedAnchor(anchor as Obj).replace(at, () => `"at":"${lone}"`);
    c = await crossCheck(lines("default.jsonl"), [shipped], opts);
    expect(c.anchors.mismatches[0]?.reason).toContain("`anchor_sha256` does not match");
  });

  it("an altered record of the imported section fails", async () => {
    const r = await imported("imported.jsonl", [
      ['"session_id":"sess-1"', '"session_id":"sess-9"'],
    ]);
    expect(r).toMatchObject({ ok: false, firstBadSeq: 1 });
  });

  it("a record that does not name its chain fails", async () => {
    const named: Replace = ['"tool":"create_issue"}', '"tool":"create_issue","tenant":"acme"}'];
    const altered = await imported("imported.jsonl", [named]);
    expect(altered.ok).toBe(false);
    expect(altered.firstBadSeq).toBeDefined();
    // The hash is made to fit, so only the check of the tenant is left to fail.
    const rehashed = async (file: string, recordTenant: string | null): Promise<string[]> => {
      const rows = lines(file)
        .map((l) => JSON.parse(l) as Obj)
        .filter((r) => r.type !== "checkpoint");
      let prev = rows[1]?.prev_hash as string;
      for (const row of rows.filter((r) => r.type === "entry")) {
        row.record.tenant = recordTenant;
        row.prev_hash = prev;
        prev = row.entry_hash = await entryHash(row.seq as number, prev, row.record);
      }
      return rows.map((r) => JSON.stringify(r));
    };
    for (const recordTenant of ["acme", null]) {
      const r = await verifyExport(await rehashed("default.jsonl", recordTenant), {
        checkpointPublicKeys: jwks("default"),
        allowUnsignedTail: true,
      });
      expect(r.firstBadSeq).toBe(1);
    }
    const r = await verifyExport(await rehashed("tenant.jsonl", "beta"), {
      checkpointPublicKeys: jwks("tenant"),
      tenant: "acme",
      allowUnsignedTail: true,
    });
    expect(r.firstBadSeq).toBe(1);
  });

  it("a missing import record fails", async () => {
    const r = await imported("imported.jsonl", [], { drop: [8] });
    expect(r).toMatchObject({ ok: false, firstBadSeq: 8 });
  });

  it("an altered import record fails", async () => {
    const text = lines("imported.jsonl");
    const row = text[7] as string;
    for (const member of [
      '"kind":"admin"',
      '"server":"attenuo"',
      '"tool":"tenant.import"',
      '"reason":"admin_action"',
      '"tenant":"acme"',
    ]) {
      expect(row).toContain(member);
      const altered = row.replace(member, `${member.slice(0, -1)}x"`);
      await refused(
        verifyExport([...text.slice(0, 7), altered, ...text.slice(8)], {
          checkpointPublicKeys: jwks("tenant"),
          tenant: "acme",
          sourcePublicKeys: jwks("source"),
          importedThrough: 6,
        }),
        "is not the tenant's `tenant.import` record",
      );
    }
    const r = await imported("imported.jsonl", [["urn:attenuo:cli:ops", "urn:attenuo:cli:eve"]]);
    expect(r).toMatchObject({ ok: false, firstBadSeq: 7 });
  });
});

describe("keys and options", () => {
  it("the sources keys vouch for the imported section only", async () => {
    let r = await imported("imported-signed-by-source.jsonl");
    expect(r.ok).toBe(false);
    const all = r.badCheckpoints.map((b) => b.reason).join("\n");
    expect(all).toContain("trusted for the imported section only");
    // Given as an ordinary key, the source's key does not vouch for the section either.
    const opts = { checkpointPublicKeys: jwks("tenant", "source"), tenant: "acme" };
    const why = "is not given as a key of the source store";
    r = await verifyExport(lines("imported.jsonl"), opts);
    expect(r.ok).toBe(false);
    expect(r.badCheckpoints.map((b) => b.seq)).toEqual([2, 4, 6]);
    for (const b of r.badCheckpoints) expect(b.reason).toContain(why);
    r = await verifyExport(lines("imported-pruned.jsonl"), opts);
    expect(r.badAnchors[0]?.reason).toContain(why);
  });

  it("the end of the import needs a checkpoint of the tenants own", async () => {
    const r = await imported("imported.jsonl", [], { drop: [13, 14], allowUnsignedTail: true });
    expect(r).toMatchObject({ ok: false, unsignedTailRejected: false });
    expect(r.badCheckpoints.map((b) => b.seq)).toEqual([7]);
    expect(r.badCheckpoints[0]?.reason).toContain(
      "no checkpoint signed by a key of the tenant's own covers seq 7",
    );
  });

  it("options that do not fit are refused", async () => {
    const own = jwks("tenant");
    const source = jwks("source");
    const both = { sourcePublicKeys: source, importedThrough: 6 };
    const cases: [string, Obj, string][] = [
      ["tenant.jsonl", { tenant: "acme", platform: true }, "not both"],
      ["tenant.jsonl", { platform: 1 }, "`platform` must be"],
      ["tenant.jsonl", { tenant: 1 }, "`tenant` must be"],
      ["tenant.jsonl", { tenant: "" }, "1 to 40 characters"],
      ["tenant.jsonl", { tenant: "acme\n" }, "1 to 40 characters"],
      ["tenant.jsonl", { tenant: "platform" }, "reserved"],
      ["tenant.jsonl", { tenant: "attenuo" }, "reserved"],
      ["imported.jsonl", { tenant: "acme", sourcePublicKeys: source }, "together"],
      ["imported.jsonl", { tenant: "acme", importedThrough: 6 }, "together"],
      ["imported.jsonl", { tenant: "acme", ...both, sourcePublicKeys: [] }, "an object"],
      ["imported.jsonl", { tenant: "acme", ...both, importedThrough: "6" }, "integer"],
      ["imported.jsonl", { tenant: "acme", ...both, importedThrough: 6.5 }, "integer"],
      ["default.jsonl", both, "vouches for nothing in the default chain"],
      ["platform.jsonl", { platform: true, ...both }, "vouches for nothing in the platform"],
      ["tenant.jsonl", { tenant: "acme", ...both }, "a chain that is not imported"],
      ["imported.jsonl", { tenant: "acme", ...both, sourcePublicKeys: own }, "is in both"],
    ];
    for (const [file, opts, why] of cases) {
      await refused(verifyExport(lines(file), { checkpointPublicKeys: own, ...opts }), why);
    }
  });
});

const digest = (v: JsonValue): string => createHash("sha256").update(canonicalize(v)).digest("hex");

function shippedCheckpoint(line: string): string {
  const cp = JSON.parse(line) as Obj;
  delete cp.type;
  return JSON.stringify({
    format: "attenuo-shipped-checkpoint-v1",
    checkpoint: cp,
    kid: cp.kid,
    signature: cp.signature,
    checkpoint_sha256: digest(cp as JsonValue),
  });
}

const shippedAnchor = (anchor: Obj): string =>
  JSON.stringify({
    format: "attenuo-shipped-anchor-v1",
    anchor,
    kid: anchor.kid,
    signature: anchor.signature,
    anchor_sha256: digest(anchor as JsonValue),
  });

describe("several files, and shipped checkpoints", () => {
  const own = (): VerifyExportOptions => ({ checkpointPublicKeys: jwks("tenant"), tenant: "acme" });

  it("the files of a tenants chain verify as one log", async () => {
    let r = await verifyExports(
      [lines("tenant-archive.jsonl"), { path: join(GOLDEN, "tenant-pruned.jsonl") }],
      own(),
    );
    expect(r).toMatchObject({ ok: true, fromGenesis: true });
    r = await verifyExports([lines("imported-head.jsonl"), lines("imported-tail.jsonl")], {
      ...own(),
      sourcePublicKeys: jwks("source"),
      importedThrough: 6,
    });
    expect(r).toMatchObject({ ok: true, fromGenesis: true });
    // Each file proves a part of the form, and the log they form proves it all.
    const signed = (x: typeof r): (boolean | undefined)[] =>
      x.files.map((f) => f.ok && f.chain?.formSigned);
    expect(signed(r)).toEqual([true, true]);
    const opts = { ...own(), sourcePublicKeys: jwks("source"), importedThrough: 6 };
    // Without the first file nothing proves where the chain starts.
    r = await verifyExports([lines("imported-tail.jsonl")], opts);
    expect([r.ok, signed(r)]).toEqual([true, [false]]);
  });

  it("files that do not link prove no form together", async () => {
    // The first shows where the chain starts and the second has the tenant's own checkpoints, but
    // rows 7 and 8 are in neither.
    const r = await verifyExports(
      [lines("imported-head.jsonl"), lines("imported-own-prune.jsonl")],
      { ...own(), sourcePublicKeys: jwks("source"), importedThrough: 6 },
    );
    expect(r.ok).toBe(false);
    expect(r.links).not.toEqual([]);
    expect(r.files.map((f) => [f.ok, f.chain?.formSigned])).toEqual([
      [true, false],
      [true, false],
    ]);
  });

  it("each of several files is of the chain asked for", async () => {
    const files = [lines("tenant-archive.jsonl"), lines("tenant-pruned.jsonl")];
    const parts = [lines("imported-head.jsonl"), lines("imported-tail.jsonl")];
    const source = { tenant: "acme", sourcePublicKeys: jwks("source"), importedThrough: 5 };
    const cases: [string[][], Options, string][] = [
      [files, { tenant: "beta" }, "is of the chain `acme`, not of the chain `beta`"],
      [files, {}, "is of the chain `acme`, not of the default chain"],
      [files, { platform: true }, "is of the chain `acme`, not of the chain `platform`"],
      [parts, source, "ends at seq 6, and `importedThrough` says 5"],
    ];
    for (const [sources, opts, why] of cases) {
      const run = verifyExports(sources, { checkpointPublicKeys: jwks("tenant"), ...opts });
      await refused(run, why);
    }
  });

  it("files of different forms do not link", async () => {
    const v2: Replace[] = [
      [EXPORT_FORMAT_V3, EXPORT_FORMAT],
      [CHAIN, ""],
    ];
    const r = await verifyExports(
      [
        lines("tenant-archive.jsonl"),
        lines("imported-tail.jsonl"),
        lines("tenant-pruned.jsonl", v2),
      ],
      own(),
    );
    expect(r.ok).toBe(false);
    expect(r.links.map((l) => l.reason).filter((x) => x.includes("chains or forms"))).toEqual([
      "the files are of different chains or forms: the earlier names the chain `acme` in the " +
        "form genesis_version 2, base_seq 0, v2_from_seq 1, the later the chain `acme` in the " +
        "form genesis_version 1, base_seq 0, v2_from_seq 7",
      "the files are of different chains or forms: the earlier names the chain `acme` in the " +
        "form genesis_version 1, base_seq 0, v2_from_seq 7, the later the default chain",
    ]);
  });

  it("the cross check takes the default chain only", async () => {
    const opts = { checkpointPublicKeys: jwks("tenant", "default") };
    const only = "the cross-check takes the default chain only";
    const cp = lines("tenant.jsonl").at(-1) as string;
    const { anchor } = JSON.parse(lines("tenant-pruned.jsonl")[0] as string) as Obj;
    const shipped = [shippedCheckpoint(cp), shippedAnchor(anchor as Obj)];
    await refused(crossCheck(lines("tenant.jsonl"), shipped, opts), only);
    // The shipped copies name the tenant.
    let c = await crossCheck(lines("default.jsonl"), shipped, opts);
    expect(c).toMatchObject({ ok: false, inRange: 0, anchors: { checked: 0 } });
    expect(c.mismatches[0]?.reason).toContain(
      `the shipped checkpoint names tenant \`acme\`: ${only}`,
    );
    expect(c.anchors.mismatches[0]?.reason).toContain(
      `the shipped anchor names tenant \`acme\`: ${only}`,
    );
    // The export names it, under a header that does not.
    const v2: Replace[] = [
      [EXPORT_FORMAT_V3, EXPORT_FORMAT],
      [CHAIN, ""],
    ];
    c = await crossCheck(lines("tenant.jsonl", v2), [], opts);
    expect([c.ok, c.anchors.ok]).toEqual([false, false]);
    for (const m of [c.mismatches[0], c.anchors.mismatches[0]] as ShippedMismatch[]) {
      expect(m.line).toBe(0);
      expect(m.reason).toContain(`the export names tenant \`acme\`: ${only}`);
    }
    const unsigned = lines("tenant-pruned.jsonl", v2).filter(
      (l) => !l.includes('"type":"checkpoint"'),
    );
    c = await crossCheck(unsigned, [], opts);
    expect(c.mismatches[0]?.reason).toContain(`the export names tenant \`acme\`: ${only}`);
  });

  it("shipped checkpoints and anchors keep their tenant", async () => {
    const cp = lines("tenant.jsonl").at(-1) as string;
    const { anchor } = JSON.parse(lines("tenant-pruned.jsonl")[0] as string) as Obj;
    const [line] = await parseShipped([shippedCheckpoint(cp)]);
    expect(line?.checkpoint.tenant).toBe("acme");
    expect(line?.inconsistency).toBeUndefined();
    const [a] = await parseShippedAnchors([shippedAnchor(anchor as Obj)]);
    expect(a?.anchor.tenant).toBe("acme");
    for (const bad of [1, ["acme"]]) {
      await refused(
        parseShipped([JSON.stringify({ ...(JSON.parse(cp) as Obj), tenant: bad })]),
        "`tenant` must be a string or null",
      );
    }
    // The default chain's keep the shape they had.
    const [plain] = await parseShipped([lines("default.jsonl").at(-1) as string]);
    expect(Object.keys(plain?.checkpoint ?? {})).not.toContain("tenant");
  });

  it("only the default and the imported chain start from zeros", () => {
    const first = (file: string): string =>
      (JSON.parse(lines(file)[1] as string) as Obj).prev_hash as string;
    expect(first("default.jsonl")).toBe(GENESIS_HASH);
    expect(first("imported.jsonl")).toBe(GENESIS_HASH);
    const names = new Set([first("tenant.jsonl"), first("platform.jsonl"), GENESIS_HASH]);
    expect(names.size).toBe(3);
  });
});
