# Span counts: proxied calls before and after schema version 10 (2026-11-30)

The [capacity note of the same day](2026-11-30-vm-capacity.md) found that proxied calls stopped at a few hundred per second, whatever the number of clients, because `SqliteLeaseStore::add_spans` read every stored span of the run (up to 20,000) on each tool result to pick evictions. Schema version 10 adds `run_span_counts`, the number of span rows of each run. Each of the three pieces of code that write `run_spans` (adding a result's spans, revocation, the lease registry's prune) writes the count in the same transaction, with one statement. A tool result now reads that one row, and reads the run's oldest results only when some must go, and only as far as it drops. Limits, eviction order and the rows stored are unchanged. This note measures the server before and after. Raw results: [`2026-11-30-vm-span-counts.json`](2026-11-30-vm-span-counts.json).

A first version of the change kept the count with triggers on `run_spans`, one update of the count row per inserted or deleted row. A review measured that it made large results slower than before (2,000 spans per result: about 6 ms to 11 ms in memory, 7 ms to 15 to 22 ms on a file). The numbers below are of the version without those triggers; the trigger version is in the per-call table only, as measured here.

## Environment

The same shared 4 vCPU machine as the capacity note (Intel Xeon @ 2.10 GHz, 15.7 GiB RAM, ext4 on a virtual disk, Linux 6.18.44). Release builds with rustc 1.99.1, the toolchain the repository pins and the capacity note used. Other people's builds ran during the runs: the load average was 1.8 to 2.3 during the per-call runs, 3.0 to 9.3 during the end-to-end runs and 2.0 to 5.0 during the sustained runs (each run's start and end are in the JSON). The load generator, the server and the fake upstream share the 4 cores.

- **Before**: `main` at `eb5afdcb`.
- **After**: the same tree with the change (branch `perf/add-spans`).

Each build has its own `attenuo-bench`, `fake_mcp`, `attenuo` and `attenuo-server`.

## Commands

```sh
# one add_spans call on a run at the cap, in memory and on a file, two passes per tree
cargo test --release -p attenuo-audit --test span_add_cost -- --ignored --nocapture
# end to end, two passes, in the order old, new, old, new
attenuo-bench --bin-dir <dir> --duration 10 --warmup 2 --concurrency 1,8,32 --depths 1 \
  --audit memory,file --outcomes allow --json e2e.json --markdown e2e.md
# sustained load on a SQLite file, old then new
BIN_DIR=<dir> DURATION=60 CONCURRENCY=8 scripts/capacity-growth.sh
```

`tests/span_add_cost.rs` uses only the store's public API; the same file was copied into the older trees to measure them.

## Results

### One `add_spans` call on a run at the cap

The run holds 20,000 spans, so every call drops the oldest result. Median per call over 400, 150 and 80 calls, two passes (p90 in the JSON):

| spans per result | store | before | trigger version | after |
|---|---|---|---|---|
| 10 | memory | 1.30, 1.35 ms | 1.32, 1.30 ms | 0.09, 0.05 ms |
| 10 | file | 1.32, 1.42 ms | 1.38, 1.40 ms | 0.09, 0.09 ms |
| 500 | memory | 2.40, 2.54 ms | 2.63, 2.46 ms | 1.44, 1.51 ms |
| 500 | file | 3.08, 4.49 ms | 3.37, 3.43 ms | 2.09, 2.24 ms |
| 2,000 | memory | 5.76, 5.92 ms | 5.76, 6.20 ms | 4.94, 4.92 ms |
| 2,000 | file | 7.12, 7.21 ms | 10.44, 6.82 ms | 5.99, 5.84 ms |

2,000 is `MAX_FINGERPRINTS_PER_VALUE`, which a text result of about 9 KB reaches. The call no longer reads the run's 20,000 rows; what is left is the result's own rows, deleted and inserted. In memory a 2,000-span result was faster after. On a file it is not slower beyond noise, and this note does not claim it is faster: these two passes gave 5.99 and 5.84 ms against 7.12 and 7.21 ms, but a review on the same machine got 8.1, 6.0 and 6.3 ms after against 6.4, 6.8 and 7.4 ms before, so the two overlap. On this machine the trigger version was about as fast as before for large results, slower in one file pass; the review saw it slower than that. The file's p90 is 11 to 23 ms for 500 and 2,000 spans in all three trees.

### Proxied `tools/call`, allow, one hop, calls per second

Two passes per build, 10 s per cell.

| audit | clients | before | after |
|---|---|---|---|
| memory | 1 | 399, 371 | 892, 930 |
| memory | 8 | 400, 362 | 2,238, 2,508 |
| memory | 32 | 384, 355 | 3,191, 3,339 |
| file | 1 | 326, 336 | 565, 741 |
| file | 8 | 247, 271 | 1,207, 1,246 |
| file | 32 | 272, 295 | 1,022, 974 |

The direct baseline (bench to `fake_mcp`) was 9,400 to 10,300 per second at 1 client and 18,000 to 41,000 at 8 and 32 in all four passes.

Before, throughput did not grow with clients, as in the capacity note. After, it grows with clients with the memory store up to 32, and with the file store up to 8.

### Sustained load, 60 s at 8 clients, SQLite file

| | before | after |
|---|---|---|
| calls per second | 250 | 1,261 |
| p50 / p99 / max, ms | 31.7 / 57.2 / 174 | 5.1 / 28.7 / 350 |
| audit entries | 33,384 | 156,854 |
| bytes per entry | 1,831 | 1,749 |
| RSS peak / median of the second half, MiB | 41.1 / 35.5 | 41.4 / 34.4 |
| `audit backup` of the idle file | 0.99 s (58 MiB) | 4.01 s (262 MiB) |

`audit verify` passed after both runs, with no `audit_error`. The slowest call was slower after (350 ms against 174 ms), in one run each. A review's runs gave 181 to 238 ms after against 154 ms before; it was not the recount path (no error line was logged), and the WAL was checkpointed about 5 times as often after, at about 5 times the writes, which is the likely cause but was not isolated. The backup took longer after because the file was 4.5 times larger.

### Where the time goes now

The bench's stage histograms (`attenuo_proxy_stage_seconds`, means), file audit, first pass:

| clients | stage | before | after |
|---|---|---|---|
| 8 | `lease_check` | 1,849 us | 88 us |
| 8 | `audit_append` | 6,061 us | 1,407 us |
| 8 | `response` | 21,806 us | 3,782 us |
| 32 | `lease_check` | 2,039 us | 234 us |
| 32 | `audit_append` | 27,671 us | 8,178 us |
| 32 | `response` | 84,705 us | 21,016 us |

`response` covers the upstream's answer and `record_result`, which writes the `tool_result` entry and the span index. After the change, the two stages that write to the SQLite file (`audit_append` and `response`) are the largest at 8 and 32 clients, and the file store stops growing past 8 clients while the memory store keeps growing. That fits the file's one writer as the next limit. This run did not isolate it (for example with a stack sample, or the same code with `durability = "off"`), so it is a reading of the stage times, not a measured cause.

## Work per call, counted

`adding_a_result_costs_the_same_on_a_full_run_as_on_a_small_one` in `crates/attenuo-audit/tests/span_limits.rs` counts the SQLite virtual machine steps of one `add_spans` call with a progress handler, so the numbers do not depend on the machine. It adds a ten-span result to runs of 10, 1,000 and 2,000 results (the last one at the cap, so one result goes). "Before" was counted on `11332b8b`, whose `add_spans` is the same as `eb5afdcb`'s:

| run | before | after |
|---|---|---|
| 10 results | 1,331 | 323 |
| 1,000 results | 93,402 | 323 |
| 2,000 results (at the cap) | 186,412 | 543 |

After, the only extra work on the full run is deleting the result that goes.

## Not measured

Other hardware, more than two passes, open-loop load, runs that each have their own run (several agents), large tool results end to end, and the time of the migration on a large file (it reads `run_spans` once, grouped by run), and of the comparison of every run's count with its rows that each open, `audit verify` and `audit backup` now make (one read of `run_spans` and `run_span_counts`). A review timed that comparison at 0.2 s for 3 million index rows and 0.55 s for 10 million (against 0.05 s and 0.16 s for comparing the two sums only); it was not measured for this note. `audit verify` runs it on a read-only connection of its own, so the lease store's other calls do not wait for it; an open runs it before the server serves.
