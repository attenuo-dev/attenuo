# Span counts: proxied calls before and after schema version 10 (2026-11-30)

The [capacity note of the same day](2026-11-30-vm-capacity.md) found that proxied calls stopped at a few hundred per second, whatever the number of clients, because `SqliteLeaseStore::add_spans` read every stored span of the run (up to 20,000) on each tool result to pick evictions. Schema version 10 adds `run_span_counts`, the number of span rows of each run, kept equal to `run_spans` by triggers. A tool result now reads that one row, and reads the run's oldest results only when some must go, and only as far as it drops. Limits, eviction order and the rows stored are unchanged. This note measures the server before and after that change. Raw results: [`2026-11-30-vm-span-counts.json`](2026-11-30-vm-span-counts.json).

## Environment

The same shared 4 vCPU machine as the capacity note (Intel Xeon @ 2.10 GHz, 15.7 GiB RAM, ext4 on a virtual disk, Linux 6.18.44), rustc 1.97.0, release profile. Other people's builds ran during every run: the load average was 3.5 to 6.1 (each run's start and end are in the JSON). The load generator, the server and the fake upstream share the 4 cores.

- **Before**: `main` at `11332b8b`.
- **After**: the same tree with the change (branch `perf/add-spans`).

Each build has its own `attenuo-bench`, `fake_mcp`, `attenuo` and `attenuo-server`.

## Commands

```sh
# end to end, two passes, in the order old, new, old, new
attenuo-bench --bin-dir <dir> --duration 10 --warmup 2 --concurrency 1,8,32 --depths 1 \
  --audit memory,file --outcomes allow --json e2e.json --markdown e2e.md
# sustained load on a SQLite file, old then new
BIN_DIR=<dir> DURATION=60 CONCURRENCY=8 scripts/capacity-growth.sh
```

## Results

### Proxied `tools/call`, allow, one hop, calls per second

Two passes per build, 10 s per cell.

| audit | clients | before | after |
|---|---|---|---|
| memory | 1 | 355, 396 | 999, 870 |
| memory | 8 | 382, 386 | 1,999, 2,057 |
| memory | 32 | 368, 388 | 2,587, 2,577 |
| file | 1 | 291, 292 | 770, 784 |
| file | 8 | 258, 243 | 1,104, 1,052 |
| file | 32 | 275, 285 | 1,187, 892 |

The direct baseline (bench to `fake_mcp`) was 9,500 to 12,100 per second at 1 client and 19,000 to 34,000 at 8 and 32 in all four passes.

Before, throughput did not grow with clients, as in the capacity note. After, it grows from 1 to 8 clients with both stores, and from 8 to 32 with the memory store.

### Sustained load, 60 s at 8 clients, SQLite file

| | before | after |
|---|---|---|
| calls per second | 273 | 1,096 |
| p50 / p99 / max, ms | 28.7 / 53.0 / 263 | 6.0 / 28.0 / 222 |
| audit entries | 35,858 | 137,590 |
| bytes per entry | 1,825 | 1,752 |
| RSS peak / median of the second half, MiB | 40.8 / 34.2 | 40.1 / 34.9 |
| `audit backup` of the idle file | 0.97 s (65 MiB) | 3.62 s (241 MiB) |

`audit verify` passed after both runs, with no `audit_error`. The backup took longer after because the file was four times larger.

### Where the time goes now

The bench's stage histograms (`attenuo_proxy_stage_seconds`, means), file audit, first pass:

| clients | stage | before | after |
|---|---|---|---|
| 8 | `lease_check` | 1,740 us | 186 us |
| 8 | `audit_append` | 5,589 us | 1,637 us |
| 8 | `response` | 21,227 us | 3,974 us |
| 32 | `lease_check` | 2,003 us | 225 us |
| 32 | `audit_append` | 24,868 us | 7,202 us |
| 32 | `response` | 86,197 us | 16,796 us |

`response` covers the upstream's answer and `record_result`, which writes the `tool_result` entry and the span index. After the change, the two stages that write to the SQLite file (`audit_append` and `response`) are the largest at 8 and 32 clients, and the file store stops growing past 8 clients while the memory store keeps growing. That fits the file's one writer as the next limit. This run did not isolate it (for example with a stack sample, or the same code with `durability = "off"`), so it is a reading of the stage times, not a measured cause.

## Work per call, counted

`adding_a_result_costs_the_same_on_a_full_run_as_on_a_small_one` in `crates/attenuo-audit/tests/span_limits.rs` counts the SQLite virtual machine steps of one `add_spans` call with a progress handler, so the numbers do not depend on the machine. It adds a ten-span result to runs of 10, 1,000 and 2,000 results (the last one at the cap, so one result goes):

| run | before | after |
|---|---|---|
| 10 results | 1,331 | 618 |
| 1,000 results | 93,402 | 618 |
| 2,000 results (at the cap) | 186,412 | 1,290 |

After, the only extra work on the full run is deleting the result that goes.

## Not measured

Other hardware, more than two passes, open-loop load, runs that each have their own run (several agents), large tool results, and the time of the migration on a large file (it reads `run_spans` once, grouped by run).
