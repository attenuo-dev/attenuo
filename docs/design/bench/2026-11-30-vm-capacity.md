# Capacity: throughput, database growth, memory and backup time (2026-11-30)

Branch `docs/operations-pack` at `20fc1a95` (main `24fbc3f3` plus the `audit backup` and Helm commits; the server's request path is the same as main). Compared with the `attenuo-server` of tag `v0.2.1`, driven by the same `attenuo-bench` and `fake_mcp`. Raw results: [`2026-11-30-vm-capacity.json`](2026-11-30-vm-capacity.json). Summary for operators: [Capacity](../../guides/capacity.md).

## Environment

The shared 4 vCPU development machine of the other files in this directory: Intel Xeon @ 2.10 GHz, 15.7 GiB RAM, no swap, ext4 on a virtual disk (`/dev/vda`), Linux 6.18.44, rustc 1.99.1, release profile (`lto = "thin"`, `codegen-units = 1`). An `fsync` of a 4 KiB write measured 0.19 ms at p50 and 0.9 ms at p99 on it. Other people's builds ran during every run: the load average was 1.7 to 8.9 (each phase's start and end are in `load_log` in the JSON). The load generator, the server and the fake upstream share the 4 cores. Read the numbers as "what this machine did", not as a capacity anyone can plan on.

## Commands

```sh
# end to end, run twice for each server, alternating new and old
attenuo-bench --bin-dir <dir> --duration 10 --warmup 2 --concurrency 1,8,32 --depths 1,3 \
  --audit memory,file --outcomes allow --json e2e.json --markdown e2e.md
# token exchange
attenuo-bench exchange --bin-dir <dir> --duration 10 --warmup 2 --audit memory,file --json x.json
# checkpoint interval and WAL checkpoint interval, 30 s at 8 clients each
CHECKPOINT_EVERY=10|1000|10000 DURATION=30 CONCURRENCY=8 scripts/capacity-growth.sh
WAL_CHECKPOINT_SECONDS=1|30 DURATION=30 CONCURRENCY=8 scripts/capacity-growth.sh
# growth, memory and backup
DURATION=600 CONCURRENCY=8 BACKUP_AT=420 scripts/capacity-growth.sh
DURATION=300 CONCURRENCY=8 BACKUP_AT=240 scripts/capacity-growth.sh
```

`<dir>` held `attenuo-bench`, `fake_mcp` and the `attenuo-server` under test. In the 600 s run the backup under load is not valid (the script started its timer before the bench's direct baseline, so it copied an empty file); the script was fixed and the 300 s run has it.

## Results

### Proxied `tools/call`, allow, calls per second

Two passes per server, 10 s per cell.

| audit | hops | clients | this branch | v0.2.1 |
|---|---|---|---|---|
| memory | 1 | 1 | 367, 369 | 377, 362 |
| memory | 1 | 8 | 367, 352 | 390, 310 |
| memory | 1 | 32 | 369, 348 | 374, 349 |
| memory | 3 | 32 | 392, 354 | 311, 370 |
| file | 1 | 1 | 340, 321 | 327, 335 |
| file | 1 | 8 | 272, 246 | 253, 250 |
| file | 1 | 32 | 304, 295 | 252, 280 |
| file | 3 | 32 | 289, 253 | 258, 301 |

The direct baseline (bench to `fake_mcp`, no attenuo) was 8,900 to 9,700 per second at 1 client and 18,000 to 40,000 at 8 and 32. The two servers are the same within the noise.

**Throughput does not grow with clients.** What was established: in `top` samples at 8 clients the server used about 1.1 cores of the 4. A `gdb` stack sample of the server under 8 clients put most busy samples in `Pipeline::record_result`, then `SqliteLeaseStore::add_spans`, in the `SELECT seq, COUNT(*) FROM run_spans WHERE chain_id = ?1 GROUP BY seq` that picks span evictions. That query reads every stored span of the run, up to `MAX_SPANS_PER_RUN` (20,000), on every tool result, under the lease store's one connection lock. The v0.2.1 tag has the same query (read in its source). Every bench client uses one run, so the run reaches the cap within seconds. From a fresh server at 1 client, the same bench gave 873 calls per second over its first second, 597 over 3 s and 434 over 10 s: consistent with tool results getting slower as the run gathers spans, and the lock turning that into a ceiling for the whole server while such a run is busy. This is a known limit, not fixed in this branch; a change to how spans are counted is being made separately.

#### Comparison with October

The numbers of 2026-10-23 are not directly comparable: those runs measured commit `8ea3d07` and the commits right after it (before the rename, rustc 1.97.0) with 5 s cells, at a load of 3 to 7, and this one measured code five weeks newer with 10 s cells, at a load of 1.7 to 8.9 during the runs. Store by store, allowed call, one hop, calls per second at 1 / 8 / 32 clients:

| store | 2026-10-23, first run ([`2026-10-23-vm.md`](2026-10-23-vm.md)) | 2026-10-23, after the WAL and policy-stage work ([performance](../performance.md)) | this run |
|---|---|---|---|
| memory | 1,261 / 4,227 / 4,862 | 1,765 / 5,246 / 6,646 | about 370 / 360 / 360 |
| file (`normal`) | 367 / 480 / 412 | 962 to 1,252 / 3,110 to 4,049 / 4,526 to 6,254 | about 330 / 260 / 300 |

Against the first October run, the file store is about where it was and the memory store is lower. Against the later October runs, both are lower. Reading that commit's tree, it has no run-span store at all, so the `add_spans` query above did not exist then. That fits a drop, but this run does not measure one: no run here isolated the span query (for example, the same code with it removed), and nothing else that changed in five weeks was ruled out. So the finding is that the span read is a real cost under one busy run, not that it is a proven regression. Only the token exchange, whose path has no run spans, can be set side by side, and only roughly.

### Token exchange, requests per second

| audit | hops in | clients | this branch | v0.2.1 | 2026-10-23 |
|---|---|---|---|---|---|
| memory | 1 | 1 | 810 | 778 | 844 |
| memory | 1 | 8 | 1,692 | 1,914 | 2,249 |
| file | 1 | 1 | 630 | 684 | 649 |
| file | 1 | 8 | 797 | 855 | 1,121 |

The exchange path does not touch run spans. Its numbers are close to the 2026-10-23 ones at 1 client and 25 to 30 % lower at 8, under the same caveats: a different load on the machine and five weeks of other changes. They suggest the machine was not several times slower this time, which is all they show.

### Checkpoint interval and WAL checkpoint interval

30 s at 8 clients, file audit, one run each.

| setting | calls/s | p99 ms | max ms | signed checkpoints | bytes per entry | largest `-wal` |
|---|---|---|---|---|---|---|
| `checkpoint_every = 10` | 266 | 61 | 164 | 1,879 | 1,938 | 128 MiB |
| `checkpoint_every = 1000` | 267 | 64 | 190 | 19 | 1,914 | 124 MiB |
| `checkpoint_every = 10000` | 274 | 64 | 146 | 1 | 1,909 | 129 MiB |
| `wal_checkpoint_seconds = 1` | 271 | 54 | 301 | 19 | 1,910 | 129 MiB |
| `wal_checkpoint_seconds = 30` | 282 | 54 | 160 | 20 | 1,904 | 123 MiB |

None of the settings moved throughput beyond the noise here, because the run-span ceiling above dominates. A signed checkpoint every 10 entries cost no measurable throughput at this rate. In every run the `-wal` file reached the writer's backstop (32,768 frames, 128 MiB) even with a background checkpoint every second: on this machine the background checkpointer does not keep up, and the backstop bounds the file. No backstop pass was left incomplete, and there was no `audit_error`.

### Growth, memory and backup

8 clients, file audit, default settings. Each proxied call writes two entries (the decision and the `tool_result`).

| run | calls/s | entries | file after a clean stop | bytes per entry | RSS peak | RSS median, second half | `audit backup`, idle | `audit backup`, under load |
|---|---|---|---|---|---|---|---|---|
| 600 s | 241 | 291,914 | 484 MiB | 1,738 | 50.5 MiB | 42.2 MiB | 8.1 s | (not valid) |
| 300 s | 234 | 143,492 | 240 MiB | 1,752 | 48.3 MiB | 41.2 MiB | 4.4 s | 5.6 s, exit 0, 117,142 entries |

`audit verify` passed after each run. The 300 s run's p99 was 76 ms and its max 775 ms, against 64 ms and 375 ms in the 600 s run without a backup under load; the load average was 7 to 9 during it, so part of that is the machine.

## Not measured

Other hardware, more than one run per configuration, open-loop load, runs that each have their own run (several agents), large tool results, and a file of several GB.
