# Capacity

This page says what one attenuo server did on one machine: calls per second, database growth, memory, and backup time. It also says how to measure your own. **These are single-machine numbers from a shared development machine, not a guarantee.** Measure on your own hardware with your own policies before you size anything.

The full results, the commands and the machine are in the dated note [2026-11-30 capacity](../design/bench/2026-11-30-vm-capacity.md), with the raw JSON next to it. The calls per second below were measured again after the span-count change (schema version 10), in [2026-11-30 span counts](../design/bench/2026-11-30-vm-span-counts.md). Older measurements of single stages are in [Performance](../design/performance.md).

## The machine

A shared 4 vCPU virtual machine (Intel Xeon @ 2.10 GHz), 15.7 GiB RAM, ext4 on a virtual disk, Linux 6.18. Other builds ran on it during every run (load average 1.7 to 8.9). The load generator, the server and the fake upstream shared the 4 cores. Commit `20fc1a95` of the operations branch, whose request path is the same as `main` after 0.2.1, for database growth, memory and backup; `main` at `eb5afdcb` with and without the span-count change for calls per second. Release builds with rustc 1.99.1, the pinned toolchain.

## Calls per second

A proxied `tools/call` that is allowed, closed loop (each client waits for its answer before the next call), all on loopback, two passes of 10 s per cell, with schema version 10:

| audit store | 1 client | 8 clients | 32 clients |
|---|---|---|---|
| `memory` (tests only) | 890 to 930 | 2,200 to 2,500 | 3,200 to 3,300 |
| SQLite file, `durability = "normal"` | 570 to 740 | 1,200 to 1,250 | 970 to 1,020 |

In 60 s at 8 clients on a SQLite file the server did 1,261 calls per second (p50 5.1 ms, p99 29 ms, slowest call 350 ms). The code before the change, run on the same machine in the same hour, gave 355 to 400 with the memory store and 247 to 336 with the file, at every number of clients, and 250 in the 60 s run (slowest call 174 ms; the slowest call after is discussed in [the note](../design/bench/2026-11-30-vm-span-counts.md#sustained-load-60-s-at-8-clients-sqlite-file)); the 0.2.1 server gave the same as that code. Token exchange (`POST /token/exchange`) did about 800 per second at 1 client and 1,700 to 1,900 at 8 with the memory store, and 630 to 860 with the file.

**The span read limit is removed.** Before schema version 10, each tool result read all the result spans its run had stored (up to 20,000) to decide which to evict, under one lock of the lease store, so one busy run held the whole server to a few hundred calls per second (a stack sample showed it; 0.2.1 has the same code). Now the store keeps a count of each run's spans and reads one row; it reads the oldest results only when some must go. The limits and the eviction order are the same.

**Large tool results.** A result's spans are still written one row each, so a large result still costs more than a small one, and the change helps it less. On a run at the cap, one result of 2,000 spans (the most one result keeps, a text result of about 9 KB) took about 4.9 ms to index in memory against 5.8 to 5.9 ms before. On a file it is not slower beyond noise: 5.8 to 6.0 ms against 7.1 to 7.2 ms in the note's passes, but 6.0 to 8.1 ms against 6.4 to 7.4 ms in a review's, so do not count on it being faster. One result of 10 spans took under 0.1 ms, against about 1.3 ms. The bench's results are small, so its numbers above do not include that cost ([the note](../design/bench/2026-11-30-vm-span-counts.md#one-addspans-call-on-a-run-at-the-cap)).

**The next limit.** With the SQLite file, throughput now stops growing after about 8 clients, while the memory store keeps growing to 32. At 8 and 32 clients the largest stages are the two that write to the file: the decision's audit append and the tool result's write. That points at the file's one writer, but it was read from the stage times, not isolated.

Older measurements on a similar shared machine are not a like-for-like comparison: that code was five weeks older and had no run-span store, the cells were shorter, and the machine's load was different. Store by store, from the [dated note](../design/bench/2026-11-30-vm-capacity.md#comparison-with-october): the in-memory store gave 1,261 / 4,227 / 4,862 calls per second at 1 / 8 / 32 clients on 2026-10-23, against about 370 before the span-count change and 890 to 930 / 2,200 to 2,500 / 3,200 to 3,300 after it. For the SQLite file store, the runs of 2026-10-23 after that day's WAL work gave 962 to 1,252 at 1 client and 3,110 to 6,254 at 8 and 32, against 570 to 740 / 1,200 to 1,250 / 970 to 1,020 after the change. The file store is still below those October runs at 8 and 32 clients; these runs do not show why.

What this means for you:

- One server handled about 1,000 to 1,250 proxied calls per second on a SQLite file on this machine, with p50 latency of 1.3 to 1.5 ms at one client and about 5 ms at 8 (mostly the time waiting in line).
- attenuo fails closed when it is overloaded: calls get slower, and an audit append that waits past its timeout (`[audit] append_timeout_seconds`, 10 s by default) is a deny with `audit_error`. Calls are not let through unchecked.
- There is one server per database ([Kubernetes hardening](kubernetes-hardening.md#why-one-replica)). Scale up the machine, not out.

## Database growth

Each proxied call writes two audit entries: the decision and the `tool_result`. On this machine with the bench's small calls:

| | |
|---|---|
| bytes per entry | about 1,750 (1,738 over 291,914 entries; 1,900 for short runs) |
| per million entries | about 1.6 GiB |
| per million proxied calls | about 3.3 GiB |
| 600 s at 241 calls per second | 484 MiB |

Your entries may be larger or smaller: they hold names, subjects, the chain and digests, and their size depends on your agents, chains and policies. Signed checkpoints add almost nothing (a checkpoint every 10 entries made no measurable difference in size).

The file grows until you prune it ([Bounding the audit log](deploying.md#bounding-the-audit-log)). A full disk turns every call into a deny with `audit_error`. Watch `audit_db_size_bytes` and free disk space ([Observability](observability.md)).

**The `-wal` file.** Under steady load on this machine the WAL reached 128 MiB in every run, whatever `wal_checkpoint_seconds` was (1, 5 or 30): the background checkpoint did not keep up, and the writer's own checkpoint at 32,768 frames (128 MiB with 4 KiB pages) held it there. Leave room for it next to the database. It is emptied at a clean stop.

## Memory

The server's resident memory, sampled once a second under 8 clients:

| run | peak | median, second half |
|---|---|---|
| 600 s, 291,914 entries | 50.5 MiB | 42.2 MiB |
| 300 s, 143,492 entries | 48.3 MiB | 41.2 MiB |
| 30 s runs | 43 to 46 MiB | 37 to 40 MiB |

It did not grow with the size of the audit log. The Helm chart requests 128 MiB and limits memory to 1 GiB ([Kubernetes hardening](kubernetes-hardening.md#what-the-chart-does-by-default)). Not measured: many concurrent SSE streams, large tool results, and a large lease registry, which all keep more in memory. Raise the limit if you raise `[limits]`.

## Backup time

`attenuo audit backup` ([Backup and restore](backup-restore.md)) on the same machine:

| database | server idle | server under load |
|---|---|---|
| 240 MiB | 4.4 s | 5.6 s (exit 0, a copy of 117,142 entries) |
| 484 MiB | 8.1 s | not measured |

So about 55 to 60 MiB per second here, including the checks of the copy. Under load, the backup holds a read transaction while it copies the pages, so the server's WAL cannot be checkpointed past it. If the WAL reaches the writer's 128 MiB backstop meanwhile, audit appends wait for the copy (at most the 5 s busy timeout each). In the run with a backup under load, the largest call latency was 775 ms, against 375 ms in a run without one; the machine was also busier then. Run backups when traffic is low, or measure what one does to your latency.

## Measuring your own

Build release binaries, then:

```sh
scripts/capacity-growth.sh                                # 120 s at 32 clients
DURATION=600 CONCURRENCY=8 BACKUP_AT=420 scripts/capacity-growth.sh
CHECKPOINT_EVERY=100 DURATION=60 scripts/capacity-growth.sh
```

It starts a server with a SQLite file and a fake upstream, drives allowed calls through the proxy with `attenuo-bench`, and prints one line of JSON: calls per second and latency, entries, file size and bytes per entry, signed checkpoints, resident memory, the largest `-wal`, the backup times, and whether `audit verify` passed. `attenuo-bench` first measures the upstream directly for `DURATION` seconds, so a run takes about twice `DURATION`. For the full matrix (memory and file stores, 1 to 32 clients, 1 and 3 hops), run `scripts/bench-e2e.sh` ([Performance](../design/performance.md#end-to-end-proxy-versus-direct)).

To collect three independent samples for one matrix cell on Linux, use the same output directory for each run. The script uses `flock` from util-linux when it saves the reports.

```sh
for sample in 1 2 3; do
  OUT_DIR=results scripts/bench-e2e.sh --concurrency 8 --depths 3 --audit file --outcomes allow || break
done
```

The first JSON and Markdown pair uses the UTC date and hostname. Later runs on the same day append `-2`, `-3` and so on. The Markdown records the arguments, commit and machine details. Compare runs with the same settings. The `hot-path` subcommand has its own sequence.

Summarize one set, or repeat the loop with `OUT_DIR=candidate` on another
commit and compare both. Use a fresh directory for each group. These commands require Python 3.10 or later and
accept the local proxy matrix only, without the `hot-path` subcommand.

```sh
python3 scripts/compare_bench.py results/*.json
python3 scripts/compare_bench.py results/*.json --candidate candidate/*.json
```

Each line shows the median and range across runs for one workload. For p99
this is the median of each run's p99 in microseconds, not a pooled percentile.
The change is relative to the first group's median. Higher requests per second
and lower p99 are improvements. Check both ranges before interpreting a small
change. The default command only reports the measurements.

To check a sustained workload, run the loop above on each revision with
`DURATION=60 WARMUP=5` before `OUT_DIR=...`. Use a quiet machine and fresh
directories. For example, if a 10% throughput drop and a 15% p99 increase
are the largest changes you can accept, run:

```sh
python3 scripts/compare_bench.py results/*.json --candidate candidate/*.json \
  --min-seconds 60 --max-rps-drop-pct 10 --max-p99-rise-pct 15
```

The limits are optional whole numbers. The duration check covers the
configured duration and every direct and proxied measurement, excluding
warm-up. Each percentage applies separately to each proxy workload and
requires a candidate. Equality passes. Exit 1 lists all regressions on
standard error and keeps the full comparison on standard output. Exit 2
means invalid arguments or reports, including a measurement that was too
short. Choose limits from your own repeat runs and service objectives.
Shared CI runs fixture tests only.

The comparison needs at least three distinct timestamps per group, one
revision within each group and matching metadata and workloads across groups.
It rejects unexpected responses and missing or failed audit checks. It cannot
detect unrelated load, differences in uncommitted files or a change of
hardware behind the same reported machine details.

To get numbers you can plan on, run them on the hardware you will deploy on, with nothing else running, more than once, with your own policies and realistic argument and result sizes. Several agents in several runs will behave better than the bench's one run.
