# Capacity

This page says what one attenuo server did on one machine: calls per second, database growth, memory, and backup time. It also says how to measure your own. **These are single-machine numbers from a shared development machine, not a guarantee.** Measure on your own hardware with your own policies before you size anything.

The full results, the commands and the machine are in the dated note [2026-11-30 capacity](../design/bench/2026-11-30-vm-capacity.md), with the raw JSON next to it. Older measurements of single stages are in [Performance](../design/performance.md).

## The machine

A shared 4 vCPU virtual machine (Intel Xeon @ 2.10 GHz), 15.7 GiB RAM, ext4 on a virtual disk, Linux 6.18. Other builds ran on it during every run (load average 1.7 to 8.9). The load generator, the server and the fake upstream shared the 4 cores. Commit `20fc1a95` of the operations branch, whose request path is the same as `main` after 0.2.1. Release builds.

## Calls per second

A proxied `tools/call` that is allowed, closed loop (each client waits for its answer before the next call), all on loopback:

| audit store | 1 client | 8 clients | 32 clients |
|---|---|---|---|
| `memory` (tests only) | about 370 | about 360 | about 360 |
| SQLite file, `durability = "normal"` | about 330 | about 260 | about 300 |

The 0.2.1 server gave the same numbers within the noise. Token exchange (`POST /token/exchange`) did about 800 per second at 1 client and 1,700 to 1,900 at 8 with the memory store, and 630 to 860 with the file.

**Throughput does not grow with clients here. This is a known limit.** Each tool result of a run reads all the result spans the run has stored (up to 20,000) to decide which to evict, under one lock of the lease store. That is what a stack sample of the server under load showed, and the 0.2.1 release has the same code. In the bench every client works in one run, so that run is at the cap within seconds, and every call waits for that read. From a fresh server, one client got 873 calls per second in the first second and 434 on average over 10 seconds. Many agents in many short runs will see less of this; one long, busy run will see all of it. It is not fixed in this version; a change to how spans are counted is planned.

Older measurements on a similar shared machine are not a like-for-like comparison: that code was five weeks older and had no run-span store, the cells were shorter, and the machine's load was different. Store by store, from the [dated note](../design/bench/2026-11-30-vm-capacity.md#comparison-with-october): the in-memory store gave 1,261 / 4,227 / 4,862 calls per second at 1 / 8 / 32 clients on 2026-10-23, against about 370 here. For the SQLite file store, the first 2026-10-23 run gave 367 / 480 / 412, about what it does here (about 330 / 260 / 300); but that run was before the WAL work of the same day, and the runs after it gave 962 to 1,252 at 1 client and 3,110 to 6,254 at 8 and 32. So this run does not show whether the file-store path got slower since October, and does not prove that the span read is a regression. What it shows is that the span read is a real cost under one busy run now.

What this means for you:

- One server handled a few hundred proxied calls per second on this machine, with p50 latency of 2.5 to 3 ms at one client and 20 to 30 ms at 8 (the time waiting in line).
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

To get numbers you can plan on, run them on the hardware you will deploy on, with nothing else running, more than once, with your own policies and realistic argument and result sizes. Several agents in several runs will behave better than the bench's one run.
