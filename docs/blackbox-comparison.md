# blackbox_exporter ICMP: native prober against icmpengine

A test plan for comparing the two ICMP backends of blackbox_exporter on real
hardware, and for finding what to tune in each. **Status: first pass done**
(2026-12-20): the core rows and the internet mix, without tuning. Six rows were repeated
with the adaptive engine on 2026-12-26. See [Results](#results). The other rows and the tuning work have not run.

Everything under [Testbed](#testbed) was read from the hosts on 2026-12-19.

## Why

A loopback benchmark (`prober/icmp_bench_test.go` on the blackbox branch
`icmp-engine-backend`, 20 ms of `netem` delay, 20,000 probes per row) gave:

| concurrent probes | native, raw sockets | native, unprivileged sockets | icmpengine |
|---|---|---|---|
| 100 | 219 µs/probe, 0 % failed | 202 µs | 202 µs |
| 1,000 | 457 µs, 1.4 % failed | 23 µs | 22 µs |
| 10,000 | 1,486 µs, 79 % failed | 16 µs | 18 µs |

Memory per probe was about 73 KB native and 7.5 KB icmpengine. Peak file
descriptors were 3,299 and 8.

So icmpengine only wins on speed when the native prober falls back to raw
sockets. That test had limits this plan removes: no NIC, no interrupts, one RTT
for every target, no dead targets, and no HTTP: it called the prober function
from `go test`, not the exporter.

## Goals

1. **Data.** Compare the backends under a load shaped like a Prometheus server
   scraping a large fleet.
2. **Tune blackbox_exporter in general.** Find costs in the probe path that do
   not depend on the backend.
3. **Tune icmpengine.**

Questions the tests answer:

- At what target count does each backend start to fail or delay probes?
- What does one probe cost in CPU time, memory and file descriptors?
- How do dead targets change that? A dead target holds its probe open for the
  whole timeout.
- Does the reported RTT stay correct under load?
- Where does the time go: the Go runtime, the HTTP and metrics path, or the
  kernel?

## Testbed

Three identical hosts, hp1, hp2 and hp3:

- CPU: AMD Ryzen 5 PRO 2400G, 4 cores, 8 threads. RAM: 30 GB (hp1, hp2), 62 GB (hp3).
- Kernel 7.2.6, NixOS. Go 1.26.7 and `perf` installed. `bpftrace` is not
  installed: use `nix shell nixpkgs#bpftrace -c`.
- 25 GbE (Mellanox ConnectX-4 Lx), one direct cable per pair, MTU 9,700:

  | link | IPv4 | IPv6 | interface |
  |---|---|---|---|
  | hp1–hp2 | `10.10.12.1` – `10.10.12.2` | `fd10:10:12::1` – `::2` | hp1 `enp1s0f1np1`, hp2 `enp1s0f0np0` |
  | hp1–hp3 | `10.10.13.1` – `10.10.13.3` | `fd10:10:13::1` – `::3` | hp1 `enp1s0f0np0`, hp3 `enp1s0f1np1` |
  | hp2–hp3 | `10.10.23.2` – `10.10.23.3` | `fd10:10:23::2` – `::3` | hp2 `enp1s0f1np1`, hp3 `enp1s0f0np0` |

- Link RTT is about 0.15 ms with the hosts idle. A 9,672-byte ping with don't
  fragment set passes on hp2's links to hp1 and to hp3.
- Management network on `eno1` (1 GbE). Passwordless `ssh root@hpN`.
- Boot options: `isolcpus=2-7 nohz_full=2-7 rcu_nocbs=2-7 mitigations=off`,
  performance governor. A normal process only runs on CPUs 0–1. The NIC's
  receive interrupts are pinned to CPUs 2–7.
- No firewall rules. `ip_forward = 0`.
- Settings that matter for ICMP:

  | setting | value | effect |
  |---|---|---|
  | `net.ipv4.ping_group_range` | `0 2147483647` | unprivileged ping sockets allowed |
  | `net.ipv4.icmp_ratemask` | `6168` | echo replies are not rate limited |
  | `net.ipv6.icmp.ratemask` | `0-1,3-127` | echo replies (type 129) are not rate limited |
  | `net.core.rmem_default`, `rmem_max` | 26,214,400 | large socket buffers already |
  | `net.core.netdev_max_backlog` | 50,000 | |
  | service `LimitNOFILE` | soft 1,024, hard 524,288 | Go raises the soft limit to the hard limit at start |

Roles:

| host | role |
|---|---|
| hp1 | exporter under test |
| hp2 | responder: answers echo requests for the target ranges |
| hp3 | load driver; later a real Prometheus for the soak test |

The hosts also carry the xdp2 and RDMA test setup. Every change this plan makes
is a runtime change and is undone at the end. Nothing in `~/nixos/hp` changes.

### CPUs for the exporter

With `isolcpus`, the exporter would get 2 CPUs, and the scheduler does not
spread threads over isolated CPUs. For these tests hp1 runs without isolation.

The driver on hp3 needs the same: with 2 CPUs it starts requests late as soon
as the exporter falls behind.

hp1 is restarted on the same kernel with `kexec`, with a command line without
`isolcpus`, `nohz_full` and `rcu_nocbs` and with `module_blacklist=amdgpu`
(`bench/blackbox/kexec-noisol.sh`). Nothing is written to disk: a normal reboot
restores isolation. What was seen on these hosts (Ryzen 2400G):

- One `kexec` from a normally booted host, with `module_blacklist=amdgpu`:
  works. hp1 was back in under 30 s with 8 CPUs and no stalls.
- `kexec` without the blacklist: the host comes back, but the `amdgpu` probe
  spins in register reads for ever and stalls the whole host for 80 ms at a
  time. Latency numbers from that state are not usable.
- A second `kexec` from that state: hp1 and hp3 did not come back and needed
  a power cycle.

hp3 kept its isolation, so the driver has 2 CPUs. That is enough if its
garbage collector is kept out of the way (see the
[harness notes](../bench/blackbox/README.md#driver-settings)).

hp2 stays as it is. The kernel answers echo requests in the receive
interrupt, which runs on hp2's CPUs 2–7. The driver on hp3 uses CPUs 0–1; the
smoke test checks that it has spare CPU at the highest rate.

## Many targets from one responder

A `local` route makes a host accept packets for a whole range as its own.

```sh
# hp2 (responder), as root
ip route add local 10.20.0.0/16 dev lo
ip -6 route add local fd20:20::/64 dev lo

# hp1 (exporter), as root
ip route add 10.20.0.0/16 via 10.10.12.2      # live targets
ip route add 10.21.0.0/16 via 10.10.12.2      # dead targets
ip -6 route add fd20:20::/64 via fd10:10:12::2
ip -6 route add fd21:21::/64 via fd10:10:12::2
```

- **Live targets:** `10.20.0.0/16`, 65,536 addresses, and `fd20:20::/64`.
- **Dead targets:** `10.21.0.0/16` and `fd21:21::/64`. hp2 has no route for them
  and does not forward, so it drops them without an error. The probe waits for
  the whole timeout.
- **Delay, jitter and loss:** on hp2, on the echo replies only: an `nft` rule
  sends them to a `netem` in the second band of a `prio` qdisc. Everything else
  stays in the first band, which has no `netem`. The link also carries the PTP
  messages that set hp1's and hp2's clocks, and `netem` measures its delays with
  those clocks. (Until 2026-12-24 `netem` sat at the root and delayed PTP as well,
  so the delay and loss rows measured before then ran with clocks that could be
  steered off. Their jitter was also uniform, not normal. The internet mix always
  used `prio`.) This replaces the `mq`/`fq_codel` qdisc there; teardown
  puts it back. Every `netem` has `limit 100000` packets, far more than any
  row queues, so `netem` never drops for lack of room.
- **Internet mix:** targets on the internet are 20–200 ms away, with jitter
  and some loss, and not all at one distance. The mix gives each target one of
  8 bands by the last three bits of its address, so every row size has all
  bands in equal shares:

  | band | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 |
  |---|---|---|---|---|---|---|---|---|
  | delay, ms | 20 | 40 | 60 | 80 | 100 | 130 | 160 | 200 |
  | jitter, ms (15 %, normal distribution, one standard deviation) | 3 | 6 | 9 | 12 | 15 | 19 | 24 | 30 |
  | loss, % | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 |

  On hp2, an `nft` rule in table `inet bbcmp` (hook `postrouting`) sets the
  priority of each echo reply from its source address, `ip saddr & 0.0.0.7`
  and `ip6 saddr & ::7`. A `prio` qdisc with 9 bands reads that priority and
  has one `netem` per band; its first band has no `netem` and takes
  everything else (PTP, ARP, neighbour discovery). `prio` has no rate limit. Loss
  is on the replies only, so 2 % of probes fail, each after the full timeout.

The smoke test confirmed that a `local` route answers echo for the range, for
both families.

## Variants

| id | backend | sockets | how |
|---|---|---|---|
| N-U | native | unprivileged | default on these hosts |
| N-R | native | raw | `ping_group_range = "1 0"` on hp1, exporter with `CAP_NET_RAW` |
| E | icmpengine | unprivileged | module with `implementation: icmpengine` |

- One exporter binary for all three, built from the blackbox branch
  `icmp-engine-backend` with the same Go version. The backend is chosen by the
  module, so N-U and E can be compared in one process or in two.
- E cannot run with `ping_group_range` closed. That is a result, not a gap.
- The `dont_fragment` rows use a build that also has the don't-fragment
  branches, because the native prober on `master` needs a raw socket for it.
- Later, each tuning change is one more variant, compared against its baseline.

## Load

Prometheus calls `/probe?module=M&target=T` once per target per scrape
interval, spread over the interval. The driver on hp3 does the same:

- **Open loop.** Requests start at a fixed rate, `targets ÷ interval`, whether
  or not earlier ones have finished. A slow exporter then shows up as latency
  and timeouts, not as a lower request rate.
- Each target is probed once per interval, in the same order each time.
- HTTP keep-alive on, as Prometheus does. Request timeout 10 s, sent as
  `X-Prometheus-Scrape-Timeout-Seconds`.
- The driver records, per request: start time, target, HTTP status, latency,
  and `probe_success` and `probe_duration_seconds` from the response.

Probes open at once ≈ rate × (live share × RTT + dead share × timeout). For
65,536 targets every 15 s with half of them dead and a 10 s timeout, that is
about 21,000 probes open at once, and for the native prober 21,000 sockets.

A real Prometheus on hp3, with `file_sd`, runs the last test (the soak) to
check that the driver's results hold with the real client.

## Test matrix

The base case is: 10,000 live targets, 15 s interval, IPv4, no added delay, no
loss, default payload, 8 CPUs, 10 s timeout. Each group changes one thing from
the base case. Every row runs for each variant (N-U, N-R, E) unless it says
otherwise.

| id | description | change from the base case | expected |
|---|---|---|---|
| T1–T6 | target count sweep | 1k, 5k, 10k, 25k, 50k, 65k targets | 0 % failed for all three: with no delay, few probes are open at once. The difference is CPU and memory per probe |
| I1 | slow scrape | 60 s interval, 65k targets | same success as T6 at a quarter of the CPU |
| R1 | short RTT | 20 ms delay | reported RTT within 1 ms of 20 ms |
| R2 | long RTT with jitter | 200 ms ± 50 ms, target sweep | up to about 900 probes open at once; N-R starts to fail, N-U and E do not |
| N1 | internet mix | 8 bands of 20–200 ms, 15 % jitter, 2 % loss; 1k, 10k, 65k targets | 98 % success; at 65k about 900 probes open from loss and 440 from RTT |
| N2 | internet mix with dead targets | as N1, 10 % dead, 65k targets | 98 % success of the live targets; about 5,700 probes open at once |
| N3 | internet mix, IPv6 | as N1, 10k targets | same as N1-10k |
| L1 | light loss | 1 % loss | about 1 % of probes fail, each after the full timeout |
| L2 | heavy loss | 10 % loss | about 10 % fail; live probes unaffected |
| D1 | some dead targets | 10 % dead, 65k targets | about 4,400 probes open at once; N-U near 4,400 sockets, E unchanged |
| D2 | half dead | 50 % dead, 65k targets | about 21,000 open at once; this is where N-U and E should differ most |
| D3 | all dead | 100 % dead, 10k targets | every probe fails at the timeout, none earlier or later |
| V6 | IPv6 | base case on `fd20:20::/64` | same as the base case |
| P1 | large payload | 1,400 bytes | higher CPU per probe, same success |
| P2 | jumbo with don't fragment | 9,000 bytes, `dont_fragment: true` | succeeds (link MTU is 9,700) |
| P3 | too big with don't fragment | 9,800 bytes, `dont_fragment: true` | every probe fails at once with a local error, not at the timeout |
| C1 | few CPUs | `GOMAXPROCS=2`, target sweep | where each backend runs out of CPU |
| X1 | duplicate target | each target probed twice in the same second | native: both succeed. E: both succeed, the second waits for the first |
| X2 | file descriptor limit | hard `LimitNOFILE=1024`, D1 load | native fails with "too many open files"; E unaffected |
| X3 | burst start | all 65k targets in the first second, then normal | recovers within one interval, no crash |
| X4 | responder gone | remove the `local` route for 30 s mid-run | failures only in that window, memory returns to the earlier level |
| X5 | no ping sockets | `ping_group_range = "1 0"`, no `CAP_NET_RAW` | both backends fail every probe with a clear log line |
| S1 | soak | real Prometheus, 65k targets, 10 % dead, 20 ms RTT, 1 hour | no growth in memory, goroutines or file descriptors after the first 5 minutes |

Per run: 30 s warm-up, 120 s measured, 5 runs per row and variant. About 20
rows × 3 variants × 5 runs × 2.5 minutes is roughly 12 hours, plus the soak.
The first pass can use 2 runs per row to find the rows worth repeating.

## What is measured

| where | what | how |
|---|---|---|
| driver | success rate; HTTP latency p50, p99, p99.9, max; errors by kind | driver log |
| exporter | `probe_duration_seconds`, `probe_icmp_duration_seconds` by phase | `/probe` response |
| exporter | CPU seconds per probe (user and system) | `/proc/<pid>/stat` before and after |
| exporter | RSS, heap in use, goroutines, GC pause, open file descriptors | `/metrics`, sampled each second |
| kernel, hp1 | ICMP in/out and error counters, socket receive buffer drops | `nstat`, `/proc/net/snmp` |
| kernel, hp1 | packets dropped before the socket, interrupts per CPU | `/proc/net/softnet_stat`, `/proc/interrupts` |
| responder | echo requests received against replies sent | `nstat` on hp2 |
| accuracy | reported RTT minus the `netem` delay | driver log |

A run is only valid if hp2 answered every request it received and hp3's
driver kept to its schedule. Otherwise the test bed, not the exporter, was the
limit, and the run is marked as such.

## Profiling

Taken during the measured part of a run, on a separate repeat so that
profiling does not change the numbers that are compared.

| question | tool |
|---|---|
| Where is CPU time spent in Go? | `/debug/pprof/profile?seconds=30` |
| What allocates? | `/debug/pprof/allocs`, `/debug/pprof/heap` |
| What blocks or contends? | `/debug/pprof/mutex`, `/debug/pprof/block` (need the runtime rates set) |
| What is the scheduler doing at the point of failure? | `/debug/pprof/trace?seconds=5` |
| Where is kernel time spent? | `perf record -g -p <pid>`, and `perf record -a -g` for interrupt time |
| Which socket drops packets, and why? | `bpftrace` on `skb:kfree_skb` |

Each profile is saved with the row id, the variant and the git commits of
blackbox_exporter and icmpengine.

## Tuning candidates

Each is tested as one change against the baseline of the same row. None is
assumed to help until a profile points at it.

blackbox_exporter, any backend:

- A new metrics registry, gauges and logger for every probe.
- The whole response is gathered and encoded per probe.
- Native: `make([]byte, 65536)` for the read buffer of every probe.
- Native: a new socket, and its options, for every probe.
- Native on raw sockets: every socket receives every ICMP packet.

icmpengine:

- Receive path: one `recvmsg` per packet against batched `recvmmsg`.
- Send path: one `sendmsg` per packet against batching, when many pings start
  in the same instant.
- Socket receive buffer size, and what happens when it overflows.
- Expiry backend under this load (see [backends.md](./backends.md)).
- One mutex around the tracker: contention at 8 CPUs.
- In the blackbox glue: the per-address lock, and one engine per
  (TTL, source, don't fragment).

Host:

- `rmem`, `netdev_max_backlog`, interrupt spread and receive queue count.
- Not tested here: the neighbour table. Every target is behind one next hop, so
  hp1 holds one neighbour entry. A fleet on the local subnet would be different.

## Run procedure

1. Record the state of all three hosts: addresses, routes, qdiscs, sysctls.
2. hp1: `kexec` without isolation (`kexec-noisol.sh`). Check `cat /sys/devices/system/cpu/isolated`
   is empty and the links are up.
3. Apply routes on hp2 and hp1. Smoke test: one probe of a live target, one of a
   dead target, for each family and variant.
4. For each row: set `netem` and sysctls, start the exporter, warm up, measure,
   collect, stop the exporter, reset.
5. Teardown: remove routes and `netem`, restore sysctls, reboot hp1 normally.
6. Compare the state of all three hosts with step 1. Any difference is fixed
   before the hosts are handed back.

The harness is in [`bench/blackbox/`](../bench/blackbox/README.md): `setup.sh`,
`run.sh` for one row, `pass.sh` for a list of rows, `teardown.sh`, and `bbcmp`
(driver, collector, matrix, report).

## Results

One CSV line per run:

```
row,variant,run,targets,interval_s,rtt_ms,loss_pct,dead_pct,family,payload,cpus,
requests,live_success_pct,dead_success_pct,http_errors,
live_http_p50_ms,live_http_p99_ms,live_http_p999_ms,rtt_p50_ms,rtt_p99_ms,
cpu_user_s,cpu_sys_s,cpu_us_per_probe,rss_mb,heap_mb,goroutines_max,fds_max,
softnet_drops,late_pct,valid,reason,blackbox_commit,icmpengine_commit
```

A run is not valid, with the cause in `reason`, if the driver started more than
1 % of requests late, if hp2 answered fewer echo requests than it received, or
if the exporter was not sampled.

Raw driver logs and profiles are kept beside it.

### First pass, 2026-12-20

blackbox_exporter `d0b6e55` (branch `icmp-engine-backend`), icmpengine v1.3.0,
Go 1.27.3. hp1 with 8 CPUs, except the C1 rows. 15 s interval, 30 s warm-up,
120 s measured, 2 runs per cell; the numbers are medians. No tuning was done.
All runs: [`results/2026-12-20/results.csv`](../bench/blackbox/results/2026-12-20/results.csv).

CPU is exporter CPU time, user plus system, per probe. "Failed" means the
exporter stopped answering; the cause is in the findings below.

| row | what | N-U µs | N-R µs | E µs | other |
|---|---|---|---|---|---|
| T1 | 1k targets | 1279 | 1281 | 1038 | all 100 % success |
| T2 | 5k | 1057 | 1071 | 880 | |
| T3 | 10k | 1084 | 1089 | 885 | |
| T4 | 25k | 982 | 990 | 778 | |
| T5 | 50k | 875 | 882 | 740 | |
| T6 | 65k | 788 | 791 | 674 | scrape p50 0.67 / 0.68 / 0.57 ms |
| R2-1k | 200 ms RTT, 1k | 1072 | 1030 | 991 | |
| R2-10k | 200 ms RTT, 10k | 755 | 1735 | 786 | |
| R2-65k | 200 ms RTT, 65k | 647 | failed | 649 | RSS 257 / – / 156 MB |
| D1 | 10 % of 65k dead | 687 | failed | 705 | RSS 1056 / – / 559 MB; fds 8574 / – / 4384 |
| D2 | 50 % of 65k dead | 787 | failed | 761 | RSS 5068 / – / 2444 MB; fds 42870 / – / 21652 |
| D3 | 10k, all dead | 784 | 762 | 784 | RSS 1428 / 1402 / 659 MB; fds 12691 / 12694 / 6358 |
| C1-1k | 2 CPUs, 1k | 801 | 800 | 684 | |
| C1-10k | 2 CPUs, 10k | 681 | 689 | 578 | |
| C1-65k | 2 CPUs, 65k | failed | failed | 416 | E: 100 % success, scrape p50 0.79 ms |
| X2 | 1,024 fds, 10 % of 65k dead | 3–10 % ok | 6–7 % ok | 41 % ok | no variant works |

Findings:

- **Success and latency are the same** for all three wherever the exporter has
  spare CPU and memory: 100 % success in T1–T6, R2 (N-U, E), D1–D3 (N-U, E).
- **CPU: E uses 14–21 % less per probe at LAN RTT** (T1–T6, C1). At 200 ms RTT
  and with dead targets there is no difference between N-U and E.
- **The probe is a small part of the exporter's CPU.** In the T6 CPU profile
  `ProbeICMP` is 13 % (N-U), 14 % (N-R), 8 % (E). The rest is the same for
  every variant: building the result history entry (`prober.DebugOutput`:
  a second `Gather`, text encoding, `yaml.Marshal` of the module) 16–19 %,
  gzip of the response 14–15 %, garbage collection 11–14 %. This runs for
  every probe at the default log level; it is not a debug path. It bounds what
  any ICMP backend can save.
- **Memory and file descriptors with dead targets: E needs half.** A probe
  that waits holds a goroutine, an HTTP connection and, in the native prober,
  a socket and a 64 KiB buffer. D2: 5.1 GB and 42,870 fds against 2.4 GB and
  21,652. In the D2 heap profile the native `ProbeICMP` holds 1.4 GB of
  the 2.1 GB live heap: the read buffers of 21,000 waiting probes. With E the
  live heap is 0.7 GB.
- **Allocation in the probe path** (T6, bytes allocated per probe):
  `ProbeICMP` about 32 KiB native, 2.5 KiB with E. Whole exporter: 160 KiB
  against 117 KiB.
- **Two CPUs, 65k targets** (C1-65k): E carries the load at 100 % success and
  uses 1.8 of the 2 CPUs. N-U does not: 50–66 % success, scrapes run into
  the timeout, RSS 6 GB. E is at 91 % of the limit itself, so the margin is
  the 15 % CPU difference, not more.
- **Raw sockets (N-R) fail at scale.** The kernel gives every ICMP packet to
  every raw socket. With many probes open at once (R2-65k, D1, D2, C1-65k)
  the prober falls behind and the copies pile up in the kernel: 92 million
  `skbuff_head_cache` objects, 22 GiB, on a 31 GiB host. That is outside the
  process and its cgroup, so no memory limit on the exporter stops it. The
  first time, hp1 ran out of memory (NVMe read errors, NIC transmit
  timeouts). The harness now kills the exporter when the host's available
  memory falls below 8 GiB and marks the run. Already at R2-10k, N-R costs
  2.3 times the CPU of the others. Hosts without `ping_group_range` for the
  exporter's group run this way today. Connecting the sockets fixes most
  of this: see below.
- **File descriptor limit** (X2): the row does not show what was expected.
  With 10 % dead targets the open scrapes alone need about 4,400 descriptors,
  so 1,024 is too few for any variant. E gets further because it needs half.

Notes on validity:

- C1-65k N-U and D2 N-R are marked "driver late" in the CSV. The exporter
  failed first; the driver on 2 CPUs then fell behind with over 40,000
  requests in flight. The success and CPU numbers of those runs are not
  exact.
- Profiled runs are in the CSV (`run` = `profile`) but not in the medians.

### Raw sockets connected to the target, 2026-12-20

The native prober does not connect its raw sockets, which is why every
socket gets every packet. A change to blackbox connects each raw socket to
its target on Linux (fork branch `icmp-raw-connect`, commit `ebcd17d`). The
kernel then delivers only packets from that address. Same hosts and
settings as the first pass, N-R only, medians of 2 runs. The build is
`icmp-engine-backend` plus that commit (`7e5550f`, a local branch).
CSV: [`results.csv`](../bench/blackbox/results/2026-12-20-raw-connect/results.csv).

| row | N-R before | N-R connected | N-U |
|---|---|---|---|
| R2-10k | 1735 µs | 771 µs | 755 µs |
| T6 | 791 µs | 796 µs | 788 µs |
| R2-65k | failed: host memory | 675 µs, RSS 271 MB | 647 µs, RSS 257 MB |
| D1 | failed: host memory | 806 µs, RSS 1237 MB | 687 µs, RSS 1056 MB |
| D3 | 762 µs | 779 µs | 784 µs |
| D2 | failed: falls behind | failed: falls behind | 787 µs |
| C1-65k | failed: host memory | failed: falls behind, as N-U does | failed |

- The memory failure is gone: no run came near the memory guard.
- D2 still fails. About 19,500 raw sockets are open at once, and the kernel
  walks the list of all raw ICMP sockets for each incoming packet. A
  system-wide `perf record` on hp1 during D2 shows 52 % of all CPU in
  `raw_local_deliver`, about 4.7 CPUs of softirq time. Connecting removes
  the copies, not the walk. Only fewer sockets remove the walk: unprivileged
  sockets (the kernel finds those by ICMP id) or one shared socket, as
  icmpengine has.
- D1 costs 17 % more CPU than N-U for the same reason, at 4,400 open sockets.

### Internet mix, 2026-12-20

Rows N1 to N3: 8 RTT bands of 20–200 ms, 15 % jitter, 2 % loss. One build
for all variants: `icmp-engine-backend` plus the two commits of the
raw-socket change (`bfa58cb`, a local branch), so N-R here has connected
sockets. Medians of 2 runs; all 34 runs valid.
CSV: [`results.csv`](../bench/blackbox/results/2026-12-20-mix/results.csv).

| row | what | N-U µs | N-R µs | E µs | RSS MB (N-U / N-R / E) | fds (N-U / N-R / E) |
|---|---|---|---|---|---|---|
| N1-1k | mix, 1k targets | 1039 | 994 | 988 | 42 / 42 / 38 | 68 / 65 / 37 |
| N1-10k | mix, 10k | 757 | 773 | 769 | 90 / 88 / 65 | 438 / 443 / 233 |
| N1-65k | mix, 65k | 678 | 713 | 683 | 359 / 360 / 202 | 2691 / 2616 / 1363 |
| N2-65k | mix, 65k, 10 % dead | 739 | 877 | 740 | 1323 / 1719 / 670 | 10889 / 11062 / 5662 |
| N3-10k | mix, 10k, IPv6 | 768 | 790 | 783 | 86 / 90 / 65 | 426 / 453 / 241 |

- **Success is the loss rate and nothing else:** 97.9–98.1 % for every
  variant and row, and the same in each band. No variant loses a probe of
  its own with replies out of order and about 5,700 probes open.
- **RTT is right in every band:** the median is within 0.5 ms of the band's
  delay for N-U and E, for IPv4 and IPv6.
- **CPU per probe is the same for N-U and E** (within 2 %). The longer RTT
  costs little: N1-65k is at the level of T6.
- **Memory and descriptors:** E needs about half of both, as in the first
  pass. In N2-65k that is 670 MB against 1,323 MB.
- **Raw sockets pay for the kernel's walk** over all raw sockets once many
  are open: in N2-65k (about 5,500 sockets) N-R costs 19 % more CPU than N-U,
  and every band's RTT reads 1.5–2.8 ms too long. Below about 1,500 open
  sockets the difference is small (N1-65k: 5 %).
- **The queue never filled:** `netem` dropped 2.0 % of the replies, which is
  its loss setting, with no overlimits, and the backlog after each run was 0
  of 100,000 packets.
- R2-65k and D1 on N-R with the second commit (socket opened with
  `net.Dialer`): 681 and 862 µs, against 675 and 806 µs with the first
  commit. Same behaviour; D1 is 7 % higher, which two runs cannot tell from
  run-to-run difference.

### Delay without delaying PTP, 2026-12-24

A check of the harness, not a comparison: since `ee68da8` only echo replies go through
`netem`, and PTP must not notice it. One run, with scripts of `7b07ed3`:

```sh
cd bench/blackbox
MEASURE_S=60 OUT_ROOT=/tmp/ptp-check ./run.sh R1 E 1     # 20 ms, 10,000 targets every 15 s
ssh root@hp2 tc -s qdisc show dev enp1s0f0np0            # during the run
ssh root@hp2 journalctl -u ptp4l -u phc2sys --since -5min | grep offset
```

**Expected:** RTTs just above 20 ms, no `netem` drops, no clock offset larger than before
the run.

| what | result |
|---|---|
| probes | 40,000 of 40,000 succeeded |
| RTT | p50 20.080 ms, p99 20.132 ms |
| echo replies through `netem` | 60,000, warm-up included; none dropped |
| other packets, past `netem` | 86 |

| hp2's clock offset, once a second | 90 s before: mean, largest | 95 s during |
|---|---|---|
| `ptp4l` | 43 ns, 106 ns | 26 ns, 78 ns |
| `phc2sys` | 33 ns, 173 ns | 21 ns, 80 ns |

**It passes.** The delay and loss rows can be measured again when they are wanted; those
from before 2026-12-24 have not been. The exporter and `bbcmp` on the hosts were the ones
found there (blackbox `8ef45b8`, icmpengine v1.4.0), older than the scripts. `params.env`
of this run names others, as it copies the last build on this machine: run `build.sh`
first when the numbers are to be kept.

### The adaptive engine, 2026-12-26

The results above are for icmpengine v1.3.0. Since then the engine got a sharded tracker,
one socket or more per family that it adds and removes by load, and a check of every reply
(v1.4.0). These six rows check that none of it made the exporter slower or less reliable.

**Build:** blackbox `1f29718`, which is `icmp-engine-backend` (`8ef45b8`) merged with
`icmp-raw-connect` (`c0c5a9b`), so N-R has connected sockets; icmpengine `7efc659`;
Go 1.27.4 (1.27.3 before). The merge exists only locally. To make it again:

```sh
git clone ~/src/blackbox_exporter /tmp/bbx && cd /tmp/bbx
git checkout -b compare origin/icmp-engine-backend && git merge --no-edit c0c5a9b
```

**Run:** hosts and settings as in the first pass, but the driver has the settings for many
dead targets in every row.

```sh
cd bench/blackbox
BLACKBOX_DIR=/tmp/bbx BLACKBOX_REF=compare ICMPENGINE_REF=7efc659 ./build.sh
export DRIVER_FD_TABLE=262144 DRIVER_GOGC=off DRIVER_GOMEMLIMIT=48GiB
export OUT_ROOT=$PWD/results/2026-12-26-adaptive
ROWS="T6 R2-65k D1 D2 C1-65k N1-65k" RUNS=2 ./pass.sh
./bin/bbcmp report -dir $OUT_ROOT -csv $OUT_ROOT/results.csv -summary $OUT_ROOT/summary.md
```

**Expect,** written before the runs. The load is at most 4,400 probes a second, which one
socket carries easily, so the results should be those of v1.3.0:

| rows | expected of E |
|---|---|
| T6, R2-65k, D1, D2, C1-65k | 100 % success of the live targets; N1-65k: 98 % |
| T6 | at least 10 % less CPU per probe than N-U |
| R2-65k, D1, D2, N1-65k | CPU per probe within 5 % of N-U |
| D1, D2 | at most 60 % of N-U's memory and file descriptors |
| C1-65k | E carries the load; N-U and N-R do not |

N-R is expected to fail D2 again.

**Results.** Medians of 2 runs, all valid but those marked as failed.
CSV: [six rows](../bench/blackbox/results/2026-12-26-adaptive/results.csv); N-U and E of
D1 and D2 are from [the repeat](../bench/blackbox/results/2026-12-26-no-socket-list/results.csv),
for the reason below.

| row | N-U µs | N-R µs | E µs | RSS MB (N-U / N-R / E) | fds (N-U / N-R / E) |
|---|---|---|---|---|---|
| T6 | 787 | 794 | 666 | 51 / 53 / 51 | 41 / 45 / 35 |
| R2-65k | 649 | 675 | 636 | 266 / 267 / 154 | 1838 / 1833 / 937 |
| D1 | 686 | 819 | 686 | 1039 / 1264 / 511 | 8372 / 8424 / 4286 |
| D2 | 788 | failed | 743 | 5089 / – / 2373 | 42993 / – / 21348 |
| C1-65k | failed | failed | 414 | – / – / 39 | – / – / 48 |
| N1-65k | 668 | 705 | 657 | 362 / 371 / 200 | 2628 / 2670 / 1327 |

- **All that was expected of E holds but one detail:** in D2 its CPU per probe is 6 % below
  N-U's, not within 5 %. It carries all six rows: 100 % success, 98 % in the mix.
- **CPU per probe:** 15 % below N-U in T6, 6 % in D2, and the same within 2 % in R2-65k, D1
  and N1-65k.
- **Memory and descriptors** in D1 and D2: 47–51 % of N-U's.
- **No change from v1.3.0:** E's CPU per probe is 0–4 % lower than in the first pass, about
  as much as the noise.
- **C1-65k:** N-U and N-R fail as in the first pass, with 58–66 % success.
- **N-R** fails D2 as expected, and costs 19 % more CPU than N-U in D1.

**The collector made N-U fail D2 at first.** Since `f819314` (2026-12-24) `bbcmp collect` also
read `/proc/net/icmp`, the list of all ping sockets, once a second. N-U then failed D2 in all
eight runs with it: 19–47 % of the requests timed out, and the exporter used 3.7 CPUs of system
time instead of 0.83. In a profile 41 % of its CPU was spinning on the kernel's one lock for
ping sockets, which every probe of N-U takes to open and to close its socket. The likely
mechanism is that the kernel holds that lock while it writes the list, here of 21,000 sockets.

| exporter | hp1 | list read | N-U, D2 |
|---|---|---|---|
| `1f29718` | up 2.7 days | yes | failed, 3 of 3 |
| `8ef45b8`, `d0b6e55` (first pass) | up 2.7 days | yes | failed, 3 of 3 |
| `1f29718` | restarted | yes | failed, 2 of 2 |
| `1f29718` | same boot | **no** | **passed, 2 of 2, as in the first pass** |

- So neither the exporter nor the state of hp1 was the cause. `run.sh` now gives the
  exporter's collector `-no-ping-sockets`.
- D1 was affected a little: N-U's p99 scrape time is 1.8 ms without the list, 4.4 ms with it.
  The other rows have fewer sockets open, and N-U's results in them are those of the first
  pass.
- **It can happen outside a test:** anything that reads `/proc/net/icmp` often on a host with
  many native probes open may slow them down. E has a few sockets, and D2 with and without the
  list is the same.

### What the profiles suggest, in order

Not measured yet; each is one change against the same row.

1. blackbox: build the result history entry only when it is kept or asked
   for, or at least cache the YAML of the module (it changes only on reload)
   and do not gather twice.
2. blackbox: response compression per `/probe` request: a new gzip writer per
   response is 30 % of all bytes allocated. Turn it off in the handler
   options, or pool the writers in `client_golang`.
3. blackbox, native: pool the 64 KiB read buffer (`sync.Pool`), and reuse
   sockets.
4. blackbox: one registry, three gauges and a logger per probe.
5. icmpengine: only after the above. `Engine.Ping` is 3.3 % of CPU in T6, so
   batching (`recvmmsg`, `sendmmsg`) cannot gain much here yet.

## Limits

- One responder host. 65,536 targets per family is the top of this design;
  more needs a wider `local` route, which is a one-line change.
- All targets share one next hop and, in each row, one RTT setting. A real
  fleet has a spread of RTTs. R2 adds jitter but not a spread of means.
- The kernel on hp2 answers the echo requests, so there are no slow or
  rate-limited responders, and no ICMP errors from routers, in these tests.
- `netem` uses CPU on hp2 and may become the limit at high rates. The validity
  check in [What is measured](#what-is-measured) catches that.
- Results are for this kernel and these 4-core hosts.
- First pass: 2 runs per row and variant. Differences of a few percent are
  inside the noise.
