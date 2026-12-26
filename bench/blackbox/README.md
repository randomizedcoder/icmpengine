# bench/blackbox

The harness for [docs/blackbox-comparison.md](../../docs/blackbox-comparison.md):
it drives blackbox_exporter's ICMP prober the way Prometheus does and compares
the native prober with the icmpengine backend. Read that document first; it
describes the test bed, the variants and the matrix.

This is its own Go module, with no dependencies, so the library's `go.mod`
gains nothing.

## Parts

| file | what |
|---|---|
| `bbcmp drive` | open-loop driver: `targets ÷ interval` requests per second to `/probe`, whether or not earlier ones have finished |
| `bbcmp collect` | samples kernel ICMP counters, ping socket drops, softirq time per CPU, NIC counters (`-ifaces`), and a process and its `/metrics`, once a second |
| `bbcmp matrix` | the test matrix (`matrix.go` is the single source) |
| `bbcmp report` | run directories → CSV and a Markdown table of medians |
| `build.sh` | builds `bbcmp` and the exporter, copies them to the hosts |
| `setup.sh` | records the hosts' state, adds the target ranges |
| `kexec-noisol.sh` | restarts a host without CPU isolation. **Not proven: it hung hp1 and hp3. Read its header.** |
| `run.sh` | one row, one variant, one repeat |
| `pass.sh` | many runs; can be stopped and started again |
| `teardown.sh` | undoes everything and compares the hosts with the recorded state |
| `local-dryrun.sh` | the whole chain on one machine, in a private network namespace |

## Without the lab

```sh
BLACKBOX_DIR=~/src/blackbox_exporter ./local-dryrun.sh
```

Needs unprivileged user namespaces. Nothing outside the namespace changes.
The numbers mean little: driver, exporter and responder share the CPUs.

## On the lab hosts

Needs passwordless `ssh root@` to the three hosts. Every change is a runtime
change; `teardown.sh` fails loudly if a host is not left as it was found.

```sh
export BLACKBOX_DIR=~/src/blackbox_exporter BLACKBOX_REF=icmp-engine-backend
./build.sh
#   ICMPENGINE_REF=HEAD ./build.sh               # with this checkout's icmpengine, not a release
./setup.sh
./setup.sh --routes-only                         # again after any restart of hp1

ROWS="T1 T2 T3" RUNS=2 ./pass.sh                 # in the background for long passes
ROWS="T6 D2" PROFILE=1 ./pass.sh                 # one profiled run per row and variant

./bin/bbcmp report -dir results/<date> -csv results/<date>/results.csv -summary results/<date>/summary.md
./teardown.sh --reboot                           # --reboot only after kexec-noisol.sh
```

Host names, addresses and interface names are at the top of `lib.sh` and can
be set from the environment.

## A run directory

`results/<date>/<row>/<variant>/<run>/`:

| file | from |
|---|---|
| `params.env` | the row's parameters, the variant, and the commits that were built |
| `blackbox.yml` | the exporter's configuration for this run |
| `drive-summary.json`, `drive-log.csv.gz` | the driver: totals, and one line per request |
| `collect-hp1.jsonl`, `collect-hp2.jsonl` | the collectors on the exporter and the responder |
| `exporter.log`, `exporter-unit.txt` | the exporter's last log lines; peak memory and CPU from its cgroup |
| `prof/` | profiled runs only: Go profiles, an execution trace, `perf` report |
| `done` | written last; `pass.sh` skips runs that have it |

Raw run data is not committed. The CSV and the summary are.

## When is a run valid?

`bbcmp report` marks a run invalid, with the reason, when the test bed rather
than the exporter was the limit:

- more than 1 % of requests started over 10 ms behind schedule (driver too slow);
- the responder received more echo requests than it answered;
- the exporter or the responder was not sampled;
- in a mix row, the median RTT of a band is more than 10 % from its delay.

## Do not read the list of ping sockets

The collector on the exporter's host runs with `-no-ping-sockets`. Reading
`/proc/net/icmp` once a second made the native prober fail row D2, where it has
21,000 ping sockets open. See "The adaptive engine" in the comparison document.

## The internet mix

Rows N1 to N3 give each target one of 8 RTT bands (20 to 200 ms, 15 % jitter,
2 % loss) instead of one delay for all. `bbcmp matrix -mix internet` prints
the bands. `mix_nft` and `mix_tc` in `lib.sh` turn them into the `nft` rules
and the `prio` + `netem` qdiscs for the responder; `run.sh` applies them and
`reset_run` removes them. The driver reports success and RTT per band, and
the report marks a run invalid if the median RTT of a band is more than 10 %
from its delay. `qdisc-hp2.txt` in the run directory has the queue counters
after the run: drops by `netem` loss, and the backlog against the limit of
100,000 packets (`NETEM_LIMIT`).

## Tests

```sh
go vet ./... && go test -race ./...
shellcheck -x *.sh
```

## CPU isolation

The lab hosts boot with `isolcpus=2-7`, which leaves two CPUs for ordinary
processes. Two CPUs are not enough for the exporter at 65,536 targets.
`KEXEC_UNPROVEN=1 ./kexec-noisol.sh hp1` restarts the host on the same kernel
without isolation and without changing the host configuration. It worked on
hp1 from a normal boot; read its header for the two ways it goes wrong.
`./setup.sh --routes-only` puts the routes back afterwards, and
`./teardown.sh --reboot` reboots the host normally at the end.

## Driver settings

- `DRIVER_FD_TABLE=262144` sizes the driver's file descriptor table at start.
  Without it the table grows as connections open; each growth waits for an RCU
  grace period, and Go holds a scheduler slot in `socket()`, so the whole
  driver stalls (seen: requests up to 1.2 s late at start-up).
- `DRIVER_GOGC=off DRIVER_GOMEMLIMIT=48GiB` for rows with many dead or slow
  targets, when the driver has 2 CPUs. With over 20,000 requests in flight
  the default collector made 22 % of requests late; with these settings
  under 1 %. Set the limit below the driver host's free memory.

## Memory guard

`GUARD_AVAIL_MB` (default 8192): the collector kills the exporter when the
exporter host's available memory falls below this, and writes `aborted.txt`.
The report marks the run invalid with that reason. The native prober on raw
sockets can fill kernel memory with queued packets, which no limit on the
process sees; without the guard that took the host down.
