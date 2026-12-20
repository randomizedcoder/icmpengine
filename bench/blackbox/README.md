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
| `bbcmp collect` | samples kernel ICMP counters, and a process and its `/metrics`, once a second |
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
- the exporter or the responder was not sampled.

## Tests

```sh
go vet ./... && go test -race ./...
shellcheck -x *.sh
```

## CPU isolation

The lab hosts boot with `isolcpus=2-7`, which leaves two CPUs for ordinary
processes. Two CPUs are not enough for the exporter at 65,536 targets, or for
the driver when the exporter falls behind. `kexec-noisol.sh` was meant to lift
that without touching the host configuration; it is not usable yet (see its
header). Until it is, either test up to what two CPUs can carry, or boot the
hosts without isolation by other means.

## Driver settings

- `DRIVER_FD_TABLE=262144` sizes the driver's file descriptor table at start.
  Without it the table grows as connections open; each growth waits for an RCU
  grace period, and Go holds a scheduler slot in `socket()`, so the whole
  driver stalls (seen: requests up to 1.2 s late at start-up).
- `DRIVER_GOGC`, `DRIVER_GOMEMLIMIT` set the driver's garbage collector.
