# bench/load

The harness for [docs/engine-load.md](../../docs/engine-load.md): `ieload` runs
icmpengine in its own process against up to 131,072 targets behind hp2 and hp3,
and reports the rate, the RTT and whether every reply went to the right request.

This file is how to run it. That document describes the test bed, the matrix and
the counting; [docs/experiments](../../docs/experiments/README.md) has the
comparisons made so far, each repeatable with one command.

## What you need

- **Hosts:** hp1 (runs the engine), hp2 and hp3 (answer the pings), joined by
  25 GbE. Addresses and interfaces are at the top of `lib.sh`; `ENGINE` changes
  the engine host.
- **Access:** `ssh root@hp1`, `hp2` and `hp3` without a password.
- **On this machine:** Nix, which brings the rest at fixed versions. Without
  it: Go, `git`, `jq`, `rsync`, `ssh`; `benchstat` for `microbench.sh` and
  `shellcheck` for the tests.
- **On the hosts:** `ethtool`, `nft`, `tc`, `curl`, `rsync`; on hp1 also `perf`,
  for profiled runs, and `kexec`. `net.ipv4.ping_group_range` must include
  root's group.

## With Nix

`nix run .#load -- COMMAND` runs the script of that name in this checkout, with
the Go and the tools that `flake.lock` fixes, so that a repeat elsewhere builds
the same binaries. Everything below works both ways: `./build.sh` is
`nix run .#load -- build`, `./bin/ieload matrix` is
`nix run .#load -- ieload matrix`. Settings go in front:
`ROWS="H3" nix run .#load -- pass`. `nix run .#load -- list` names the
experiments.

An experiment whose conf file has `@build` lines makes those engines first and
copies them to the hosts, unless they are there already. A line can also name the
policy for the engine's number of sockets. `params.env` of each run
names the engine's commit, the harness's and the Go version.

## Step by step

From `bench/load`:

| step | command | it worked if |
|---|---|---|
| 1. Build and copy | `./build.sh` | it prints `ICMPENGINE_COMMIT` without `-dirty` |
| 2. Add the targets | `./setup.sh` | it ends with `setup done`: it pings live and dead targets |
| 3. All CPUs for the engine | `KEXEC_UNPROVEN=1 ./kexec.sh` | `ssh root@hp1 cat /sys/devices/system/cpu/isolated` prints an empty line |
| 4. Run an experiment | `./experiment.sh sockets` | it ends with `experiment sockets finished` |
| 5. Put the hosts back | `./teardown.sh --reboot` | it reports each host `as found` |

- **Step 1** builds the engine of this checkout, uncommitted changes included.
  Commit first if the result is to be kept: nobody can repeat a `-dirty` one.
- **Step 2** is once per session; it records the state of the hosts in `state/`
  for step 5, and refuses to run twice.
- **Step 3** restarts hp1 without `isolcpus`, which otherwise leaves the engine
  2 of 8 CPUs. It has gone wrong: read the header of
  [`kexec-noisol.sh`](../blackbox/kexec-noisol.sh) first. A host that does not
  come back needs a power cycle, so have a way to do that. If hp1 already runs
  without isolation, it does nothing.
- **Step 5** compares the hosts with the snapshot and fails if anything is left
  changed.

A run takes about 80 s: 10 s to warm up, 60 s measured, the rest around it.

## Running part of it

| command | what |
|---|---|
| `./experiment.sh NAME --dry-run` | the commands an experiment runs |
| `ROWS="A1-1 A1-1k" RUNS=2 ./pass.sh` | some rows, twice each |
| `ROWS="A1-1k" PROFILE=1 ./pass.sh` | one profiled run per row |
| `OVERRIDE="TARGETS=4000" ./run.sh A2-8cpu 1` | one run, with one value of the row changed |
| `./z0.sh` | what the responders can answer, with `trafgen`; once per test bed |
| `ENGINE_REF=origin/main ./build.sh` | this harness with another commit's engine |
| `BUILD=old ENGINE_REF=origin/main ./build.sh` | the same, kept next to the others as `old`; a variant picks it with `BUILD=old` in `OVERRIDE` |
| `./bin/ieload matrix` | every row; `-row ID` for one |
| `./watch-sockets.sh > FILE` | until stopped: the number of ICMP sockets open on hp1, at each change |
| `./bin/ieload cycles [-up 2s] [-full 5s] DIR...` | for runs of row S3: a CSV line for each cycle, then the rules of [scale-cycles](../../docs/experiments/scale-cycles.md); exits with 1 if a run breaks one |
| `./bin/ieload slow-sends DIR...` | for runs of [slow-sends-calibration](../../docs/experiments/slow-sends-calibration.md): when an engine that grows by slow sends would have done so |
| `./bin/ieload judge -dir results/<date>-auto-sockets` | the rules of the [auto-sockets](../../docs/experiments/auto-sockets.md) experiment, applied |

Scaling up and down in cycles, for 12 minutes or for hours:

```sh
OVERRIDE="AUTO_SOCKETS=4 BURST_ON_S=30 BURST_OFF_S=45 CYCLES=10" ROWS=S3 RUNS=1 ./pass.sh
./bin/ieload cycles results/<date>/S3/1
```

Report on a pass:

```sh
R=results/<date>
./bin/ieload report -dir $R -csv $R/results.csv -summary $R/summary.md
```

### Settings

| variable | for | what |
|---|---|---|
| `ROWS`, `RUNS`, `PROFILE` | `pass.sh` | rows, repeats (default 2), profiled run instead |
| `OUT_ROOT` | `pass.sh`, `run.sh` | where results go; default `results/<date>` |
| `OUT` | `experiment.sh` | the same; default `results/<date>-NAME` |
| `WARMUP_S` | `run.sh` and those above | warm-up, default 10 |
| `OVERRIDE` | `run.sh` and `pass.sh` | row values to change, in one string; kept in `params.env` |
| `ENGINE_REF`, `BUILD`, `NO_COPY=1` | `build.sh` | another commit's engine; a name for the build; build only |

In `OVERRIDE`, any value `ieload matrix -row ID` prints, and:

| key | what | default |
|---|---|---|
| `BUILD=old` | the engine built with `BUILD=old ./build.sh` | the last build without a name |
| `KTS=false` | time replies when read, not by the kernel's timestamp | on |
| `BACKEND=btree` | expiry backend: `dary`, `heap`, `pairing`, `btree`, `radix` or `wheel` | the row's, `dary` |
| `TIMEOUTS=1s,5s TIMEOUT_MS=0` | several timeouts; each Ping takes one at random, the same ones in every run | the row's |
| `BATCH=1` | replies read per system call | the engine's, 32 |
| `SOCKETS=4` | sockets per address family | 1 |
| `AUTO_SOCKETS=4` | the engine chooses the sockets per address family, up to this many; not with `SOCKETS` | off |
| `RXQ=1` | look at the receive queues every 5 ms too, into `rxq.csv`; read it with `bbcmp rises` or `bbcmp tries` | off |
| `LOG=debug` | the engine's log level; its governor's lines go to `governor.log` | `warn` |
| `SPECIAL=rmem-default` | Linux's default receive buffer, 212,992 bytes, for the run | the row's |
| `BURST_ON_S=30 BURST_OFF_S=45 CYCLES=10` | row S3: seconds of burst and of light load in a cycle, and how many cycles; sets `MEASURE_S` | 60, 60, 3 |
| `RECEIVERS=8` | receivers per socket | the row's, 2 |
| `MIX=` | no netem mix of delay and loss (F1 has one) | the row's |

## Reading the results

`summary.md` has the median of each row's runs. The columns that matter most:

| column | CSV | what |
|---|---|---|
| sent/s, ok/s | `sent_per_s`, `ok_per_s` | requests sent, and answered in time |
| µs CPU/packet | `cpu_us_per_packet` | CPU of the process per request |
| RTT | `rtt_p50_us`, `rtt_p99_us` | from the write to the kernel's receive time |
| write delay | `wd_p50_us`, `wd_p99_us` | how long requests waited to be sent |
| read delay | `rd_p50_us`, `rd_p99_us` | how long replies waited to be read |
| success % | `live_success_pct` | of targets that answer |
| late | `late` | replies that arrived after their timeout |
| | `netem_qlen_max`, `netem_drops` | the fullest netem queue, in packets, and what netem dropped, loss that was asked for included |
| | `clock_ppm_max` | the furthest any host's system clock was off its normal rate, in ppm |
| | `resp_unanswered` | echo requests that a responder received and did not answer |

- The delays are upper bounds of buckets that double, so 512 means 256–512 µs.
- Only valid runs count. `runs (valid)` shows them, and `reason` in the CSV says
  why one is not: the responders or the measuring were the limit, not the
  engine. Repeat it: move the run's directory elsewhere, as a run that is `done`
  is skipped, and start the same command again. `experiment` counts such a run as ok,
  so look at the summaries, or at what `ieload judge` leaves out.
- A responder may leave up to 0.001 % of the requests unanswered, if its kernel
  counted a failed send (`OutErrors`) for each. They count as lost Pings.
- A netem queue holds 100,000 packets (`NETEM_LIMIT`). A run in which one gets to
  90 % of that, or drops a reply that the row did not ask it to, is not valid.
- netem times its delays by the responder's system clock, which PTP sets over the
  same links. A run with a clock more than 500 ppm off is not valid. Look at
  `journalctl -u 'phc2sys*'` on that host, wait until its offset is back to well
  under a microsecond, and repeat the run.
- With 2 runs a row, take differences under about 2 % as noise. An experiment
  compares variants run in turns; a comparison with another day's is weaker.

Each run's directory, `<row>/<run>/`:

| file | from |
|---|---|
| `params.env` | the row, any `OVERRIDE`, the kernel, CPU isolation, `build.env` |
| `summary.json` | `ieload run`: counts, rates, RTT quantiles overall and per band, per-second series |
| `collect-engine.jsonl`, `collect-hp2.jsonl`, `collect-hp3.jsonl` | `bbcmp collect` on each host |
| `qdisc-<host>.txt` | the responder's `tc -s qdisc` after the run |
| `ieload.log` | the engine's log |
| `prof/` | profiled runs only |
| `done` | written last; `pass.sh` skips runs that have it |

Git keeps `results.csv` and `summary.md`; the rest stays on this machine.

Profiles, from a profiled run's directory:

```sh
go tool pprof -top prof/cpu.pprof      # where the CPU goes
go tool pprof -top prof/block.pprof    # what goroutines wait for
go tool pprof -top prof/mutex.pprof    # who holds the locks they wait for
less prof/perf.txt                     # the kernel's side
```

A profiled run is slower; take no rates from it.

## When something goes wrong

- **A run fails:** `pass.log` in the results directory has the output. Start the
  same command again: it repeats only what is missing. On a later day, set
  `OUT` (or `OUT_ROOT`) to the directory it began in.
- **`setup.sh` says a setup is in place:** a session was not torn down. Go on
  with it, or run `./teardown.sh`.
- **A host restarted:** `./setup.sh --routes-only`.
- **`teardown.sh` finds a difference:** it is in `state/diff-<host>.txt`. A
  normal reboot of the host clears everything the harness changes.

## Tests

`go vet ./... && go test -race ./...` and `shellcheck -x *.sh`. It is its own Go
module and uses the engine of this checkout (`replace ../..`).

`nix build .#checks.x86_64-linux.load-test -L` runs all of that, and the
collector's tests, in the sandbox.
