# bench/load

The harness for [docs/engine-load.md](../../docs/engine-load.md): `ieload`
runs icmpengine in its own process against up to 131,072 targets behind hp2
and hp3, and reports the rate, the RTT and whether every reply went to the
right request. Read that document first; it describes the test bed, the
counting and the matrix.

Its own Go module; it uses the engine from this checkout (`replace ../..`),
so a run measures the working tree. `build.env` records the commit and
whether the tree was clean.

```sh
./build.sh && ./setup.sh
./z0.sh                                      # responder capacity, with trafgen (once per test bed)
ENGINE_REF=origin/main ./build.sh            # this harness, another commit's engine (before/after)
./kexec.sh                                   # hp1 without CPU isolation (see ../blackbox/kexec-noisol.sh)
ROWS="A1-1 A1-10 A1-100 A1-1k" RUNS=2 ./pass.sh
./bin/ieload report -dir results/<date> -csv results/<date>/results.csv -summary results/<date>/summary.md
./teardown.sh --reboot
```

A run directory, `results/<date>/<row>/<run>/`:

| file | from |
|---|---|
| `params.env` | the row, any `OVERRIDE`, the kernel, CPU isolation, `build.env` |
| `summary.json` | `ieload run`: counts, rates, RTT quantiles overall and per band, per-second series |
| `collect-engine.jsonl`, `collect-hp2.jsonl`, `collect-hp3.jsonl` | `bbcmp collect` on each host |
| `qdisc-<host>.txt` | the responder's `tc -s qdisc` after the run |
| `ieload.log` | the engine's log |
| `prof/` | profiled runs only |
| `done` | written last; `pass.sh` skips runs that have it |

Tests: `go vet ./... && go test -race ./...` and `shellcheck -x *.sh`.
