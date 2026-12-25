# Adaptive sockets, the final engine

## Question

After [auto-sockets](auto-sockets.md), the policies that lost were removed from the code,
with the counters that only they needed. Does the engine still do what was measured?

## Change

`4ba49b1` against `standing` of `2f2b862`: one policy without a choice when linking; the
shards no longer sum the mean waits and the replies. The rules and limits of the policy
are the same. The option is given (`AUTO_SOCKETS=4`), as `ieload` otherwise asks for 1
socket; `TestWithAutoSockets` checks that the default is the same as that.

## Run it

6 runs, about 8 minutes. Prepare the hosts as in the
[runbook](../../bench/load/README.md), then, from the top of the repository:

```sh
nix run .#load -- experiment auto-sockets-final --dry-run   # what it will do
nix run .#load -- experiment auto-sockets-final
```

## Expect

Written before the run. Medians of 3, against those of `standing` a few hours earlier,
not in turns with it:

| row | `standing` | confirmed if |
|---|---|---|
| A1-1k | 565,733/s, 11.10 µs CPU per packet, 4 sockets | the rate is within 2 % or higher; 4 sockets, 2 changes |
| F1 | 20.10 µs CPU per packet, 87.50 % | the CPU is within 2 % or lower; 87.50 %; at most 3 changes |

## Results

2026-12-25, engine `4ba49b1`, 6 valid runs, in
`bench/load/results/2026-12-25-auto-sockets-final`. Medians of 3:

| row | | `standing`, `2f2b862` | final, `4ba49b1` | difference |
|---|---|---|---|---|
| A1-1k | requests a second | 565,733 | 566,807 | +0.2 % |
| | CPU per packet | 11.10 µs | 11.07 µs | -0.3 % |
| | sockets, changes | 4, 2 | 4, 2 | |
| F1 | CPU per packet | 20.10 µs | 20.19 µs | +0.4 % |
| | success | 87.50 % | 87.50 % | |
| | most sockets, most changes | 2, 3 | 2, 3 | |

## Conclusion

Confirmed: the final engine does what was measured. The commit after it, `c55b0b3`, only
moves a field of `Engine` and changes tests and comments; it was not measured again.
