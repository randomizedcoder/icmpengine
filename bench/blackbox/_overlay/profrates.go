package main

// Added to the blackbox_exporter build by build.sh with `go build -overlay`.
// The exporter serves /debug/pprof but never sets the mutex and block profile
// rates, so those two profiles are empty without this.

import (
	"os"
	"runtime"
	"strconv"
)

func init() {
	if n, err := strconv.Atoi(os.Getenv("BBCMP_MUTEX_FRACTION")); err == nil && n > 0 {
		runtime.SetMutexProfileFraction(n)
	}
	if n, err := strconv.Atoi(os.Getenv("BBCMP_BLOCK_RATE_NS")); err == nil && n > 0 {
		runtime.SetBlockProfileRate(n)
	}
}
