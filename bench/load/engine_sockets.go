//go:build !oldengine && !nosockets

package main

import "github.com/randomizedcoder/icmpengine"

// socketsPerFamily returns the option for n sockets per address family.
func socketsPerFamily(n int) ([]icmpengine.Option, error) {
	return []icmpengine.Option{icmpengine.WithSockets(n)}, nil
}
