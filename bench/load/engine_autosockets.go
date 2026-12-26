//go:build !oldengine && !nosockets && !noautosockets

package main

import "github.com/randomizedcoder/icmpengine"

// autoSockets returns the option for an engine that chooses its sockets itself.
func autoSockets(limit int) ([]icmpengine.Option, error) {
	return []icmpengine.Option{icmpengine.WithAutoSockets(limit)}, nil
}
