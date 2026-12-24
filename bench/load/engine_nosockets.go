//go:build oldengine || nosockets

package main

import (
	"fmt"

	"github.com/randomizedcoder/icmpengine"
)

// socketsPerFamily: an engine before WithSockets has one per family.
func socketsPerFamily(n int) ([]icmpengine.Option, error) {
	if n != 1 {
		return nil, fmt.Errorf("-sockets %d needs an engine with WithSockets", n)
	}
	return nil, nil
}
