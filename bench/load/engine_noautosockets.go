//go:build oldengine || nosockets || noautosockets

package main

import (
	"errors"

	"github.com/randomizedcoder/icmpengine"
)

// autoSockets: an engine before WithAutoSockets has a fixed number.
func autoSockets(int) ([]icmpengine.Option, error) {
	return nil, errors.New("-auto-sockets needs an engine with WithAutoSockets")
}
