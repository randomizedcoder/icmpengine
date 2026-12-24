//go:build !oldengine && !nosockets

package main

import (
	"testing"

	"github.com/randomizedcoder/icmpengine"
)

// TestSocketsPerFamily checks that -sockets reaches the engine, which rejects
// a bad value.
func TestSocketsPerFamily(t *testing.T) {
	tests := []struct {
		description string
		n           int
		expected    bool // the engine is built
	}{
		{"positive: 4", 4, true},
		{"boundary: 1, the default", 1, true},
		{"negative: 0", 0, false},
		{"negative: 65", 65, false},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			opts, err := socketsPerFamily(tc.n)
			if err != nil {
				t.Fatalf("socketsPerFamily: %v", err)
			}
			if _, err := icmpengine.New(opts...); (err == nil) != tc.expected {
				t.Errorf("New: %v, want success %v", err, tc.expected)
			}
		})
	}
}
