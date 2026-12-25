package main

import (
	"context"
	"errors"
	"time"

	"github.com/randomizedcoder/icmpengine"
)

// socketOptions returns the engine option for -sockets, or for -auto-sockets
// if auto is not nil. given says whether -sockets was on the command line.
func socketOptions(sockets int, given bool, auto *int) ([]icmpengine.Option, error) {
	if auto == nil {
		return socketsPerFamily(sockets)
	}
	if given {
		return nil, errors.New("give -sockets or -auto-sockets, not both")
	}
	return autoSockets(*auto)
}

// SocketUse is how many sockets per family the engine sent from.
type SocketUse struct {
	Min int `json:"min"` // in the measured time
	Max int `json:"max"`
	End int `json:"end"`
	// Changes are all changes of the run, the warm-up included.
	Changes []SocketChange `json:"changes,omitempty"`
}

// SocketChange is a change to N sockets, T seconds into the measured time;
// negative in the warm-up.
type SocketChange struct {
	T float64 `json:"t"`
	N int     `json:"n"`
}

// socketCounter is an engine that tells how many sockets it sends from.
type socketCounter interface{ Sockets() int }

// socketPoll is how often watchSockets looks. An engine that watches its receive
// buffers can take back a change within a few of these.
const socketPoll = 10 * time.Millisecond

// watchSockets follows p's number of sockets until measEnd or the end of ctx;
// nil if p does not tell.
func watchSockets(ctx context.Context, p any, warmEnd, measEnd time.Time) *SocketUse {
	c, ok := p.(socketCounter)
	if !ok {
		return nil
	}
	n := c.Sockets()
	use := &SocketUse{Min: n, Max: n, End: n}
	measuring := false
	for sleepUntil(ctx, time.Now().Add(socketPoll)) {
		now := time.Now()
		if !now.Before(measEnd) {
			break
		}
		n := c.Sockets()
		if !measuring && !now.Before(warmEnd) {
			measuring = true
			use.Min, use.Max = n, n
		}
		if n != use.End {
			use.Changes = append(use.Changes, SocketChange{T: now.Sub(warmEnd).Seconds(), N: n})
		}
		use.Min, use.Max, use.End = min(use.Min, n), max(use.Max, n), n
	}
	return use
}
