package icmpengine

import (
	"testing"
	"time"
)

// TestArrivalTime checks the choice between the kernel's receive time and the
// read time: the kernel time is used only when it lies between send and read.
func TestArrivalTime(t *testing.T) {
	send := time.Unix(1_800_000_000, 0)
	read := send.Add(10 * time.Millisecond)
	type want struct {
		at time.Time
		ok bool
	}
	tests := []struct {
		description string
		kernel      time.Time
		expected    want
	}{
		{"positive: kernel time 100 µs before the read", read.Add(-100 * time.Microsecond), want{read.Add(-100 * time.Microsecond), true}},
		{"boundary: kernel time equals the read", read, want{read, true}},
		{"boundary: kernel time equals the send (RTT 0)", send, want{send, true}},
		{"negative: no kernel time", time.Time{}, want{read, false}},
		{"negative: kernel time after the read (clock stepped back)", read.Add(time.Nanosecond), want{read, false}},
		{"corner: kernel time 1 ns before the send", send.Add(-time.Nanosecond), want{read, false}},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			at, ok := arrivalTime(tc.kernel, read, send)
			if !at.Equal(tc.expected.at) || ok != tc.expected.ok {
				t.Errorf("got %v, %v; want %v, %v", at, ok, tc.expected.at, tc.expected.ok)
			}
		})
	}
}

// TestReadDelayBucket checks the read-delay histogram's buckets: upper bounds
// of 1 µs doubling, inclusive, and one bucket for everything past the last.
func TestReadDelayBucket(t *testing.T) {
	last := time.Microsecond << (readDelayBounds - 1)
	tests := []struct {
		description string
		d           time.Duration
		expected    int
	}{
		{"boundary: 0", 0, 0},
		{"boundary: exactly 1 µs", time.Microsecond, 0},
		{"boundary: 1 µs + 1 ns", time.Microsecond + 1, 1},
		{"boundary: exactly 2 µs", 2 * time.Microsecond, 1},
		{"positive: 300 µs is in (256 µs, 512 µs]", 300 * time.Microsecond, 9},
		{"boundary: exactly the last bound (about 2.1 s)", last, readDelayBounds - 1},
		{"boundary: 1 ns past the last bound", last + 1, readDelayBounds},
		{"corner: an hour", time.Hour, readDelayBounds},
		{"negative: below zero (never passed) is bucket 0", -time.Second, 0},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			if got := readDelayBucket(tc.d); got != tc.expected {
				t.Errorf("readDelayBucket(%v) = %d, want %d", tc.d, got, tc.expected)
			}
		})
	}
}

// TestReadDelays checks what the histogram counts: delays are summed over
// receivers and families, and a receiver the engine was not sized for is
// ignored rather than a panic.
func TestReadDelays(t *testing.T) {
	tests := []struct {
		description string
		record      func(e *Engine)
		expected    map[int]uint64 // bucket -> count; Total is the sum
	}{
		{"negative: nothing recorded", func(*Engine) {}, map[int]uint64{}},
		{"positive: both families and receivers add up", func(e *Engine) {
			e.recordReadDelay(proto4, 0, time.Microsecond)
			e.recordReadDelay(proto4, 1, time.Microsecond)
			e.recordReadDelay(proto6, 1, 300*time.Microsecond)
		}, map[int]uint64{0: 2, 9: 1}},
		{"corner: receiver index out of range is not counted", func(e *Engine) {
			e.recordReadDelay(proto4, 2, time.Microsecond)
			e.recordReadDelay(proto6, -1, time.Microsecond)
		}, map[int]uint64{}},
		{"corner: write delays are kept apart from read delays", func(e *Engine) {
			e.recordWriteDelay(proto4, 0, time.Microsecond)
		}, map[int]uint64{}},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			e, err := New(WithFakeSuccess(true), WithReceivers(2, 2), WithSockets(1))
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			tc.record(e)
			h := e.ReadDelays()
			if len(h.Counts) != len(h.Bounds)+1 || h.Bounds[0] != time.Microsecond || h.Bounds[len(h.Bounds)-1] != time.Microsecond<<(readDelayBounds-1) {
				t.Fatalf("bounds %v, %d counts", h.Bounds, len(h.Counts))
			}
			var total uint64
			for i, c := range h.Counts {
				if c != tc.expected[i] {
					t.Errorf("bucket %d = %d, want %d", i, c, tc.expected[i])
				}
				total += tc.expected[i]
			}
			if h.Total() != total {
				t.Errorf("Total = %d, want %d", h.Total(), total)
			}
		})
	}
}

// TestWriteDelays checks that write delays are counted and summed as read
// delays are, and in their own histogram.
func TestWriteDelays(t *testing.T) {
	tests := []struct {
		description string
		record      func(e *Engine)
		expected    map[int]uint64 // bucket -> count
	}{
		{"negative: nothing recorded", func(*Engine) {}, map[int]uint64{}},
		{"positive: both families add up", func(e *Engine) {
			e.recordWriteDelay(proto4, 1, 3*time.Microsecond)
			e.recordWriteDelay(proto6, 0, 5*time.Millisecond)
		}, map[int]uint64{2: 1, 13: 1}},
		{"corner: read delays are not write delays", func(e *Engine) {
			e.recordReadDelay(proto4, 0, time.Microsecond)
		}, map[int]uint64{}},
		{"corner: receiver index out of range is not counted", func(e *Engine) {
			e.recordWriteDelay(proto4, 2, time.Microsecond)
		}, map[int]uint64{}},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			e, err := New(WithFakeSuccess(true), WithReceivers(2, 2), WithSockets(1))
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			tc.record(e)
			h := e.WriteDelays()
			for i, c := range h.Counts {
				if c != tc.expected[i] {
					t.Errorf("bucket %d = %d, want %d", i, c, tc.expected[i])
				}
			}
		})
	}
}

// TestWireSend checks which send time a reply's RTT counts from: the write's,
// if stored and between the registration and the arrival.
func TestWireSend(t *testing.T) {
	reg := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	arrival := reg.Add(time.Millisecond)
	tests := []struct {
		description string
		wrote       time.Time // zero for not stored
		expected    time.Time
		expectedOK  bool
	}{
		{"positive: written 100 µs after registration", reg.Add(100 * time.Microsecond), reg.Add(100 * time.Microsecond), true},
		{"boundary: written at registration", reg, reg, true},
		{"boundary: written at the arrival", arrival, arrival, true},
		{"negative: write time not stored", time.Time{}, reg, false},
		{"negative: write time 1 ns after the arrival (stored late)", arrival.Add(1), reg, false},
		{"corner: write time before registration (clock stepped back)", reg.Add(-1), reg, false},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			p := &pending{send: reg}
			if !tc.wrote.IsZero() {
				p.wrote.Store(tc.wrote.UnixNano())
			}
			got, ok := wireSend(p, arrival)
			if !got.Equal(tc.expected) || ok != tc.expectedOK {
				t.Errorf("wireSend = %v, %v; want %v, %v", got, ok, tc.expected, tc.expectedOK)
			}
		})
	}
}
