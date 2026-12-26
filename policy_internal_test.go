package icmpengine

import (
	"context"
	"log/slog"
	"math"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/net/icmp"
)

// TestPolicy checks when the policy grows and shrinks. The standing
// queues are per socket, for as many sockets as there are at each sample.
func TestPolicy(t *testing.T) {
	const (
		tick = governorTick
		tiny = 1e-6
		busy = 100_000 // packets per second
	)
	// steps are samples that are alike.
	type steps struct {
		n           int
		interval    time.Duration
		send, reply float64
		rate        float64
		active      int
	}
	pressed := func(n int) steps {
		return steps{n: n, interval: tick, send: 1087, reply: 4, rate: busy, active: 1000}
	}
	at := func(n int, interval time.Duration, rate float64) steps {
		return steps{n: n, interval: interval, send: 1, reply: 1, rate: rate, active: 1000}
	}
	start := func(limit int, grownFrom ...int) *policy { // the last is the present number
		p := newPolicy(limit)
		for _, n := range grownFrom[1:] {
			p.grow(n, busy)
		}
		return p
	}
	// quiet has these queues per socket, at the rate of the growth.
	quiet := func(d time.Duration, send, reply float64) steps {
		return steps{n: int(d / tick), interval: tick, send: send, reply: reply, rate: busy, active: 1000}
	}
	// wrong is n tries with fewer sockets in a row that were wrong, and then the
	// samples after them.
	wrong := func(n int, after ...steps) []steps {
		var all []steps
		for i := range n {
			all = append(all, quiet(min(probeFirst<<i, probeMost), 1, 1), pressed(2))
		}
		return append(all, after...)
	}
	const sec = time.Second
	// failed has just failed to grow.
	failed := func() *policy {
		p := start(4, 1)
		p.grow(2, busy)
		p.growFailed()
		return p
	}
	type result struct{ sockets, changes int }
	one := func() *policy { return start(4, 1) }
	two := func() *policy { return start(4, 1, 2) }
	four := func() *policy { return start(4, 1, 2, 4) }
	from := func(limit int, grownFrom ...int) func() *policy {
		return func() *policy { return start(limit, grownFrom...) }
	}
	tests := []struct {
		description string
		policy      func() *policy
		samples     []steps
		expected    result
	}{
		{"positive: 1,087 waiting to be sent, for 2 samples", one, []steps{pressed(2)}, result{2, 1}},
		{"positive: 10,000 replies waiting and 5 to be sent, for 2 samples", one, []steps{{2, tick, 5, 10_000, busy, 1000}}, result{2, 1}},
		{"positive: the pressure lasts 4 samples", one, []steps{pressed(4)}, result{4, 2}},
		{"positive: 4 sockets, below half of the rate for 10 s", four, []steps{at(40, tick, busy/2-1000)}, result{2, 1}},
		{"negative: short queues of both kinds", one, []steps{{100, tick, 7, 60, busy, 1000}}, result{1, 0}},
		{"negative: one sample of pressure, then none", one, []steps{pressed(1), at(1, tick, busy), pressed(1), at(1, tick, busy)}, result{1, 0}},
		{"negative: pressure from a single address", one, []steps{{100, tick, 1087, 10_000, busy, 1}}, result{1, 0}},
		{"boundary: exactly 8 to be sent", one, []steps{{100, tick, growSendQueue, 0, busy, 1000}}, result{1, 0}},
		{"boundary: just above 8 to be sent", one, []steps{{2, tick, growSendQueue + tiny, 0, busy, 1000}}, result{2, 1}},
		{"boundary: exactly 64 replies", one, []steps{{100, tick, 0, growReplyQueue, busy, 1000}}, result{1, 0}},
		{"boundary: just above 64 replies", one, []steps{{2, tick, 0, growReplyQueue + tiny, busy, 1000}}, result{2, 1}},
		{"boundary: 3 addresses are too few for 2 sockets", one, []steps{{100, tick, 1087, 0, busy, 3}}, result{1, 0}},
		{"boundary: 4 addresses are enough for 2 sockets", one, []steps{{10, tick, 1087, 0, busy, 4}}, result{2, 1}},
		{"boundary: already at the maximum", four, []steps{pressed(100)}, result{4, 0}},
		{"boundary: the maximum is 1", from(1, 1), []steps{pressed(100)}, result{1, 0}},
		{"boundary: from 1 to 64, the most there can be", from(64, 1), []steps{pressed(100)}, result{64, 6}},
		{"boundary: exactly half of the rate for 10 s", four, []steps{at(40, tick, busy/2)}, result{4, 0}},
		{"boundary: a low rate for one sample less than 10 s", four, []steps{at(39, tick, 0)}, result{4, 0}},
		{"corner: the maximum is 3", from(3, 1), []steps{pressed(100)}, result{3, 2}},
		{"corner: the maximum is 3, and the load ends", from(3, 1, 2, 3), []steps{at(40, tick, 0)}, result{2, 1}},
		{"corner: a low rate for 9 s, a busy sample, and low again for 9 s", four, []steps{at(36, tick, 0), at(1, tick, busy), at(36, tick, 0)}, result{4, 0}},
		{"corner: the rate swings between 60 and 100 %", four, slices.Repeat([]steps{at(1, tick, 0.6*busy), at(1, tick, busy)}, 50), result{4, 0}},
		{"corner: pressure, 59 s after a failure to grow", failed, []steps{at(1, 58500*time.Millisecond, busy), pressed(2)}, result{1, 0}},
		{"corner: pressure, 60 s after a failure to grow", failed, []steps{at(1, 59500*time.Millisecond, busy), pressed(2)}, result{2, 1}},
		{"corner: a sample over no time", one, []steps{pressed(1), {5, 0, 1087, 0, 0, 1000}, {5, -tick, 1087, 0, 0, 1000}}, result{1, 0}},
		{"positive: grown by chance: short queues for 30 s, at the same rate", two, []steps{quiet(30*sec, 1, 1)}, result{1, 1}},
		{"positive: the same from 4 sockets, for a minute", four, []steps{quiet(60*sec, 1, 1)}, result{1, 2}},
		{"negative: the packets to be sent would be too many for 1 socket", two, []steps{quiet(120*sec, 2.1, 0)}, result{2, 0}},
		{"negative: the replies would be too many for 1 socket", two, []steps{quiet(120*sec, 0, 16.1)}, result{2, 0}},
		{"boundary: short queues for one sample less than 30 s", two, []steps{quiet(30*sec-tick, 1, 1)}, result{2, 0}},
		{"boundary: queues of exactly half the limits on 1 socket", two, []steps{quiet(30*sec, growSendQueue/4, growReplyQueue/4)}, result{1, 1}},
		{"corner: some long queues, but short on average", two, slices.Repeat([]steps{quiet(9*tick, 1, 1), quiet(tick, 10, 1)}, 12), result{1, 1}},
		{"corner: that was wrong: the next try is after 60 s, not sooner", two, []steps{quiet(30*sec, 1, 1), pressed(2), quiet(60*sec-tick, 1, 1)}, result{2, 2}},
		{"corner: and then it comes", two, []steps{quiet(30*sec, 1, 1), pressed(2), quiet(60*sec, 1, 1)}, result{1, 3}},
		{"corner: pressure long after a try does not make the next one later", two, []steps{quiet(30*sec, 1, 1), at(40, tick, busy), pressed(2), quiet(30*sec, 1, 1)}, result{1, 3}},
		{"boundary: after 6 wrong tries, the next is after 16 minutes", two, wrong(6, quiet(16*time.Minute-tick, 1, 1)), result{2, 12}},
		{"corner: it never waits longer than that", two, wrong(6, quiet(16*time.Minute, 1, 1)), result{1, 13}},
		{"corner: another load starts from 30 s again", two, []steps{quiet(30*sec, 1, 1), pressed(2), at(40, tick, 0), pressed(2), quiet(30*sec, 1, 1)}, result{1, 5}},
		{"corner: no Ping active for 20 s", four, []steps{{20, governorIdle, 0, 0, 0, 0}}, result{1, 2}},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			p := tc.policy()
			sockets, changes := p.sockets, 0
			for _, step := range tc.samples {
				for range step.n {
					n := float64(sockets)
					next := p.next(pressureSample{
						interval: step.interval, active: step.active,
						packets:   uint64(max(step.rate*step.interval.Seconds(), 0)),
						sendQueue: step.send * n, replyQueue: step.reply * n,
					})
					if next != sockets {
						changes++
					}
					sockets = next
				}
			}
			if got := (result{sockets, changes}); got != tc.expected {
				t.Errorf("%+v, want %+v", got, tc.expected)
			}
		})
	}
}

// TestPolicyBuffers checks what the policy makes of full receive buffers. The maximum is
// 4 sockets, and the queues are short.
func TestPolicyBuffers(t *testing.T) {
	const (
		tick = governorTick
		sec  = time.Second
		busy = 100_000 // packets per second
	)
	// step is samples that are alike, or something else to do.
	type step func(p *policy)
	sample := func(d time.Duration, fill, rate, send float64) step {
		return func(p *policy) {
			for range d / tick {
				p.next(pressureSample{interval: tick, active: 1000, packets: uint64(rate * tick.Seconds()), sendQueue: send * float64(p.sockets), fill: fill})
			}
		}
	}
	calm := func(d time.Duration, fill float64) step { return sample(d, fill, busy, 1) }
	pressed := sample(2*tick, 0, busy, 1000)
	back := step(func(p *policy) { p.goBack() })
	failed := step(func(p *policy) { p.growFailed() })
	start := func(grown ...int) *policy {
		p := newPolicy(4)
		for _, n := range grown {
			p.grow(n, busy)
		}
		return p
	}
	wrong := make([]step, 0, 12) // 6 tries that were
	for i := range 6 {
		wrong = append(wrong, calm(min(probeFirst<<i, probeMost), 0), back)
	}
	type result struct {
		sockets int
		wait    time.Duration // until the next try
	}
	tests := []struct {
		description string
		policy      *policy
		steps       []step
		expected    result
	}{
		{"positive: buffers 1 % full", start(2), []step{calm(30*sec, 0.01)}, result{1, 30 * sec}},
		{"positive: back from a try", start(2), []step{calm(30*sec, 0), back}, result{2, 60 * sec}},
		{"positive: the next try is not sooner than that", start(2), []step{calm(30*sec, 0), back, calm(60*sec-tick, 0)}, result{2, 60 * sec}},
		{"positive: and then it comes", start(2), []step{calm(30*sec, 0), back, calm(60*sec, 0)}, result{1, 60 * sec}},
		{"positive: back to 4, after the rate had fallen", start(2, 4), []step{sample(10*sec, 0, busy/10, 1), back}, result{4, 60 * sec}},
		{"negative: one sample with a buffer 10 % full", start(2), []step{calm(15*sec, 0), calm(tick, 0.1), calm(15*sec, 0)}, result{2, 30 * sec}},
		{"negative: a rate that falls is no try, and the buffers do not matter", start(2, 4), []step{sample(10*sec, 1, busy/10, 1)}, result{2, 30 * sec}},
		{"boundary: exactly 1/16 full", start(2), []step{calm(30*sec, 1.0/16)}, result{1, 30 * sec}},
		{"boundary: just above 1/16", start(2), []step{calm(60*sec, 1.0/16+1e-9)}, result{2, 30 * sec}},
		{"boundary: 30 s after a full buffer", start(2), []step{calm(tick, 1), calm(30*sec, 0)}, result{1, 30 * sec}},
		{"boundary: one sample less", start(2), []step{calm(tick, 1), calm(30*sec-tick, 0)}, result{2, 30 * sec}},
		{"corner: back after each of 6 tries", start(2), wrong, result{2, 16 * time.Minute}},
		{"corner: back when no sockets were given up", start(2), []step{back}, result{2, 30 * sec}},
		{"corner: back when there never was more than one", start(), []step{back}, result{1, 30 * sec}},
		{"corner: back twice after one try", start(2), []step{calm(30*sec, 0), back, back}, result{2, 60 * sec}},
		{"corner: two tries, and back twice: only the last was wrong", start(2, 4), []step{calm(60*sec, 0), back, back}, result{4, 60 * sec}},
		{"corner: back after a growth that failed", start(2), []step{calm(30*sec, 0), pressed, pressed, failed, func(p *policy) { p.undo() }, back}, result{2, 60 * sec}},
		{"corner: a growth that failed gave nothing up", start(2), []step{failed, back}, result{1, 30 * sec}},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			for _, s := range tc.steps {
				s(tc.policy)
			}
			if got := (result{tc.policy.sockets, tc.policy.trial.wait}); got != tc.expected {
				t.Errorf("%+v, want %+v", got, tc.expected)
			}
		})
	}
}

// TestPolicyOverfull checks when full receive buffers make the policy grow. The maximum is
// 4 sockets, unless stated, and the queues are short.
func TestPolicyOverfull(t *testing.T) {
	const (
		tick = governorTick
		sec  = time.Second
		busy = 100_000 // packets per second
	)
	type step func(p *policy)
	sample := func(d time.Duration, rate, send float64) step {
		return func(p *policy) {
			for range d / tick {
				p.next(pressureSample{interval: tick, active: 1000, packets: uint64(rate * tick.Seconds()), sendQueue: send * float64(p.sockets)})
			}
		}
	}
	calm := func(d time.Duration) step { return sample(d, busy, 1) }
	look := func(l bufferLook, active int) step { return func(p *policy) { p.looked(l, active) } }
	over := bufferLook{fill: 0.3, used: 8 << 20, known: true}
	full := look(over, 1000)
	settled := look(bufferLook{fill: backFill, known: true}, 1000)
	failed := step(func(p *policy) { p.growFailed() })
	start := func(limit int, grown ...int) *policy {
		p := newPolicy(limit)
		for _, n := range grown {
			p.grow(n, busy)
		}
		return p
	}
	type result struct {
		sockets int
		wait    time.Duration // until the next try
	}
	tests := []struct {
		description string
		policy      *policy
		steps       []step
		expected    result
	}{
		{"positive: 1 socket", start(4), []step{full}, result{2, 30 * sec}},
		{"positive: 2 sockets, settled", start(4, 2), []step{settled, full}, result{4, 30 * sec}},
		{"positive: a drop, from a small buffer", start(4), []step{look(bufferLook{fill: 1, used: 0, dropped: 1, known: true}, 1000)}, result{2, 30 * sec}},
		{"positive: calm for 30 s after it: a try", start(4, 2), []step{settled, full, calm(30 * sec)}, result{2, 30 * sec}},
		{"positive: that try was wrong", start(4, 2), []step{settled, full, calm(30 * sec), calm(5 * sec), full}, result{4, 60 * sec}},
		{"negative: again before it settled", start(4), []step{full, full}, result{2, 30 * sec}},
		{"negative: a single active address", start(4), []step{look(over, 1)}, result{1, 30 * sec}},
		{"negative: a small buffer, without a drop", start(4), []step{look(bufferLook{fill: 1, used: growBytes - 1, known: true}, 1000)}, result{1, 30 * sec}},
		{"boundary: exactly a quarter", start(4), []step{look(bufferLook{fill: backFill, used: 8 << 20, known: true}, 1000)}, result{1, 30 * sec}},
		{"boundary: exactly 1 MiB", start(4), []step{look(bufferLook{fill: 0.3, used: growBytes, known: true}, 1000)}, result{2, 30 * sec}},
		{"boundary: 7 addresses for 4 sockets", start(4, 2), []step{settled, look(over, 7)}, result{2, 30 * sec}},
		{"boundary: 8 addresses for 4 sockets", start(4, 2), []step{settled, look(over, 8)}, result{4, 30 * sec}},
		{"boundary: a sample less than 1 s after a growth", start(4), []step{full, calm(sec - tick), full}, result{2, 30 * sec}},
		{"boundary: 1 s after a growth", start(4), []step{full, calm(sec), full}, result{4, 30 * sec}},
		{"boundary: at the maximum", start(4, 2, 4), []step{settled, full}, result{4, 30 * sec}},
		{"boundary: the maximum is 1", start(1), []step{full}, result{1, 30 * sec}},
		{"corner: the maximum is 3", start(3, 2), []step{settled, full}, result{3, 30 * sec}},
		{"corner: less than a minute after a growth failed", start(4), []step{full, failed, calm(60*sec - tick), full}, result{1, 30 * sec}},
		{"corner: a minute after a growth failed", start(4), []step{full, failed, calm(60 * sec), full}, result{2, 30 * sec}},
		{"corner: back from 1 to 2, and still too full", start(4, 2), []step{calm(30 * sec), full, full}, result{2, 60 * sec}},
		{"corner: back from 1 to 2, settled, and the next pulse", start(4, 2), []step{calm(30 * sec), full, settled, full}, result{4, 60 * sec}},
		{"corner: back in a small buffer without a drop", start(4, 2), []step{calm(30 * sec), look(bufferLook{fill: 0.3, used: 100, known: true}, 1000)}, result{2, 60 * sec}},
		{"corner: the standing queue grows before it settled", start(4), []step{full, sample(2*tick, busy, 1000)}, result{4, 30 * sec}},
		{"corner: then the rate falls below half for 10 s", start(4, 2), []step{calm(sec), full, sample(10*sec, busy/10, 1)}, result{2, 30 * sec}},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			for _, s := range tc.steps {
				s(tc.policy)
			}
			if got := (result{tc.policy.sockets, tc.policy.trial.wait}); got != tc.expected {
				t.Errorf("%+v, want %+v", got, tc.expected)
			}
		})
	}
}

func TestTrial(t *testing.T) {
	// again is a try with fewer sockets, and a growth so long after it.
	again := func(after time.Duration) func(*trial) {
		return func(tr *trial) { tr.shrunk(); tr.pass(after); tr.grew() }
	}
	times := func(n int, f func(*trial)) func(*trial) {
		return func(tr *trial) {
			for range n {
				f(tr)
			}
		}
	}
	tests := []struct {
		description string
		run         func(*trial)
		expected    time.Duration // until the next try
	}{
		{"positive: the first", func(*trial) {}, 30 * time.Second},
		{"positive: the last one was wrong", again(time.Second), time.Minute},
		{"negative: it was right", func(tr *trial) { tr.shrunk(); tr.pass(time.Hour) }, 30 * time.Second},
		{"negative: a growth without a try before it", (*trial).grew, 30 * time.Second},
		{"boundary: grown again just before 10 s", again(probeRegret - 1), time.Minute},
		{"boundary: grown again after 10 s", again(probeRegret), 30 * time.Second},
		{"boundary: 5 wrong ones", times(5, again(time.Second)), 16 * time.Minute},
		{"corner: 6 wrong ones, never more", times(6, again(time.Second)), 16 * time.Minute},
		{"corner: 100 wrong ones", times(100, again(time.Second)), 16 * time.Minute},
		{"corner: two growths after one try count once", func(tr *trial) { again(time.Second)(tr); tr.grew() }, time.Minute},
		{"corner: another load after wrong ones", func(tr *trial) { times(6, again(time.Second))(tr); *tr = newTrial() }, 30 * time.Second},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			tr := newTrial()
			tc.run(&tr)
			if tr.wait != tc.expected {
				t.Errorf("next try after %v, want %v", tr.wait, tc.expected)
			}
		})
	}
}

// socketRate is how many packets per second a socket of modelLoad can send.
const socketRate = 110_000

// modelLoad is a simple load on an engine that sends nothing. A socket sends
// socketRate packets a second, and what is offered beyond that waits to be sent.
// Every packet sent is answered, and the reply is read at once.
type modelLoad struct {
	active int                            // targets
	rest   func(at time.Duration) bool    // when no target is pinged, if set
	closed bool                           // each target sends its next packet when it has a reply
	offers func(at time.Duration) float64 // packets per second, if not closed
	wait   func(at time.Duration) float64 // packets waiting apart from an overload, if set
	held   func(at time.Duration) bool    // when nothing is sent, if set
	// backlog is what waits, up to one packet a target.
	backlog float64
	// came has the packets that came in each modelStep whose first one is not sent yet, the
	// oldest first, and since when it is.
	came  []float64
	since time.Duration

	// pulse is how many replies per second come at a time, if set, all told. A socket's
	// replies are read at socketRate, and what is not read yet is in its buffer, of
	// modelBuffer replies.
	pulse func(at time.Duration) float64
	late  time.Duration // how long a look at the buffers takes
	mu    *sync.Mutex   // guards the fields below
	fills [4]float64
	drops [4]float64
}

// set makes m another load, from its start.
func (m *modelLoad) set(to *modelLoad) {
	m.active, m.rest, m.closed, m.offers, m.wait, m.backlog = to.active, to.rest, to.closed, to.offers, to.wait, 0
	m.held, m.came, m.since = to.held, nil, 0
	m.mu = new(sync.Mutex)
	m.pulse, m.late, m.fills, m.drops = to.pulse, to.late, [4]float64{}, [4]float64{}
}

// modelBuffer is the replies that a receive buffer of modelLoad holds.
const modelBuffer = 11_000

// replyBytes makes modelBuffer about the 26 MB of the test bed.
const replyBytes = 2383

// buffer is the bufferReader of socket i.
func (m *modelLoad) buffer(i int) (bufferState, bool) {
	if m.pulse == nil {
		return bufferState{}, false
	}
	if i == 0 {
		time.Sleep(m.late)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return bufferState{used: uint32(m.fills[i] * replyBytes), size: modelBuffer * replyBytes, drops: uint32(m.drops[i])}, true
}

func (m *modelLoad) dropped() (sum int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, d := range m.drops {
		sum += int(d)
	}
	return sum
}

// stepReplies plays modelStep of the pulses over n sockets.
func (m *modelLoad) stepReplies(at time.Duration, n int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.fills {
		come := 0.0
		if i < n {
			come = m.pulse(at) * modelStep.Seconds() / float64(n)
		}
		m.fills[i] = max(m.fills[i]+come-socketRate*modelStep.Seconds(), 0)
		if over := m.fills[i] - modelBuffer; over > 0 {
			m.drops[i] += over
			m.fills[i] = modelBuffer
		}
	}
}

const modelStep = time.Millisecond

// oldest adds the packets that come at a time, takes those sent then, the oldest first, and
// returns how long the first of these had waited.
func (m *modelLoad) oldest(at time.Duration, come, sent float64) (waited time.Duration) {
	if len(m.came) == 0 {
		m.since = at
	}
	m.came = append(m.came, come)
	if sent > 0 {
		waited = at - m.since
	}
	for len(m.came) > 0 && sent >= m.came[0]-1e-6 {
		sent -= m.came[0]
		m.came = m.came[1:]
		m.since += modelStep
	}
	if len(m.came) > 0 {
		m.came[0] -= sent
	}
	return waited
}

// step plays modelStep of the load, at after its start.
func (m *modelLoad) step(e *Engine, at time.Duration) {
	most := socketRate * modelStep.Seconds() * float64(e.Sockets())
	var sent, waiting float64
	if m.closed {
		// One packet of each target waits, or is just being sent. A target alone
		// has a round trip of 50 µs.
		sent = min(most, float64(m.active)*modelStep.Seconds()/50e-6)
		waiting = max(float64(m.active)-1, 0)
	} else {
		if m.held != nil && m.held(at) {
			most = 0
		}
		come := m.offers(at) * modelStep.Seconds()
		sent = min(most, m.backlog+come)
		come = min(come, float64(m.active)+sent-m.backlog)
		m.backlog += come - sent
		waiting = m.backlog
		if m.oldest(at, come, sent) > slowSend {
			e.slow.tell()
		}
	}
	if m.pulse != nil {
		m.stepReplies(at, e.Sockets())
	}
	if m.wait != nil {
		waiting += m.wait(at)
	}
	s := e.shards[0]
	s.mu.Lock()
	defer s.mu.Unlock()
	if m.rest != nil && m.rest(at) {
		clear(s.active)
		return
	}
	for i := len(s.active); i < m.active; i++ {
		s.active[benchAddr(i)] = 1
	}
	s.packets += uint64(math.Round(sent))
	s.waits.at(time.Now()).send += time.Duration(waiting * float64(modelStep))
}

// playLoad runs an engine of at most 4 sockets under a load, in synctest's time, and calls
// see after each step with the number of sockets. If fail is set, only the first socket can
// be opened. It returns the warnings about sockets that could not be, and the replies
// dropped.
func playLoad(t *testing.T, to modelLoad, fail bool, took time.Duration, see func(at time.Duration, sockets int)) (warned int64, dropped int) {
	t.Helper()
	var load modelLoad
	load.set(&to)
	fakeBuffers(t, func(_ protocol, i int) (bufferState, bool) { return load.buffer(i) })
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(4))
	origListen, origConfigure := listenPacket, configure
	defer func() { listenPacket, configure = origListen, origConfigure }()
	configure = func(*icmp.PacketConn, protocol, int, int, bool) error { return nil }
	var warnings atomic.Int64
	synctest.Test(t, func(t *testing.T) {
		failing := false
		listenPacket = func(string, string) (*icmp.PacketConn, error) {
			if failing {
				return nil, syscall.EMFILE
			}
			return new(icmp.PacketConn), nil
		}
		e, err := New(WithAutoSockets(4), WithReceivers(0, 1), WithIPv6(false), WithKernelTimestamps(false),
			WithLogger(slog.New(countingHandler{msg: "opening more sockets", n: &warnings})))
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if err := e.Start(context.Background()); err != nil {
			t.Fatalf("Start: %v", err)
		}
		failing = fail
		defer func() { _ = e.Close() }()
		for at := time.Duration(0); at < took; at += modelStep {
			load.step(e, at)
			time.Sleep(modelStep)
			synctest.Wait()
			see(at, e.Sockets())
		}
	})
	return warnings.Load(), load.dropped()
}

// TestPolicyLoads runs the policy in the real governor, over modelLoad, in
// synctest's time.
func TestPolicyLoads(t *testing.T) {
	const second = time.Second
	steady := func(rate float64) func(time.Duration) float64 {
		return func(time.Duration) float64 { return rate }
	}
	// bunches is what row S1 of the load test showed for a light load: 60
	// packets wait for 8 ms of every 40.
	bunches := func(at time.Duration) float64 {
		if at%(40*time.Millisecond) < 8*time.Millisecond {
			return 60
		}
		return 0
	}
	// burst offers the light load of rows S1 and S2, and 16 times that in a burst.
	burst := func(on func(at time.Duration) bool) func(time.Duration) float64 {
		return func(at time.Duration) float64 {
			if on(at) {
				return 400_000
			}
			return 25_000
		}
	}
	// chance makes the policy grow once, in the first second.
	chance := func(at time.Duration) float64 {
		if at < 700*time.Millisecond {
			return 12
		}
		return 0
	}
	// pulses have 250k replies a second for so long, every 2.1 s: not a multiple of
	// governorTick, so that the looks do not always miss them.
	pulses := func(d time.Duration) func(time.Duration) float64 {
		return func(at time.Duration) float64 {
			if at%(2100*time.Millisecond) < d {
				return 250_000
			}
			return 0
		}
	}
	// strong is the same with 400k, which is too much for 2 sockets.
	strong := func(d time.Duration) func(time.Duration) float64 {
		return func(at time.Duration) float64 { return pulses(d)(at) * 400 / 250 }
	}
	// growing has pulses that fill 2 buffers to 40 %, and after 20 s some that would
	// overflow them.
	growing := func(at time.Duration) float64 {
		if at < 20*second {
			return strong(50 * time.Millisecond)(at)
		}
		return strong(150 * time.Millisecond)(at)
	}
	inBurst := func(at time.Duration) bool { return at >= 30*second && at < 60*second }
	after := func(start time.Duration, f func(time.Duration) float64) func(time.Duration) float64 {
		return func(at time.Duration) float64 {
			if at < start {
				return 0
			}
			return f(at)
		}
	}
	type result struct {
		sockets  int   // at the end
		most     int   // the most there were
		warnings int64 // about sockets that cannot be opened
		dropped  int
	}
	tests := []struct {
		description string
		load        modelLoad
		fail        bool // opening a socket fails
		took        time.Duration
		upAt        time.Duration // when a burst starts; more than 1 socket within 2 s
		within      time.Duration // or, if set, within this
		changes     int           // at most
		expected    result
	}{
		{"positive: closed loop, 1,000 targets", modelLoad{active: 1000, closed: true}, false, 20 * second, 0, 0, 2, result{4, 4, 0, 0}},
		{"positive: S1, a burst from 30 to 60 s", modelLoad{active: 1000, wait: bunches, offers: burst(func(at time.Duration) bool { return at >= 30*second && at < 60*second })}, false, 90 * second, 30 * second, 0, 6, result{1, 4, 0, 0}},
		{"negative: 25k a second in bunches for 5 minutes", modelLoad{active: 1000, wait: bunches, offers: steady(25_000)}, false, 5 * time.Minute, 0, 0, 4, result{1, 0, 0, 0}},
		{"negative: one target, closed loop", modelLoad{active: 1, closed: true}, false, 30 * second, 0, 0, 0, result{1, 1, 0, 0}},
		{"boundary: 105k a second, just below one socket", modelLoad{active: 1000, offers: steady(105_000)}, false, 5 * time.Minute, 0, 0, 4, result{1, 0, 0, 0}},
		{"corner: S2, a burst every other 10 s", modelLoad{active: 1000, wait: bunches, offers: burst(func(at time.Duration) bool { return at/(10*second)%2 == 1 })}, false, 90 * second, 10 * second, 0, 18, result{0, 4, 0, 0}},
		{"corner: no socket can be opened", modelLoad{active: 1000, closed: true}, true, 150 * second, 0, 0, 0, result{1, 1, 3, 0}},
		{"corner: a burst after a minute without Pings", modelLoad{active: 1000, offers: func(at time.Duration) float64 {
			if at < time.Minute {
				return 0
			}
			return 400_000
		}}, false, 70 * second, time.Minute, 0, 2, result{4, 4, 0, 0}},
		{"positive: H0, 2 sockets by chance, and pulses that overflow 1 but not 2", modelLoad{active: 1000, wait: chance, offers: steady(100_000), pulse: after(2*second, pulses(100*time.Millisecond))}, false, 10 * time.Minute, 0, 0, 1, result{2, 2, 0, 0}},
		{"positive: the pulses begin when 1 socket is in use again", modelLoad{active: 1000, wait: chance, offers: steady(100_000), pulse: after(35*second, pulses(100*time.Millisecond))}, false, 10 * time.Minute, 0, 0, 3, result{2, 2, 0, 0}},
		{"negative: the pulses are small enough for 1 socket", modelLoad{active: 1000, wait: chance, offers: steady(100_000), pulse: pulses(5 * time.Millisecond)}, false, 10 * time.Minute, 0, 0, 2, result{1, 2, 0, 0}},
		{"corner: each look at the buffers comes 30 ms late", modelLoad{active: 1000, wait: chance, offers: steady(100_000), pulse: after(35*second, pulses(100*time.Millisecond)), late: 30 * time.Millisecond}, false, 10 * time.Minute, 0, 0, 3, result{2, 2, 0, 0}},
		{"positive: pulses that fill 2 buffers to 40 %, then some that overflow 2 but not 4", modelLoad{active: 1000, wait: chance, offers: steady(100_000), pulse: after(2*second, growing)}, false, 10 * time.Minute, 0, 0, 14, result{4, 4, 0, 0}},
		{"negative: pulses that fill 2 buffers to 20 %", modelLoad{active: 1000, wait: chance, offers: steady(100_000), pulse: after(2*second, strong(24*time.Millisecond))}, false, 10 * time.Minute, 0, 0, 1, result{2, 2, 0, 0}},
		{"corner: the growing pulses, and each look comes 30 ms late", modelLoad{active: 1000, wait: chance, offers: steady(100_000), pulse: after(2*second, growing), late: 30 * time.Millisecond}, false, 10 * time.Minute, 0, 0, 14, result{4, 4, 0, 0}},
		{"corner: S1, the burst begins with a pulse", modelLoad{active: 1000, wait: bunches, offers: burst(inBurst), pulse: func(at time.Duration) float64 {
			if inBurst(at) {
				return firstPulse(at - 30*second)
			}
			return 0
		}}, false, 90 * second, 30 * second, 0, 6, result{1, 4, 0, 0}},
		{"positive: S1 with 10,000 targets, which wait too long to be sent", modelLoad{active: 10_000, wait: bunches, offers: burst(inBurst)}, false, 90 * second, 30 * second, 100 * time.Millisecond, 6, result{1, 4, 0, 0}},
		{"negative: 10,000 targets, 25k a second in bunches", modelLoad{active: 10_000, wait: bunches, offers: steady(25_000)}, false, 5 * time.Minute, 0, 0, 0, result{1, 1, 0, 0}},
		{"boundary: 10,000 targets, 105k a second", modelLoad{active: 10_000, offers: steady(105_000)}, false, 5 * time.Minute, 0, 0, 4, result{1, 0, 0, 0}},
		{"corner: nothing is sent for 50 ms every 10 s", modelLoad{active: 10_000, offers: steady(25_000), held: func(at time.Duration) bool { return at%(10*second) < 50*time.Millisecond }}, false, 5 * time.Minute, 0, 0, 0, result{1, 1, 0, 0}},
		{"corner: S1, with pulses in the burst only", modelLoad{active: 1000, wait: bunches, offers: burst(inBurst), pulse: func(at time.Duration) float64 {
			if inBurst(at) {
				return strong(50 * time.Millisecond)(at)
			}
			return 0
		}}, false, 90 * second, 30 * second, 0, 6, result{1, 4, 0, 0}},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			sockets, changes, most := 1, 0, 1
			warnings, dropped := playLoad(t, tc.load, tc.fail, tc.took, func(at time.Duration, n int) {
				if n != sockets {
					t.Logf("%v: %d to %d", at, sockets, n)
					sockets = n
					changes++
					most = max(most, n)
				}
				within := tc.within
				if within == 0 {
					within = 2 * second
				}
				if tc.upAt > 0 && at == tc.upAt+within && sockets < 2 {
					t.Errorf("still %d socket %v after the burst began", sockets, within)
				}
			})
			if changes > tc.changes {
				t.Errorf("%d changes, want at most %d", changes, tc.changes)
			}
			if tc.expected.sockets == 0 { // any number
				sockets = 0
			}
			if tc.expected.most == 0 {
				most = 0
			}
			if got := (result{sockets, most, warnings, dropped}); got != tc.expected {
				t.Errorf("%+v, want %+v", got, tc.expected)
			}
		})
	}
}

func BenchmarkPolicy(b *testing.B) {
	p := newPolicy(4)
	s := pressureSample{interval: governorTick, active: 1000, packets: 25_000, sendQueue: 1000}
	b.ReportAllocs()
	for i := 0; b.Loop(); i++ {
		s.packets = uint64(i) % 50_000 //nolint:gosec // i >= 0
		p.next(s)
	}
}
