package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
)

// "bbcmp tries" says for each time that an engine went to fewer sockets how long that
// lasted and how many replies the full receive buffers dropped, from the summary.json
// and the rxq.csv of runs of bench/load with RXQ=1.

// socketStep is a change to N sockets, T seconds into the measured time.
type socketStep struct {
	T float64 `json:"t"`
	N int     `json:"n"`
}

// try is one time with fewer sockets.
type try struct {
	From, To     int
	Start, End   float64 // seconds into the measured time; End is the next growth, or the end
	Peak         float64 // the fullest buffer meanwhile, as a share of its size
	During, Soon float64 // drops in it, and within the given time after it
}

// findTries returns the tries that began in the measured time, which is length long,
// and the drops in that time that belong to none. Steps down without a growth between
// them are one try. A drop between two looks counts at the later one. The times of the
// samples count from the start of the measured time.
func findTries(steps []socketStep, samples []rxqSample, size, length, after float64) (tries []try, other float64) {
	n, down := 1, false
	for _, s := range steps {
		if s.T >= length {
			break
		}
		switch {
		case s.N < n && !down && s.T >= 0:
			tries = append(tries, try{From: n, To: s.N, Start: s.T, End: length})
			down = true
		case s.N < n && down:
			tries[len(tries)-1].To = s.N
		case s.N > n && down:
			tries[len(tries)-1].End = s.T
			down = false
		}
		n = s.N
	}
	for i, s := range samples {
		if i == 0 || s.T < 0 || s.T >= length {
			continue
		}
		drops := max(s.Drops-samples[i-1].Drops, 0) // it falls when sockets are closed
		var in *try
		for k := range tries { // the last that had begun
			if s.T >= tries[k].Start {
				in = &tries[k]
			}
		}
		switch {
		case in != nil && s.T < in.End:
			in.During += drops
			in.Peak = max(in.Peak, s.Bytes/size)
		case in != nil && s.T < in.End+after:
			in.Soon += drops
		default:
			other += drops
		}
	}
	return tries, other
}

func readTries(dir string, size, after float64) ([]try, float64, error) {
	b, err := os.ReadFile(filepath.Join(dir, "summary.json")) // #nosec G304 -- named by the operator
	if err != nil {
		return nil, 0, err
	}
	var sum struct {
		WarmEnd    float64 `json:"warm_end_unix"`
		MeasureEnd float64 `json:"measure_end_unix"`
		Sockets    *struct {
			Changes []socketStep `json:"changes"`
		} `json:"sockets"`
	}
	if err := json.Unmarshal(b, &sum); err != nil {
		return nil, 0, err
	}
	if sum.Sockets == nil || sum.MeasureEnd <= sum.WarmEnd {
		return nil, 0, errors.New("the summary has no sockets or no measured time")
	}
	f, err := os.Open(filepath.Join(dir, "rxq.csv")) // #nosec G304 -- named by the operator
	if err != nil {
		return nil, 0, err
	}
	samples, err := readRxqCSV(f)
	if err = errors.Join(err, f.Close()); err != nil {
		return nil, 0, err
	}
	if len(samples) == 0 || samples[0].T > sum.WarmEnd || samples[len(samples)-1].T < sum.MeasureEnd {
		return nil, 0, errors.New("rxq.csv does not cover the measured time")
	}
	for i := range samples {
		samples[i].T -= sum.WarmEnd
	}
	tries, other := findTries(sum.Sockets.Changes, samples, size, sum.MeasureEnd-sum.WarmEnd, after)
	return tries, other, nil
}

func cmdTries(args []string) error {
	fs := flag.NewFlagSet("tries", flag.ExitOnError)
	size := fs.Float64("size", 26214400, "receive buffer in bytes")
	after := fs.Float64("after", 10, "drops up to so many seconds after a try are counted with it")
	_ = fs.Parse(args)
	if *size <= 0 || *after < 0 {
		return errors.New("tries: -size must be above 0, and -after at least 0")
	}
	fmt.Println("run,try,from,to,start_s,lasted_ms,peak_pct,drops_during,drops_soon_after")
	for _, dir := range fs.Args() {
		tries, other, err := readTries(dir, *size, *after)
		if err != nil {
			return fmt.Errorf("%s: %w", dir, err)
		}
		for i, t := range tries {
			fmt.Printf("%s,%d,%d,%d,%.2f,%.0f,%.1f,%.0f,%.0f\n", dir, i+1, t.From, t.To, t.Start, 1000*(t.End-t.Start), 100*t.Peak, t.During, t.Soon)
		}
		fmt.Printf("%s,other,,,,,,%.0f,\n", dir, other)
	}
	return nil
}
