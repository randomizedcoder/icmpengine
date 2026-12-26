package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestWatchRxq(t *testing.T) {
	const header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n"
	line := func(rxq, drops string) string {
		return "  1: 00000000:0234 00000000:0000 07 00000000:" + rxq + " 00:00000000 00000000     0        0 81234 2 0000000000000000 " + drops + "\n"
	}
	tests := []struct {
		description string
		icmp, icmp6 string
		every       time.Duration
		expected    string // after the time; empty for an error
	}{
		{"positive: two sockets: the fullest, and the sum of the drops", header + line("00000100", "3") + line("00000a00", "4"), header, time.Millisecond, "2560,7"},
		{"positive: the IPv6 socket is the fullest", header + line("00000100", "3"), header + line("00000a00", "4"), time.Millisecond, "2560,7"},
		{"negative: every 0", header, header, 0, ""},
		{"negative: every -1 ms", header, header, -time.Millisecond, ""},
		{"boundary: no sockets", header, header, time.Millisecond, "0,0"},
		{"corner: a file that cannot be parsed is not a zero", header + line("0000000x", "3"), header, time.Millisecond, ""},
		{"corner: an empty file", "", header, time.Millisecond, ""},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			root := t.TempDir()
			if err := os.Mkdir(filepath.Join(root, "net"), 0o700); err != nil {
				t.Fatal(err)
			}
			for name, text := range map[string]string{"icmp": tt.icmp, "icmp6": tt.icmp6} {
				if err := os.WriteFile(filepath.Join(root, "net", name), []byte(text), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
			defer cancel()
			var out bytes.Buffer
			err := watchRxq(ctx, root, tt.every, &out)
			if (err == nil) != (tt.expected != "") {
				t.Fatalf("error %v, expected one: %t", err, tt.expected == "")
			}
			if err != nil {
				return
			}
			lines := strings.Split(strings.TrimSpace(out.String()), "\n")
			if len(lines) < 2 || lines[0] != "t,bytes,drops" {
				t.Fatalf("got %q, expected a header and samples", lines)
			}
			for _, l := range lines[1:] {
				if _, got, _ := strings.Cut(l, ","); got != tt.expected {
					t.Errorf("got %q, expected %q", got, tt.expected)
				}
			}
		})
	}
}

func TestFindRises(t *testing.T) {
	// The buffer is 100 bytes and a rise begins above 25. Looks are 1 s apart.
	seq := func(v ...[2]float64) []rxqSample {
		var out []rxqSample
		for i, x := range v {
			out = append(out, rxqSample{float64(i), x[0], x[1]})
		}
		return out
	}
	tests := []struct {
		description string
		samples     []rxqSample
		expected    []rise
	}{
		{"positive: from empty to full in 3 looks", seq([2]float64{0, 0}, [2]float64{30, 0}, [2]float64{80, 0}, [2]float64{100, 5}, [2]float64{0, 5}), []rise{{0, 3, 1, 5}}},
		{"positive: two rises, the first without a drop", seq([2]float64{0, 0}, [2]float64{60, 0}, [2]float64{0, 0}, [2]float64{90, 2}, [2]float64{0, 2}), []rise{{0, -1, 0.6, 0}, {2, 1, 0.9, 2}}},
		{"negative: never above the level", seq([2]float64{0, 0}, [2]float64{20, 0}, [2]float64{10, 0}), nil},
		{"boundary: exactly the level; just above", seq([2]float64{25, 0}, [2]float64{25, 0}, [2]float64{26, 0}), []rise{{1, -1, 0.26, 0}}},
		{"boundary: no samples", nil, nil},
		{"boundary: one sample, above the level", seq([2]float64{50, 0}), nil},
		{"corner: full and empty again between two looks", seq([2]float64{0, 0}, [2]float64{0, 7}, [2]float64{0, 7}), []rise{{0, 1, 0, 7}}},
		{"corner: drops go on while it is full", seq([2]float64{0, 0}, [2]float64{100, 1}, [2]float64{100, 4}, [2]float64{0, 4}), []rise{{0, 1, 1, 4}}},
		{"corner: the sockets are closed, so their drops are gone", seq([2]float64{0, 9}, [2]float64{0, 0}), nil},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			if got := findRises(tt.samples, 100, 0.25); !slices.Equal(got, tt.expected) {
				t.Errorf("got %v, expected %v", got, tt.expected)
			}
		})
	}
}

func TestReadRxqCSV(t *testing.T) {
	tests := []struct {
		description string
		input       string
		expected    int // samples; -1 for an error
	}{
		{"positive: two samples", "t,bytes,drops\n1.5,2,3\n2.5,0,3\n", 2},
		{"boundary: a header only", "t,bytes,drops\n", 0},
		{"negative: empty", "", -1},
		{"negative: not a number", "t,bytes,drops\n1,x,3\n", -1},
		{"corner: cut in the middle of a line", "t,bytes,drops\n1,2,3\n1,2", -1},
	}
	for _, tt := range tests {
		t.Run(tt.description, func(t *testing.T) {
			got, err := readRxqCSV(strings.NewReader(tt.input))
			if (err != nil) != (tt.expected < 0) || (err == nil && len(got) != tt.expected) {
				t.Errorf("got %v, %v; expected %d samples", got, err, tt.expected)
			}
		})
	}
}
