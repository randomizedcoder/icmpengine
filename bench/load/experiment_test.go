package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// dryRun runs experiment.sh NAME --dry-run on the conf files in dir and
// returns the commands it would run, with OUT as "OUT", and its log.
func dryRun(t *testing.T, dir, name string) (cmds []string, stderr string, err error) {
	t.Helper()
	bash, lerr := exec.LookPath("bash")
	if lerr != nil {
		t.Skip("no bash")
	}
	cmd := exec.Command(bash, "./experiment.sh", name, "--dry-run")
	cmd.Env = append(os.Environ(), "EXPERIMENTS="+dir, "OUT=OUT")
	var out, errOut strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err = cmd.Run()
	if s := strings.TrimSpace(out.String()); s != "" {
		cmds = strings.Split(s, "\n")
	}
	return cmds, errOut.String(), err
}

func TestExperimentDryRun(t *testing.T) {
	type outcome struct {
		cmds []string // nil: it must fail
		err  string   // part of the error message
	}
	tests := []struct {
		description string
		conf        string // the file "x.conf"
		name        string
		expected    outcome
	}{
		{
			description: "positive: 2 variants take turns, repeat by repeat, then a report each",
			conf:        "a | BATCH=1 | A1-1 A1-10 | 2\nb |  | F1 | 2\n",
			name:        "x",
			expected: outcome{cmds: []string{
				`OUT_ROOT=OUT/a OVERRIDE="BATCH=1" ROWS="A1-1 A1-10" RUNS=1 PROFILE=0 ./pass.sh`,
				`OUT_ROOT=OUT/b OVERRIDE="" ROWS="F1" RUNS=1 PROFILE=0 ./pass.sh`,
				`OUT_ROOT=OUT/a OVERRIDE="BATCH=1" ROWS="A1-1 A1-10" RUNS=2 PROFILE=0 ./pass.sh`,
				`OUT_ROOT=OUT/b OVERRIDE="" ROWS="F1" RUNS=2 PROFILE=0 ./pass.sh`,
				`./bin/ieload report -dir OUT/a -csv OUT/a/results.csv -summary OUT/a/summary.md`,
				`./bin/ieload report -dir OUT/b -csv OUT/b/results.csv -summary OUT/b/summary.md`,
			}},
		},
		{
			description: "positive: a profiled variant runs once, after the measured ones",
			conf:        "p | | A1-1 | profile\na | | A1-1 | 1\n",
			name:        "x",
			expected: outcome{cmds: []string{
				`OUT_ROOT=OUT/a OVERRIDE="" ROWS="A1-1" RUNS=1 PROFILE=0 ./pass.sh`,
				`OUT_ROOT=OUT/p OVERRIDE="" ROWS="A1-1" RUNS=1 PROFILE=1 ./pass.sh`,
				`./bin/ieload report -dir OUT/p -csv OUT/p/results.csv -summary OUT/p/summary.md`,
				`./bin/ieload report -dir OUT/a -csv OUT/a/results.csv -summary OUT/a/summary.md`,
			}},
		},
		{
			description: "boundary: only comments and blank lines",
			conf:        "# a | b | c | 1\n\n   \n",
			name:        "x",
			expected:    outcome{err: "no variants"},
		},
		{
			description: "boundary: 0 runs",
			conf:        "a | | A1-1 | 0\n",
			name:        "x",
			expected:    outcome{err: "x.conf:1: runs must be"},
		},
		{
			description: "negative: unknown experiment",
			conf:        "a | | A1-1 | 1\n",
			name:        "y",
			expected:    outcome{err: "no experiment y; experiments: x"},
		},
		{
			description: "negative: a missing field is reported with its line",
			conf:        "# header\na | | A1-1 | 1\nb | A1-1 | 1\n",
			name:        "x",
			expected:    outcome{err: "x.conf:3: want 4 fields"},
		},
		{
			description: "corner: an override of two settings, and no newline at the end",
			conf:        "a | MIX= SOCKETS=4 | F1 | 1 # both",
			name:        "x",
			expected: outcome{cmds: []string{
				`OUT_ROOT=OUT/a OVERRIDE="MIX= SOCKETS=4" ROWS="F1" RUNS=1 PROFILE=0 ./pass.sh`,
				`./bin/ieload report -dir OUT/a -csv OUT/a/results.csv -summary OUT/a/summary.md`,
			}},
		},
		{
			description: "positive: named builds are made first",
			conf:        "@build old v1.0\na | BUILD=old SOCKETS=4 | A1-1 | 1\n",
			name:        "x",
			expected: outcome{cmds: []string{
				`BUILD=old ENGINE_REF=v1.0 ./build.sh`,
				`OUT_ROOT=OUT/a OVERRIDE="BUILD=old SOCKETS=4" ROWS="A1-1" RUNS=1 PROFILE=0 ./pass.sh`,
				`./bin/ieload report -dir OUT/a -csv OUT/a/results.csv -summary OUT/a/summary.md`,
			}},
		},
		{
			description: "positive: a build with a policy; boundary: one without builds as before",
			conf:        "@build old v1.0\n@build new v1.1 climb\na | BUILD=new | A1-1 | 1\n",
			name:        "x",
			expected: outcome{cmds: []string{
				`BUILD=old ENGINE_REF=v1.0 ./build.sh`,
				`BUILD=new ENGINE_REF=v1.1 POLICY=climb ./build.sh`,
				`OUT_ROOT=OUT/a OVERRIDE="BUILD=new" ROWS="A1-1" RUNS=1 PROFILE=0 ./pass.sh`,
				`./bin/ieload report -dir OUT/a -csv OUT/a/results.csv -summary OUT/a/summary.md`,
			}},
		},
		{
			description: "negative: a build with five words",
			conf:        "@build new v1.1 climb queue\na | BUILD=new | A1-1 | 1\n",
			name:        "x",
			expected:    outcome{err: "x.conf:1: want @build NAME COMMIT [POLICY]"},
		},
		{
			description: "negative: a policy that is not a word",
			conf:        "@build new v1.1 -X\na | BUILD=new | A1-1 | 1\n",
			name:        "x",
			expected:    outcome{err: `x.conf:1: bad policy "-X"`},
		},
		{
			description: "negative: a build without its commit",
			conf:        "@build old\na | BUILD=old | A1-1 | 1\n",
			name:        "x",
			expected:    outcome{err: "x.conf:1: want @build NAME COMMIT"},
		},
		{
			description: "negative: an unknown directive",
			conf:        "@bulid old v1.0\na | BUILD=old | A1-1 | 1\n",
			name:        "x",
			expected:    outcome{err: "x.conf:1: want @build NAME COMMIT"},
		},
		{
			description: "negative: a variant uses a build that is not named",
			conf:        "@build old v1.0\na | BUILD=odl | A1-1 | 1\n",
			name:        "x",
			expected:    outcome{err: "no @build line for BUILD=odl"},
		},
		{
			description: "corner: one name for two commits",
			conf:        "@build old v1.0\n@build old v1.1\na | BUILD=old | A1-1 | 1\n",
			name:        "x",
			expected:    outcome{err: "x.conf:2: build old is named twice"},
		},
		{
			description: "corner: two variants with one dir would mix their results",
			conf:        "a | | A1-1 | 1\na | BATCH=1 | A1-1 | 1\n",
			name:        "x",
			expected:    outcome{err: "x.conf:2: dir a is used twice"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "x.conf"), []byte(tc.conf), 0o600); err != nil {
				t.Fatal(err)
			}
			cmds, stderr, err := dryRun(t, dir, tc.name)
			if (err == nil) != (tc.expected.cmds != nil) {
				t.Fatalf("err = %v, stderr %q", err, stderr)
			}
			if !strings.Contains(stderr, tc.expected.err) {
				t.Errorf("stderr %q does not contain %q", stderr, tc.expected.err)
			}
			if !slices.Equal(cmds, tc.expected.cmds) {
				t.Errorf("commands:\n%s\nwant:\n%s", strings.Join(cmds, "\n"), strings.Join(tc.expected.cmds, "\n"))
			}
		})
	}
}

// TestCheckPolicy runs lib.sh's check of the policy that an engine is linked with.
func TestCheckPolicy(t *testing.T) {
	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("no bash")
	}
	old := t.TempDir() // an engine without policies
	if err := os.WriteFile(filepath.Join(old, "engine.go"), []byte("package icmpengine\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	three := t.TempDir() // one with three, as 2f2b862
	if err := os.WriteFile(filepath.Join(three, "policy.go"), []byte("package icmpengine\n\nvar autoPolicy string\n\n"+
		"func f() {\n\tswitch autoPolicy {\n\tcase \"\", \"queue\":\n\tcase \"standing\":\n\tcase \"climb\":\n\t}\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const here = "../.." // has only the one that won
	tests := []struct {
		description, dir, policy string
		expected                 string // part of the error; empty for none
	}{
		{"positive: queue", three, "queue", ""},
		{"positive: standing", three, "standing", ""},
		{"positive: climb", three, "climb", ""},
		{"negative: a policy that this engine lacks", three, "foo", `no policy "foo"`},
		{"boundary: the start of a name", three, "clim", `no policy "clim"`},
		{"corner: this engine, which has no choice", here, "standing", "no policies to choose from"},
		{"corner: an engine without policies", old, "queue", "no policies to choose from"},
	}
	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			out, err := exec.Command(bash, "-c", `source ./lib.sh; check_policy "$1" "$2"`, "bash", tc.dir, tc.policy).CombinedOutput()
			if (err == nil) != (tc.expected == "") || !strings.Contains(string(out), tc.expected) {
				t.Errorf("err = %v, output %q; expected %q", err, out, tc.expected)
			}
		})
	}
}

// TestExperimentFiles checks the experiments in the repository: each parses,
// uses rows of the matrix, and has a document, and each document has its conf.
func TestExperimentFiles(t *testing.T) {
	const docs = "../../docs/experiments"
	names := func(glob, ext string) []string {
		files, err := filepath.Glob(glob)
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, f := range files {
			if n := strings.TrimSuffix(filepath.Base(f), ext); n != "README" {
				out = append(out, n)
			}
		}
		return out
	}
	confs, mds := names("experiments/*.conf", ".conf"), names(docs+"/*.md", ".md")
	if len(confs) == 0 || !slices.Equal(confs, mds) {
		t.Errorf("conf files %v, documents %v: want the same names", confs, mds)
	}
	index, err := os.ReadFile(docs + "/README.md")
	if err != nil {
		t.Fatal(err)
	}
	rowsRE := regexp.MustCompile(`ROWS="([^"]*)"`)
	for _, name := range confs {
		t.Run("positive: "+name, func(t *testing.T) {
			cmds, stderr, err := dryRun(t, "experiments", name)
			if err != nil {
				t.Fatalf("%v: %s", err, stderr)
			}
			for _, c := range cmds {
				m := rowsRE.FindStringSubmatch(c)
				if m == nil {
					continue // a report
				}
				for id := range strings.FieldsSeq(m[1]) {
					if _, ok := FindRow(id); !ok {
						t.Errorf("no row %s in the matrix", id)
					}
				}
			}
			if !strings.Contains(string(index), "("+name+".md)") {
				t.Errorf("docs/experiments/README.md does not link %s.md", name)
			}
		})
	}
}
