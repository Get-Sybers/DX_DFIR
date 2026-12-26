package lanes

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode"

	"github.com/Get-Sybers/DX_DFIR/go/internal/run"
)

// FuzzReadTail: a tool logs the names of the evidence's files as they are. What
// dx shows of the log is safe to print, no more than was asked for, and counts
// the lines that were there.
func FuzzReadTail(f *testing.F) {
	f.Add([]byte("error: a\nerror: a\nerror: b\n\nbanner\n 10%\r 20%\n"))
	f.Add([]byte("plugin x  (x5)\nplugin x\nplugin x  (x99999999999999999999)\n"))
	f.Add([]byte("scan \x1b]0;t\x07a\x1b[31mb\nscan \x1b\x1b[0m[31m"))
	path := filepath.Join(f.TempDir(), "tool.log")
	f.Fuzz(func(t *testing.T, log []byte) {
		const most, bytes = 3, 128
		if len(log) > 3*bytes {
			return // nothing new in it, and Go takes up to a minute to cut one down
		}
		if err := os.WriteFile(path, log, 0o600); err != nil {
			t.Fatal(err)
		}
		got := readTail(path, most, bytes)
		if len(got) > most {
			t.Errorf("%d lines, asked for %d", len(got), most)
		}
		for _, line := range got {
			if strings.ContainsFunc(line, func(r rune) bool { return !unicode.IsGraphic(r) }) {
				t.Errorf("%q would act on the terminal", line)
			}
		}
		// the same lines, counted by hand
		if len(log) > bytes {
			log = log[len(log)-bytes:]
		}
		var want []string
		runs := 0
		for _, line := range strings.Split(string(log), "\n") {
			line = run.Sanitise(strings.TrimSuffix(line, "\r"))
			switch {
			case line == "" || !keepLine(line):
				continue
			case runs > 0 && want[len(want)-1] == line+times(runs):
				runs++
				want[len(want)-1] = line + times(runs)
				continue
			}
			want, runs = append(want, line), 1
		}
		if want = want[max(0, len(want)-most):]; !slices.Equal(got, want) {
			t.Errorf("%q shows as %q, want %q", log, got, want)
		}
	})
}

func times(n int) string {
	if n == 1 {
		return ""
	}
	return "  (x" + strconv.Itoa(n) + ")"
}
