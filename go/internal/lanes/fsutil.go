package lanes

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/Get-Sybers/DX_DFIR/go/internal/run"
)

// readTail returns up to n filtered trailing lines of a (possibly large) log
// file: it reads only the last maxBytes, strips redraw noise, collapses runs of
// duplicate lines to "line (xN)", and keeps only lines likely to carry signal.
func readTail(path string, n, maxBytes int) []string {
	// O_NOFOLLOW: a watched output/log file is never legitimately a symlink, so
	// refuse to open (and render) one a compromised tool may have planted at a host
	// file. ELOOP => nil (no tail), same as any unreadable file.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil
	}
	if fi.Size() > int64(maxBytes) {
		_, _ = f.Seek(-int64(maxBytes), 2) // from end
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	var lines []string
	for sc.Scan() {
		t := run.Sanitise(sc.Text())
		if t == "" || !keepLine(t) {
			continue
		}
		lines = append(lines, t)
	}
	lines = collapseDuplicates(lines)
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return lines
}

// keepLine filters a tool log to the lines an operator actually needs on a long
// run — names of plugins/parsers, percentages, errors/warnings — and drops the
// banner/redraw noise that would recreate the firehose.
func keepLine(s string) bool {
	l := strings.ToLower(s)
	for _, kw := range []string{
		"error", "fail", "warn", "traceback", "exception",
		"plugin", "parser", "%", "scan", "extract", "process", "complete",
		"symbol", "no ", "skip",
	} {
		if strings.Contains(l, kw) {
			return true
		}
	}
	return false
}

// collapseDuplicates folds each run of one line to that line and its count.
func collapseDuplicates(in []string) []string {
	var out []string
	for len(in) > 0 {
		n := 1
		for n < len(in) && in[n] == in[0] {
			n++
		}
		line := in[0]
		if n > 1 {
			line = fmt.Sprintf("%s  (x%d)", line, n)
		}
		out, in = append(out, line), in[n:]
	}
	return out
}

// walkOpt narrows a counting walk.
type walkOpt func(path string) bool

// withParentNamed keeps only files whose parent directory has the given name.
func withParentNamed(name string) walkOpt {
	return func(path string) bool { return filepath.Base(filepath.Dir(path)) == name }
}

// countFilesMatching counts the regular files under root (any depth) whose
// base name satisfies match and every opt, never descending into a
// `_`-prefixed directory (a lane's staging area). A missing root counts zero.
func countFilesMatching(root string, match func(name string) bool, opts ...walkOpt) int {
	n := 0
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if path != root && strings.HasPrefix(d.Name(), "_") {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || !match(d.Name()) {
			return nil
		}
		for _, o := range opts {
			if !o(path) {
				return nil
			}
		}
		n++
		return nil
	})
	return n
}

// countFilesNamed counts the files under root (any depth) called exactly name.
func countFilesNamed(root, name string) int {
	return countFilesMatching(root, func(n string) bool { return n == name })
}

// largestFileMatching returns the size (bytes) of the largest file under root
// (any depth) whose name satisfies match — plaso's "still alive" heartbeat
// (the growing .plaso db).
func largestFileMatching(root string, match func(name string) bool) int64 {
	var largest int64
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !match(d.Name()) {
			return nil
		}
		if fi, err := d.Info(); err == nil && fi.Size() > largest {
			largest = fi.Size()
		}
		return nil
	})
	return largest
}

// newestFileMatching returns the most recently modified file under root (any
// depth) whose name satisfies match, or "".
func newestFileMatching(root string, match func(name string) bool) string {
	var newest string
	var newestMod int64 = -1
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !match(d.Name()) {
			return nil
		}
		if fi, err := d.Info(); err == nil && fi.ModTime().UnixNano() > newestMod {
			newestMod = fi.ModTime().UnixNano()
			newest = path
		}
		return nil
	})
	return newest
}
