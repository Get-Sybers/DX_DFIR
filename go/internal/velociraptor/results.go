package velociraptor

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// WriteResults saves the rows of the export as JSON Lines, as Velociraptor
// wrote them, one file for each artefact a flow ran on a client:
//
//	<out>/<hostname>-<clientID>/<flowID>/<artefact>.jsonl
//
// The rows of a summary go to the same files as those of the whole hunt, by the
// client and the flow each one names. A file that is there stays, but for force.
// Files are written in work and moved when they are whole, so work has to be on
// the file system of out. It returns how many files it wrote.
func (x *Export) WriteResults(out, work string, force bool) (int, error) {
	if x.csvOnly {
		return 0, errors.New("the results are CSV alone: export them as JSON")
	}
	s := &saver{out: out, work: work, force: force, folders: map[string]string{}}
	s.had, _ = os.ReadDir(out) // none before the first run
	for _, h := range x.Hosts {
		for _, r := range h.results {
			if r.file.UncompressedSize64 == 0 {
				continue
			}
			if err := s.saveMember(h, r); err != nil {
				return s.written, err
			}
		}
	}
	// A hunt has the rows of all clients once more; a summary has only them.
	if len(x.Hosts) == 0 {
		seen := map[string]bool{}
		for _, r := range x.combined {
			if seen[r.artefact] { // as Host.add: one source each time, all rows
				continue
			}
			seen[r.artefact] = true
			if err := s.saveCombined(r); err != nil {
				return s.written, err
			}
		}
	}
	return s.written, nil
}

// saver writes the files of one export.
type saver struct {
	out, work string
	force     bool
	written   int
	had       []os.DirEntry     // the folders that were in out
	folders   map[string]string // the folder of each client
}

// path is where the rows of an artefact go. A client whose folder is there under
// another name keeps it: a hunt calls it by the hostname, a summary by the FQDN.
func (s *saver) path(host, client, flow, artefact string) string {
	if _, ok := s.folders[client]; !ok {
		for _, e := range s.had {
			if strings.HasSuffix(e.Name(), "-"+client) {
				host = e.Name()
			}
		}
		s.folders[client] = host
	}
	return filepath.Join(s.out, s.folders[client], flow, fileName(artefact)+".jsonl")
}

// wants reports whether the file is to be written.
func (s *saver) wants(path string) bool {
	_, err := os.Lstat(path)
	return s.force || err != nil
}

func (s *saver) saveMember(h *Host, r result) error {
	path := s.path(h.Name, h.Client, h.Flow, r.artefact)
	if !s.wants(path) {
		return nil
	}
	in, err := r.file.Open()
	if err != nil {
		return fmt.Errorf("%s: %w", r.file.Name, err)
	}
	defer in.Close()
	tmp, err := s.create()
	if err != nil {
		return err
	}
	if _, err := io.Copy(tmp, in); err != nil {
		discard(tmp)
		return fmt.Errorf("%s: %w", r.file.Name, err)
	}
	return s.keep(tmp, path)
}

// saveCombined deals the rows of all clients out to a file for each. Those of a
// client stand together, so one file is open at a time.
func (s *saver) saveCombined(r result) error {
	type owner struct{ ClientID, FlowID, Fqdn string }
	var (
		cur  owner
		path string
		tmp  *os.File // nil while the rows of cur are there already
	)
	done := map[owner]bool{}
	finish := func() error {
		if tmp == nil {
			return nil
		}
		f := tmp
		tmp = nil
		return s.keep(f, path)
	}
	err := eachRow(r.file, func(line []byte) error {
		var o owner
		if err := json.Unmarshal(line, &o); err != nil {
			return err
		}
		if o.ClientID == "" {
			return errors.New("the row names no client")
		}
		if o != cur {
			if err := finish(); err != nil {
				return err
			}
			if done[o] {
				return fmt.Errorf("the rows of %s do not stand together", o.ClientID)
			}
			cur, done[o] = o, true
			client := safeName(o.ClientID)
			path = s.path(safeName(hostName(o.Fqdn, o.ClientID)), client, safeName(o.FlowID), r.artefact)
			if s.wants(path) {
				var err error
				if tmp, err = s.create(); err != nil {
					return err
				}
			}
		}
		if tmp == nil {
			return nil
		}
		_, err := fmt.Fprintf(tmp, "%s\n", line)
		return err
	})
	if err != nil {
		if tmp != nil {
			discard(tmp)
		}
		return err
	}
	return finish()
}

func (s *saver) create() (*os.File, error) {
	if err := os.MkdirAll(s.work, 0o755); err != nil {
		return nil, err
	}
	return os.CreateTemp(s.work, "rows-*")
}

// keep moves a finished file to its place, readable as any output of a lane is.
func (s *saver) keep(tmp *os.File, path string) error {
	err := tmp.Chmod(0o644)
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.MkdirAll(filepath.Dir(path), 0o755)
	}
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		os.Remove(tmp.Name())
		return err
	}
	s.written++
	return nil
}

func discard(tmp *os.File) {
	tmp.Close()
	os.Remove(tmp.Name())
}

var unsafeInFile = regexp.MustCompile(`[^A-Za-z0-9._% -]+`)

// fileName is the artefact as a file name. The %2F before its source stays, and
// so do the spaces one can have: both are part of what it is called.
func fileName(artefact string) string {
	return strings.TrimLeft(unsafeInFile.ReplaceAllString(artefact, "_"), ".")
}
