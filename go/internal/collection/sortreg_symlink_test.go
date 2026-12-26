package collection

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// TestSafeLaneDest_RefusesSymlinkedLaneDir guards the arbitrary-write primitive:
// a lane subdir that is a symlink out of the collection must never be written
// through (it would turn `dx sort` into a host write, e.g. into /etc/cron.d).
func TestSafeLaneDest_RefusesSymlinkedLaneDir(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir() // stands in for /etc/cron.d

	// A normal, real lane subdir is fine.
	if err := os.MkdirAll(filepath.Join(root, "pcaps"), 0o755); err != nil {
		t.Fatal(err)
	}
	dest, err := safeLaneDest(root, "pcaps", "capture.pcap")
	if err != nil {
		t.Fatalf("real lane dir rejected: %v", err)
	}
	if want := filepath.Join(root, "pcaps", "capture.pcap"); dest != want {
		t.Errorf("dest = %q, want %q", dest, want)
	}

	// Replace the lane subdir with a symlink pointing outside the collection.
	if err := os.RemoveAll(filepath.Join(root, "pcaps")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "pcaps")); err != nil {
		t.Fatal(err)
	}
	if _, err := safeLaneDest(root, "pcaps", "capture.pcap"); err == nil {
		t.Fatal("symlinked lane dir was NOT refused — arbitrary-write primitive is open")
	} else if !strings.Contains(err.Error(), "symlink") {
		t.Errorf("unexpected refusal reason: %v", err)
	}
}

// TestPromoteStaysInsideTheCollection: a dropzone folder can hold a link where
// the folder above a lane goes, a file with a lane's name and a named pipe. None
// takes the promotion out of the collection, or stops it.
func TestPromoteStaysInsideTheCollection(t *testing.T) {
	repo, outside := t.TempDir(), t.TempDir()
	stageTaxonomy(t, repo)
	staged := filepath.Join(dropzoneRoot(repo), "case")
	touch(t, filepath.Join(staged, "a.evtx"))
	touch(t, filepath.Join(staged, "b.mem"))
	touch(t, filepath.Join(staged, "c.pcap"))
	touch(t, filepath.Join(staged, "memory"))
	if err := os.Symlink(outside, filepath.Join(staged, "logs")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(staged, "pipe"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Register(repo, "case", staged, "manual", nil); err != nil {
		t.Fatalf("the promotion stopped: %v", err)
	}
	if entries, err := os.ReadDir(outside); err != nil || len(entries) != 0 {
		t.Errorf("written outside the collection: %v (%v)", entries, err)
	}
	root := filepath.Join(collectionsRoot(repo), "case")
	for _, rel := range []string{"a.evtx", "b.mem", "pcaps/c.pcap", "other_raw_data/memory"} {
		if _, err := os.Lstat(filepath.Join(root, rel)); err != nil {
			t.Errorf("%s is not where it belongs: %v", rel, err)
		}
	}
}

// TestLinkMakesNoLaneThroughALink: a tree outside the repository is registered
// where it lies, and gets its lane dirs there, but none through a link in it.
func TestLinkMakesNoLaneThroughALink(t *testing.T) {
	repo, external, outside := t.TempDir(), t.TempDir(), t.TempDir()
	stageTaxonomy(t, repo)
	if err := os.Symlink(outside, filepath.Join(external, "logs")); err != nil {
		t.Fatal(err)
	}
	if _, err := Register(repo, "case", external, "manual", nil); err != nil {
		t.Fatal(err)
	}
	if entries, err := os.ReadDir(outside); err != nil || len(entries) != 0 {
		t.Errorf("made outside the tree: %v (%v)", entries, err)
	}
	if fi, err := os.Stat(filepath.Join(external, "pcaps")); err != nil || !fi.IsDir() {
		t.Errorf("the other lanes are not made: %v", err)
	}
}

func TestSafeLaneDest_RefusesTraversalName(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "pcaps"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"../evil", "a/b", "..", "."} {
		if _, err := safeLaneDest(root, "pcaps", bad); err == nil {
			t.Errorf("name %q was accepted; want refusal", bad)
		}
	}
}
