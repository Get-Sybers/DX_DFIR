package collection

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/Get-Sybers/DX_DFIR/go/internal/fsx"
)

// These tests sort against the repo's REAL evidence taxonomy, so the
// host_folders / host_content flags the lanes carry are what is exercised.

var (
	evtx  = []byte("ElfFile\x00 rest of a Windows event log")
	pcapB = []byte{0xa1, 0xb2, 0xc3, 0xd4, 0x02, 0x00}
	ul    = []byte{0x00, 0x10, 0x00, 0x00, 0x11, 0x00, 0x00, 0x00, 0x01} // a tracev3 segment
)

// realTaxonomyRepo is a scratch repo root carrying the repo's evidence-taxonomy.
func realTaxonomyRepo(t *testing.T) string {
	t.Helper()
	repo := t.TempDir()
	src := filepath.Join("..", "..", "..", "evidence-taxonomy")
	dst := filepath.Join(repo, "evidence-taxonomy")
	if err := os.MkdirAll(dst, 0o755); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".yml") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dst, e.Name()), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return repo
}

func put(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

// tree lists every regular file and symlink under root, slash-separated.
func tree(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		out = append(out, filepath.ToSlash(rel))
		return nil
	})
	sort.Strings(out)
	return out
}

func wantFiles(t *testing.T, root string, rels ...string) {
	t.Helper()
	for _, rel := range rels {
		if !fsx.IsRegularFile(filepath.Join(root, filepath.FromSlash(rel))) {
			t.Errorf("missing %s; tree:\n  %s", rel, strings.Join(tree(t, root), "\n  "))
		}
	}
}

func noFiles(t *testing.T, root string, rels ...string) {
	t.Helper()
	for _, rel := range rels {
		if fsx.Exists(filepath.Join(root, filepath.FromSlash(rel))) {
			t.Errorf("%s should not exist", rel)
		}
	}
}

// A dropped host folder moves into its lane whole, its layout kept; a loose
// log is grouped into a host folder; standalone evidence is filed flat as
// before; and a second sort moves nothing.
func TestSortKeepsHostFolders(t *testing.T) {
	repo := realTaxonomyRepo(t)
	dz := filepath.Join(repo, "data_store", "raw", "sort", "case1")
	root := filepath.Join(repo, "data_store", "raw", "collections", "case1")

	// a Linux host: a root tree with its logs, rotations and other host files
	put(t, filepath.Join(dz, "lin01", "var", "log", "audit", "audit.log"), []byte("type=EXECVE msg=audit(1.0:1): argc=1\n"))
	put(t, filepath.Join(dz, "lin01", "var", "log", "audit", "audit.log.1"), []byte("type=EXECVE msg=audit(0.9:1): argc=1\n"))
	put(t, filepath.Join(dz, "lin01", "var", "log", "syslog.2.gz"), []byte{0x1f, 0x8b, 0x08, 0x00})
	put(t, filepath.Join(dz, "lin01", "srv", "backup", "audit.log"), []byte("a second audit.log, elsewhere in the tree\n"))
	put(t, filepath.Join(dz, "lin01", "etc", "hostname"), []byte("lin01\n"))
	put(t, filepath.Join(dz, "lin01", "home", "u", "notes.txt"), []byte("host content, not standalone\n"))
	// a Windows host: its logs at their own path
	put(t, filepath.Join(dz, "win01", "Windows", "System32", "winevt", "Logs", "Security.evtx"), evtx)
	put(t, filepath.Join(dz, "win01", "Windows", "System32", "winevt", "Logs", "System.evtx"), evtx)
	// a macOS unified-log bundle: a folder the macOS lane reads whole
	put(t, filepath.Join(dz, "mac01.logarchive", "Persist", "0000000000000001.tracev3"), ul)
	put(t, filepath.Join(dz, "mac01.logarchive", "Info.plist"), []byte("<plist/>"))
	// loose at the root: a log (no host folder) and a capture
	put(t, filepath.Join(dz, "Security.evtx"), append([]byte(nil), append(evtx, '!')...))
	put(t, filepath.Join(dz, "cap.pcap"), pcapB)
	// a mixed folder (a capture beside a log) is no host folder: file by file,
	// its log grouped under the folder's name
	put(t, filepath.Join(dz, "case", "x.evtx"), evtx)
	put(t, filepath.Join(dz, "case", "cap2.pcap"), pcapB)

	sr, err := SortInto(repo, "case1", false, nil)
	if err != nil {
		t.Fatalf("sort: %v", err)
	}
	wantFiles(t, root,
		"logs/linux/lin01/var/log/audit/audit.log",
		"logs/linux/lin01/var/log/audit/audit.log.1",
		"logs/linux/lin01/var/log/syslog.2.gz",
		"logs/linux/lin01/srv/backup/audit.log",
		"logs/linux/lin01/etc/hostname",
		"logs/linux/lin01/home/u/notes.txt",
		"logs/winevt/win01/Windows/System32/winevt/Logs/Security.evtx",
		"logs/winevt/win01/Windows/System32/winevt/Logs/System.evtx",
		"logs/macOS/mac01.logarchive/Persist/0000000000000001.tracev3",
		"logs/macOS/mac01.logarchive/Info.plist",
		"logs/winevt/case1/Security.evtx",
		"logs/winevt/case/x.evtx",
		"pcaps/cap.pcap",
		"pcaps/cap2.pcap",
	)
	noFiles(t, root, "lin01", "win01", "mac01.logarchive", "case", "Security.evtx", "cap.pcap")
	if len(sr.Renamed) != 0 || len(sr.Skipped) != 0 {
		t.Errorf("first sort: renamed=%v skipped=%v, want none", sr.Renamed, sr.Skipped)
	}
	if got := sr.Moved["logs/linux"]; len(got) != 1 || got[0] != "lin01/" {
		t.Errorf("logs/linux moves = %v, want the host folder whole", got)
	}

	// a second sort finds everything filed
	before := tree(t, root)
	sr2, err := SortInto(repo, "case1", false, nil)
	if err != nil {
		t.Fatalf("re-sort: %v", err)
	}
	if sr2.MovedCount() != 0 || len(sr2.Skipped) != 0 || len(sr2.Renamed) != 0 {
		t.Errorf("re-sort: moved=%v skipped=%v renamed=%v, want nothing", sr2.Moved, sr2.Skipped, sr2.Renamed)
	}
	if after := tree(t, root); strings.Join(after, "\n") != strings.Join(before, "\n") {
		t.Errorf("re-sort changed the tree:\nbefore %v\nafter  %v", before, after)
	}
}

// Host folders already filed by hand are left as they stand (even holding
// files no lane claims, and empty directories); a stray log at a host lane's
// root, or a rotation an older sort put in other_raw_data, is grouped into the
// collection's host folder.
func TestSortLeavesFiledHostsAlone(t *testing.T) {
	repo := realTaxonomyRepo(t)
	root := filepath.Join(repo, "data_store", "raw", "collections", "c2")
	put(t, filepath.Join(root, "logs", "linux", "lin02", "var", "log", "messages"), []byte("Nov 28 host kernel: hi\n"))
	put(t, filepath.Join(root, "logs", "linux", "lin02", "random.bin"), []byte{0, 1, 2})
	put(t, filepath.Join(root, "logs", "linux", "lin02", "cap.pcap"), pcapB) // the host's own capture stays with it
	if err := os.MkdirAll(filepath.Join(root, "logs", "linux", "lin02", "var", "log", "journal"), 0o755); err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(root, "logs", "linux", "auth.log"), []byte("sshd[1]: Accepted\n"))
	put(t, filepath.Join(root, "other_raw_data", "audit.log.1"), []byte("type=EXECVE\n")) // an older sort's rotation

	if _, err := SortInto(repo, "c2", false, nil); err != nil {
		t.Fatalf("sort: %v", err)
	}
	wantFiles(t, root,
		"logs/linux/lin02/var/log/messages",
		"logs/linux/lin02/random.bin",
		"logs/linux/lin02/cap.pcap",
		"logs/linux/c2/auth.log",
		"logs/linux/c2/audit.log.1",
	)
	if !fsx.IsDir(filepath.Join(root, "logs", "linux", "lin02", "var", "log", "journal")) {
		t.Error("an empty directory inside a host folder was pruned")
	}
	noFiles(t, root, "logs/linux/auth.log", "pcaps/cap.pcap", "other_raw_data/random.bin", "other_raw_data/audit.log.1")
}

// No file is dropped on a clash: the same bytes are a duplicate left in place
// and said so; different bytes are filed under a free name and reported; a
// dropped host folder whose host is already filed merges into it.
func TestSortCollisions(t *testing.T) {
	repo := realTaxonomyRepo(t)
	root := filepath.Join(repo, "data_store", "raw", "collections", "c3")
	put(t, filepath.Join(root, "pcaps", "same.pcap"), pcapB)
	put(t, filepath.Join(root, "pcaps", "diff.pcap"), pcapB)
	put(t, filepath.Join(root, "logs", "linux", "lin01", "var", "log", "syslog"), []byte("old syslog\n"))

	put(t, filepath.Join(root, "drop", "same.pcap"), pcapB)
	put(t, filepath.Join(root, "drop", "diff.pcap"), append(append([]byte(nil), pcapB...), 0xff))
	put(t, filepath.Join(root, "lin01", "var", "log", "syslog"), []byte("new syslog\n"))
	put(t, filepath.Join(root, "lin01", "var", "log", "auth.log"), []byte("sshd[1]: Accepted\n"))

	sr, err := SortInto(repo, "c3", false, nil)
	if err != nil {
		t.Fatalf("sort: %v", err)
	}
	wantFiles(t, root,
		"pcaps/same.pcap",
		"drop/same.pcap", // the duplicate stays where it was
		"pcaps/diff.pcap",
		"pcaps/diff~2.pcap",
		"logs/linux/lin01/var/log/syslog",
		"logs/linux/lin01/var/log/syslog~2",
		"logs/linux/lin01/var/log/auth.log",
	)
	if b, _ := os.ReadFile(filepath.Join(root, "logs", "linux", "lin01", "var", "log", "syslog~2")); string(b) != "new syslog\n" {
		t.Errorf("syslog~2 = %q, want the dropped copy", b)
	}
	if len(sr.Skipped) != 1 || sr.Skipped[0][0] != filepath.Join("drop", "same.pcap") ||
		!strings.Contains(sr.Skipped[0][1], "identical copy already at pcaps/same.pcap") {
		t.Errorf("skipped = %v, want drop/same.pcap as an identical copy", sr.Skipped)
	}
	renamed := map[string]string{}
	for _, r := range sr.Renamed {
		renamed[filepath.ToSlash(r[0])] = r[1]
	}
	if renamed["drop/diff.pcap"] != "pcaps/diff~2.pcap" ||
		renamed["lin01/var/log/syslog"] != "logs/linux/lin01/var/log/syslog~2" || len(renamed) != 2 {
		t.Errorf("renamed = %v", sr.Renamed)
	}
	noFiles(t, root, "lin01")
}

// A move never writes through a symlink planted inside a lane: a host folder
// that is a link out of the collection refuses the drop, which stays put.
func TestSortRefusesSymlinkedHostFolder(t *testing.T) {
	repo := realTaxonomyRepo(t)
	root := filepath.Join(repo, "data_store", "raw", "collections", "c4")
	outside := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "logs", "linux"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "logs", "linux", "lin03")); err != nil {
		t.Fatal(err)
	}
	put(t, filepath.Join(root, "lin03", "var", "log", "syslog"), []byte("x\n"))

	sr, err := SortInto(repo, "c4", false, nil)
	if err != nil {
		t.Fatalf("sort: %v", err)
	}
	if entries, _ := os.ReadDir(outside); len(entries) != 0 {
		t.Errorf("sort wrote through the symlink: %v", entries)
	}
	wantFiles(t, root, "lin03/var/log/syslog")
	if len(sr.Skipped) != 1 || !strings.Contains(sr.Skipped[0][1], "not a real directory") {
		t.Errorf("skipped = %v, want the refused move", sr.Skipped)
	}
}

// A dry run plans the same moves and changes nothing on disk.
func TestSortDryRunHostFolders(t *testing.T) {
	repo := realTaxonomyRepo(t)
	root := filepath.Join(repo, "data_store", "raw", "collections", "c5")
	put(t, filepath.Join(root, "win01", "Windows", "System32", "winevt", "Logs", "Security.evtx"), evtx)
	put(t, filepath.Join(root, "Application.evtx"), evtx)
	before := tree(t, root)
	sr, err := SortInto(repo, "c5", true, nil)
	if err != nil {
		t.Fatalf("dry run: %v", err)
	}
	if got := sr.Moved["logs/winevt"]; len(got) != 2 {
		t.Errorf("dry run planned %v, want the host folder and the loose log", got)
	}
	if after := tree(t, root); strings.Join(after, "\n") != strings.Join(before, "\n") {
		t.Errorf("dry run changed the tree: %v", after)
	}
}

// Promoting a dropzone folder files a loose host-lane log into the
// collection's host folder, and a root file whose name a hand-staged file
// already holds is never dropped: the same bytes are reported and left, other
// bytes are filed under a free name.
func TestPromoteHostLogsAndClashes(t *testing.T) {
	repo := realTaxonomyRepo(t)
	dz := filepath.Join(repo, "data_store", "raw", "sort", "p1")
	root := filepath.Join(repo, "data_store", "raw", "collections", "p1")
	put(t, filepath.Join(dz, "Security.evtx"), evtx)
	put(t, filepath.Join(dz, "pcaps", "same.pcap"), pcapB)
	put(t, filepath.Join(dz, "same.pcap"), pcapB)
	put(t, filepath.Join(dz, "pcaps", "diff.pcap"), pcapB)
	put(t, filepath.Join(dz, "diff.pcap"), append(append([]byte(nil), pcapB...), 0xff))

	actions := map[string]string{}
	if _, err := Register(repo, "p1", dz, "manual", func(item, _, how, action string) {
		actions[item] = action + " " + how
	}); err != nil {
		t.Fatalf("promote: %v", err)
	}
	wantFiles(t, root,
		"logs/winevt/p1/Security.evtx",
		"pcaps/same.pcap",
		"same.pcap",
		"pcaps/diff.pcap",
		"pcaps/diff~2.pcap",
	)
	noFiles(t, root, "logs/winevt/Security.evtx", "diff.pcap")
	if !strings.HasPrefix(actions["same.pcap"], "skip identical copy already at pcaps/same.pcap") {
		t.Errorf("same.pcap reported %q, want a skipped identical copy", actions["same.pcap"])
	}
	if !strings.HasPrefix(actions["diff.pcap"], "moved") {
		t.Errorf("diff.pcap reported %q, want moved", actions["diff.pcap"])
	}
}
