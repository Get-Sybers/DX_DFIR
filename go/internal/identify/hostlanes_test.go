package identify

import (
	"os"
	"path/filepath"
	"testing"
)

// realTaxonomy loads the repo's own evidence-taxonomy, so the host_folders /
// host_content flags the lanes carry are what is exercised.
func realTaxonomy(t *testing.T) *Taxonomy {
	t.Helper()
	tax, err := LoadFromDir(filepath.Join("..", "..", "..", "evidence-taxonomy"))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	return tax
}

func TestHostLaneFlags(t *testing.T) {
	tax := realTaxonomy(t)
	for _, sub := range []string{"logs/winevt", "logs/linux", "logs/macOS"} {
		if l := tax.LaneFor(sub); l == nil || !l.HostFolders {
			t.Errorf("%s is not a host_folders lane", sub)
		}
	}
	for _, sub := range []string{"pcaps", "disk_images", "VM_files", "memory", "UAC", "mobile"} {
		if l := tax.LaneFor(sub); l == nil || l.HostFolders || l.HostContent {
			t.Errorf("%s must be standalone evidence (neither host_folders nor host_content)", sub)
		}
	}
	if tax.LaneFor("other_raw_data") != nil {
		t.Error("the catch-all has no lane")
	}
}

// A rotated log keeps its lane, but only a log the host lane names in full:
// a compressed capture, image or event log is not one any tool reads.
func TestClassifyRotations(t *testing.T) {
	tax := realTaxonomy(t)
	gz := []byte{0x1f, 0x8b, 0x08, 0x00, 0x00}
	cases := []struct {
		file string
		data []byte
		want string
	}{
		{"audit.log", []byte("type=SYSCALL"), "logs/linux"},
		{"audit.log.1", []byte("type=SYSCALL"), "logs/linux"},
		{"syslog.2.gz", gz, "logs/linux"},
		{"messages-20261128", []byte("Nov 28"), "logs/linux"},
		{"auth.log-2026112801.xz", []byte("x"), "logs/linux"},
		{"wtmp.1", []byte{0}, "logs/linux"},
		{"secure-20261128.gz", gz, "logs/linux"},
		{"capture.pcap.gz", gz, "other_raw_data"},
		{"Security.evtx.gz", gz, "other_raw_data"},
		{"x.tracev3.1", []byte("x"), "other_raw_data"},
		{"notes.1", []byte("x"), "other_raw_data"},
		{"syslog.backup", []byte("x"), "other_raw_data"},
	}
	for _, c := range cases {
		if sub, _ := tax.Classify(mk(t, c.file, c.data)); sub != c.want {
			t.Errorf("Classify(%s) = %q, want %q", c.file, sub, c.want)
		}
	}
}

func TestHostLaneAtAndLaneParents(t *testing.T) {
	tax := realTaxonomy(t)
	for rel, want := range map[string]string{
		"logs/linux":                        "logs/linux",
		"logs/linux/lin01/var/log":          "logs/linux",
		"logs/winevt/win01":                 "logs/winevt",
		filepath.Join("logs", "macOS", "m"): "logs/macOS",
		"logs":                              "",
		"logs/linuxish":                     "",
		"pcaps/x":                           "",
	} {
		got := ""
		if l := tax.HostLaneAt(rel); l != nil {
			got = l.Subdir
		}
		if got != want {
			t.Errorf("HostLaneAt(%s) = %q, want %q", rel, got, want)
		}
	}
	for rel, want := range map[string]bool{
		"logs": true, "logs/linux": true, "other_raw_data": true, "other_raw_data/sql": true,
		"filesystem": true, "lin01": false, "logs/linux/lin01": false, "log": false,
	} {
		if got := tax.IsLaneDirOrParent(rel); got != want {
			t.Errorf("IsLaneDirOrParent(%s) = %v, want %v", rel, got, want)
		}
	}
}

func TestHostLaneForDir(t *testing.T) {
	tax := realTaxonomy(t)
	evtx := []byte("ElfFile\x00")
	pcap := []byte{0xa1, 0xb2, 0xc3, 0xd4, 0x00}
	dir := func(files map[string][]byte) string {
		d := t.TempDir()
		for rel, b := range files {
			p := filepath.Join(d, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, b, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		return d
	}
	cases := []struct {
		name  string
		files map[string][]byte
		want  string
	}{
		{"windows host", map[string][]byte{"Windows/System32/winevt/Logs/Security.evtx": evtx}, "logs/winevt"},
		{"linux root tree with host content",
			map[string][]byte{"var/log/syslog": []byte("x"), "etc/hostname": []byte("h"),
				"home/u/report.pdf": []byte("%PDF-1.7"), "var/lib/x.sqlite": []byte("SQLite format 3\x00")},
			"logs/linux"},
		{"mostly linux, one evtx", map[string][]byte{"var/log/syslog": []byte("x"),
			"var/log/auth.log": []byte("x"), "C/Security.evtx": evtx}, "logs/linux"},
		{"tie goes to precedence", map[string][]byte{"var/log/syslog": []byte("x"), "Security.evtx": evtx}, "logs/winevt"},
		{"a capture beside a log", map[string][]byte{"Security.evtx": evtx, "cap.pcap": pcap}, ""},
		{"an image beside a log", map[string][]byte{"var/log/syslog": []byte("x"), "disk.E01": []byte("EVF\x09\x0d\x0a\xff\x00")}, ""},
		{"a VM export inside", map[string][]byte{"var/log/syslog": []byte("x"), "vm/a.vmx": []byte("x")}, ""},
		{"no logs at all", map[string][]byte{"notes.txt": []byte("x"), "blob.bin": []byte{1}}, ""},
	}
	for _, c := range cases {
		got := ""
		if l := tax.HostLaneForDir(dir(c.files)); l != nil {
			got = l.Subdir
		}
		if got != c.want {
			t.Errorf("%s: HostLaneForDir = %q, want %q", c.name, got, c.want)
		}
	}
}
