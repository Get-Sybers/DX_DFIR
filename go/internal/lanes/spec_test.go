package lanes

import (
	"os"
	"path/filepath"
	"testing"
)

func touch(t *testing.T, path string, size int) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, make([]byte, size), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestResolveNamesAliasesAndGroups(t *testing.T) {
	cases := map[string][]string{
		"zeek":           {"zeek"},
		"gowindowlicker": {"gowindowlicker"},
		"evtx":           {"gowindowlicker"}, // the retired lane name
		"windowlicker":   {"gowindowlicker"}, // the image alias
		"lick":           {"gowindowlicker"},
		"godaemonhunter": {"godaemonhunter"},
		"daemonhunter":   {"godaemonhunter"},
		"hunt":           {"godaemonhunter"},
		"anamnesis":      {"anamnesis"},
		"memory":         {"anamnesis"},
		"plaso":          {"plaso"},
		"log2timeline":   {"plaso"},
		"signatures":     {"signatures"},
		"godfir-toolz":   {"gowindowlicker", "godaemonhunter"},
		"all":            {"zeek", "gowindowlicker", "godaemonhunter", "anamnesis", "plaso", "signatures"},
	}
	for word, want := range cases {
		got, ok := Resolve(word)
		if !ok {
			t.Fatalf("%q: not a lane word", word)
		}
		if len(got) != len(want) {
			t.Fatalf("%q: got %v, want %v", word, got, want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("%q: got %v, want %v", word, got, want)
			}
		}
	}
	if _, ok := Resolve("my-case"); ok {
		t.Fatal("a collection name resolved as a lane")
	}
	for _, s := range Specs {
		if _, ok := SpecByName(s.Name); !ok {
			t.Fatalf("%s: SpecByName misses its own name", s.Name)
		}
	}
}

func TestOutDirScopesToTheCollection(t *testing.T) {
	s, _ := SpecByName("gowindowlicker")
	if got := s.outDir("/r", ""); got != filepath.Join("/r", "data_store", "processed", "windowlicker") {
		t.Fatal(got)
	}
	if got := s.outDir("/r", "case-a"); got != filepath.Join("/r", "data_store", "processed", "windowlicker", "case-a") {
		t.Fatal(got)
	}
	// the detection lane nests the collection under each sub-tool: its dir is always the leaf
	d, _ := SpecByName("signatures")
	if got := d.outDir("/r", "case-a"); got != filepath.Join("/r", "data_store", "processed", "detections") {
		t.Fatal(got)
	}
}

// The done markers each tool writes, counted at any depth of the
// processed/<tool>/[<collection>/]<host>/… tree — never inside staging.
func TestCountDoneReadsTheToolLeafLayout(t *testing.T) {
	root := t.TempDir()
	p := func(parts ...string) string {
		return filepath.Join(append([]string{root, "data_store", "processed"}, parts...)...)
	}

	touch(t, p("zeek", "case-a", "cap1", "conn.json"), 3)
	touch(t, p("zeek", "case-a", "cap1", "zeek.jsonl"), 3)
	touch(t, p("zeek", "case-a", "cap2", "conn.json"), 3) // still running: no index yet

	// flat: one <subtool>/<asset-id>.jsonl per (parser, evidence asset)
	touch(t, p("windowlicker", "case-a", "goevtx", "HOST01.jsonl"), 3)
	touch(t, p("windowlicker", "case-a", "gore", "img.E01.jsonl"), 3)
	touch(t, p("windowlicker", "case-a", "goese", "img.E01.jsonl"), 3)      // one flat file per asset, not per table
	touch(t, p("windowlicker", "case-a", "gomft", "img.E01.jsonl.part"), 3) // being written — not counted

	// daemonhunter: Layer-2 records flat; the Layer-1 knowledge store stays per-item
	touch(t, p("daemonhunter", "case-a", "knowledge", "srv.E01", "etc_os-release", "gohost.jsonl"), 3)
	touch(t, p("daemonhunter", "case-a", "gojournal", "srv.E01.jsonl"), 3)

	touch(t, p("anamnesis", "case-a", "dump.raw", "plugins", "processes.jsonl"), 3)
	touch(t, p("anamnesis", "case-a", "dump.raw", "plugins", "net.jsonl"), 3)
	touch(t, p("anamnesis", "case-a", "dump.raw", "anamnesis.log"), 3)

	touch(t, p("log2timeline", "case-a", "img.E01", "img.E01.plaso"), 9)
	touch(t, p("log2timeline", "case-a", "img.E01", "log2timeline.jsonl"), 3)
	touch(t, p("log2timeline", "case-a", "img.E01", "timeline.jsonl"), 3)
	touch(t, p("log2timeline", "case-a", "img2.E01", "img2.E01.plaso"), 40) // still running
	// a UAC collection, timelined from its stage under a dot-free item name
	touch(t, p("log2timeline", "case-a", "uac-web01-linux-20260101000000_tar_gz", "uac-web01-linux-20260101000000_tar_gz.plaso"), 9)
	touch(t, p("log2timeline", "case-a", "uac-web01-linux-20260101000000_tar_gz", "log2timeline.jsonl"), 3)

	touch(t, p("detections", "suricata", "case-a", "cap1", "suricata.jsonl"), 3)
	touch(t, p("detections", "hayabusa", "case-a", "HOST01", "hayabusa.jsonl"), 3)
	touch(t, p("detections", "yara", "case-a", "img.E01", "scan.jsonl"), 3)
	// yara over a staged UAC collection: one target per collection
	touch(t, p("detections", "yara", "case-a", "uac-web01-linux-20260101000000_tar_gz", "yara.jsonl"), 3)

	// staging is never counted
	touch(t, p("_extracted", "case-a", "img.E01", "export", "Windows", "gore.jsonl"), 3)
	touch(t, p("windowlicker", "case-a", "_extracted", "x", "goevtx.jsonl"), 3)
	touch(t, p("log2timeline", "case-a", "_uac", "uac-x_tar", "log2timeline.jsonl"), 3)

	want := map[string]int{
		"zeek": 1, "gowindowlicker": 3, "godaemonhunter": 2, "anamnesis": 2, "plaso": 2, "signatures": 4,
	}
	for name, n := range want {
		s, _ := SpecByName(name)
		if got := s.countDone(s.outDir(root, "case-a"), "case-a"); got != n {
			t.Errorf("%s: done = %d, want %d", name, got, n)
		}
		// a loose run counts from the leaf, where the scoped folders also sit
		if got := s.countDone(s.outDir(root, ""), ""); got != n {
			t.Errorf("%s (leaf): done = %d, want %d", name, got, n)
		}
	}
	// the plaso heartbeat follows the biggest storage file, wherever it sits
	ps, _ := SpecByName("plaso")
	if got := largestFileMatching(ps.outDir(root, "case-a"), func(n string) bool { return filepath.Ext(n) == ".plaso" }); got != 40 {
		t.Errorf("plaso heartbeat = %d, want 40", got)
	}
	if got := activeLog(ps, ps.outDir(root, "case-a")); got != "" {
		t.Errorf("plaso active log = %q, want none written yet", got)
	}
	as, _ := SpecByName("anamnesis")
	if got := filepath.Base(activeLog(as, as.outDir(root, "case-a"))); got != "anamnesis.log" {
		t.Errorf("anamnesis active log = %q", got)
	}
}

func TestCountFilesMatchingCountsRegularFilesOnly(t *testing.T) {
	root := t.TempDir()
	touch(t, filepath.Join(root, "a", "x.jsonl"), 1)
	touch(t, filepath.Join(root, "b", "y.jsonl"), 1)
	if err := os.Symlink(filepath.Join(root, "a", "x.jsonl"), filepath.Join(root, "b", "link.jsonl")); err != nil {
		t.Skip("symlinks unavailable:", err)
	}
	if got := countFilesMatching(root, func(n string) bool { return filepath.Ext(n) == ".jsonl" }); got != 2 {
		t.Fatalf("got %d, want 2 (a symlink is not a done marker)", got)
	}
}

// plaso and signatures read the UAC lane (through its stage), so a UAC scope
// selects them and a UAC collection counts in plaso's denominator — once, the
// archive and never its acquisition-log sidecar.
func TestUACFeedsPlasoAndSignatures(t *testing.T) {
	for _, name := range []string{"godaemonhunter", "plaso", "signatures"} {
		s, _ := SpecByName(name)
		found := false
		for _, sub := range s.InputSubdirs {
			found = found || sub == "UAC"
		}
		if !found {
			t.Errorf("%s does not read the UAC lane: %v", name, s.InputSubdirs)
		}
	}

	uac := t.TempDir()
	for _, f := range []string{
		"uac-web01-linux-20260101000000.tar.gz", "uac-web01-linux-20260101000000.log",
		"uac-db01-linux-20260101000000.tar", "uac-mac01-macos-20260101000000.zip",
		"nested/uac-old-linux-20250101000000.tgz",
	} {
		touch(t, filepath.Join(uac, f), 1)
	}
	ps, _ := SpecByName("plaso")
	if got := ps.countInputs([]string{uac}); got != 4 {
		t.Errorf("plaso counts %d UAC inputs, want 4 (the archives, not the .log)", got)
	}
	// the images still count as before
	disk := t.TempDir()
	touch(t, filepath.Join(disk, "img.E01"), 1)
	touch(t, filepath.Join(disk, "img.E02"), 1) // a segment of img.E01
	if got := ps.countInputs([]string{disk}); got != 1 {
		t.Errorf("plaso counts %d disk inputs, want 1", got)
	}
}
