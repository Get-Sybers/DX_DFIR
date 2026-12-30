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
		"slopmop":        {"slopmop"},
		"slop":           {"slopmop"},
		"slopMop":        {"slopmop"}, // the tool's own spelling
		"signatures":     {"signatures"},
		"godfir-toolz":   {"gowindowlicker", "godaemonhunter"},
		"all":            {"zeek", "gowindowlicker", "godaemonhunter", "anamnesis", "plaso", "slopmop", "velociraptor", "signatures"},
		"velociraptor":   {"velociraptor"},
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
	// the detection lane too: its sub-tool trees sit under the collection
	// (godfir_signatures_out_dir is detections{{ dxdfir_scope }})
	d, _ := SpecByName("signatures")
	if got := d.outDir("/r", "case-a"); got != filepath.Join("/r", "data_store", "processed", "detections", "case-a") {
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
	// a UAC collection: the image names the item after the archive and the
	// storage file after the item (<item>/<item>.plaso)
	touch(t, p("log2timeline", "case-a", "uac-web01-linux-20260101000000.tar.gz", "uac-web01-linux-20260101000000.tar.gz.plaso"), 9)
	touch(t, p("log2timeline", "case-a", "uac-web01-linux-20260101000000.tar.gz", "log2timeline.jsonl"), 3)

	touch(t, p("slopmop", "case-a", "img", "findings.json"), 3)
	touch(t, p("slopmop", "case-a", "img", "slopmop.jsonl"), 3)
	touch(t, p("slopmop", "case-a", "img2", "knowledge.db"), 3) // still running: no records yet

	// detections/<collection>/<sub-tool>/<item>/ — the layout group_vars writes
	touch(t, p("detections", "case-a", "suricata", "cap1", "suricata.jsonl"), 3)
	touch(t, p("detections", "case-a", "hayabusa", "HOST01", "hayabusa.jsonl"), 3)
	touch(t, p("detections", "case-a", "yara", "img.E01", "scan.jsonl"), 3)
	// the scan over a UAC collection, and yara over loose files
	touch(t, p("detections", "case-a", "yara", "uac-web01-linux-20260101000000.tar.gz", "scan.jsonl"), 3)
	touch(t, p("detections", "case-a", "yara", "notes", "yara.jsonl"), 3)
	// zircolite's records over a Linux host and a UAC collection: one sub-tool
	touch(t, p("detections", "case-a", "zircolite", "lin01", "zircolite.jsonl"), 3)
	touch(t, p("detections", "case-a", "zircolite", "uac-web01-linux-20260101000000.tar.gz", "zircolite.jsonl"), 3)
	// another case's detections are not this run's
	touch(t, p("detections", "case-b", "suricata", "cap9", "suricata.jsonl"), 3)

	// staging is never counted
	touch(t, p("_extracted", "case-a", "img.E01", "export", "Windows", "gore.jsonl"), 3)
	touch(t, p("windowlicker", "case-a", "_extracted", "x", "goevtx.jsonl"), 3)

	want := map[string]int{
		"zeek": 1, "gowindowlicker": 3, "godaemonhunter": 2, "anamnesis": 2, "plaso": 2, "slopmop": 1, "signatures": 5,
	}
	for name, n := range want {
		s, _ := SpecByName(name)
		if got := s.countDone(s.outDir(root, "case-a")); got != n {
			t.Errorf("%s: done = %d, want %d", name, got, n)
		}
		// a loose run counts from the leaf, where the scoped folders also sit
		if got := s.countDone(s.outDir(root, "")); got != n {
			t.Errorf("%s (leaf): done = %d, want %d", name, got, n)
		}
	}
	// a scoped detection run counts its own collection's sub-tools only
	if ds, _ := SpecByName("signatures"); ds.countDone(ds.outDir(root, "case-b")) != 1 {
		t.Errorf("signatures (case-b): done = %d, want 1 (suricata only)", ds.countDone(ds.outDir(root, "case-b")))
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

// plaso, slopmop and signatures read the UAC lane (the images read each collection),
// so a UAC scope selects them and a UAC collection counts in plaso's and slopmop's
// denominator — once, the archive and never its acquisition-log sidecar.
func TestUACFeedsPlasoSlopmopAndSignatures(t *testing.T) {
	for _, name := range []string{"godaemonhunter", "plaso", "slopmop", "signatures"} {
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
	ss, _ := SpecByName("slopmop")
	for _, s := range []Spec{ps, ss} {
		if got := s.countInputs([]string{uac}); got != 4 {
			t.Errorf("%s counts %d UAC inputs, want 4 (the archives, not the .log)", s.Name, got)
		}
	}
	// the images still count as before
	disk := t.TempDir()
	touch(t, filepath.Join(disk, "img.E01"), 1)
	touch(t, filepath.Join(disk, "img.E02"), 1) // a segment of img.E01
	for _, s := range []Spec{ps, ss} {
		if got := s.countInputs([]string{disk}); got != 1 {
			t.Errorf("%s counts %d disk inputs, want 1", s.Name, got)
		}
	}
}
