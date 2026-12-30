package collection

import (
	"archive/zip"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Get-Sybers/DX_DFIR/go/internal/identify"
)

const (
	webUAC = "uac-web01-C.1-F.1.H.zip"
	dbUAC  = "uac-db02-C.2-F.1.H.zip"
)

// writeHunt writes a hunt of Linux.Triage.UAC over two Linux clients and one
// that returned nothing.
func writeHunt(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zw := zip.NewWriter(f)
	add := func(name, content string) {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, content); err != nil {
			t.Fatal(err)
		}
	}
	add("hunt_info.json", `{"hunt_id":"H.1"}`)
	for _, c := range []string{"web01-C.1", "db02-C.2", "win03-C.3"} {
		_, client, _ := strings.Cut(c, "-")
		add(c+"/client_info.json", `{"client_id":"`+client+`"}`)
		add(c+"/collection_context.json", `{"session_id":"F.1.H"}`)
		if client == "C.3" {
			continue
		}
		add(c+"/results/Linux.Triage.UAC%2FAll Matches Metadata.json", `{"SourceFile":"/etc/hostname","Size":5,"Modified":"2025-03-04T05:06:07Z"}`+"\n")
		add(c+"/uploads/auto/etc/hostname", c)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
}

// shippedTaxonomy gives a repository the taxonomy dx is shipped with.
func shippedTaxonomy(t *testing.T) (string, *identify.Taxonomy) {
	t.Helper()
	repo := t.TempDir()
	taxonomy, err := filepath.Abs(filepath.Join("..", "..", "..", "evidence-taxonomy"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(taxonomy, filepath.Join(repo, "evidence-taxonomy")); err != nil {
		t.Fatal(err)
	}
	tax, err := identify.Load(repo)
	if err != nil {
		t.Fatal(err)
	}
	return repo, tax
}

// TestSortSplitsAHunt: a sort files the export into velociraptor/ as it is and
// writes each of its hosts into UAC/, where the lanes, and the next sort, take
// it for a UAC collection.
func TestSortSplitsAHunt(t *testing.T) {
	repo, tax := shippedTaxonomy(t)
	if _, err := Register(repo, "case", "", "manual", nil); err != nil {
		t.Fatal(err)
	}
	root, _ := collectionDir(repo, "case")
	writeHunt(t, filepath.Join(root, "from the hunt", "whatever.bin"))

	written := []string{filepath.Join("UAC", webUAC), filepath.Join("UAC", dbUAC)}
	dry, err := SortInto(repo, "case", true, nil)
	if err != nil || !slices.Equal(dry.Exports.Written, written) {
		t.Fatalf("dry run: %+v, %v", dry.Exports, err)
	}
	if entries, _ := os.ReadDir(filepath.Join(root, "UAC")); len(entries) > 0 {
		t.Fatalf("a dry run writes %v", entries)
	}

	noted := map[string]string{}
	res, err := SortInto(repo, "case", false, func(item, subdir, how, action string) { noted[item] = subdir + " " + action })
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(res.Moved["velociraptor"], []string{"whatever.bin"}) || !slices.Equal(res.Exports.Written, written) || len(res.Exports.Skipped) > 0 {
		t.Errorf("sorted %+v", res)
	}
	if noted[webUAC] != "UAC written" || noted[dbUAC] != "UAC written" {
		t.Errorf("noted %v", noted)
	}
	for _, rel := range written {
		if lane, how := tax.Classify(filepath.Join(root, rel)); lane != "UAC" || how != "magic" {
			t.Errorf("%s is filed under %s by %s", rel, lane, how)
		}
	}
	db, err := openWriteDB(repo)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, rel := range written {
		if !fileRowExists(db, "case", rel) {
			t.Errorf("the registry has no %s", rel)
		}
	}
	entries, err := os.ReadDir(filepath.Join(root, "UAC"))
	if err != nil || len(entries) != 2 {
		t.Errorf("UAC/ holds %v (%v), want the two collections and nothing unfinished", entries, err)
	}

	again, err := SortInto(repo, "case", false, nil)
	if err != nil || again.MovedCount() > 0 || len(again.Exports.Written)+len(again.Exports.Skipped) > 0 {
		t.Errorf("a second sort: %+v, %v", again, err)
	}
}

// TestSplitExportsOfLooseEvidence: `dx process` without a collection reads
// data_store/raw/, which no sort goes over.
func TestSplitExportsOfLooseEvidence(t *testing.T) {
	repo := t.TempDir()
	raw := filepath.Join(repo, "data_store", "raw")
	if res := SplitExports(repo, nil); len(res.Written)+len(res.Skipped) > 0 {
		t.Errorf("nothing staged: %+v", res)
	}
	writeHunt(t, filepath.Join(raw, "velociraptor", "H.1.zip"))
	if res := SplitExports(repo, nil); len(res.Written) != 2 || len(res.Skipped) > 0 {
		t.Errorf("a loose hunt: %+v", res)
	}
	if _, err := os.Stat(filepath.Join(raw, "UAC", webUAC)); err != nil {
		t.Error(err)
	}
}

// TestSplitExportsWantsTheWholeHunt: the summary of a UAC hunt has rows and no
// files. That is said, unless the hunt itself is there too.
func TestSplitExportsWantsTheWholeHunt(t *testing.T) {
	repo := t.TempDir()
	dir := filepath.Join(repo, "data_store", "raw", "velociraptor")
	summary := func(name, artefact string) {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		f, err := os.Create(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		zw := zip.NewWriter(f)
		for member, content := range map[string]string{"hunt_info.json": `{"hunt_id":"H.1"}`, "results/All " + artefact: ""} {
			w, err := zw.Create(member)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(w, content); err != nil {
				t.Fatal(err)
			}
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
	}
	summary("H.2-summary.zip", "Linux.Sys.Users.json") // collects no files: nothing is missing
	if res := SplitExports(repo, nil); len(res.Written)+len(res.Skipped) > 0 {
		t.Errorf("the summary of another artefact: %+v", res)
	}
	summary("H.1-summary.zip", "Linux.Triage.UAC%2FUploads.json")
	summary("csv-H.1-summary.zip", "Linux.Triage.UAC%2FUploads.csv")
	res := SplitExports(repo, nil)
	if len(res.Skipped) != 2 || res.Skipped[0][0] != "H.1-summary.zip" || !strings.Contains(res.Skipped[0][1], "whole hunt") {
		t.Errorf("the summaries alone: %+v", res)
	}
	writeHunt(t, filepath.Join(dir, "H.1.zip"))
	if res := SplitExports(repo, nil); len(res.Written) != 2 || len(res.Skipped) > 0 {
		t.Errorf("with the whole hunt beside them: %+v", res)
	}
}

// TestSplitExportsStaysInTheLane: the lane may be a link that whoever staged
// the evidence made; nothing is written through it.
func TestSplitExportsStaysInTheLane(t *testing.T) {
	repo := t.TempDir()
	raw, outside := filepath.Join(repo, "data_store", "raw"), t.TempDir()
	writeHunt(t, filepath.Join(raw, "velociraptor", "H.1.zip"))
	if err := os.Symlink(outside, filepath.Join(raw, "UAC")); err != nil {
		t.Fatal(err)
	}
	res := SplitExports(repo, nil)
	if len(res.Written) > 0 || len(res.Skipped) != 2 || !strings.Contains(res.Skipped[0][1], "symlink") {
		t.Errorf("through a link: %+v", res)
	}
	if entries, _ := os.ReadDir(outside); len(entries) > 0 {
		t.Errorf("written outside: %v", entries)
	}
}
