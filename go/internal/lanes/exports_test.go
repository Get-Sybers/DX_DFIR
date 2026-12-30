package lanes

import (
	"archive/zip"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Get-Sybers/DX_DFIR/go/internal/model"
	"github.com/Get-Sybers/DX_DFIR/go/internal/repo"
)

// TestVelociraptorLaneRunsInDx: the lane needs no Ansible, saves the rows below
// the collection's folder, and says which export it could not read.
func TestVelociraptorLaneRunsInDx(t *testing.T) {
	root := t.TempDir()
	in := filepath.Join(root, "in")
	export := func(name string, members ...[2]string) {
		if err := os.MkdirAll(in, 0o755); err != nil {
			t.Fatal(err)
		}
		f, err := os.Create(filepath.Join(in, name))
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		zw := zip.NewWriter(f)
		for _, m := range append(members, [2]string{"hunt_info.json", "{}"}) {
			w, err := zw.Create(m[0])
			if err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(w, m[1]); err != nil {
				t.Fatal(err)
			}
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
	}
	run := func() model.Update {
		spec, _ := SpecByName("velociraptor")
		job := &Job{Repo: &repo.Repo{Root: root}, Ansible: "/no/ansible", Runs: []LaneRun{
			{Spec: spec, InputDirs: []string{in}, InputCount: 9, Collection: "case-a"},
		}}
		var last model.Update
		for u := range job.Execute(context.Background()) {
			last = u
		}
		return last
	}

	export("H.1-summary.zip", [2]string{"results/All Linux.Sys.Users.json", `{"User":"root","FlowId":"F.1.H","ClientId":"C.1","Fqdn":"web01"}` + "\n"})
	touch(t, filepath.Join(in, "notes.txt"), 1) // no export: neither counted nor an error
	u := run()
	if l := u.Snapshot.Lanes[0]; u.Err != nil || l.State != model.Done || l.Done != 1 || l.Total != 1 {
		t.Errorf("lane %+v, %v", l, u.Err)
	}
	if _, err := os.Stat(filepath.Join(root, "data_store", "processed", "velociraptor", "case-a", "web01-C.1", "F.1.H", "Linux.Sys.Users.jsonl")); err != nil {
		t.Error(err)
	}

	export("H.2-summary.zip", [2]string{"results/All Linux.Sys.Users.csv", "User\n"})
	u = run()
	if l := u.Snapshot.Lanes[0]; u.Err == nil || l.State != model.Failed || l.Done != 1 || l.Total != 2 || len(l.Fails) != 1 || !strings.Contains(l.Fails[0], "H.2-summary.zip") {
		t.Errorf("with an export of CSV alone: lane %+v, %v", l, u.Err)
	}
}
