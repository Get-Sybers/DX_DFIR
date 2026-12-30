package velociraptor

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const (
	webID = `,"FlowId":"F.1.H","ClientId":"C.762ddadf36b1070e","Fqdn":"web01.corp.example"}` + "\n"
	dbID  = `,"FlowId":"F.1.H","ClientId":"C.4f8af95fdf5153be","Fqdn":"db02.corp.example"}` + "\n"
)

// saved reads every file under dir by its path.
func saved(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		rel, _ := filepath.Rel(dir, p)
		out[rel] = string(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func save(t *testing.T, path, out string, force bool) int {
	t.Helper()
	n, err := open(t, path).WriteResults(out, filepath.Join(filepath.Dir(out), "work"), force)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// huntOf is a hunt of ordinary artefacts over two clients: without its folders
// it is the summary. Generic.Forensic.Timeline has two unnamed sources, and
// Velociraptor writes all its rows once for each.
func huntOf() (hunt, summary [][2]string) {
	flow := func(client string) string { return `{"client_id":"` + client + `","session_id":"F.1.H"}` }
	summary = [][2]string{
		{"hunt_info.json", `{"hunt_id":"H.1"}`},
		{"results/All Generic.Forensic.Timeline.json", `{"OSPath":"/a"` + dbID + `{"OSPath":"/a"` + webID + `{"OSPath":"/b"` + webID},
		{"results/All Generic.Forensic.Timeline.json", `{"OSPath":"/a"` + dbID + `{"OSPath":"/a"` + webID + `{"OSPath":"/b"` + webID},
		{"results/All Linux.Network.Netstat%2FTCP4.json", `{"Fqdn":"own column","State":"Listening"` + webID},
		{"results/All Linux.Sys.Services.json", ""},
	}
	hunt = append(slices.Clone(summary),
		[2]string{db + "client_info.json", dbInfo},
		[2]string{db + "collection_context.json", flow("C.4f8af95fdf5153be")},
		[2]string{db + "results/Generic.Forensic.Timeline.json", `{"OSPath":"/a"}` + "\n"},
		[2]string{db + "results/Linux.Sys.Services.json", ""},
		[2]string{web + "client_info.json", webInfo},
		[2]string{web + "collection_context.json", flow("C.762ddadf36b1070e")},
		[2]string{web + "results/Generic.Forensic.Timeline.json", `{"OSPath":"/a"}` + "\n" + `{"OSPath":"/b"}` + "\n"},
		[2]string{web + "results/Generic.Forensic.Timeline.json", `{"OSPath":"/a"}` + "\n" + `{"OSPath":"/b"}` + "\n"},
		[2]string{web + "results/Linux.Network.Netstat%2FTCP4.json", `{"Fqdn":"own column","State":"Listening"}` + "\n"},
	)
	return hunt, summary
}

func TestWriteResults(t *testing.T) {
	hunt, summary := huntOf()
	const timeline, netstat = "F.1.H/Generic.Forensic.Timeline.jsonl", "F.1.H/Linux.Network.Netstat%2FTCP4.jsonl"

	out := filepath.Join(t.TempDir(), "out")
	if n := save(t, writeZip(t, "H.1.zip", hunt...), out, false); n != 3 {
		t.Errorf("a hunt gives %d files, want 3", n)
	}
	want := map[string]string{
		db + timeline:  `{"OSPath":"/a"}` + "\n",
		web + timeline: `{"OSPath":"/a"}` + "\n" + `{"OSPath":"/b"}` + "\n",
		web + netstat:  `{"Fqdn":"own column","State":"Listening"}` + "\n",
	}
	check := func(what string, got map[string]string) {
		t.Helper()
		if len(got) != len(want) {
			t.Errorf("%s: %d files, want %d: %v", what, len(got), len(want), got)
		}
		for path, rows := range want {
			if got[path] != rows {
				t.Errorf("%s: %s holds %q, want %q", what, path, got[path], rows)
			}
		}
	}
	check("the hunt", saved(t, out))

	// the summary of a hunt that is there already adds nothing
	if n := save(t, writeZip(t, "H.1-summary.zip", summary...), out, false); n != 0 {
		t.Errorf("the summary writes %d files again", n)
	}
	check("the hunt and its summary", saved(t, out))

	// on its own it gives the same files, and each row says whose it is
	out = filepath.Join(t.TempDir(), "out")
	if n := save(t, writeZip(t, "H.1-summary.zip", summary...), out, false); n != 3 {
		t.Errorf("a summary gives %d files, want 3", n)
	}
	want = map[string]string{
		db + timeline:  `{"OSPath":"/a"` + dbID,
		web + timeline: `{"OSPath":"/a"` + webID + `{"OSPath":"/b"` + webID,
		web + netstat:  `{"Fqdn":"own column","State":"Listening"` + webID,
	}
	check("the summary", saved(t, out))
	if left := saved(t, filepath.Join(filepath.Dir(out), "work")); len(left) > 0 {
		t.Errorf("unfinished files are left: %v", left)
	}

	// a file that is there stays, but for force
	if err := os.WriteFile(filepath.Join(out, web, netstat), []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	save(t, writeZip(t, "s.zip", summary...), out, false)
	if got := saved(t, out)[web+netstat]; got != "mine" {
		t.Errorf("a second run wrote over a file: %q", got)
	}
	if n := save(t, writeZip(t, "s.zip", summary...), out, true); n != 3 {
		t.Errorf("force writes %d files, want 3", n)
	}
	check("force", saved(t, out))
}

// TestOneFolderForAClient: a hunt names a client by its hostname and a summary
// by its FQDN, and both are the same host.
func TestOneFolderForAClient(t *testing.T) {
	_, summary := huntOf()
	out := filepath.Join(t.TempDir(), "out")
	short := "web01-C.762ddadf36b1070e"
	if err := os.MkdirAll(filepath.Join(out, short), 0o755); err != nil {
		t.Fatal(err)
	}
	save(t, writeZip(t, "s.zip", summary...), out, false)
	for path := range saved(t, out) {
		if strings.HasPrefix(path, "web01.corp") {
			t.Errorf("%s: the client has the folder %s", path, short)
		}
	}
}

func TestWriteResultsSaysWhatItCannotRead(t *testing.T) {
	info := [2]string{"hunt_info.json", "{}"}
	for name, c := range map[string]struct {
		member [2]string
		want   string
	}{
		"CSV alone":        {[2]string{"results/All Linux.Sys.Users.csv", "User\nroot\n"}, "CSV"},
		"a row cut short":  {[2]string{"results/All Linux.Sys.Users.json", `{"User":"ro`}, "row 1"},
		"a row of no host": {[2]string{"results/All Linux.Sys.Users.json", `{"User":"root"}`}, "no client"},
		"rows out of turn": {[2]string{"results/All Linux.Sys.Users.json", `{"a":1` + webID + `{"a":1` + dbID + `{"a":2` + webID}, "stand together"},
	} {
		x := open(t, writeZip(t, "x.zip", info, c.member))
		dir := t.TempDir()
		if _, err := x.WriteResults(filepath.Join(dir, "out"), filepath.Join(dir, "work"), false); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want an error with %q", name, err, c.want)
		}
	}
}
