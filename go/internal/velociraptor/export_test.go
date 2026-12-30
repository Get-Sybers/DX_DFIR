package velociraptor

import (
	"archive/zip"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The members and rows below are those of exports that a server of Velociraptor
// 0.76.5 made of two Linux clients, cut down.
const (
	web = "web01.corp.example-C.762ddadf36b1070e/"
	db  = "db02.corp.example-C.4f8af95fdf5153be/"

	webInfo = `{"client_id":"C.762ddadf36b1070e","hostname":"web01.corp.example","fqdn":"web01.corp.example"}`
	webFlow = `{"client_id":"C.762ddadf36b1070e","session_id":"F.DCQGRU33QQCKQ.H"}`
	dbInfo  = `{"client_id":"C.4f8af95fdf5153be","hostname":"db02.corp.example"}`
	dbFlow  = `{"client_id":"C.4f8af95fdf5153be","session_id":"F.DCQGRU33QQCKQ.H"}`

	matches = `{"Type":"Glob","SourceFile":"/etc/passwd","Size":69,"Created":"0001-01-01T00:00:00Z","Changed":"2026-12-30T13:51:02Z","Modified":"2024-01-02T03:04:05Z","LastAccessed":"2026-12-30T13:51:37Z","Accessor":"auto","Data":{"Globs":["/**"]}}
{"Type":"Glob","SourceFile":"/usr/bin/su","Size":72000,"Created":null,"Changed":"no time","Modified":"2025-03-04T05:06:07Z","LastAccessed":"2026-12-30T13:51:37Z"}
{"Type":"Glob","SourceFile":"/home/bob/.bash_history","Size":27,"Modified":"2025-03-04T05:06:07Z"}
{"Type":"Glob","SourceFile":"/etc/systemd/system/dev-disk\\x2devil.service","Size":30,"Modified":"2025-03-04T05:06:07Z"}
{"Type":"Glob","SourceFile":"/etc/a\nb","Size":1,"Modified":"2025-03-04T05:06:07Z"}
`
	uploads = `{"SourceFile":"/etc/passwd","FileSize":69,"Modified":"2024-01-02T03:04:05Z","LastAccessed":"2026-12-30T13:51:37Z","Changed":"2026-12-30T13:51:02Z","Details":{"Stat":{"Mode":420,"ModeStr":"-rw-r--r--"}}}
`
	passwd = "root:x:0:0:root:/root:/bin/bash\n"
)

// uacHost is the members of one client that Linux.Triage.UAC ran on.
func uacHost(folder, info, flow string) [][2]string {
	return [][2]string{
		{folder + "client_info.json", info},
		{folder + "collection_context.json", flow},
		{folder + "results/Linux.Triage.UAC%2FSearchGlobs.json", `{"Rule":"Etc/x","Glob":"/etc/**"}` + "\n"},
		{folder + "results/Linux.Triage.UAC%2FAll Matches Metadata.json", matches},
		{folder + "results/Linux.Triage.UAC%2FUploads.json", uploads},
		{folder + "uploads/auto/etc/passwd", passwd},
		{folder + "uploads/auto/home/bob/%2Ebash_history", "curl http://198.51.100.7/x\n"},
		{folder + "uploads/auto/etc/systemd/system/dev-disk%5Cx2devil.service", "[Service]\n"},
		{folder + "uploads/auto/etc/100%25%3A we%2Ard%3F näme%7C.conf", "x\n"},
		{folder + "uploads/auto/%2E%2E/%2E%2E%2Fescape", "x\n"},
		{folder + "uploads.json", "{}\n"},
	}
}

// writeZip writes an export; every member has the time of the export.
func writeZip(t *testing.T, name string, members ...[2]string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zw := zip.NewWriter(f)
	for _, m := range members {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: m[0], Method: zip.Deflate, Modified: time.Date(2026, 12, 30, 13, 53, 50, 0, time.UTC)})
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
	return path
}

func open(t *testing.T, path string) *Export {
	t.Helper()
	x, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { x.Close() })
	return x
}

// lockedExport is a zip whose one member, data.zip, is encrypted.
func lockedExport(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "H.1_locked.zip")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zw := zip.NewWriter(f)
	w, err := zw.CreateRaw(&zip.FileHeader{Name: "data.zip", Flags: 1, Method: 99, CompressedSize64: 1, UncompressedSize64: 1})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestIsExport(t *testing.T) {
	text := filepath.Join(t.TempDir(), "H.zip")
	if err := os.WriteFile(text, []byte("PK\x03\x04 hunt_info.json"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		path string
		want bool
	}{
		"a hunt":              {writeZip(t, "a", append([][2]string{{"hunt_info.json", "{}"}}, uacHost(web, webInfo, webFlow)...)...), true},
		"a summary":           {writeZip(t, "a", [2]string{"hunt_info.json", "{}"}, [2]string{"results/All Linux.Sys.Users.json", ""}), true},
		"one collection":      {writeZip(t, "a", uacHost("", webInfo, webFlow)...), true},
		"a client's folder":   {writeZip(t, "a", uacHost(web, webInfo, webFlow)...), true},
		"one with a password": {lockedExport(t), true},
		"any zip":             {writeZip(t, "H.1.zip", [2]string{"results/a.json", "{}"}, [2]string{"uploads/auto/etc/passwd", ""}, [2]string{"a/b/client_info.json", ""}), false},
		"a data.zip as it is": {writeZip(t, "a", [2]string{"data.zip", ""}), false},
		"no zip":              {text, false},
	} {
		if got := IsExport(c.path); got != c.want {
			t.Errorf("%s: IsExport = %v, want %v", name, got, c.want)
		}
	}
	if _, err := Open(lockedExport(t)); !errors.Is(err, ErrLocked) {
		t.Errorf("a locked export opens with %v, want ErrLocked", err)
	}
}

// TestHosts: each client is a host of its own, called by its folder, or by its
// own words where the export is one collection; so is each flow of a client.
func TestHosts(t *testing.T) {
	names := func(x *Export) string {
		var out []string
		for _, h := range x.Hosts {
			out = append(out, h.UACName())
		}
		return strings.Join(out, " ")
	}
	const webZip, dbZip = "uac-web01.corp.example-C.762ddadf36b1070e-F.DCQGRU33QQCKQ.H.zip", "uac-db02.corp.example-C.4f8af95fdf5153be-F.DCQGRU33QQCKQ.H.zip"

	hunt := [][2]string{{"hunt_info.json", "{}"}, {"results/All Linux.Triage.UAC%2FUploads.json", uploads}}
	hunt = append(append(hunt, uacHost(web, webInfo, webFlow)...), uacHost(db, dbInfo, dbFlow)...)
	if got := names(open(t, writeZip(t, "H.1.zip", hunt...))); got != webZip+" "+dbZip {
		t.Errorf("a hunt has %q", got)
	}
	if got := names(open(t, writeZip(t, "x.zip", uacHost("", webInfo, webFlow)...))); got != webZip {
		t.Errorf("one collection is %q, want the name the hunt gives it", got)
	}
	twice := append(uacHost(web, webInfo, webFlow), uacHost(web, webInfo, strings.Replace(webFlow, "F.DCQ", "F.EEE", 1))...)
	x := open(t, writeZip(t, "x.zip", twice...))
	if got := names(x); got != webZip+" "+strings.Replace(webZip, "F.DCQ", "F.EEE", 1) || len(x.Hosts[0].uploads) != len(x.Hosts[1].uploads) {
		t.Errorf("two flows of a client are %q", got)
	}
	odd := open(t, writeZip(t, "x.zip", uacHost("..%2F a b/", `{}`, `{"session_id":"../../F.1"}`)...))
	if got := names(odd); got != filepath.Base(got) || strings.ContainsAny(got, " /") {
		t.Errorf("a hostile name is %q", got)
	}
}

// TestHasUAC: only the uploads of the UAC artefact are a UAC collection, also
// under the name a server gives its own copy.
func TestHasUAC(t *testing.T) {
	custom := uacHost(web, webInfo, webFlow)
	for i := range custom {
		custom[i][0] = strings.Replace(custom[i][0], "Linux.Triage", "Custom.Linux.Triage", 1)
	}
	for name, c := range map[string]struct {
		members [][2]string
		want    bool
	}{
		"UAC":              {uacHost(web, webInfo, webFlow), true},
		"a copy of it":     {custom, true},
		"nothing uploaded": {uacHost(web, webInfo, webFlow)[:5], false},
		"another artefact": {[][2]string{{web + "client_info.json", webInfo}, {web + "results/Windows.Triage.Targets%2FUploads.json", uploads}, {web + "uploads/auto/C%3A/x", "x"}}, false},
	} {
		x := open(t, writeZip(t, "x.zip", c.members...))
		if got := len(x.Hosts) == 1 && x.Hosts[0].HasUAC(); got != c.want {
			t.Errorf("%s: HasUAC = %v, want %v", name, got, c.want)
		}
	}
}

// TestWriteUAC: the collection is laid out as gomount reads one, with the
// files as they were on the host.
func TestWriteUAC(t *testing.T) {
	x := open(t, writeZip(t, "x.zip", uacHost(web, webInfo, webFlow)...))
	path := filepath.Join(t.TempDir(), "uac.zip")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := x.Hosts[0].WriteUAC(f); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	zr, err := zip.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	held := map[string]string{}
	files := map[string]*zip.File{}
	for _, f := range zr.File {
		r, err := f.Open()
		if err != nil {
			t.Fatalf("%s: %v", f.Name, err)
		}
		b, err := io.ReadAll(r)
		if err != nil {
			t.Fatalf("%s: %v", f.Name, err)
		}
		held[f.Name], files[f.Name] = string(b), f
	}

	for name, want := range map[string]string{
		"[root]/etc/passwd":                  passwd,
		"[root]/home/bob/.bash_history":      "curl http://198.51.100.7/x\n",
		"[root]/etc/100%: we*rd? näme|.conf": "x\n",
		// gomount takes a backslash for a slash: the unit stays in its folder
		"[root]/etc/systemd/system/dev-disk%5Cx2devil.service": "[Service]\n",
		// and no name leaves [root]
		"[root]/%2E%2E/%2E%2E%2Fescape": "x\n",
		"bodyfile/bodyfile.txt": "0|/etc/a\\x0ab|0||||1|0|1741064767|0|0\n" +
			"0|/etc/passwd|0||||69|1798638697|1704164645|1798638662|0\n" +
			"0|/etc/systemd/system/dev-disk\\x2devil.service|0||||30|0|1741064767|0|0\n" +
			"0|/home/bob/.bash_history|0||||27|0|1741064767|0|0\n" +
			"0|/usr/bin/su|0||||72000|1798638697|1741064767|0|0\n",
	} {
		if got, ok := held[name]; !ok || got != want {
			t.Errorf("%s holds %q (%v), want %q", name, got, ok, want)
		}
	}
	if len(held) != 6 {
		t.Errorf("the collection holds %d members, want 6: %v", len(held), held)
	}
	if !strings.HasPrefix(zr.File[0].Name, "[root]/") {
		t.Errorf("the first member is %s: a collection is known by its first ones", zr.File[0].Name)
	}
	p := files["[root]/etc/passwd"]
	if want := time.Date(2024, 1, 2, 3, 4, 5, 0, time.UTC); !p.Modified.Equal(want) || p.Mode() != 0o644 {
		t.Errorf("passwd is of %v, mode %v, want the host's %v, 0644", p.Modified, p.Mode(), want)
	}
}

// TestWriteUACNeedsTheTimes: a timeline without the times of the files would
// look whole and not be.
func TestWriteUACNeedsTheTimes(t *testing.T) {
	members := uacHost(web, webInfo, webFlow)
	x := open(t, writeZip(t, "x.zip", append(members[:3:3], members[5:]...)...))
	if err := x.Hosts[0].WriteUAC(io.Discard); err == nil || !strings.Contains(err.Error(), "JSON") {
		t.Errorf("without the rows WriteUAC says %v", err)
	}
}
