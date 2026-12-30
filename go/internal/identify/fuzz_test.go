package identify

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Get-Sybers/DX_DFIR/go/internal/velociraptor"
)

// maxInput is the longest input worth a try: a longer one reaches nothing more,
// and Go takes up to a minute to cut one down that does.
const maxInput = 2048

// shipped loads the taxonomy dx is shipped with.
func shipped(f *testing.F) *Taxonomy {
	f.Helper()
	tax, err := Load(filepath.Join("..", "..", ".."))
	if err != nil {
		f.Fatal(err)
	}
	return tax
}

// FuzzClassify: whoever made the evidence chose its bytes and its name. The
// lane is the first one whose signature the bytes carry, as the taxonomy words
// it, whatever the file is called; only without one does the name decide.
func FuzzClassify(f *testing.F) {
	tax := shipped(f)
	seen := map[string]bool{}
	for _, lane := range tax.Lanes {
		for _, s := range lane.Signatures {
			if s.off >= 0 && s.off <= maxInput && !seen[string(s.pattern)] {
				seen[string(s.pattern)] = true
				f.Add("a.txt", append(make([]byte, s.off), s.pattern...))
			}
		}
	}
	f.Add("disk.DD", []byte("no magic"))
	f.Add("notes", []byte(nil))
	f.Add("doc.zip", []byte("PK\x03\x04[Content_Types].xml"))
	f.Add("app", []byte("PK\x03\x04AndroidManifest.xml"))
	f.Add("syslog", []byte("GET /index.html"))
	f.Add("a.img", append([]byte("koly"), make([]byte, 508)...))
	f.Add("a.vhd", append([]byte("conectix"), make([]byte, 504)...))
	dir := f.TempDir()
	f.Fuzz(func(t *testing.T, name string, data []byte) {
		if len(data) > maxInput || len(name) > 100 || name == "." || name != filepath.Base(name) || !filepath.IsLocal(name) || strings.ContainsRune(name, 0) {
			return // no name of a file
		}
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		defer os.Remove(path)
		subdir, how := tax.Classify(path)
		if again, howAgain := tax.Classify(path); again != subdir || howAgain != how {
			t.Errorf("%q is %s by %s and then %s by %s", name, subdir, how, again, howAgain)
		}
		if want := signedFor(tax, data, path); want != "" {
			if subdir != want || how != "magic" {
				t.Errorf("%q holding %q goes to %s by %s, and its bytes say %s", name, data, subdir, how, want)
			}
			return
		}
		want, wantHow := tax.CatchAll, "catch-all"
		for _, lane := range slices.Backward(tax.Lanes) {
			if slices.ContainsFunc(lane.Ext, func(e string) bool { return strings.HasSuffix(strings.ToLower(name), e) }) {
				want, wantHow = lane.Subdir, "ext"
			}
		}
		if subdir != want || how != wantHow {
			t.Errorf("%q holding %q goes to %s by %s, want %s by %s", name, data, subdir, how, want, wantHow)
		}
	})
}

// signedFor says from the bytes alone which lane has the first signature they
// carry, or "".
func signedFor(tax *Taxonomy, data []byte, path string) string {
	members := map[string]string{
		"special:ooxml": "[Content_Types].xml", "special:odf": "vnd.oasis.opendocument", "special:apk": "AndroidManifest.xml",
	}
	for _, lane := range tax.Lanes {
		for _, s := range lane.Signatures {
			off := s.off
			if off < 0 {
				off += len(data)
			}
			carried := off >= 0 && off+len(s.pattern) <= len(data)
			for i := range s.pattern {
				carried = carried && data[off+i]&s.mask[i] == s.pattern[i]
			}
			switch member, zipped := members[s.Kind]; {
			case zipped:
				carried = carried && bytes.Contains(data, []byte(member))
			case s.Kind == "special:uac-archive":
				carried = carried && isUACArchive(path)
			case s.Kind == "special:velociraptor-export":
				carried = carried && velociraptor.IsExport(path)
			case s.Kind == "special:uac-acquisition-log":
				carried = carried && bytes.HasPrefix(data, []byte("Created by UAC (Unix-like Artifacts Collector)"))
			}
			if carried {
				return lane.Subdir
			}
		}
	}
	return ""
}

// FuzzUACArchive: an archive is a UAC collection by the names of its first
// members, and the same in each container UAC writes.
func FuzzUACArchive(f *testing.F) {
	f.Add("uac.log\nbodyfile/bodyfile.txt\n[root]/etc/hostname")
	f.Add("notes/readme.txt\n[root]/../x\nroot/uac.log")
	f.Add(strings.Repeat("a\n", uacMembers) + "uac.log")
	f.Add("a/\n.\\[root]\\b")
	path := filepath.Join(f.TempDir(), "archive")
	f.Fuzz(func(t *testing.T, list string) {
		if len(list) > maxInput || strings.ContainsRune(list, 0) {
			return
		}
		names := strings.Split(list, "\n")
		var zipped, tarred, gzipped bytes.Buffer
		zw, tw := zip.NewWriter(&zipped), tar.NewWriter(&tarred)
		for _, name := range names {
			if _, err := zw.Create(name); err != nil {
				return // a name no zip can hold
			}
			if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600}); err != nil {
				return // or no tar
			}
		}
		if zw.SetComment(strings.Repeat(" ", 512)) != nil || zw.Close() != nil || tw.Close() != nil {
			t.Fatal("setup: the archives are not written")
		}
		gw := gzip.NewWriter(&gzipped)
		gw.Header.Extra = make([]byte, 512)
		if _, err := gw.Write(tarred.Bytes()); err != nil || gw.Close() != nil {
			t.Fatal("setup: the tar is not compressed")
		}
		want := slices.ContainsFunc(names[:min(len(names), uacMembers)], isUACMember)
		for kind, archive := range map[string][]byte{"zip": zipped.Bytes(), "tar": tarred.Bytes(), "tar.gz": gzipped.Bytes()} {
			if err := os.WriteFile(path, archive, 0o600); err != nil {
				t.Fatal(err)
			}
			if got := isUACArchive(path); got != want {
				t.Errorf("a %s of %q is a collection: %t, want %t", kind, names, got, want)
			}
		}
	})
}
