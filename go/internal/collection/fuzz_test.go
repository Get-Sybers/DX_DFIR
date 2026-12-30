package collection

import (
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Get-Sybers/DX_DFIR/go/internal/identify"
)

// FuzzSortInto: whoever made the evidence chose the names, the folders and the
// bytes of its files. Whatever they are, a sort ends, loses and changes no file,
// files each in its lane or says why not, writes nothing outside the collection,
// and has nothing left to do the second time. The manifest then has one line for
// each file, which names it.
//
// The tree is a list of files, a NUL behind each: a path, and after a bar what
// the file holds. One that holds "->" is a link out of the collection instead.
func FuzzSortInto(f *testing.F) {
	f.Add("a.pcap|x\x00b/a.pcap|y\x00logs/winevt/c.evtx|z\x00notes|")
	f.Add("vm/m.vmx|\x00vm/d.vmdk|KDMV\x00VM_files/vm/m.vmx|\x00.hidden|x")
	f.Add("cap|\xa1\xb2\xc3\xd4\x00pcaps|->\x00memory/pcaps/d.mem|MDMP")
	f.Add("c.evtx|x\x00logs|->")
	f.Add("d.mem|x\x00memory|y")
	f.Add("a\nb\\nc.pcap|x")
	f.Add("UAC|->\x00UAC/a.pcap|x\x00logs/linux|->\x00syslog|y")
	repo := f.TempDir()
	taxonomy, err := filepath.Abs(filepath.Join("..", "..", "..", "evidence-taxonomy"))
	if err != nil {
		f.Fatal(err)
	}
	if err := os.Symlink(taxonomy, filepath.Join(repo, "evidence-taxonomy")); err != nil {
		f.Fatal(err)
	}
	tax, err := identify.Load(repo)
	if err != nil {
		f.Fatal(err)
	}
	root, outside := filepath.Join(collectionsRoot(repo), "case"), filepath.Join(repo, "outside")
	f.Fuzz(func(t *testing.T, tree string) {
		if len(tree) > 256 {
			return // nothing new in it, and Go takes up to a minute to cut one down
		}
		for _, dir := range []string{root, outside} {
			if os.RemoveAll(dir) != nil || os.MkdirAll(dir, 0o755) != nil {
				t.Fatal("setup: no empty collection")
			}
		}
		// What cannot be made, below another file or behind a link, is left out.
		dir, err := os.OpenRoot(root)
		if err != nil {
			t.Fatal(err)
		}
		defer dir.Close()
		for i, file := range strings.Split(tree, "\x00") {
			rel, content, _ := strings.Cut(file, "|")
			if !filepath.IsLocal(rel) || filepath.Clean(rel) != rel || dir.MkdirAll(filepath.Dir(rel), 0o755) != nil {
				continue
			}
			if content == "->" {
				_ = dir.Symlink(outside, rel)
				continue
			}
			_ = dir.WriteFile(rel, fmt.Appendf([]byte(content), "#%d", i), 0o600) // no two hold the same
		}
		before := holdings(t, root)
		noted := 0
		res, err := SortInto(repo, "case", false, func(string, string, string, string) { noted++ })
		if err != nil {
			t.Fatalf("%q cannot be sorted: %v", tree, err)
		}
		after := holdings(t, root)
		if got, want := slices.Sorted(maps.Keys(after)), slices.Sorted(maps.Keys(before)); !slices.Equal(got, want) {
			t.Errorf("%q held %q and holds %q", tree, want, got)
		}
		if made, err := os.ReadDir(outside); err != nil || len(made) > 0 {
			t.Errorf("%q writes outside the collection: %v (%v)", tree, made, err)
		}
		if noted != res.MovedCount()+len(res.Skipped)+len(res.Exports.Written)+len(res.Exports.Skipped) {
			t.Errorf("%q: %d files named, %d moved, %d skipped, exports %+v", tree, noted, res.MovedCount(), len(res.Skipped), res.Exports)
		}
		for lane, names := range res.Moved {
			for _, name := range names {
				if _, err := os.Lstat(filepath.Join(root, lane, name)); err != nil {
					t.Errorf("%q: %q is said to be in %s: %v", tree, name, lane, err)
				}
			}
		}
		for _, rel := range after {
			lane, _ := tax.Classify(filepath.Join(root, rel))
			skipped := slices.ContainsFunc(res.Skipped, func(s [2]string) bool {
				return s[0] == rel || strings.HasPrefix(rel, s[0]) && strings.HasSuffix(s[0], "/")
			})
			if filepath.Dir(rel) != lane && !skipped && !strings.HasPrefix(filepath.Base(rel), ".") && !inSet(tax, root, rel) {
				t.Errorf("%q leaves %q, which belongs in %s, and does not say why", tree, rel, lane)
			}
		}
		for _, rel := range after {
			line, ended := strings.CutSuffix(manifestLine("0f", rel), "\n")
			if name, ok := readManifestLine(line); !ended || !ok || name != rel {
				t.Errorf("the manifest names %q as %q", rel, line)
			}
		}
		if again, err := SortInto(repo, "case", false, nil); err != nil || len(res.Skipped) == 0 && again.MovedCount() > 0 {
			t.Errorf("%q sorted a second time: %+v, %v", tree, again, err)
		}
	})
}

// holdings maps what each file under root holds to where it is.
func holdings(t *testing.T, root string) map[string]string {
	t.Helper()
	held := map[string]string{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || !d.Type().IsRegular() {
			return err
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		held[string(content)] = rel
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return held
}

// readManifestLine reads the name in a line as sha1sum -c does: a backslash
// before the sum says that the name is escaped.
func readManifestLine(line string) (name string, ok bool) {
	rest, escaped := strings.CutPrefix(line, `\`)
	name, ok = strings.CutPrefix(rest, "0f  ")
	if escaped {
		name = strings.NewReplacer(`\\`, `\`, `\n`, "\n", `\r`, "\r").Replace(name)
	}
	return name, ok && !strings.ContainsAny(line, "\n\r")
}

// inSet reports whether a folder above rel is one evidence set, which is moved
// and kept whole.
func inSet(tax *identify.Taxonomy, root, rel string) bool {
	for dir := filepath.Dir(rel); dir != "."; dir = filepath.Dir(dir) {
		if tax.SetLaneForDir(filepath.Join(root, dir)) != nil {
			return true
		}
	}
	return false
}
