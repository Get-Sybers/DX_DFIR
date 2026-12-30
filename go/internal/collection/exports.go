package collection

import (
	"maps"
	"os"
	"path/filepath"
	"slices"

	"github.com/Get-Sybers/DX_DFIR/go/internal/fsx"
	"github.com/Get-Sybers/DX_DFIR/go/internal/velociraptor"
)

// The lane subdir that the exports of Velociraptor are in, and the one that the
// UAC collections written from them go to (evidence-taxonomy/).
const (
	exportSubdir = "velociraptor"
	uacSubdir    = "UAC"
)

// ExportResult is what became of the files Linux.Triage.UAC uploaded: the UAC
// collections written, relative to the evidence root, and what was not (name,
// reason). A collection that is there already is in neither.
type ExportResult struct {
	Written []string
	Skipped [][2]string
}

// SplitExports writes the UAC collections in the exports of the loose evidence
// under data_store/raw/, as SortInto does for a collection.
func SplitExports(repoRoot string, onItem ItemFn) ExportResult {
	root := filepath.Join(repoRoot, "data_store", "raw")
	return splitExports(velociraptor.List(filepath.Join(root, exportSubdir)), root, -1, false, onItem)
}

// splitExports writes a UAC collection into the UAC lane under root for each
// host of the exports that has one. An export holds many hosts and a lane reads
// an archive as one, and gomount knows UAC's layout alone: hence a file for each.
// What it cannot read or write is skipped with the reason, so that no file of the
// evidence stops a sort.
func splitExports(exports []string, root string, gid int, dryRun bool, onItem ItemFn) ExportResult {
	var res ExportResult
	note := func(item, how, action string) {
		if onItem != nil {
			onItem(item, uacSubdir, how, action)
		}
	}
	skip := func(item string, err error) {
		res.Skipped = append(res.Skipped, [2]string{item, err.Error()})
		note(item, err.Error(), "skip")
	}
	whole := map[string]bool{}       // the hunts exported with their files
	summaries := map[string]string{} // the summaries that lack them, and of which hunt
	for _, path := range exports {
		x, err := velociraptor.Open(path)
		if err != nil {
			skip(filepath.Base(path), err)
			continue
		}
		if x.LacksUAC() {
			summaries[path] = x.Hunt
		} else if x.Hunt != "" && len(x.Hosts) > 0 {
			whole[x.Hunt] = true
		}
		for _, h := range x.Hosts {
			if !h.HasUAC() {
				continue
			}
			name := h.UACName()
			dest, err := safeLaneDest(root, uacSubdir, name)
			if err == nil && fsx.Exists(dest) {
				continue
			}
			if err == nil && !dryRun {
				err = writeUAC(h, dest, gid)
			}
			if err != nil {
				skip(name, err)
				continue
			}
			res.Written = append(res.Written, filepath.Join(uacSubdir, name))
			note(name, filepath.Base(path), "written")
		}
		x.Close()
	}
	// A summary beside the whole hunt takes nothing away; alone, the files are missing.
	for _, path := range slices.Sorted(maps.Keys(summaries)) {
		if !whole[summaries[path]] {
			skip(filepath.Base(path), velociraptor.ErrSummary)
		}
	}
	return res
}

// writeUAC writes the collection beside dest under a hidden name, which neither
// a sort nor a lane reads, and gives it its own when it is whole.
func writeUAC(h *velociraptor.Host, dest string, gid int) error {
	if err := mkdirInheritGroup(filepath.Dir(dest), gid); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dest), ".uac-*")
	if err != nil {
		return err
	}
	err = h.WriteUAC(tmp)
	if merr := tmp.Chmod(0o644); err == nil {
		err = merr
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), dest)
	}
	if err != nil {
		os.Remove(tmp.Name())
	}
	return err
}
