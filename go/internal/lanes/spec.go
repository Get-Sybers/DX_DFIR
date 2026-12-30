// Package lanes drives the `process` verb: it runs each evidence lane's
// ansible-playbook and reconstructs live progress by WATCHING THE FILESYSTEM —
// the only workable signal, since ansible buffers the lane's stdout until it
// exits. Each processor discovers its inputs up front (the denominator) and
// writes deterministic per-item output paths as items finish (the numerator).
package lanes

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/Get-Sybers/DX_DFIR/go/internal/model"
)

// Spec is the static description of one process lane, derived from the role
// defaults and the tools' output-path contracts. A lane is named after the
// tool that drives it; its role is dxdfir_<Name>, its playbook
// dxdfir-process-<Name>.yml, and its output leaf data_store/processed/<OutLeaf>
// (one level deeper, <OutLeaf>/<collection>/, for a collection-scoped run).
type Spec struct {
	Name    string     // zeek, gowindowlicker, godaemonhunter, anamnesis, plaso, slopmop, velociraptor, signatures
	Title   string     // display title
	Kind    model.Kind // gauge / heartbeat / spinner
	OutLeaf string     // processed subdir leaf under data_store/processed/
	// Aliases are the other names `process` accepts for this lane: the older
	// lane names (evtx, memory) and the image aliases GoDFIR-toolz declares
	// (windowlicker, lick, daemonhunter, hunt, log2timeline).
	Aliases []string
	// InputSubdirs are the raw/ subdirs this lane reads by default (used for the
	// denominator when NOT collection-scoped). Extensions filter what counts.
	InputSubdirs []string
	Exts         []string
	// PluginsPerImage multiplies the input count into a finer denominator
	// (anamnesis: 17 collector outputs per memory image).
	PluginsPerImage int
	// Native is a lane dx runs itself (exports.go): no playbook, no container.
	Native bool
	// Summary is the one-line description `process -h` prints.
	Summary string
}

// Specs lists every lane in the order `process all` runs them (evidence lanes
// then the detection lane last), matching collection.LANES.
var Specs = []Spec{
	{Name: "zeek", Title: "zeek", Kind: model.KindGauge, OutLeaf: "zeek",
		InputSubdirs: []string{"pcaps"}, Exts: dotset(".pcap", ".pcapng", ".cap"),
		Summary: "PCAPs -> Zeek JSON logs"},
	{Name: "gowindowlicker", Title: "gowindowlicker", Kind: model.KindGauge, OutLeaf: "windowlicker",
		Aliases:      []string{"windowlicker", "lick", "evtx"},
		InputSubdirs: []string{"logs/winevt", "disk_images", "VM_files"},
		Exts:         append(dotset(".evtx"), imageExts()...),
		Summary:      "Windows hosts (event logs, disk images/VMs) -> goevtx + the Windows artefact parsers"},
	{Name: "godaemonhunter", Title: "godaemonhunter", Kind: model.KindGauge, OutLeaf: "daemonhunter",
		Aliases:      []string{"daemonhunter", "hunt"},
		InputSubdirs: []string{"logs/linux", "disk_images", "VM_files", "UAC"},
		Exts:         nil, // a Linux host is a folder of anything; images by extension are counted through the export
		Summary:      "Linux hosts (logs, disk images/VMs, UAC collections) -> the daemon parsers, knowledge-enriched"},
	{Name: "anamnesis", Title: "anamnesis", Kind: model.KindGauge, OutLeaf: "anamnesis",
		Aliases:      []string{"memory"},
		InputSubdirs: []string{"memory"}, PluginsPerImage: 17,
		Exts:    dotset(".dmp", ".mem", ".lime", ".vmem", ".raw", ".dump", ".bin"),
		Summary: "memory images -> plugin JSONL"},
	{Name: "plaso", Title: "plaso", Kind: model.KindHeartbeat, OutLeaf: "log2timeline",
		Aliases: []string{"log2timeline", "psort"},
		// the image reads each UAC collection (one item per archive), so the
		// archives count beside the images
		InputSubdirs: []string{"disk_images", "VM_files", "UAC"},
		Exts:         append(imageExts(), archiveExts()...),
		Summary:      "disk images/VMs and UAC collections -> super timeline"},
	{Name: "slopmop", Title: "slopmop", Kind: model.KindGauge, OutLeaf: "slopmop",
		Aliases: []string{"slop", "slopMop"}, // slopMop: as the tool writes its own name
		// an item is a disk image or a UAC collection, as for plaso
		InputSubdirs: []string{"disk_images", "VM_files", "UAC"},
		Exts:         append(imageExts(), archiveExts()...),
		Summary:      "disk images/VMs and UAC collections -> what an AI agent framework left on the host"},
	{Name: "velociraptor", Title: "velociraptor", Kind: model.KindGauge, OutLeaf: "velociraptor", Native: true,
		// the UAC collections in an export are in UAC/ by now, for the lanes above
		InputSubdirs: []string{"velociraptor"}, Exts: dotset(".zip"),
		Summary: "Velociraptor exports (hunts, summaries, collections) -> the rows of every artefact"},
	{Name: "signatures", Title: "signatures", Kind: model.KindSpinner, OutLeaf: "detections",
		// every raw subdir the lane reads (collection.LANES scopes the same set):
		// suricata over pcaps, yara over memory and loose files (other_raw_data),
		// hayabusa over event logs and disk images, zircolite (Sigma) over event
		// logs, Linux hosts, disk images and UAC collections, and the scan
		// (gomount | goyara) over every disk image, VM disk and UAC collection
		InputSubdirs: []string{"pcaps", "disk_images", "VM_files", "memory", "logs/winevt", "logs/linux", "other_raw_data", "UAC"},
		Exts:         nil,
		Summary:      "yara/suricata over files, memory and captures; hayabusa, zircolite and the yara disk scan on every disk image; zircolite over Windows and Linux hosts and UAC collections; the yara scan over UAC collections"},
}

// Groups are the names that expand to several lanes: `all` is every lane in
// run order; `godfir-toolz` (the retired lane that ran both matrices) is the
// two GoDFIR-toolz host lanes.
var Groups = map[string][]string{
	"all":          nil, // filled by init from Specs
	"godfir-toolz": {"gowindowlicker", "godaemonhunter"},
}

func init() {
	Groups["all"] = AllNames()
}

// imageExts lists every disk-image container the lanes read — what gomount
// decodes: EWF, raw, VMware, Hyper-V, QEMU and VirtualBox disks — the same
// list the roles' dxdfir_<lane>_image_regex discovers with (a .vmx or .ova
// is a VM's descriptor or archive, never a disk the lanes open).
func imageExts() []string {
	return dotset(".e01", ".ex01", ".raw", ".dd", ".img", ".vmdk", ".vhd",
		".vhdx", ".qcow2", ".qcow", ".vdi", ".dmg", ".sparseimage", ".aff4", ".001", ".bin")
}

// archiveExts lists the containers a UAC collection comes in — the
// dxdfir_evidence_archive_regex the roles discover them with (.tar.gz counts
// by its last extension). The acquisition-log sidecar (uac-<…>.log) never
// matches, so each collection counts once.
func archiveExts() []string {
	return dotset(".gz", ".tgz", ".tar", ".zip")
}

// imagePart matches the parts of ANOTHER image item — a VMDK's flat or split
// (-sNNN) extents, an EWF set's continuation segments — so a denominator
// counts a multi-file image once, the way the lanes' roles take it.
var imagePart = regexp.MustCompile(`(?i)(-flat\.vmdk|-s[0-9]{3,}\.vmdk|\.e(0[2-9]|[1-9][0-9]|[a-z]{2}))$`)

// SpecByName returns the lane spec for a lane name or one of its aliases, or
// ok=false.
func SpecByName(name string) (Spec, bool) {
	for _, s := range Specs {
		if s.Name == name {
			return s, true
		}
		for _, a := range s.Aliases {
			if a == name {
				return s, true
			}
		}
	}
	return Spec{}, false
}

// Resolve expands what `process` was given — a lane name, an alias or a group
// — into the lane names to run, in run order. ok=false for an unknown name.
func Resolve(name string) ([]string, bool) {
	if names, ok := Groups[name]; ok {
		return append([]string(nil), names...), true
	}
	if s, ok := SpecByName(name); ok {
		return []string{s.Name}, true
	}
	return nil, false
}

// IsLaneWord reports whether `process` reads the word as a lane (a name, an
// alias or a group) rather than a collection.
func IsLaneWord(name string) bool {
	_, ok := Resolve(name)
	return ok
}

// AllNames returns the lane names in run order.
func AllNames() []string {
	out := make([]string, len(Specs))
	for i, s := range Specs {
		out[i] = s.Name
	}
	return out
}

// LaneWords lists every word `process` accepts as a lane — the names, then
// the aliases and groups — for help and error text.
func LaneWords() []string {
	out := AllNames()
	var extra []string
	for _, s := range Specs {
		extra = append(extra, s.Aliases...)
	}
	for g := range Groups {
		extra = append(extra, g)
	}
	sort.Strings(extra)
	return append(out, extra...)
}

// outDir resolves the processed output directory for this lane: the leaf, or
// <leaf>/<collection> for a collection-scoped run — the same rule group_vars
// applies to every lane's output root (<leaf>{{ dxdfir_scope }}). The
// detection lane follows it too: its sub-tool trees sit under the collection
// (detections/<collection>/{yara,suricata,hayabusa,zircolite}/<item>/).
func (s Spec) outDir(repoRoot, collection string) string {
	if collection != "" {
		return filepath.Join(repoRoot, "data_store", "processed", s.OutLeaf, collection)
	}
	return filepath.Join(repoRoot, "data_store", "processed", s.OutLeaf)
}

// countInputs counts evidence files under the given absolute input dirs matching
// this lane's extensions. Used for the denominator when not collection-scoped.
func (s Spec) countInputs(dirs []string) int {
	n := 0
	for _, d := range dirs {
		_ = filepath.WalkDir(d, func(path string, e os.DirEntry, err error) error {
			if err != nil || e.IsDir() {
				return nil
			}
			if s.matchExt(path) {
				n++
			}
			return nil
		})
	}
	return n
}

func (s Spec) matchExt(path string) bool {
	if len(s.Exts) == 0 {
		return true
	}
	if imagePart.MatchString(path) {
		return false
	}
	ext := strings.ToLower(filepath.Ext(path))
	for _, e := range s.Exts {
		if ext == e {
			return true
		}
	}
	return false
}

// countDone reconstructs completed units from the lane's output tree — the
// done markers each tool writes, at any depth (a collection-scoped run's
// items sit under <leaf>/<collection>/, the host lanes' under
// <subtool>/<host>/<item>/), never inside a `_`-prefixed staging directory.
func (s Spec) countDone(outDir string) int {
	switch s.Name {
	case "zeek":
		// one output folder per capture; zeek.jsonl is the index that marks it done
		return countFilesNamed(outDir, "zeek.jsonl")
	case "gowindowlicker", "godaemonhunter":
		// flat <subtool>/<asset-id>.jsonl, one per (parser, evidence asset) — the
		// leaf is the asset id now, not go*.jsonl, so match any .jsonl; the
		// godaemonhunter Layer-1 knowledge store (knowledge/<host>/<item>/<subtool>.jsonl)
		// still counts too
		return countFilesMatching(outDir, func(name string) bool {
			return strings.HasSuffix(name, ".jsonl")
		})
	case "anamnesis":
		// per (image,plugin) .jsonl; the finest gauge
		return countFilesMatching(outDir, func(name string) bool { return strings.HasSuffix(name, ".jsonl") },
			withParentNamed("plugins"))
	case "plaso":
		// completion marker per image: log2timeline.jsonl (the index, written last)
		return countFilesNamed(outDir, "log2timeline.jsonl")
	case "slopmop":
		// one folder per image or collection; slopmop.jsonl is written last
		return countFilesNamed(outDir, "slopmop.jsonl")
	case "signatures":
		// spinner: count the sub-tools whose output has landed — each writes a
		// file of its own name (suricata's and hayabusa's index, yara's, the
		// scan's and zircolite's records), found at any depth under the lane's
		// output root
		done := 0
		for _, name := range []string{"suricata.jsonl", "hayabusa.jsonl", "yara.jsonl", "scan.jsonl", "zircolite.jsonl"} {
			if countFilesNamed(outDir, name) > 0 {
				done++
			}
		}
		return done
	default:
		return 0
	}
}

func dotset(exts ...string) []string { return exts }
