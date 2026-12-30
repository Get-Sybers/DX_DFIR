// Package velociraptor reads the zip a Velociraptor server exports: a hunt with
// a folder for each client, a hunt's summary, or one client's collection (a
// flow's download, an offline collector's zip), which has the same members at
// its root. An export holds two things a lane has a use for:
//
//   - the files Linux.Triage.UAC uploaded, which WriteUAC lays out as the UAC
//     collection gomount reads (uac.go);
//   - the rows every artefact returned, which WriteResults saves as JSON Lines
//     (results.go).
//
// The members, as reporting and vql/server/downloads of Velociraptor write them:
//
//	hunt_info.json
//	results/All <artefact>.json                  the rows of every client
//	<hostname>-<clientID>/client_info.json
//	<hostname>-<clientID>/collection_context.json
//	<hostname>-<clientID>/results/<artefact>.json
//	<hostname>-<clientID>/uploads/<accessor>/<path on the host>
//
// A summary has the first two alone. A "/" in the name of an artefact's source
// is %2F, as is every character of a file's name that Windows has a use for.
package velociraptor

import (
	"archive/zip"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"path/filepath"
	"regexp"
	"strings"
)

// ErrLocked is an export with a password: its one member is an encrypted zip.
var ErrLocked = errors.New("the export has a password: export it without one")

// ErrSummary is the summary of a hunt of Linux.Triage.UAC: it lists the files
// the hunt collected and holds none.
var ErrSummary = errors.New("a summary holds no files, and Linux.Triage.UAC collects files: export the whole hunt (Full Download)")

// maxInfo bounds what is read of a member that describes a collection.
const maxInfo = 16 << 20

const (
	huntInfo   = "hunt_info.json"
	clientInfo = "client_info.json"
	flowInfo   = "collection_context.json"
	lockedZip  = "data.zip"
)

// Export is one opened export.
type Export struct {
	Hosts    []*Host
	Hunt     string   // the ID of the hunt, "" for the export of one collection
	combined []result // the rows of every client, which a summary alone is read for
	csvOnly  bool
	ranUAC   bool // the hunt ran Linux.Triage.UAC
	zr       *zip.ReadCloser
}

// Host is what one client returned in one flow.
type Host struct {
	Name    string // <hostname>-<clientID>, fit for a file name
	Client  string
	Flow    string
	uploads []*zip.File
	results []result
	info    *zip.File
	flow    *zip.File
}

// result is the member with the rows of one artefact, or of one source of it.
type result struct {
	artefact string // as Velociraptor writes it: Linux.Triage.UAC%2FUploads
	file     *zip.File
}

// IsExport reports whether the zip at path is an export of Velociraptor, by its
// members and never by its name.
func IsExport(path string) bool {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return false
	}
	defer zr.Close()
	for _, f := range zr.File {
		_, rest, _ := locate(f.Name)
		if f.Name == huntInfo || rest == flowInfo || rest == clientInfo || isLocked(f) {
			return true
		}
	}
	return false
}

func isLocked(f *zip.File) bool { return f.Name == lockedZip && f.Flags&1 != 0 }

// Open reads the members of the export at path. Close releases the file.
func Open(path string) (*Export, error) {
	zr, err := zip.OpenReader(path)
	if err != nil {
		return nil, err
	}
	x := &Export{zr: zr}
	if err := x.index(); err != nil {
		zr.Close()
		return nil, err
	}
	return x, nil
}

// Close releases the export.
func (x *Export) Close() error { return x.zr.Close() }

// LacksUAC reports whether the export is the summary of a hunt that collected
// files with Linux.Triage.UAC.
func (x *Export) LacksUAC() bool { return x.ranUAC && len(x.Hosts) == 0 }

func (x *Export) index() error {
	hunt, asJSON, asCSV := false, 0, 0
	hosts := map[string]*Host{} // the collection of a folder that members are added to
	for _, f := range x.zr.File {
		if isLocked(f) {
			return ErrLocked
		}
		if f.Name == huntInfo {
			var info struct {
				HuntID string `json:"hunt_id"`
			}
			readInfo(f, &info)
			hunt, x.Hunt = true, info.HuntID
			continue
		}
		folder, rest, ok := locate(f.Name)
		if !ok || strings.HasSuffix(rest, "/") {
			continue
		}
		h := hosts[folder]
		// A client with two flows in a hunt has both in one folder, one after
		// the other: the second begins where its client_info.json comes again.
		if h == nil || rest == clientInfo && h.info != nil {
			h = &Host{}
			hosts[folder] = h
			x.Hosts = append(x.Hosts, h)
			h.Name = folder
		}
		switch {
		case rest == clientInfo:
			h.info = f
		case rest == flowInfo:
			h.flow = f
		case strings.HasPrefix(rest, "uploads/"):
			h.uploads = append(h.uploads, f)
		case strings.HasPrefix(rest, "results/"):
			name := strings.TrimPrefix(rest, "results/")
			if folder == "" && strings.HasPrefix(name, "All ") && strings.Contains(name, uacArtefact) {
				x.ranUAC = true
			}
			if strings.HasSuffix(name, ".csv") {
				asCSV++
			}
			if artefact, ok := strings.CutSuffix(name, ".json"); ok && !strings.Contains(artefact, "/") {
				asJSON++
				h.add(artefact, f)
			}
		}
	}
	x.csvOnly = asCSV > 0 && asJSON == 0

	// At the root of a hunt are the rows of all its clients, and no client.
	clients := x.Hosts[:0]
	for _, h := range x.Hosts {
		if h.Name == "" && hunt {
			for _, r := range h.results {
				if artefact, ok := strings.CutPrefix(r.artefact, "All "); ok {
					x.combined = append(x.combined, result{artefact, r.file})
				}
			}
			continue
		}
		if h.info == nil && h.flow == nil {
			continue
		}
		h.identify()
		clients = append(clients, h)
	}
	x.Hosts = clients
	return nil
}

// add keeps the first member of a name: Velociraptor writes the rows of an
// artefact with several unnamed sources once for each of them.
func (h *Host) add(artefact string, f *zip.File) {
	for _, r := range h.results {
		if r.artefact == artefact {
			return
		}
	}
	h.results = append(h.results, result{artefact, f})
}

// identify names the host after what the collection says of itself. The name
// of its folder is the one Velociraptor gave it and stays.
func (h *Host) identify() {
	var info struct {
		Hostname string `json:"hostname"`
		ClientID string `json:"client_id"`
	}
	var flow struct {
		SessionID string `json:"session_id"`
		ClientID  string `json:"client_id"`
	}
	readInfo(h.info, &info)
	readInfo(h.flow, &flow)
	h.Client = info.ClientID
	if h.Client == "" {
		h.Client = flow.ClientID
	}
	if h.Name == "" {
		h.Name = hostName(info.Hostname, h.Client)
	}
	h.Name, h.Client, h.Flow = safeName(h.Name), safeName(h.Client), safeName(flow.SessionID)
}

// hostName is how Velociraptor calls the folder of a client.
func hostName(hostname, client string) string {
	return strings.Trim(hostname+"-"+client, "-")
}

// readInfo reads what it can: a collection without its description is still one.
func readInfo(f *zip.File, into any) {
	if f == nil {
		return
	}
	r, err := f.Open()
	if err != nil {
		return
	}
	defer r.Close()
	_ = json.NewDecoder(io.LimitReader(r, maxInfo)).Decode(into)
}

// locate splits the name of a member into the folder of its client, "" at the
// root of the zip, and the rest.
func locate(name string) (folder, rest string, ok bool) {
	if isPart(name) {
		return "", name, true
	}
	folder, rest, _ = strings.Cut(name, "/")
	return folder, rest, isPart(rest)
}

func isPart(name string) bool {
	return name == clientInfo || name == flowInfo ||
		strings.HasPrefix(name, "results/") || strings.HasPrefix(name, "uploads/")
}

var unsafeRunes = regexp.MustCompile(`[^A-Za-z0-9._%-]+`)

// safeName makes one plain file name of what an export calls something: no
// folder, nothing hidden and no space, which the lanes would fold.
func safeName(s string) string {
	s = strings.TrimLeft(unsafeRunes.ReplaceAllString(s, "_"), ".")
	if s == "" {
		return "unnamed"
	}
	return s
}

// List names the exports below dir, by their content and in the order of their
// names. None where there is no dir.
func List(dir string) []string {
	var out []string
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.Type().IsRegular() && !strings.HasPrefix(d.Name(), ".") && IsExport(p) {
			out = append(out, p)
		}
		return nil
	})
	return out
}
