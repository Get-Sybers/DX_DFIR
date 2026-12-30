package velociraptor

import (
	"archive/zip"
	"bufio"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// uacArtefact is the artefact that collects by UAC's rules, whatever prefix a
// server gives its own copy (Custom.Linux.Triage.UAC).
const uacArtefact = "Linux.Triage.UAC"

// maxRow bounds one row of a result.
const maxRow = 16 << 20

// HasUAC reports whether Linux.Triage.UAC uploaded files of this host.
func (h *Host) HasUAC() bool {
	return len(h.uploads) > 0 && slices.ContainsFunc(h.results, func(r result) bool {
		return strings.Contains(r.artefact, uacArtefact)
	})
}

// UACName is the file name of the host's UAC collection. The flow in it keeps
// two hunts over one host apart, and one hunt exported twice together.
func (h *Host) UACName() string { return "uac-" + h.Name + "-" + h.Flow + ".zip" }

// WriteUAC writes the files uploaded from the host as a UAC collection, a zip
// as UAC makes it: the host's files under [root]/ at their own paths, and the
// times of every file the artefact matched in bodyfile/bodyfile.txt. The files
// are copied as they are compressed.
//
// The artefact is UAC's rules and not UAC: nothing that UAC's commands find out
// (live_response/, uac.log) is in an export, and no such member is made up.
func (h *Host) WriteUAC(w io.Writer) error {
	seen, err := h.readMatches()
	if err != nil {
		return err
	}
	zw := zip.NewWriter(w)
	for _, f := range h.uploads {
		path, member, ok := hostPath(f.Name)
		if !ok {
			continue
		}
		if err := copyFile(zw, f, "[root]"+member, seen[path]); err != nil {
			return fmt.Errorf("%s: %w", f.Name, err)
		}
	}
	bw, err := zw.CreateHeader(&zip.FileHeader{Name: "bodyfile/bodyfile.txt", Method: zip.Deflate})
	if err != nil {
		return err
	}
	for _, path := range slices.Sorted(maps.Keys(seen)) {
		if _, err := io.WriteString(bw, seen[path].bodyLine(path)); err != nil {
			return err
		}
	}
	// gomount takes nothing below 512 bytes for an archive, and one small file
	// makes less: the comment, which says where the collection is from, fills up.
	if err := zw.SetComment(fmt.Sprintf("%-512s", "Files that Linux.Triage.UAC collected of "+h.Name+", from an export of Velociraptor.")); err != nil {
		return err
	}
	return zw.Close()
}

// hostPath is the path on the host of a member of uploads/, and the path to
// give it under [root]. They differ where gomount would not read the name as
// one name: it takes a backslash, which the units of systemd are full of, for
// a slash. Such a name keeps Velociraptor's %5C and stays in its folder.
func hostPath(name string) (path, member string, ok bool) {
	_, rest, _ := locate(name)
	parts := strings.Split(rest, "/")
	if len(parts) < 3 { // uploads, the accessor, and at least a name
		return "", "", false
	}
	for _, part := range parts[2:] {
		plain := unescape(part)
		path += "/" + plain
		if plain == "" || plain == "." || plain == ".." || strings.ContainsAny(plain, "/\\\x00") {
			plain = part
		}
		member += "/" + plain
	}
	return path, member, true
}

// unescape undoes Velociraptor's SanitizeStringForZip: a % and two hex digits
// are one byte.
func unescape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if c, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				b.WriteByte(byte(c))
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// copyFile adds a member as it is, but for its name, and for the time and the
// mode, which are the host's: Velociraptor puts the time of the export there.
func copyFile(zw *zip.Writer, f *zip.File, name string, m match) error {
	fh := f.FileHeader
	fh.Name = name
	fh.Flags &^= 0x800
	if utf8.ValidString(name) {
		fh.Flags |= 0x800
	}
	if extra := extendedTime(m.Modified.Time); extra != nil {
		fh.SetModTime(m.Modified.Time) // CreateRaw writes what this sets, and not Modified
		fh.Extra = extra
	}
	if m.mode != 0 {
		fh.SetMode(m.mode &^ fs.ModeType) // the upload is a file, also where the host has a link
	}
	r, err := f.OpenRaw()
	if err != nil {
		return err
	}
	w, err := zw.CreateRaw(&fh)
	if err != nil {
		return err
	}
	_, err = io.Copy(w, r)
	return err
}

// extendedTime is Info-ZIP's extra field with the time of last modification,
// which a zip otherwise has to two seconds and in no time zone. It is nil for no
// time, and for one the field cannot hold, which is left to the bodyfile.
func extendedTime(t time.Time) []byte {
	if s := t.Unix(); s < 0 || s > 1<<31-1 {
		return nil
	}
	b := []byte{0x55, 0x54, 5, 0, 1}
	return binary.LittleEndian.AppendUint32(b, uint32(t.Unix()))
}

// match is what the artefact says of a file it matched. No row says who owns a
// file, and only the row of an uploaded one what its mode is.
type match struct {
	SourceFile                               string
	Size                                     int64
	Created, Changed, Modified, LastAccessed stamp
	Details                                  struct{ Stat struct{ Mode uint32 } }
	mode                                     fs.FileMode
}

// stamp is a time of a row, zero for one that is no time.
type stamp struct{ time.Time }

func (s *stamp) UnmarshalJSON(b []byte) error {
	var text string
	if json.Unmarshal(b, &text) == nil {
		s.Time, _ = time.Parse(time.RFC3339Nano, text)
	}
	return nil
}

// seconds is the time as a bodyfile has it, 0 for none.
func (s stamp) seconds() int64 {
	if s.IsZero() {
		return 0
	}
	return s.Unix()
}

// readMatches reads the rows of the artefact by path: the times and the size
// from "All Matches Metadata", which also has the files that were not uploaded,
// and the mode from "Uploads".
func (h *Host) readMatches() (map[string]match, error) {
	seen := map[string]match{}
	found := false
	for _, r := range h.results {
		_, source, _ := strings.Cut(r.artefact, uacArtefact+"%2F")
		if source != "All Matches Metadata" && source != "Uploads" {
			continue
		}
		found = true
		err := eachRow(r.file, func(line []byte) error {
			var m match
			if err := json.Unmarshal(line, &m); err != nil {
				return err
			}
			if m.SourceFile == "" {
				return nil
			}
			if had, ok := seen[m.SourceFile]; ok {
				m.Size, m.mode = max(m.Size, had.Size), had.mode
			}
			if mode := fs.FileMode(m.Details.Stat.Mode); mode != 0 {
				m.mode = mode
			}
			seen[m.SourceFile] = m
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	if !found {
		return nil, fmt.Errorf("no times of the files: the export has no JSON of %s", uacArtefact)
	}
	return seen, nil
}

// eachRow calls fn with each line of a member that is no blank.
func eachRow(f *zip.File, fn func(line []byte) error) error {
	r, err := f.Open()
	if err != nil {
		return fmt.Errorf("%s: %w", f.Name, err)
	}
	defer r.Close()
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), maxRow)
	for n := 1; sc.Scan(); n++ {
		if len(sc.Bytes()) == 0 {
			continue
		}
		if err := fn(sc.Bytes()); err != nil {
			return fmt.Errorf("%s, row %d: %w", f.Name, n, err)
		}
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("%s: %w", f.Name, err)
	}
	return nil
}

// bodyLine is the file's line of a bodyfile of The Sleuth Kit, version 3:
// MD5|name|inode|mode|UID|GID|size|atime|mtime|ctime|crtime. What the artefact
// does not say stays empty, as a 0 would give every file to root; but plaso
// (20261027) reads no line without an inode, and 0 is none.
func (m match) bodyLine(path string) string {
	return fmt.Sprintf("0|%s|0||||%d|%d|%d|%d|%d\n", escapeControl(path), m.Size,
		m.LastAccessed.seconds(), m.Modified.seconds(), m.Changed.seconds(), m.Created.seconds())
}

// escapeControl writes a control character as plaso reads it back, \x0a: as it
// is, a line break would end the line.
func escapeControl(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r < 0x20 || r >= 0x7f && r < 0xa0 {
			fmt.Fprintf(&b, `\x%02x`, r)
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}
