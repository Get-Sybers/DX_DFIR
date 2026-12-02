package cli

import (
	"testing"

	"github.com/Get-Sybers/DX_DFIR/go/internal/lanes"
)

// `dx process UAC` runs every tool that reads a UAC collection: godaemonhunter
// hunts the archive, plaso and signatures (yara) read its stage.
func TestUACScopeSelectsItsReaders(t *testing.T) {
	var got []string
	for _, name := range lanes.AllNames() {
		if spec, ok := lanes.SpecByName(name); ok && toolReadsType(spec, "UAC") {
			got = append(got, name)
		}
	}
	want := []string{"godaemonhunter", "plaso", "signatures"}
	if len(got) != len(want) {
		t.Fatalf("UAC scope selects %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("UAC scope selects %v, want %v", got, want)
		}
	}
}
