package cli

import (
	"testing"

	coll "github.com/Get-Sybers/DX_DFIR/go/internal/collection"
	"github.com/Get-Sybers/DX_DFIR/go/internal/lanes"
)

// `dx process UAC` runs every tool that reads a UAC collection: godaemonhunter
// hunts the archive, plaso timelines it, slopmop traces it, signatures scans it.
func TestUACScopeSelectsItsReaders(t *testing.T) {
	var got []string
	for _, name := range lanes.AllNames() {
		if spec, ok := lanes.SpecByName(name); ok && toolReadsType(spec, "UAC") {
			got = append(got, name)
		}
	}
	want := []string{"godaemonhunter", "plaso", "slopmop", "signatures"}
	if len(got) != len(want) {
		t.Fatalf("UAC scope selects %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("UAC scope selects %v, want %v", got, want)
		}
	}
}

// Every lane's spec reads exactly the raw subdirs collection.LANES scopes for
// it: the spec drives `dx process <evidence-type>` and the loose denominator,
// LANES the collection-scoped inputs, so a subdir in one and not the other
// either drops a lane from an evidence-type run or reads loose evidence in a
// collection-scoped one.
func TestLaneSpecsMatchCollectionScoping(t *testing.T) {
	seen := map[string]bool{}
	for _, lane := range coll.LANES {
		seen[lane.Name] = true
		spec, ok := lanes.SpecByName(lane.Name)
		if !ok {
			t.Errorf("collection.LANES has %s, which no lane spec names", lane.Name)
			continue
		}
		want := map[string]bool{}
		for _, sub := range lane.Subdirs {
			want[sub] = true
		}
		got := map[string]bool{}
		for _, sub := range spec.InputSubdirs {
			got[sub] = true
			if !want[sub] {
				t.Errorf("%s: spec reads %s, which collection.LANES does not scope", lane.Name, sub)
			}
		}
		for sub := range want {
			if !got[sub] {
				t.Errorf("%s: collection.LANES scopes %s, which the spec does not read", lane.Name, sub)
			}
		}
	}
	for _, name := range lanes.AllNames() {
		if !seen[name] {
			t.Errorf("lane %s has no collection.LANES entry", name)
		}
	}
}

// The evidence types the detection lane reads all select it — the UAC
// collections (the scan) among them.
func TestEvidenceTypesSelectSignatures(t *testing.T) {
	spec, _ := lanes.SpecByName("signatures")
	for _, ev := range []string{"pcaps", "disk_images", "VM_files", "memory", "logs", "other_raw_data", "UAC"} {
		if !toolReadsType(spec, ev) {
			t.Errorf("dx process %s does not select signatures", ev)
		}
	}
}
