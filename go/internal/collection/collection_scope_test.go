package collection

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var laneVarRe = regexp.MustCompile(`^(dxdfir_[a-z0-9_]+):`)

// Every raw-tree geography var (playbooks/group_vars/all.yml — the godfir
// lanes read their inputs from these) must be scoped by LANES: a var missing
// there keeps its LOOSE default under a collection-scoped run and reads
// evidence from outside the collection.
func TestLanesScopeEveryRawInput(t *testing.T) {
	repo := filepath.Join("..", "..", "..")
	b, err := os.ReadFile(filepath.Join(repo, "ansible", "collections",
		"get_sybers.dxdfir", "playbooks", "group_vars", "all.yml"))
	if err != nil {
		t.Fatalf("group_vars: %v", err)
	}
	scoped := map[string]bool{}
	for _, lane := range LANES {
		for _, v := range lane.InputVars {
			scoped[v] = true
		}
	}
	current := ""
	for _, line := range strings.Split(string(b), "\n") {
		if m := laneVarRe.FindStringSubmatch(line); m != nil {
			current = m[1]
		}
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "#") {
			continue
		}
		// the shared base var is not itself a lane input
		if current == "" || current == "dxdfir_raw_dir" {
			continue
		}
		if !strings.Contains(line, "dxdfir_raw_dir") && !strings.Contains(line, "data_store/raw") {
			continue
		}
		if !scoped[current] {
			t.Errorf("group_vars reads the raw tree via %s, but LANES does not scope it — "+
				"a collection-scoped run would read loose evidence instead", current)
		}
	}
	if current == "" {
		t.Fatal("no dxdfir_* vars parsed from group_vars/all.yml")
	}
}

// Every lane that reads a UAC collection — godaemonhunter, plaso and
// signatures, each on the archive — is scoped to the collection's UAC subdir
// by dxdfir_uac_dir, or a collection-scoped run would read the loose raw/UAC
// instead.
func TestUACScopesEveryLaneThatReadsIt(t *testing.T) {
	want := map[string]bool{"godaemonhunter": false, "plaso": false, "slopmop": false, "signatures": false}
	for _, lane := range LANES {
		for i, sub := range lane.Subdirs {
			if sub != "UAC" {
				continue
			}
			if lane.InputVars[i] != "dxdfir_uac_dir" {
				t.Errorf("%s scopes UAC via %s, want dxdfir_uac_dir", lane.Name, lane.InputVars[i])
			}
			if _, ok := want[lane.Name]; !ok {
				t.Errorf("%s reads UAC but is not expected to", lane.Name)
			}
			want[lane.Name] = true
		}
	}
	for name, ok := range want {
		if !ok {
			t.Errorf("%s does not scope the UAC subdir", name)
		}
	}
}

// Every lane that reads a Linux host's loose logs or root tree — godaemonhunter
// (the daemon parsers) and signatures (zircolite over auditd and Sysmon for
// Linux) — is scoped to the collection's logs/linux subdir by dxdfir_linux_dir.
func TestLinuxHostsScopeEveryLaneThatReadsThem(t *testing.T) {
	want := map[string]bool{"godaemonhunter": false, "signatures": false}
	for _, lane := range LANES {
		for i, sub := range lane.Subdirs {
			if sub != "logs/linux" {
				continue
			}
			if lane.InputVars[i] != "dxdfir_linux_dir" {
				t.Errorf("%s scopes logs/linux via %s, want dxdfir_linux_dir", lane.Name, lane.InputVars[i])
			}
			if _, ok := want[lane.Name]; !ok {
				t.Errorf("%s reads logs/linux but is not expected to", lane.Name)
			}
			want[lane.Name] = true
		}
	}
	for name, ok := range want {
		if !ok {
			t.Errorf("%s does not scope the logs/linux subdir", name)
		}
	}
}
