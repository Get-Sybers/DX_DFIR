package lanes

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	playbook "github.com/apenella/go-ansible/v2/pkg/playbook"

	"github.com/Get-Sybers/DX_DFIR/go/internal/model"
	"github.com/Get-Sybers/DX_DFIR/go/internal/repo"
	"github.com/Get-Sybers/DX_DFIR/go/internal/run"
)

// LaneRun is one lane to process, with its resolved denominator inputs.
type LaneRun struct {
	Spec       Spec
	InputDirs  []string // absolute dirs to count the denominator from
	InputCount int      // known count (collection-scoped, from the registry); <0 => count InputDirs
	ScopeVars  []string // extra "-e var=dir" scoping the lane's INPUTS to a collection
	Collection string   // the collection the run is scoped to ("" = loose): scopes the lane's OUTPUT
}

// Job runs a set of lanes sequentially and streams progress.
type Job struct {
	Repo      *repo.Repo
	Ansible   string
	Force     bool
	ExtraVars []string
	Runs      []LaneRun
	Title     string

	tick time.Duration
}

const tailLines = 8

// Execute runs the lanes and returns a channel of progress updates. The channel
// is closed after a final Update{Done:true} carrying the aggregate error. A
// single goroutine owns all writes to the channel (no concurrent mutation).
func (j *Job) Execute(ctx context.Context) <-chan model.Update {
	if j.tick == 0 {
		j.tick = 500 * time.Millisecond
	}
	updates := make(chan model.Update, 64)
	go j.run(ctx, updates)
	return updates
}

func (j *Job) run(ctx context.Context, updates chan<- model.Update) {
	lanes := make([]model.Lane, len(j.Runs))
	for i, r := range j.Runs {
		total := r.InputCount
		if total < 0 {
			total = r.Spec.countInputs(r.InputDirs)
		}
		if r.Spec.PluginsPerImage > 0 {
			total *= r.Spec.PluginsPerImage
		}
		lanes[i] = model.Lane{
			ID: r.Spec.Name, Title: r.Spec.Title, Kind: r.Spec.Kind,
			State: model.Queued, Total: total,
		}
	}

	emit := func(active string, tail []string) {
		snap := model.Snapshot{
			Title:  j.Title,
			Lanes:  cloneLanes(lanes),
			Active: active,
			Tail:   tail,
		}
		done := 0
		for _, l := range lanes {
			if l.State == model.Done || l.State == model.Skipped || l.State == model.Failed {
				done++
			}
		}
		snap.Overall = model.Overall{LanesDone: done, LanesTotal: len(lanes), Pct: -1}
		if active != "" {
			snap.Overall.Detail = active
		}
		send(ctx, updates, model.Update{Snapshot: &snap})
	}

	emit("", nil)

	var failed int
	for i := range j.Runs {
		if ctx.Err() != nil {
			break
		}
		if err := j.runLane(ctx, updates, &lanes[i], j.Runs[i], emit); err != nil {
			failed++
		}
	}

	var finalErr error
	if failed > 0 {
		finalErr = fmt.Errorf("%d lane(s) failed", failed)
	}
	if ctx.Err() != nil {
		finalErr = ctx.Err()
	}
	final := model.Snapshot{Title: j.Title, Lanes: cloneLanes(lanes)}
	done := 0
	for _, l := range lanes {
		if l.State == model.Done || l.State == model.Skipped || l.State == model.Failed {
			done++
		}
	}
	final.Overall = model.Overall{LanesDone: done, LanesTotal: len(lanes), Pct: -1}
	send(ctx, updates, model.Update{Snapshot: &final, Done: true, Err: finalErr})
	close(updates)
}

// runLane drives one lane's ansible-playbook, watching the filesystem for
// progress and tailing the long-pole log. Returns non-nil if the lane failed.
func (j *Job) runLane(ctx context.Context, updates chan<- model.Update, lane *model.Lane, lr LaneRun, emit func(string, []string)) error {
	if lr.Spec.Native {
		return j.runExports(ctx, lane, lr, emit)
	}
	lane.State = model.Running
	lane.Started = time.Now()
	outDir := lr.Spec.outDir(j.Repo.Root, lr.Collection)
	longPole := lr.Spec.Kind == model.KindHeartbeat || lr.Spec.Name == "anamnesis"

	args, err := j.ansibleArgs(lr)
	if err != nil {
		lane.State = model.Failed
		lane.Ended = time.Now()
		lane.Fails = appendCapped(lane.Fails, err.Error(), 12)
		emit("", nil)
		return err
	}
	plan := run.Plan{
		Bin:  j.Ansible,
		Args: args,
		Dir:  j.Repo.Root,
		Env:  []string{"ANSIBLE_ROLES_PATH=" + j.Repo.RolesPath()},
	}
	lines, done := run.Stream(ctx, plan)

	ticker := time.NewTicker(j.tick)
	defer ticker.Stop()

	var tail []string
	var curItem string // the file/host ansible last reported working on, if any
	refresh := func() {
		lane.Done = lr.Spec.countDone(outDir)
		if lane.Total > 0 && lane.Done > lane.Total {
			lane.Total = lane.Done // outputs can exceed a stale denominator
		}
		switch lr.Spec.Kind {
		case model.KindHeartbeat:
			lane.Cur = largestFileMatching(outDir, func(n string) bool { return strings.HasSuffix(n, ".plaso") })
			// items: the disk images and the UAC collections alike
			lane.Detail = fmt.Sprintf("%d/%d items · %s", lane.Done, lane.Total, humanElapsed(lane.Started))
		case model.KindSpinner:
			lane.Detail = "scanning · " + humanElapsed(lane.Started)
		default:
			lane.Detail = fmt.Sprintf("%d/%d", lane.Done, lane.Total)
		}
		lane.Item = curItem // the file/host the lane is on, or "" until ansible names one
		if longPole {
			if lg := activeLog(lr.Spec, outDir); lg != "" {
				tail = readTail(lg, tailLines, 64*1024)
			}
		}
	}
	refresh()

	active := ""
	if longPole {
		active = lane.ID
	}
	emit(active, tail)

	for {
		select {
		case <-ticker.C:
			refresh()
			emit(active, tail)
		case ln, ok := <-lines:
			if !ok {
				lines = nil
				continue
			}
			if it, ok := itemName(ln.Text); ok {
				curItem = it
			}
			if isFatal(ln.Text) {
				lane.Fails = appendCapped(lane.Fails, ln.Text, 12)
			}
		case werr := <-done:
			refresh()
			if werr != nil {
				lane.State = model.Failed
				if run.ExitCode(werr) == 130 {
					lane.Notes = append(lane.Notes, "cancelled")
				}
			} else {
				lane.State = model.Done
			}
			lane.Ended = time.Now()
			emit("", tail)
			if werr != nil {
				return werr
			}
			return nil
		}
	}
}

// ansibleArgs builds the argv (after the binary) that drives one lane's
// process playbook, honouring the collection playbook contract and the roles'
// argument_specs: -e dxdfir_<lane>_force selects the role's behaviour,
// -e dxdfir_<lane>_collection scopes the OUTPUT (processed/<leaf>/<collection>/),
// collection scope vars narrow the inputs.
//
// The base command (inventory localhost,/connection local + playbook path)
// comes from the go-ansible typed builder. The -e vars are deliberately NOT
// fed through AnsiblePlaybookOptions.ExtraVars (that would serialise them as
// one JSON --extra-vars blob and lose ordering); they are appended manually as
// ordered repeated -e pairs: force first, then the collection
// ScopeVars, then the user's --extra-var values LAST so ansible's last-wins
// semantics let a user override any of them.
func (j *Job) ansibleArgs(lr LaneRun) ([]string, error) {
	name := lr.Spec.Name
	cmd := playbook.NewAnsiblePlaybookCmd(
		playbook.WithBinary(j.Ansible),
		playbook.WithPlaybooks(j.Repo.ProcessPlaybook(name)),
		playbook.WithPlaybookOptions(&playbook.AnsiblePlaybookOptions{
			Inventory:  "localhost,",
			Connection: "local",
		}),
	)
	argv, err := cmd.Command()
	if err != nil {
		return nil, err
	}
	args := append([]string(nil), argv[1:]...)
	args = append(args,
		"-e", "godfir_"+name+"_force="+boolStr(j.Force),
	)
	if lr.Collection != "" {
		args = append(args, "-e", "dxdfir_collection="+lr.Collection)
	}
	for _, kv := range lr.ScopeVars { // collection scope first (an --extra-var can override)
		args = append(args, "-e", kv)
	}
	for _, kv := range j.ExtraVars {
		args = append(args, "-e", kv)
	}
	return args, nil
}

// activeLog returns the newest on-disk tool log for the lane's active item.
func activeLog(s Spec, outDir string) string {
	switch s.Name {
	case "anamnesis":
		return newestFileMatching(outDir, func(n string) bool { return n == "anamnesis.log" })
	case "plaso":
		return newestFileMatching(outDir, func(n string) bool { return n == "log2timeline.log" || n == "psort.log" })
	default:
		return ""
	}
}

func isFatal(s string) bool {
	l := strings.ToLower(strings.TrimSpace(s))
	return strings.HasPrefix(l, "fatal:") || strings.HasPrefix(l, "failed:") ||
		strings.Contains(l, "failed=1") || strings.Contains(l, "unreachable=1")
}

// itemName best-effort extracts the file/host a lane is working on from an
// ansible result line like `changed: [localhost] => (item=/raw/.../x.evtx)`,
// returning its basename. It is advisory (the newest item ansible reported, so
// a close proxy for "currently on"): a dict/complex item or a non-result line
// yields no name and the caller just keeps the count.
func itemName(s string) (string, bool) {
	const marker = "=> (item="
	i := strings.Index(s, marker)
	if i < 0 {
		return "", false
	}
	v := s[i+len(marker):]
	if j := strings.LastIndex(v, ")"); j >= 0 {
		v = v[:j]
	}
	v = strings.TrimSpace(v)
	if v == "" || strings.HasPrefix(v, "{") || strings.HasPrefix(v, "[") {
		return "", false // skip looped dicts/lists; only show a plain path/host
	}
	return filepath.Base(v), true
}

func cloneLanes(in []model.Lane) []model.Lane {
	out := make([]model.Lane, len(in))
	copy(out, in)
	for i := range out {
		out[i].Fails = append([]string(nil), in[i].Fails...)
		out[i].Notes = append([]string(nil), in[i].Notes...)
		out[i].Steps = append([]model.Step(nil), in[i].Steps...)
	}
	return out
}

func appendCapped(s []string, v string, limit int) []string {
	for _, x := range s {
		if x == v {
			return s // de-dup
		}
	}
	if len(s) >= limit {
		return s
	}
	return append(s, v)
}

func send(ctx context.Context, ch chan<- model.Update, u model.Update) {
	select {
	case ch <- u:
	case <-ctx.Done():
	}
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

func humanElapsed(start time.Time) string {
	if start.IsZero() {
		return "0s"
	}
	return time.Since(start).Round(time.Second).String()
}

// DefaultInputDirs returns the raw/ input dirs for a lane when not scoped.
func DefaultInputDirs(r *repo.Repo, s Spec) []string {
	var out []string
	for _, sub := range s.InputSubdirs {
		out = append(out, filepath.Join(r.Root, "data_store", "raw", sub))
	}
	return out
}
