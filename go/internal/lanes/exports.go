package lanes

import (
	"context"
	"fmt"
	"path/filepath"
	"time"

	"github.com/Get-Sybers/DX_DFIR/go/internal/model"
	"github.com/Get-Sybers/DX_DFIR/go/internal/velociraptor"
)

// runExports drives the velociraptor lane: it saves the rows in each export as
// the JSON Lines Filebeat ships. The rows are what the artefacts parsed on the
// host, so there is nothing left for a tool image to do, and dx does it itself.
// An export that cannot be read fails the lane and holds up no other.
func (j *Job) runExports(ctx context.Context, lane *model.Lane, lr LaneRun, emit func(string, []string)) error {
	lane.State, lane.Started = model.Running, time.Now()
	var exports []string
	for _, dir := range lr.InputDirs {
		exports = append(exports, velociraptor.List(dir)...)
	}
	lane.Done, lane.Total = 0, len(exports)
	out := lr.Spec.outDir(j.Repo.Root, lr.Collection)
	work := filepath.Join(j.Repo.Root, "data_store", "processed", "_scratch", lr.Spec.OutLeaf, lr.Collection)

	var failed error
	for _, path := range exports {
		if failed = ctx.Err(); failed != nil {
			lane.Notes = append(lane.Notes, "cancelled")
			break
		}
		lane.Item = filepath.Base(path)
		emit("", nil)
		if err := saveRows(path, out, work, j.Force); err != nil {
			lane.Fails = appendCapped(lane.Fails, lane.Item+": "+err.Error(), 12)
			continue
		}
		lane.Done++
	}
	if failed == nil && len(lane.Fails) > 0 {
		failed = fmt.Errorf("%d of %d exports not read whole", len(exports)-lane.Done, len(exports))
	}
	lane.Item, lane.Ended = "", time.Now()
	lane.State = model.Done
	if failed != nil {
		lane.State = model.Failed
	}
	emit("", nil)
	return failed
}

func saveRows(path, out, work string, force bool) error {
	x, err := velociraptor.Open(path)
	if err != nil {
		return err
	}
	defer x.Close()
	_, err = x.WriteResults(out, work, force)
	return err
}
