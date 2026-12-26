package collect

import (
	"context"
	"strings"
	"testing"

	"github.com/Get-Sybers/DX_DFIR/go/internal/model"
	"github.com/Get-Sybers/DX_DFIR/go/internal/repo"
)

// A sort that stops says why: "nothing to sort" alone reads like an empty
// dropzone.
func TestSortSaysWhyItStopped(t *testing.T) {
	r := &Runner{Repo: &repo.Repo{Root: t.TempDir()}, Title: "sort -> case"} // no taxonomy there
	var last model.Update
	for u := range r.Sort(context.Background(), "case", false, false) {
		last = u
	}
	if !last.Done || last.Err == nil {
		t.Fatalf("the last update is %+v, want the error", last)
	}
	if summary := strings.Join(last.Snapshot.Summary, "\n"); !strings.Contains(summary, last.Err.Error()) {
		t.Errorf("the summary does not say %q:\n%s", last.Err, summary)
	}
}
