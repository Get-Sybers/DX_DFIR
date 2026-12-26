package plain

import (
	"bytes"
	"strings"
	"testing"
	"unicode"

	"github.com/Get-Sybers/DX_DFIR/go/internal/model"
	"github.com/Get-Sybers/DX_DFIR/go/internal/style"
)

// FuzzPresent: a snapshot carries the names of the evidence's files, and lines
// of tools that name them. Whatever they hold, what is printed has no character
// that a terminal acts on but the presenter's own line ends, and a row of the
// live block stays one row.
func FuzzPresent(f *testing.F) {
	f.Add("Security.evtx")
	f.Add("a\nb\r\x1b[2J\x1b]52;c;aGk=\x07.pcap")
	f.Add("\u202egpj.exe\u009b1m\xff")
	coloured := style.Enabled
	style.Enabled = false
	f.Cleanup(func() { style.Enabled = coloured })
	f.Fuzz(func(t *testing.T, text string) {
		if len(text) > 256 {
			return // nothing new in it, and Go takes up to a minute to cut one down
		}
		lane := model.Lane{
			ID: "lane", Title: text, Kind: model.KindGauge, State: model.Running, Done: 1, Total: 3,
			Item: text, Detail: text, Fails: []string{text}, Notes: []string{text},
		}
		snapshots := []model.Snapshot{
			{Title: text, Overall: model.Overall{LanesTotal: 1, Detail: text}, Lanes: []model.Lane{lane}, Active: "lane", Tail: []string{text}},
			{Title: text, Overall: model.Overall{Detail: text}},
			{Summary: []string{text}},
		}
		for _, s := range snapshots {
			updates := make(chan model.Update, 2)
			updates <- model.Update{Log: &model.LogLine{Text: text}}
			updates <- model.Update{Snapshot: &s, Done: true}
			var out bytes.Buffer
			p := &Presenter{w: &out, cols: 60}
			if err := p.runLines(updates); err != nil {
				t.Fatal(err)
			}
			checkSafe(t, text, strings.ReplaceAll(out.String(), "\n", ""))
			if lines, most := strings.Count(out.String(), "\n"), 6; lines > most {
				t.Errorf("%q prints %d lines, want %d at most", text, lines, most)
			}
			for _, row := range p.renderBlock(presentable(s), '|', "1s") {
				checkSafe(t, text, row)
				if w := visibleWidth(row); w > p.cols-1 {
					t.Errorf("%q makes a row of %d columns", text, w)
				}
			}
		}
	})
}

func checkSafe(t *testing.T, text, printed string) {
	t.Helper()
	if strings.ContainsFunc(printed, func(r rune) bool { return !unicode.IsGraphic(r) }) {
		t.Errorf("%q prints as %q", text, printed)
	}
}
