package run

import (
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// FuzzSanitise: tools log the names of the evidence's files, and dx prints
// them. Nothing in a line may reach the terminal as a command, and a line that
// holds nothing of the kind stays as it is.
func FuzzSanitise(f *testing.F) {
	for _, seed := range []string{
		"parsed 12 of 40", "\x1b[32mok\x1b[0m done ", " 10%\r 20%", "a\x1b]0;title\x07b", "\x1b\x1b[0m[31mred", "\u202egpj.exe", "\u009b2J", "a\tb \xff",
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, line string) {
		if len(line) > 256 {
			return // nothing new in it, and Go takes up to a minute to cut one down
		}
		safe := func(s string) bool {
			return utf8.ValidString(s) && !strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsGraphic(r) })
		}
		got := Sanitise(line)
		if !safe(got) {
			t.Errorf("%q still acts on the terminal: %q", line, got)
		}
		if again := Sanitise(got); again != got {
			t.Errorf("%q becomes %q, and that %q", line, got, again)
		}
		if safe(line) && got != strings.TrimRight(line, " ") {
			t.Errorf("%q was safe and became %q", line, got)
		}
	})
}
