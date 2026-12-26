package run

import (
	"regexp"
	"strings"
	"unicode"
)

var ansiRE = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)

// Sanitise prepares a raw output line for display: it drops everything before
// the last carriage return (collapsing in-place progress-bar redraws to their
// final state) and strips ANSI escape sequences, and then every character that a
// terminal acts on or that turns the text around, so a tailed log line is safe
// to print verbatim.
func Sanitise(line string) string {
	if i := strings.LastIndexByte(line, '\r'); i >= 0 {
		line = line[i+1:]
	}
	line = strings.Map(func(r rune) rune {
		switch {
		case r == '\t':
			return ' '
		case !unicode.IsGraphic(r):
			return -1
		}
		return r
	}, ansiRE.ReplaceAllString(line, ""))
	return strings.TrimRight(line, " ")
}
