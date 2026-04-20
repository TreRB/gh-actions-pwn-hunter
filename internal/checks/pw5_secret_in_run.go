package checks

import (
	"regexp"
	"strings"

	"github.com/TreRB/gh-actions-pwn-hunter/internal/parse"
)

// PW5SecretInRun flags secrets interpolated directly into shell script bodies
// via ${{ secrets.FOO }}. Unquoted interpolation is a shell-injection sink;
// even quoted, the secret lands in the process table and log buffers.
type PW5SecretInRun struct{}

// ID returns the check identifier.
func (PW5SecretInRun) ID() string { return "PW5" }

// Name returns the check display name.
func (PW5SecretInRun) Name() string { return "Secret interpolated into run: script" }

// secretExpr matches ${{ secrets.ANYTHING }}.
var secretExpr = regexp.MustCompile(`\$\{\{\s*secrets\.[A-Za-z0-9_]+\s*\}\}`)

// Inspect runs the PW5 check.
func (c PW5SecretInRun) Inspect(wf *parse.Workflow, ctx *Context) []Finding {
	var findings []Finding
	for _, job := range wf.Jobs() {
		for _, step := range job.Steps() {
			run := parse.StepRun(step)
			if run == "" {
				continue
			}
			locs := secretExpr.FindAllStringIndex(run, -1)
			if len(locs) == 0 {
				continue
			}
			runNode := parse.MapGet(step, "run")
			for _, loc := range locs {
				expr := run[loc[0]:loc[1]]
				quoted := isQuoted(run, loc[0], loc[1])
				sev := SeverityCritical
				impact := "Secret flows into a shell context unquoted. Any metacharacter in the secret (or attacker-controlled value in the same script) executes. Leaks to logs, process table, and child processes."
				fix := "Pipe the secret via an env: block (`env: TOKEN: ${{ secrets.FOO }}`) and reference $TOKEN inside the script. Never inline ${{ secrets.* }} in run: bodies."
				if quoted {
					sev = SeverityMedium
					impact = "Secret is quoted, so shell injection is limited, but the plaintext still appears in the script body — visible in run logs, process table, and CI caches."
				}
				offsetLine := lineOffset(run, loc[0])
				findings = append(findings, NewFinding(
					c.ID(),
					sev,
					c.Name(),
					wf.Path,
					parse.Line(runNode)+offsetLine,
					"run: ..."+expr+"...",
					impact,
					fix,
				))
			}
		}
	}
	return findings
}

// isQuoted reports whether the matched expression is contained inside a
// shell string literal. We scan left of the match for the nearest unescaped
// quote; if one exists before the nearest newline, we consider it quoted.
// Still a heuristic, but handles `echo "token=${{ secrets.X }}" > f` where
// the match is not byte-adjacent to the quote.
func isQuoted(s string, start, end int) bool {
	// Look left for an opening quote on the same line.
	for i := start - 1; i >= 0; i-- {
		c := s[i]
		if c == '\n' {
			return false
		}
		if c == '"' || c == '\'' {
			// Look right for the matching close on the same line.
			for j := end; j < len(s); j++ {
				cj := s[j]
				if cj == '\n' {
					return false
				}
				if cj == c {
					return true
				}
			}
			return false
		}
	}
	return false
}

// lineOffset returns the number of newlines before byte-offset idx in s.
func lineOffset(s string, idx int) int {
	if idx > len(s) {
		idx = len(s)
	}
	return strings.Count(s[:idx], "\n")
}
