// Package report renders scanner results to terminal, JSON, or SARIF 2.1.0.
package report

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/fatih/color"

	"github.com/TreRB/gh-actions-pwn-hunter/internal/checks"
	"github.com/TreRB/gh-actions-pwn-hunter/internal/scanner"
)

// ParseSeverity turns "critical"/"high"/... into a Severity.
func ParseSeverity(s string) (checks.Severity, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "info":
		return checks.SeverityInfo, nil
	case "low":
		return checks.SeverityLow, nil
	case "medium", "med":
		return checks.SeverityMedium, nil
	case "high":
		return checks.SeverityHigh, nil
	case "critical", "crit":
		return checks.SeverityCritical, nil
	case "":
		return checks.SeverityInfo, errors.New("empty severity")
	}
	return checks.SeverityInfo, fmt.Errorf("unknown severity %q (expected info|low|medium|high|critical)", s)
}

// WriteJSON writes the result as pretty JSON.
func WriteJSON(w io.Writer, r *scanner.Result) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// WriteText writes a human-readable report.
func WriteText(w io.Writer, r *scanner.Result) error {
	bold := color.New(color.Bold).SprintFunc()
	faint := color.New(color.Faint).SprintFunc()

	fmt.Fprintf(w, "\n%s  scan: %s (%s)\n\n", bold("GH ACTIONS PWN HUNTER"), r.Target, r.TargetKind)

	fmt.Fprintf(w, "  Workflows discovered: %d\n", len(r.Workflows))
	for _, wf := range r.Workflows {
		fmt.Fprintf(w, "    %s\n", wf.Path)
	}
	fmt.Fprintln(w)

	fmt.Fprintf(w, "  %s (%d):\n\n", bold("Findings"), len(r.Findings))
	if len(r.Findings) == 0 {
		fmt.Fprintln(w, "    (no findings — scanner ran clean)")
		fmt.Fprintln(w)
	}
	for _, f := range r.Findings {
		tag := severityTag(f.Severity)
		loc := f.File
		if f.Line > 0 {
			loc = fmt.Sprintf("%s:%d", f.File, f.Line)
		}
		fmt.Fprintf(w, "    %s  %s  %s\n", tag, bold(f.CheckID), f.Title)
		fmt.Fprintf(w, "                %s\n", loc)
		if f.Evidence != "" {
			fmt.Fprintf(w, "                %s %s\n", faint("Evidence:"), truncate(f.Evidence, 160))
		}
		if f.Impact != "" {
			fmt.Fprintf(w, "                %s %s\n", faint("Impact:"), f.Impact)
		}
		if f.Fix != "" {
			fmt.Fprintf(w, "                %s %s\n", faint("Fix:"), f.Fix)
		}
		fmt.Fprintln(w)
	}

	counts := severityCounts(r.Findings)
	fmt.Fprintf(w, "  %s\n", bold("Summary"))
	fmt.Fprintf(w, "    %d critical, %d high, %d medium, %d low, %d info\n",
		counts[checks.SeverityCritical],
		counts[checks.SeverityHigh],
		counts[checks.SeverityMedium],
		counts[checks.SeverityLow],
		counts[checks.SeverityInfo],
	)
	if len(r.Errors) > 0 {
		fmt.Fprintf(w, "    %d parser error(s)\n", len(r.Errors))
	}
	fmt.Fprintln(w)
	return nil
}

func severityCounts(fs []checks.Finding) map[checks.Severity]int {
	out := make(map[checks.Severity]int)
	for _, f := range fs {
		out[f.Severity]++
	}
	return out
}

func severityTag(s checks.Severity) string {
	// Pad to the width of the widest tag ("[CRITICAL]") for alignment.
	label := fmt.Sprintf("[%s]", s.String())
	for len(label) < 10 {
		label += " "
	}
	switch s {
	case checks.SeverityCritical:
		return color.New(color.FgHiRed, color.Bold).Sprint(label)
	case checks.SeverityHigh:
		return color.New(color.FgRed).Sprint(label)
	case checks.SeverityMedium:
		return color.New(color.FgYellow).Sprint(label)
	case checks.SeverityLow:
		return color.New(color.FgCyan).Sprint(label)
	case checks.SeverityInfo:
		return color.New(color.FgWhite, color.Faint).Sprint(label)
	}
	return label
}

func truncate(s string, n int) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
