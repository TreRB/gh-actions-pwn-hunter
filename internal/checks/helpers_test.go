package checks

import (
	"testing"

	"github.com/TreRB/gh-actions-pwn-hunter/internal/parse"
)

// parseYAML is a tiny test helper — parse YAML from a literal string.
func parseYAML(t *testing.T, name, src string) *parse.Workflow {
	t.Helper()
	wf, err := parse.Parse(name, []byte(src))
	if err != nil {
		t.Fatalf("parse %s: %v", name, err)
	}
	return wf
}

func findIDs(fs []Finding) []string {
	out := make([]string, 0, len(fs))
	for _, f := range fs {
		out = append(out, f.CheckID)
	}
	return out
}
