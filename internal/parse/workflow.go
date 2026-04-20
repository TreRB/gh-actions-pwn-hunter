// Package parse handles YAML parsing of GitHub Actions workflow files and
// extraction helpers. We keep a raw yaml.Node tree around so checks can
// report accurate line numbers.
package parse

import (
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

// Workflow is a parsed GitHub Actions workflow. Source is the raw YAML bytes;
// Path is the file path (or logical identifier for remote fetches); Root is
// the top-level yaml.Node for line-accurate analysis.
type Workflow struct {
	Path   string
	Source []byte
	Root   *yaml.Node
}

// Parse parses YAML bytes into a Workflow. Returns a Workflow even on soft
// errors (e.g. empty document) — checks are tolerant of missing sections.
func Parse(path string, source []byte) (*Workflow, error) {
	var root yaml.Node
	if err := yaml.Unmarshal(source, &root); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	return &Workflow{Path: path, Source: source, Root: &root}, nil
}

// Top returns the mapping node that represents the workflow document root
// (skipping the yaml.DocumentNode wrapper). Returns nil if the document is
// empty or not a mapping.
func (w *Workflow) Top() *yaml.Node {
	if w == nil || w.Root == nil || len(w.Root.Content) == 0 {
		return nil
	}
	n := w.Root.Content[0]
	if n.Kind != yaml.MappingNode {
		return nil
	}
	return n
}

// MapGet returns the value node for key k in mapping m, or nil.
func MapGet(m *yaml.Node, k string) *yaml.Node {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == k {
			return m.Content[i+1]
		}
	}
	return nil
}

// MapKeys returns all keys of a mapping node, in source order.
func MapKeys(m *yaml.Node) []string {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil
	}
	out := make([]string, 0, len(m.Content)/2)
	for i := 0; i+1 < len(m.Content); i += 2 {
		out = append(out, m.Content[i].Value)
	}
	return out
}

// Triggers returns the workflow-level `on:` trigger names. Handles all three
// YAML shapes: scalar string ("push"), sequence (["push","pull_request"]),
// and mapping (push: {...}, pull_request: {...}).
func (w *Workflow) Triggers() []string {
	top := w.Top()
	if top == nil {
		return nil
	}
	on := MapGet(top, "on")
	if on == nil {
		// YAML 1.1 quirk: bare `on:` sometimes parses as key "true". Try that.
		on = MapGet(top, "true")
	}
	if on == nil {
		return nil
	}
	switch on.Kind {
	case yaml.ScalarNode:
		return []string{on.Value}
	case yaml.SequenceNode:
		out := make([]string, 0, len(on.Content))
		for _, c := range on.Content {
			if c.Kind == yaml.ScalarNode {
				out = append(out, c.Value)
			}
		}
		return out
	case yaml.MappingNode:
		return MapKeys(on)
	}
	return nil
}

// Jobs returns every (job-name, job-mapping-node) pair, in source order.
func (w *Workflow) Jobs() []JobRef {
	top := w.Top()
	if top == nil {
		return nil
	}
	jobs := MapGet(top, "jobs")
	if jobs == nil || jobs.Kind != yaml.MappingNode {
		return nil
	}
	out := make([]JobRef, 0, len(jobs.Content)/2)
	for i := 0; i+1 < len(jobs.Content); i += 2 {
		out = append(out, JobRef{Name: jobs.Content[i].Value, Node: jobs.Content[i+1]})
	}
	return out
}

// JobRef is a named job mapping.
type JobRef struct {
	Name string
	Node *yaml.Node
}

// Steps returns the steps sequence for a job, or nil.
func (j JobRef) Steps() []*yaml.Node {
	s := MapGet(j.Node, "steps")
	if s == nil || s.Kind != yaml.SequenceNode {
		return nil
	}
	return s.Content
}

// Line returns the 1-indexed line number of a YAML node (0 if unavailable).
func Line(n *yaml.Node) int {
	if n == nil {
		return 0
	}
	return n.Line
}

// StepUses returns the `uses:` string of a step node, or "".
func StepUses(step *yaml.Node) string {
	u := MapGet(step, "uses")
	if u == nil || u.Kind != yaml.ScalarNode {
		return ""
	}
	return u.Value
}

// StepRun returns the `run:` script of a step node, or "".
func StepRun(step *yaml.Node) string {
	r := MapGet(step, "run")
	if r == nil || r.Kind != yaml.ScalarNode {
		return ""
	}
	return r.Value
}

// StepWith returns the `with:` mapping of a step node, or nil.
func StepWith(step *yaml.Node) *yaml.Node {
	return MapGet(step, "with")
}

// IsFullSHA reports whether s looks like a 40-char git commit SHA.
func IsFullSHA(s string) bool {
	if len(s) != 40 {
		return false
	}
	for _, r := range s {
		if !((r >= '0' && r <= '9') || (r >= 'a' && r <= 'f') || (r >= 'A' && r <= 'F')) {
			return false
		}
	}
	return true
}

// SplitUses splits an `owner/name@ref` or `owner/name/path@ref` string into
// (owner, name, ref). Returns empty strings on malformed input.
func SplitUses(uses string) (owner, name, ref string) {
	at := strings.Index(uses, "@")
	if at < 0 {
		return "", "", ""
	}
	left := uses[:at]
	ref = uses[at+1:]
	// Strip possible sub-path: owner/name/path
	parts := strings.SplitN(left, "/", 3)
	if len(parts) < 2 {
		return "", "", ref
	}
	return parts[0], parts[1], ref
}

// IsLocalUses returns true for `./path` or `docker://...` uses values.
func IsLocalUses(uses string) bool {
	return strings.HasPrefix(uses, "./") || strings.HasPrefix(uses, "docker://")
}
