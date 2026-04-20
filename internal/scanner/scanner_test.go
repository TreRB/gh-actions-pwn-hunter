package scanner

import (
	"context"
	"path/filepath"
	"testing"
)

// TestSafeFixturesHaveNoFindings enforces the zero-false-positive contract:
// every file under test/fixtures/safe/ must pass cleanly.
func TestSafeFixturesHaveNoFindings(t *testing.T) {
	root, err := filepath.Abs("../../test/fixtures/safe")
	if err != nil {
		t.Fatal(err)
	}
	res, err := Run(context.Background(), Config{Target: root, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 0 {
		t.Fatalf("safe fixtures produced %d findings: %+v", len(res.Findings), res.Findings)
	}
	if len(res.Workflows) == 0 {
		t.Fatalf("scanner discovered no safe fixtures — did the walker miss the path?")
	}
}

// TestVulnerableFixturesHaveFindings enforces that the seven classes we aim
// to catch actually get caught.
func TestVulnerableFixturesHaveFindings(t *testing.T) {
	root, err := filepath.Abs("../../test/fixtures/vulnerable")
	if err != nil {
		t.Fatal(err)
	}
	res, err := Run(context.Background(), Config{Target: root, Version: "test"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) == 0 {
		t.Fatalf("expected findings on vulnerable fixtures, got zero")
	}
	// We expect at least one finding per check ID.
	seen := map[string]bool{}
	for _, f := range res.Findings {
		seen[f.CheckID] = true
	}
	for _, id := range []string{"PW1", "PW2", "PW3", "PW4", "PW5", "PW6", "PW7", "PW8"} {
		if !seen[id] {
			t.Errorf("expected a finding for %s, got none", id)
		}
	}
}

func TestParseTarget(t *testing.T) {
	cases := []struct {
		in   string
		kind TargetKind
	}{
		{"./repo", TargetLocal},
		{"/abs/path", TargetLocal},
		{"owner/repo", TargetRemoteRepo},
		{"my-org", TargetRemoteOrg},
	}
	for _, c := range cases {
		got := ParseTarget(c.in)
		if got.Kind != c.kind {
			t.Errorf("%s: want kind %s, got %s", c.in, c.kind, got.Kind)
		}
	}
}
