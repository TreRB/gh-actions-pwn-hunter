package checks

import "testing"

func TestPW3_KnownBadSHAMatches(t *testing.T) {
	const src = `
on: push
jobs:
  build:
    steps:
      - uses: tj-actions/changed-files@0e58ed8671d6b60d0890c21b07f8835ace038e67
`
	wf := parseYAML(t, "pw3.yml", src)
	ctx := &Context{CompromisedSHAs: map[string]string{
		"0e58ed8671d6b60d0890c21b07f8835ace038e67": "tj-actions/changed-files — supply-chain attack 2025",
	}}
	fs := PW3CompromisedSHA{}.Inspect(wf, ctx)
	if len(fs) != 1 {
		t.Fatalf("want 1 finding, got %d", len(fs))
	}
	if fs[0].Severity != SeverityCritical {
		t.Fatalf("want CRITICAL, got %s", fs[0].Severity)
	}
}

func TestPW3_UnknownSHANoFinding(t *testing.T) {
	const src = `
on: push
jobs:
  build:
    steps:
      - uses: tj-actions/changed-files@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
`
	wf := parseYAML(t, "pw3-clean.yml", src)
	ctx := &Context{CompromisedSHAs: map[string]string{
		"0e58ed8671d6b60d0890c21b07f8835ace038e67": "tj-actions/changed-files",
	}}
	fs := PW3CompromisedSHA{}.Inspect(wf, ctx)
	if len(fs) != 0 {
		t.Fatalf("want 0 findings, got %d", len(fs))
	}
}
