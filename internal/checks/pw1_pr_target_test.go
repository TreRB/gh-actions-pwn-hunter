package checks

import "testing"

func TestPW1_PRTargetWithHeadSHA(t *testing.T) {
	const src = `
on: pull_request_target
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          ref: ${{ github.event.pull_request.head.sha }}
`
	wf := parseYAML(t, "pw1.yml", src)
	fs := PW1PRTarget{}.Inspect(wf, &Context{})
	if len(fs) != 1 {
		t.Fatalf("want 1 finding, got %d", len(fs))
	}
	if fs[0].Severity != SeverityCritical {
		t.Fatalf("want CRITICAL, got %s", fs[0].Severity)
	}
}

func TestPW1_PRTargetWithHeadRef(t *testing.T) {
	const src = `
on: [pull_request_target]
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@abc
        with:
          ref: ${{ github.head_ref }}
`
	wf := parseYAML(t, "pw1b.yml", src)
	fs := PW1PRTarget{}.Inspect(wf, &Context{})
	if len(fs) != 1 {
		t.Fatalf("want 1 finding, got %d", len(fs))
	}
}

func TestPW1_PlainPullRequestNoFinding(t *testing.T) {
	const src = `
on: pull_request
jobs:
  build:
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          ref: ${{ github.event.pull_request.head.sha }}
`
	wf := parseYAML(t, "safe.yml", src)
	fs := PW1PRTarget{}.Inspect(wf, &Context{})
	if len(fs) != 0 {
		t.Fatalf("want 0 findings for pull_request trigger, got %d: %v", len(fs), fs)
	}
}

func TestPW1_PRTargetNoCheckoutNoFinding(t *testing.T) {
	const src = `
on:
  pull_request_target:
    types: [opened]
jobs:
  label:
    steps:
      - uses: actions/labeler@11bd71901bbe5b1630ceea73d27597364c9af683
`
	wf := parseYAML(t, "labeler.yml", src)
	fs := PW1PRTarget{}.Inspect(wf, &Context{})
	if len(fs) != 0 {
		t.Fatalf("want 0 findings for labeler-style PRT, got %d: %v", len(fs), fs)
	}
}
