package checks

import "testing"

func TestPW2_UnpinnedThirdParty(t *testing.T) {
	const src = `
on: push
jobs:
  build:
    steps:
      - uses: some-random-owner/some-action@v1
      - uses: another-vendor/uploader@main
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
`
	wf := parseYAML(t, "pw2.yml", src)
	fs := PW2UnpinnedAction{}.Inspect(wf, &Context{})
	if len(fs) != 2 {
		t.Fatalf("want 2 findings, got %d: %v", len(fs), findIDs(fs))
	}
	for _, f := range fs {
		if f.Severity != SeverityHigh {
			t.Fatalf("want HIGH for untrusted owner, got %s", f.Severity)
		}
	}
}

func TestPW2_TrustedOwnerTagIsMedium(t *testing.T) {
	const src = `
on: push
jobs:
  build:
    steps:
      - uses: actions/checkout@v4
      - uses: docker/login-action@v2
`
	wf := parseYAML(t, "pw2-trusted.yml", src)
	fs := PW2UnpinnedAction{}.Inspect(wf, &Context{})
	if len(fs) != 2 {
		t.Fatalf("want 2 findings, got %d", len(fs))
	}
	for _, f := range fs {
		if f.Severity != SeverityMedium {
			t.Fatalf("want MEDIUM for trusted owner tag, got %s", f.Severity)
		}
	}
}

func TestPW2_FullSHANoFinding(t *testing.T) {
	const src = `
on: push
jobs:
  build:
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
      - uses: some-random-owner/action@0123456789abcdef0123456789abcdef01234567
`
	wf := parseYAML(t, "pw2-sha.yml", src)
	fs := PW2UnpinnedAction{}.Inspect(wf, &Context{})
	if len(fs) != 0 {
		t.Fatalf("want 0 findings for full SHA pins, got %d", len(fs))
	}
}

func TestPW2_LocalUsesIgnored(t *testing.T) {
	const src = `
on: push
jobs:
  build:
    steps:
      - uses: ./.github/actions/local
      - uses: docker://alpine:3.20
`
	wf := parseYAML(t, "pw2-local.yml", src)
	fs := PW2UnpinnedAction{}.Inspect(wf, &Context{})
	if len(fs) != 0 {
		t.Fatalf("want 0 findings for local/docker uses, got %d", len(fs))
	}
}
