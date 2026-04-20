package checks

import "testing"

func TestPW7_CompositeActionInjection(t *testing.T) {
	const src = `
name: Bad composite
description: x
inputs:
  cmd:
    description: x
runs:
  using: composite
  steps:
    - shell: bash
      run: |
        eval "${{ inputs.cmd }}"
`
	wf := parseYAML(t, "action.yml", src)
	fs := PW7CompositeInjection{}.Inspect(wf, &Context{})
	if len(fs) < 1 {
		t.Fatalf("want >=1 finding, got %d", len(fs))
	}
	if fs[0].Severity != SeverityHigh {
		t.Fatalf("want HIGH, got %s", fs[0].Severity)
	}
}

func TestPW7_NotCompositeIgnored(t *testing.T) {
	// Not action.yml at all.
	const src = `
on: push
jobs:
  a:
    steps:
      - run: echo "${{ inputs.cmd }}"
`
	wf := parseYAML(t, "ci.yml", src)
	fs := PW7CompositeInjection{}.Inspect(wf, &Context{})
	if len(fs) != 0 {
		t.Fatalf("want 0 findings for non-composite file, got %d", len(fs))
	}
}

func TestPW7_JavaScriptActionIgnored(t *testing.T) {
	const src = `
name: JS action
runs:
  using: node20
  main: index.js
`
	wf := parseYAML(t, "action.yml", src)
	fs := PW7CompositeInjection{}.Inspect(wf, &Context{})
	if len(fs) != 0 {
		t.Fatalf("want 0 findings for JS action, got %d", len(fs))
	}
}
