package checks

import "testing"

func TestPW8_WorkflowRunTriggerFires(t *testing.T) {
	const src = `
on:
  workflow_run:
    workflows: [CI]
    types: [completed]
permissions:
  contents: read
jobs:
  a:
    steps:
      - run: echo hi
`
	wf := parseYAML(t, "pw8.yml", src)
	fs := PW8WorkflowRunAbuse{}.Inspect(wf, &Context{})
	if len(fs) != 1 {
		t.Fatalf("want 1 finding, got %d", len(fs))
	}
	if fs[0].Severity != SeverityHigh {
		t.Fatalf("want HIGH, got %s", fs[0].Severity)
	}
}

func TestPW8_NormalPushNoFinding(t *testing.T) {
	const src = `
on: push
jobs:
  a:
    steps:
      - run: echo hi
`
	wf := parseYAML(t, "pw8-safe.yml", src)
	fs := PW8WorkflowRunAbuse{}.Inspect(wf, &Context{})
	if len(fs) != 0 {
		t.Fatalf("want 0 findings, got %d", len(fs))
	}
}
