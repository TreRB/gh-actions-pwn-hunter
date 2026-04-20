package checks

import "testing"

func TestPW4_NoPermissionsBlock(t *testing.T) {
	const src = `
on: push
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - run: echo hi
`
	wf := parseYAML(t, "pw4.yml", src)
	fs := PW4BroadTokenPerms{}.Inspect(wf, &Context{})
	if len(fs) != 1 {
		t.Fatalf("want 1 finding, got %d", len(fs))
	}
	if fs[0].Severity != SeverityHigh {
		t.Fatalf("want HIGH, got %s", fs[0].Severity)
	}
}

func TestPW4_ExplicitWriteAll(t *testing.T) {
	const src = `
on: push
permissions: write-all
jobs:
  deploy:
    steps:
      - run: echo hi
`
	wf := parseYAML(t, "pw4-writeall.yml", src)
	fs := PW4BroadTokenPerms{}.Inspect(wf, &Context{})
	if len(fs) != 1 {
		t.Fatalf("want 1 finding, got %d", len(fs))
	}
}

func TestPW4_TopLevelContentsReadOK(t *testing.T) {
	const src = `
on: push
permissions:
  contents: read
jobs:
  deploy:
    steps:
      - run: echo hi
`
	wf := parseYAML(t, "pw4-safe.yml", src)
	fs := PW4BroadTokenPerms{}.Inspect(wf, &Context{})
	if len(fs) != 0 {
		t.Fatalf("want 0 findings, got %d", len(fs))
	}
}

func TestPW4_AllJobsCoveredOK(t *testing.T) {
	const src = `
on: push
jobs:
  a:
    permissions:
      contents: read
    steps:
      - run: echo a
  b:
    permissions:
      contents: read
    steps:
      - run: echo b
`
	wf := parseYAML(t, "pw4-jobs.yml", src)
	fs := PW4BroadTokenPerms{}.Inspect(wf, &Context{})
	if len(fs) != 0 {
		t.Fatalf("want 0 findings when every job has perms, got %d", len(fs))
	}
}
