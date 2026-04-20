package checks

import "testing"

func TestPW5_UnquotedSecretInRun(t *testing.T) {
	const src = `
on: push
permissions:
  contents: read
jobs:
  a:
    steps:
      - run: curl -d token=${{ secrets.SLACK }} https://x
`
	wf := parseYAML(t, "pw5.yml", src)
	fs := PW5SecretInRun{}.Inspect(wf, &Context{})
	if len(fs) != 1 {
		t.Fatalf("want 1 finding, got %d", len(fs))
	}
	if fs[0].Severity != SeverityCritical {
		t.Fatalf("want CRITICAL for unquoted, got %s", fs[0].Severity)
	}
}

func TestPW5_QuotedSecretInRunIsMedium(t *testing.T) {
	const src = `
on: push
jobs:
  a:
    steps:
      - run: echo "token=${{ secrets.SLACK }}" > /tmp/t
`
	wf := parseYAML(t, "pw5q.yml", src)
	fs := PW5SecretInRun{}.Inspect(wf, &Context{})
	if len(fs) != 1 {
		t.Fatalf("want 1 finding, got %d", len(fs))
	}
	if fs[0].Severity != SeverityMedium {
		t.Fatalf("want MEDIUM for quoted, got %s", fs[0].Severity)
	}
}

func TestPW5_EnvBindingIsSafe(t *testing.T) {
	const src = `
on: push
jobs:
  a:
    steps:
      - env:
          SLACK: ${{ secrets.SLACK }}
        run: curl -d "token=$SLACK" https://x
`
	wf := parseYAML(t, "pw5-safe.yml", src)
	fs := PW5SecretInRun{}.Inspect(wf, &Context{})
	if len(fs) != 0 {
		t.Fatalf("want 0 findings, got %d", len(fs))
	}
}
