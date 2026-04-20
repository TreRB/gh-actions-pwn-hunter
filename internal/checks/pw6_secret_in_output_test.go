package checks

import "testing"

func TestPW6_SetOutputSecret(t *testing.T) {
	const src = `
on: push
jobs:
  a:
    steps:
      - run: echo "::set-output name=token::${{ secrets.API }}"
`
	wf := parseYAML(t, "pw6a.yml", src)
	fs := PW6SecretInOutput{}.Inspect(wf, &Context{})
	if len(fs) < 1 {
		t.Fatalf("want >=1 finding, got %d", len(fs))
	}
}

func TestPW6_GithubOutputFromSecretEnv(t *testing.T) {
	const src = `
on: push
jobs:
  a:
    env:
      API: ${{ secrets.API }}
    steps:
      - run: echo "token=$API" >> $GITHUB_OUTPUT
`
	wf := parseYAML(t, "pw6b.yml", src)
	fs := PW6SecretInOutput{}.Inspect(wf, &Context{})
	if len(fs) < 1 {
		t.Fatalf("want >=1 finding, got %d", len(fs))
	}
}

func TestPW6_GithubOutputDirectInterp(t *testing.T) {
	const src = `
on: push
jobs:
  a:
    steps:
      - run: echo "token=${{ secrets.API }}" >> "$GITHUB_OUTPUT"
`
	wf := parseYAML(t, "pw6c.yml", src)
	fs := PW6SecretInOutput{}.Inspect(wf, &Context{})
	if len(fs) < 1 {
		t.Fatalf("want >=1 finding, got %d", len(fs))
	}
}

func TestPW6_SafeGithubOutput(t *testing.T) {
	const src = `
on: push
jobs:
  a:
    steps:
      - id: compute
        run: echo "version=1.2.3" >> $GITHUB_OUTPUT
`
	wf := parseYAML(t, "pw6-safe.yml", src)
	fs := PW6SecretInOutput{}.Inspect(wf, &Context{})
	if len(fs) != 0 {
		t.Fatalf("want 0 findings for non-secret output, got %d", len(fs))
	}
}
