package checks

import (
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/TreRB/gh-actions-pwn-hunter/internal/parse"
)

// PW6SecretInOutput flags scripts that push secrets into step outputs or
// the GITHUB_OUTPUT file. Step outputs survive across jobs and can leak via
// composite actions, logs, or subsequent unprivileged steps.
type PW6SecretInOutput struct{}

// ID returns the check identifier.
func (PW6SecretInOutput) ID() string { return "PW6" }

// Name returns the check display name.
func (PW6SecretInOutput) Name() string { return "Secret written to step output" }

var (
	setOutputSecret = regexp.MustCompile(`::set-output\s+name=[^:]+::[^\n]*\$\{\{\s*secrets\.[A-Za-z0-9_]+\s*\}\}`)
	ghOutputLine    = regexp.MustCompile(`>>\s*"?\$\{?GITHUB_OUTPUT\}?"?`)
	shellVarRef     = regexp.MustCompile(`\$\{?([A-Za-z_][A-Za-z0-9_]*)\}?`)
)

// Inspect runs the PW6 check.
func (c PW6SecretInOutput) Inspect(wf *parse.Workflow, ctx *Context) []Finding {
	var findings []Finding
	for _, job := range wf.Jobs() {
		jobSecretEnvs := secretEnvVars(parse.MapGet(job.Node, "env"))

		for _, step := range job.Steps() {
			run := parse.StepRun(step)
			if run == "" {
				continue
			}
			runNode := parse.MapGet(step, "run")

			// Case A: literal `::set-output name=... ${{ secrets.X }}`.
			for _, loc := range setOutputSecret.FindAllStringIndex(run, -1) {
				findings = append(findings, NewFinding(
					c.ID(),
					SeverityHigh,
					c.Name(),
					wf.Path,
					parse.Line(runNode)+lineOffset(run, loc[0]),
					strings.TrimSpace(run[loc[0]:loc[1]]),
					"Secret is persisted as a step output and flows through the rest of the workflow — including into composite actions that don't mark it secret.",
					"Do not emit secrets as step outputs. Pass them through env: to the exact step that needs them and nothing else.",
				))
			}

			// Case B/C: line contains >> $GITHUB_OUTPUT and references a
			// secret-bound env var OR a raw ${{ secrets.* }} expression.
			if ghOutputLine.MatchString(run) {
				stepSecretEnvs := mergeStringMaps(jobSecretEnvs, secretEnvVars(parse.MapGet(step, "env")))
				for idx, line := range strings.Split(run, "\n") {
					if !ghOutputLine.MatchString(line) {
						continue
					}
					// Raw ${{ secrets.X }} on the same line.
					if secretExpr.MatchString(line) {
						findings = append(findings, NewFinding(
							c.ID(),
							SeverityHigh,
							c.Name(),
							wf.Path,
							parse.Line(runNode)+idx,
							strings.TrimSpace(line),
							"${{ secrets.* }} redirected into $GITHUB_OUTPUT — secret persists as a step output.",
							"Do not write secrets to $GITHUB_OUTPUT.",
						))
						continue
					}
					// Env-var reference where the env var is bound to a secret.
					for _, m := range shellVarRef.FindAllStringSubmatch(line, -1) {
						name := m[1]
						if _, hit := stepSecretEnvs[name]; !hit {
							continue
						}
						findings = append(findings, NewFinding(
							c.ID(),
							SeverityHigh,
							c.Name(),
							wf.Path,
							parse.Line(runNode)+idx,
							"$"+name+" (bound to a secret) redirected into $GITHUB_OUTPUT",
							"Secret-bound env var is written to $GITHUB_OUTPUT — secret persists as a step output.",
							"Do not write secrets to $GITHUB_OUTPUT. Scope the secret env var to only the step that consumes it.",
						))
						break // one finding per line
					}
				}
			}
		}
	}
	return findings
}

// secretEnvVars inspects an `env:` mapping node and returns the set of env
// var names whose value references ${{ secrets.X }}.
func secretEnvVars(env *yaml.Node) map[string]string {
	out := map[string]string{}
	if env == nil || env.Kind != yaml.MappingNode {
		return out
	}
	for i := 0; i+1 < len(env.Content); i += 2 {
		k := env.Content[i].Value
		v := env.Content[i+1]
		if v == nil || v.Kind != yaml.ScalarNode {
			continue
		}
		if secretExpr.MatchString(v.Value) {
			out[k] = v.Value
		}
	}
	return out
}

func mergeStringMaps(a, b map[string]string) map[string]string {
	out := make(map[string]string, len(a)+len(b))
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		out[k] = v
	}
	return out
}
