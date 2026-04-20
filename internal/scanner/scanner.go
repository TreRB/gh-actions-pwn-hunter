// Package scanner orchestrates: target resolve -> workflow fetch ->
// parse -> run every enabled PWn check -> aggregate results.
package scanner

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/TreRB/gh-actions-pwn-hunter/internal/checks"
	"github.com/TreRB/gh-actions-pwn-hunter/internal/data"
	"github.com/TreRB/gh-actions-pwn-hunter/internal/fetch"
	"github.com/TreRB/gh-actions-pwn-hunter/internal/parse"
)

// Config is the scanner invocation config.
type Config struct {
	Target              string
	Token               string
	OnlyChecks          []string // uppercased check IDs; empty = all
	Concurrency         int
	CompromisedOverride string
	Version             string
}

// Result is the top-level scan result serialised to the report package.
type Result struct {
	Tool        string           `json:"tool"`
	Version     string           `json:"version"`
	Target      string           `json:"target"`
	TargetKind  string           `json:"target_kind"`
	Workflows   []WorkflowInfo   `json:"workflows"`
	Findings    []checks.Finding `json:"findings"`
	ChecksRun   []string         `json:"checks_run"`
	Errors      []string         `json:"errors,omitempty"`
	CompromisedCount int         `json:"compromised_shas_loaded"`
}

// WorkflowInfo is one discovered workflow file.
type WorkflowInfo struct {
	Path string `json:"path"`
	Repo string `json:"repo,omitempty"`
}

// MaxSeverity returns the highest severity across findings.
func (r *Result) MaxSeverity() checks.Severity {
	var max checks.Severity
	for _, f := range r.Findings {
		if f.Severity > max {
			max = f.Severity
		}
	}
	return max
}

// Run executes the configured scan.
func Run(ctx context.Context, cfg Config) (*Result, error) {
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 8
	}
	target := ParseTarget(cfg.Target)
	result := &Result{
		Tool:       "valtik-gh-actions-pwn-hunter",
		Version:    cfg.Version,
		Target:     cfg.Target,
		TargetKind: target.Kind.String(),
	}

	// Load compromised SHA list (required — checks depend on it).
	compromised, err := data.LoadCompromised(cfg.CompromisedOverride)
	if err != nil {
		return nil, err
	}
	result.CompromisedCount = len(compromised)

	registry := checks.Registry()
	enabled := filterChecks(registry, cfg.OnlyChecks)
	if len(enabled) == 0 {
		return nil, fmt.Errorf("no checks enabled (from --checks=%q)", strings.Join(cfg.OnlyChecks, ","))
	}
	for _, c := range enabled {
		result.ChecksRun = append(result.ChecksRun, c.ID())
	}

	checkCtx := &checks.Context{CompromisedSHAs: compromised}

	// Resolve files to scan.
	files, err := resolveFiles(ctx, target, cfg)
	if err != nil {
		return nil, err
	}

	for _, f := range files {
		result.Workflows = append(result.Workflows, WorkflowInfo{Path: f.Path, Repo: f.Repo})
	}

	// Run checks over each workflow. Per-file work is CPU-bound parsing +
	// regex — already cheap. Parallelism primarily helps remote scans where
	// fetching dominated. For local scans we still parallelise modestly.
	var (
		mu       sync.Mutex
		findings []checks.Finding
	)

	sem := make(chan struct{}, cfg.Concurrency)
	var wg sync.WaitGroup
	for _, f := range files {
		f := f
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			wf, perr := parse.Parse(f.Path, f.Content)
			if perr != nil {
				mu.Lock()
				result.Errors = append(result.Errors, perr.Error())
				mu.Unlock()
				return
			}
			var local []checks.Finding
			for _, c := range enabled {
				for _, fnd := range c.Inspect(wf, checkCtx) {
					if fnd.Repo == "" {
						fnd.Repo = f.Repo
					}
					local = append(local, fnd)
				}
			}
			if len(local) > 0 {
				mu.Lock()
				findings = append(findings, local...)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()

	sort.SliceStable(findings, func(i, j int) bool {
		if findings[i].Severity != findings[j].Severity {
			return findings[i].Severity > findings[j].Severity
		}
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		if findings[i].Line != findings[j].Line {
			return findings[i].Line < findings[j].Line
		}
		return findings[i].CheckID < findings[j].CheckID
	})
	result.Findings = findings

	return result, nil
}

// filterChecks keeps only checks whose ID is in the only list (empty = all).
func filterChecks(all []checks.Check, only []string) []checks.Check {
	if len(only) == 0 {
		return all
	}
	set := make(map[string]struct{}, len(only))
	for _, o := range only {
		set[strings.ToUpper(o)] = struct{}{}
	}
	var out []checks.Check
	for _, c := range all {
		if _, ok := set[c.ID()]; ok {
			out = append(out, c)
		}
	}
	return out
}

func resolveFiles(ctx context.Context, t Parsed, cfg Config) ([]fetch.File, error) {
	switch t.Kind {
	case TargetLocal:
		return fetch.Local(t.Path)
	case TargetRemoteRepo:
		gh, err := fetch.NewGitHubClient(ctx, cfg.Token)
		if err != nil {
			return nil, err
		}
		return gh.FetchRepoWorkflows(ctx, fetch.RepoRef{Owner: t.Owner, Name: t.Repo})
	case TargetRemoteOrg:
		gh, err := fetch.NewGitHubClient(ctx, cfg.Token)
		if err != nil {
			return nil, err
		}
		repos, err := gh.ListOrgRepos(ctx, t.Owner)
		if err != nil {
			return nil, err
		}
		return fetchOrgFiles(ctx, gh, repos, cfg.Concurrency)
	}
	return nil, fmt.Errorf("unknown target kind")
}

func fetchOrgFiles(ctx context.Context, gh *fetch.GitHubClient, repos []fetch.RepoRef, concurrency int) ([]fetch.File, error) {
	if concurrency <= 0 {
		concurrency = 8
	}
	sem := make(chan struct{}, concurrency)
	var (
		wg  sync.WaitGroup
		mu  sync.Mutex
		all []fetch.File
	)
	for _, r := range repos {
		r := r
		sem <- struct{}{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			files, err := gh.FetchRepoWorkflows(ctx, r)
			if err != nil {
				return
			}
			mu.Lock()
			all = append(all, files...)
			mu.Unlock()
		}()
	}
	wg.Wait()
	sort.Slice(all, func(i, j int) bool { return all[i].Path < all[j].Path })
	return all, nil
}
