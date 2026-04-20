// Package fetch discovers workflow YAML files from local paths or remote
// GitHub repos/orgs and returns raw bytes the parser can consume.
package fetch

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// File is a single workflow file payload ready for parsing.
type File struct {
	// Path is the human-readable identifier — relative path for local scans,
	// "owner/repo:.github/workflows/x.yml" for remote.
	Path string
	// Repo is owner/repo when relevant; empty for local scans.
	Repo    string
	Content []byte
}

// Local walks root looking for:
//
//	.github/workflows/*.yml|*.yaml
//	action.yml | action.yaml at any depth (composite actions)
//
// Returns a sorted slice of File.
func Local(root string) ([]File, error) {
	root = filepath.Clean(root)
	info, err := os.Stat(root)
	if err != nil {
		return nil, fmt.Errorf("stat %s: %w", root, err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", root)
	}

	var out []File
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return nil // skip unreadable entries
		}
		if d.IsDir() {
			name := d.Name()
			// Skip noisy vendored directories.
			if name == "node_modules" || name == "vendor" || name == ".git" {
				return fs.SkipDir
			}
			return nil
		}
		if !isWorkflowCandidate(path, root) {
			return nil
		}
		b, rerr := os.ReadFile(path)
		if rerr != nil {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		if rel == "" {
			rel = path
		}
		out = append(out, File{Path: rel, Content: b})
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

// isWorkflowCandidate returns true for any file that should be scanned.
func isWorkflowCandidate(path, root string) bool {
	base := filepath.Base(path)
	lower := strings.ToLower(base)

	// Composite action file.
	if lower == "action.yml" || lower == "action.yaml" {
		return true
	}

	// Workflow file under .github/workflows/.
	if !strings.HasSuffix(lower, ".yml") && !strings.HasSuffix(lower, ".yaml") {
		return false
	}
	dir := filepath.Dir(path)
	// Normalize separators for cross-platform safety.
	norm := filepath.ToSlash(dir)
	return strings.Contains(norm, "/.github/workflows") ||
		strings.HasSuffix(norm, ".github/workflows")
}
