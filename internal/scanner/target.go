package scanner

import (
	"os"
	"path/filepath"
	"strings"
)

// TargetKind is how the user's target string resolves.
type TargetKind int

// Target kinds.
const (
	TargetLocal      TargetKind = iota // filesystem path
	TargetRemoteRepo                   // owner/repo on GitHub
	TargetRemoteOrg                    // owner (org or user) on GitHub
)

// String returns a human label for the target kind.
func (k TargetKind) String() string {
	switch k {
	case TargetLocal:
		return "local"
	case TargetRemoteRepo:
		return "remote-repo"
	case TargetRemoteOrg:
		return "remote-org"
	}
	return "unknown"
}

// Parsed is a resolved target descriptor.
type Parsed struct {
	Kind  TargetKind
	Path  string // local path, when Kind == TargetLocal
	Owner string
	Repo  string // empty for TargetRemoteOrg
}

// ParseTarget decides whether a raw target is a local path, owner/repo, or
// a bare owner. Rules:
//
//   - starts with "." or "/" or contains no "/"  -> local path if it exists
//   - contains exactly one "/"                   -> owner/repo
//   - otherwise                                  -> bare owner (org/user)
func ParseTarget(raw string) Parsed {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return Parsed{}
	}

	// Explicit local path markers.
	if strings.HasPrefix(raw, "./") || strings.HasPrefix(raw, "../") || strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "~") {
		return Parsed{Kind: TargetLocal, Path: expandHome(raw)}
	}
	// Absolute Windows-style path.
	if len(raw) >= 2 && raw[1] == ':' {
		return Parsed{Kind: TargetLocal, Path: raw}
	}

	// Check if it's a literal path that exists on disk. This lets callers
	// pass "my-repo" when ./my-repo exists.
	if st, err := os.Stat(raw); err == nil && st.IsDir() {
		abs, _ := filepath.Abs(raw)
		return Parsed{Kind: TargetLocal, Path: abs}
	}

	// owner/repo vs owner
	slashCount := strings.Count(raw, "/")
	switch slashCount {
	case 0:
		return Parsed{Kind: TargetRemoteOrg, Owner: raw}
	case 1:
		parts := strings.SplitN(raw, "/", 2)
		return Parsed{Kind: TargetRemoteRepo, Owner: parts[0], Repo: parts[1]}
	}
	// 2+ slashes: probably a URL or long path. Treat as local and let the
	// local fetcher produce a clean error.
	return Parsed{Kind: TargetLocal, Path: raw}
}

// expandHome replaces a leading ~ with $HOME.
func expandHome(p string) string {
	if strings.HasPrefix(p, "~") {
		if h, err := os.UserHomeDir(); err == nil {
			return filepath.Join(h, strings.TrimPrefix(p, "~"))
		}
	}
	return p
}
