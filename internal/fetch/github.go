package fetch

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/shurcooL/githubv4"
	"golang.org/x/oauth2"
)

// GitHubClient wraps a GraphQL client + REST client for workflow discovery
// and content fetch. REST is used for raw file content because the GraphQL
// blob endpoint returns text only when known-text, and workflow YAMLs slip
// through cleanly through the REST contents API.
type GitHubClient struct {
	gql    *githubv4.Client
	http   *http.Client
	token  string
	apiURL string
}

// NewGitHubClient constructs a client bound to token. token must be non-empty.
func NewGitHubClient(ctx context.Context, token string) (*GitHubClient, error) {
	if token == "" {
		return nil, fmt.Errorf("GitHub token required for remote scans (set --token or GH_TOKEN)")
	}
	src := oauth2.StaticTokenSource(&oauth2.Token{AccessToken: token})
	httpClient := oauth2.NewClient(ctx, src)
	httpClient.Timeout = 30 * time.Second
	gql := githubv4.NewClient(httpClient)
	return &GitHubClient{
		gql:    gql,
		http:   httpClient,
		token:  token,
		apiURL: "https://api.github.com",
	}, nil
}

// RepoRef is a GitHub repository identifier.
type RepoRef struct {
	Owner string
	Name  string
}

// Ref returns owner/name.
func (r RepoRef) Ref() string { return r.Owner + "/" + r.Name }

// ListOrgRepos enumerates every non-archived repo for an org (or user
// account when the org lookup fails with NOT_FOUND). Uses GraphQL with
// pagination.
func (c *GitHubClient) ListOrgRepos(ctx context.Context, owner string) ([]RepoRef, error) {
	// Try org first.
	repos, err := c.listReposViaOrg(ctx, owner)
	if err == nil {
		return repos, nil
	}
	// Fall back to user.
	return c.listReposViaUser(ctx, owner)
}

func (c *GitHubClient) listReposViaOrg(ctx context.Context, owner string) ([]RepoRef, error) {
	var q struct {
		Organization struct {
			Repositories struct {
				PageInfo struct {
					HasNextPage bool
					EndCursor   githubv4.String
				}
				Nodes []struct {
					Name          githubv4.String
					IsArchived    githubv4.Boolean
					IsDisabled    githubv4.Boolean
					IsFork        githubv4.Boolean
				}
			} `graphql:"repositories(first: 100, after: $after, orderBy: {field: NAME, direction: ASC})"`
		} `graphql:"organization(login: $login)"`
	}
	vars := map[string]interface{}{
		"login": githubv4.String(owner),
		"after": (*githubv4.String)(nil),
	}
	var out []RepoRef
	for {
		if err := c.gql.Query(ctx, &q, vars); err != nil {
			return nil, err
		}
		for _, n := range q.Organization.Repositories.Nodes {
			if bool(n.IsArchived) || bool(n.IsDisabled) {
				continue
			}
			out = append(out, RepoRef{Owner: owner, Name: string(n.Name)})
		}
		if !q.Organization.Repositories.PageInfo.HasNextPage {
			break
		}
		vars["after"] = githubv4.NewString(q.Organization.Repositories.PageInfo.EndCursor)
	}
	return out, nil
}

func (c *GitHubClient) listReposViaUser(ctx context.Context, owner string) ([]RepoRef, error) {
	var q struct {
		User struct {
			Repositories struct {
				PageInfo struct {
					HasNextPage bool
					EndCursor   githubv4.String
				}
				Nodes []struct {
					Name       githubv4.String
					IsArchived githubv4.Boolean
					IsFork     githubv4.Boolean
				}
			} `graphql:"repositories(first: 100, after: $after, ownerAffiliations: [OWNER], orderBy: {field: NAME, direction: ASC})"`
		} `graphql:"user(login: $login)"`
	}
	vars := map[string]interface{}{
		"login": githubv4.String(owner),
		"after": (*githubv4.String)(nil),
	}
	var out []RepoRef
	for {
		if err := c.gql.Query(ctx, &q, vars); err != nil {
			return nil, err
		}
		for _, n := range q.User.Repositories.Nodes {
			if bool(n.IsArchived) {
				continue
			}
			out = append(out, RepoRef{Owner: owner, Name: string(n.Name)})
		}
		if !q.User.Repositories.PageInfo.HasNextPage {
			break
		}
		vars["after"] = githubv4.NewString(q.User.Repositories.PageInfo.EndCursor)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// FetchRepoWorkflows lists workflow YAML files + composite action.yml(s) at
// HEAD of the default branch via the REST contents API.
func (c *GitHubClient) FetchRepoWorkflows(ctx context.Context, repo RepoRef) ([]File, error) {
	var out []File

	// .github/workflows/*.yml / *.yaml
	wfs, err := c.listDir(ctx, repo, ".github/workflows")
	if err == nil {
		for _, entry := range wfs {
			if entry.Type != "file" {
				continue
			}
			lower := strings.ToLower(entry.Name)
			if !strings.HasSuffix(lower, ".yml") && !strings.HasSuffix(lower, ".yaml") {
				continue
			}
			content, cerr := c.fetchFile(ctx, repo, entry.Path)
			if cerr != nil {
				continue
			}
			out = append(out, File{
				Path:    repo.Ref() + ":" + entry.Path,
				Repo:    repo.Ref(),
				Content: content,
			})
		}
	}

	// Root-level action.yml / action.yaml (composite action repos).
	for _, name := range []string{"action.yml", "action.yaml"} {
		content, cerr := c.fetchFile(ctx, repo, name)
		if cerr == nil {
			out = append(out, File{
				Path:    repo.Ref() + ":" + name,
				Repo:    repo.Ref(),
				Content: content,
			})
			break
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out, nil
}

type contentEntry struct {
	Name string `json:"name"`
	Path string `json:"path"`
	Type string `json:"type"`
}

func (c *GitHubClient) listDir(ctx context.Context, repo RepoRef, path string) ([]contentEntry, error) {
	url := fmt.Sprintf("%s/repos/%s/%s/contents/%s", c.apiURL, repo.Owner, repo.Name, path)
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("not found")
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("list %s: %s: %s", path, resp.Status, truncate(string(body), 200))
	}
	var entries []contentEntry
	if err := json.NewDecoder(resp.Body).Decode(&entries); err != nil {
		return nil, err
	}
	return entries, nil
}

type fileResponse struct {
	Content  string `json:"content"`
	Encoding string `json:"encoding"`
}

func (c *GitHubClient) fetchFile(ctx context.Context, repo RepoRef, path string) ([]byte, error) {
	url := fmt.Sprintf("%s/repos/%s/%s/contents/%s", c.apiURL, repo.Owner, repo.Name, path)
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, fmt.Errorf("not found")
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch %s: %s", path, resp.Status)
	}
	var fr fileResponse
	if err := json.NewDecoder(resp.Body).Decode(&fr); err != nil {
		return nil, err
	}
	if fr.Encoding != "base64" {
		return []byte(fr.Content), nil
	}
	cleaned := strings.ReplaceAll(fr.Content, "\n", "")
	decoded, err := base64.StdEncoding.DecodeString(cleaned)
	if err != nil {
		return nil, err
	}
	return decoded, nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}
