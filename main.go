// Package main is the entry point for valtik-gh-actions-pwn-hunter.
//
// valtik-gh-actions-pwn-hunter is a static scanner for GitHub Actions
// workflow files that targets the "pwn-request" class of vulnerabilities:
// pull_request_target + untrusted checkout, unpinned third-party actions,
// known-compromised action SHAs, over-broad GITHUB_TOKEN permissions,
// secret leakage through shell interpolation, and workflow_run abuse.
//
// Authorization note: run against repositories / orgs you own or have
// written permission to audit.
package main

import (
	"fmt"
	"os"

	"github.com/TreRB/gh-actions-pwn-hunter/cmd"
)

func main() {
	if err := cmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
}
