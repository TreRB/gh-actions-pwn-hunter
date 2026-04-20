// Package cmd wires the cobra CLI for valtik-gh-actions-pwn-hunter.
package cmd

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/TreRB/gh-actions-pwn-hunter/internal/report"
	"github.com/TreRB/gh-actions-pwn-hunter/internal/scanner"
)

// Version is the CLI version. Overridable via -ldflags.
var Version = "0.1.0"

type rootOpts struct {
	token          string
	checks         string
	failOn         string
	concurrency    int
	compromisedOvr string
	jsonOut        bool
	sarifOut       bool
	showVer        bool
}

// Execute runs the root cobra command.
func Execute() error {
	opts := &rootOpts{}

	root := &cobra.Command{
		Use:   "gh-actions-pwn-hunter [flags] <target>",
		Short: "Scan GitHub Actions workflows for pwn-request and supply-chain RCE vectors",
		Long: `Scan GitHub Actions workflow files for pwn-request RCE, unpinned actions,
compromised action SHAs, GITHUB_TOKEN over-permission, and secret leakage.

Targets:
  ./path/to/repo           Local path containing .github/workflows/
  owner/repo               Single remote GitHub repo (needs GH_TOKEN)
  owner                    Entire GitHub org (needs GH_TOKEN)

Only scan repositories / organizations you own or have written authorization
to audit.`,
		Example: `  gh-actions-pwn-hunter ./my-repo
  gh-actions-pwn-hunter TreRB --token $GH_TOKEN
  gh-actions-pwn-hunter microsoft/vscode --json | jq .findings`,
		Args:         cobra.ArbitraryArgs,
		SilenceUsage: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if opts.showVer {
				fmt.Printf("valtik-gh-actions-pwn-hunter %s\n", Version)
				return nil
			}

			if len(args) == 0 {
				_ = cmd.Help()
				return fmt.Errorf("missing target (local path, owner/repo, or owner)")
			}
			target := args[0]

			token := opts.token
			if token == "" {
				token = os.Getenv("GH_TOKEN")
			}
			if token == "" {
				token = os.Getenv("GITHUB_TOKEN")
			}

			var onlyChecks []string
			if opts.checks != "" {
				for _, c := range strings.Split(opts.checks, ",") {
					c = strings.TrimSpace(c)
					if c != "" {
						onlyChecks = append(onlyChecks, strings.ToUpper(c))
					}
				}
			}

			var sevFilter = -1
			if opts.failOn != "" {
				s, err := report.ParseSeverity(opts.failOn)
				if err != nil {
					return err
				}
				sevFilter = int(s)
			}

			if opts.jsonOut && opts.sarifOut {
				return fmt.Errorf("--json and --sarif are mutually exclusive")
			}

			scanCfg := scanner.Config{
				Target:             target,
				Token:              token,
				OnlyChecks:         onlyChecks,
				Concurrency:        opts.concurrency,
				CompromisedOverride: opts.compromisedOvr,
				Version:            Version,
			}

			ctx := context.Background()
			result, err := scanner.Run(ctx, scanCfg)
			if err != nil {
				return err
			}

			switch {
			case opts.jsonOut:
				if err := report.WriteJSON(os.Stdout, result); err != nil {
					return err
				}
			case opts.sarifOut:
				if err := report.WriteSARIF(os.Stdout, result); err != nil {
					return err
				}
			default:
				if err := report.WriteText(os.Stdout, result); err != nil {
					return err
				}
			}

			if sevFilter >= 0 {
				if int(result.MaxSeverity()) >= sevFilter {
					os.Exit(1)
				}
			}
			return nil
		},
	}

	root.Flags().StringVar(&opts.token, "token", "", "GitHub token (or GH_TOKEN env)")
	root.Flags().StringVar(&opts.checks, "checks", "", "Run only specific checks (PW1,PW2,...)")
	root.Flags().StringVar(&opts.failOn, "fail-on", "", "Exit non-zero on severity >= (info|low|medium|high|critical)")
	root.Flags().IntVar(&opts.concurrency, "concurrency", 8, "Concurrent repo scans")
	root.Flags().StringVar(&opts.compromisedOvr, "compromised", "", "Override path to compromised SHA list")
	root.Flags().BoolVar(&opts.jsonOut, "json", false, "Machine-readable JSON")
	root.Flags().BoolVar(&opts.sarifOut, "sarif", false, "SARIF 2.1.0 output")
	root.Flags().BoolVar(&opts.showVer, "version", false, "Show version")

	return root.Execute()
}
