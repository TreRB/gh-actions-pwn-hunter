# valtik-gh-actions-pwn-hunter

Static scanner for GitHub Actions workflow files. Targets the **pwn-request**
class of supply-chain vulnerabilities that hit Microsoft, DataDog, CNCF, and
hundreds of open-source projects in Feb–April 2026, plus the tj-actions
(March 2025) and Ultralytics (December 2024) incidents.

This is **not** a generic CI linter. It looks specifically for the eight
dangerous-pattern clusters that produce public supply-chain compromises.

Built by [Valtik Studios LLC](https://valtikstudios.com).

## Install

```sh
go install github.com/TreRB/gh-actions-pwn-hunter@latest
```

Or build from source:

```sh
git clone https://github.com/TreRB/gh-actions-pwn-hunter.git
cd gh-actions-pwn-hunter
go build -o gh-actions-pwn-hunter .
```

Requires Go 1.22+.

## Usage

```sh
# Scan a local checkout (offline; no token required).
gh-actions-pwn-hunter ./my-repo

# Scan a single remote repo (needs GH_TOKEN).
gh-actions-pwn-hunter microsoft/vscode --token $GH_TOKEN

# Scan every repo owned by an org/user.
gh-actions-pwn-hunter TreRB --token $GH_TOKEN

# Machine output.
gh-actions-pwn-hunter ./my-repo --json
gh-actions-pwn-hunter ./my-repo --sarif > findings.sarif

# Non-zero exit on severity >= high.
gh-actions-pwn-hunter ./my-repo --fail-on high
```

## Check reference

| ID  | Title                                                 | Severity |
| --- | ----------------------------------------------------- | -------- |
| PW1 | `pull_request_target` + untrusted checkout            | CRITICAL |
| PW2 | Unpinned third-party action (tag/branch, not SHA)     | HIGH (MEDIUM for trusted owners) |
| PW3 | Pinned SHA on the known-compromised list              | CRITICAL |
| PW4 | Default (or `write-all`) `GITHUB_TOKEN` permissions   | HIGH     |
| PW5 | `${{ secrets.* }}` interpolated into `run:` scripts   | CRITICAL (MEDIUM if quoted) |
| PW6 | Secret persisted as a step output (`set-output` / `$GITHUB_OUTPUT`) | HIGH |
| PW7 | Composite action `${{ inputs.X }}` flows into shell   | HIGH     |
| PW8 | `workflow_run` trigger with privileged context        | HIGH     |

### Known-compromised SHA list

The scanner ships an embedded seed list at
`internal/data/compromised-actions.json`. It includes:

- **tj-actions/changed-files (2025-03-14)** — retagged v1..v45 to exfiltrate CI secrets.
- **tj-actions/eslint-changed-files (2025-03-14)** — companion action, same threat actor.
- **Ultralytics actions (2024-12-05)** — PyPI + action compromise, crypto miner + token exfil.

Override with your own list via `--compromised path/to/list.json`. Format matches the embedded file.

**Disclaimer:** the seed list is best-effort from public incident reporting.
It is not a complete IOC feed. Operators running this in a CI gate should
subscribe to a dedicated supply-chain feed (GHSA, Socket, Phylum) and
maintain an up-to-date list via `--compromised`.

## Local vs remote mode

| Mode           | Target             | Needs GH_TOKEN | Notes |
| -------------- | ------------------ | -------------- | ----- |
| local          | `./path/to/repo`   | no             | Walks filesystem for `.github/workflows/*.yml` and root `action.yml` |
| remote repo    | `owner/repo`       | yes            | Fetches via REST contents API |
| remote org     | `owner`            | yes            | Enumerates repos via GraphQL, fans out with `--concurrency` |

Rate limit: the GitHub REST + GraphQL budget is 5000 req/hour for a classic
PAT. An org of 100 repos burns roughly 200–400 requests.

## Output formats

- `text` (default) — human readable, colored, sorted by severity desc.
- `--json` — full result struct for scripting.
- `--sarif` — SARIF 2.1.0, uploadable as a GitHub code-scanning result.

## Authorization

Only scan repositories or organizations you own or have written permission
to audit. Scanning an org you do not own at high concurrency is both
rate-limit rude and arguably unauthorized access — do not do it.

## License

MIT © 2026 Valtik Studios LLC. See [LICENSE](LICENSE).
