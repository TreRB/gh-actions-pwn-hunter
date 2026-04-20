package report

import (
	"encoding/json"
	"io"

	"github.com/TreRB/gh-actions-pwn-hunter/internal/checks"
	"github.com/TreRB/gh-actions-pwn-hunter/internal/scanner"
)

// SARIF 2.1.0 minimal schema. Enough to import into GitHub code-scanning.

type sarifDoc struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool      `json:"tool"`
	Results []sarifResult  `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string         `json:"name"`
	InformationURI string         `json:"informationUri,omitempty"`
	Version        string         `json:"version,omitempty"`
	Rules          []sarifRule    `json:"rules,omitempty"`
}

type sarifRule struct {
	ID               string              `json:"id"`
	Name             string              `json:"name,omitempty"`
	ShortDescription sarifMessage        `json:"shortDescription"`
	DefaultConfig    sarifDefaultConfig  `json:"defaultConfiguration"`
	HelpURI          string              `json:"helpUri,omitempty"`
}

type sarifDefaultConfig struct {
	Level string `json:"level"`
}

type sarifMessage struct {
	Text string `json:"text"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level"`
	Message   sarifMessage    `json:"message"`
	Locations []sarifLocation `json:"locations"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           *sarifRegion  `json:"region,omitempty"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

// WriteSARIF serialises the scan as SARIF 2.1.0 on w.
func WriteSARIF(w io.Writer, r *scanner.Result) error {
	doc := sarifDoc{
		Schema:  "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{
				Driver: sarifDriver{
					Name:           "valtik-gh-actions-pwn-hunter",
					InformationURI: "https://github.com/TreRB/gh-actions-pwn-hunter",
					Version:        r.Version,
					Rules:          buildRules(),
				},
			},
			Results: buildResults(r.Findings),
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}

func buildRules() []sarifRule {
	var out []sarifRule
	for _, c := range checks.Registry() {
		out = append(out, sarifRule{
			ID:               c.ID(),
			Name:             c.Name(),
			ShortDescription: sarifMessage{Text: c.Name()},
			DefaultConfig:    sarifDefaultConfig{Level: "warning"},
		})
	}
	return out
}

func buildResults(fs []checks.Finding) []sarifResult {
	out := make([]sarifResult, 0, len(fs))
	for _, f := range fs {
		res := sarifResult{
			RuleID:  f.CheckID,
			Level:   sarifLevel(f.Severity),
			Message: sarifMessage{Text: f.Title + " — " + f.Evidence},
			Locations: []sarifLocation{{
				PhysicalLocation: sarifPhysical{
					ArtifactLocation: sarifArtifact{URI: f.File},
				},
			}},
		}
		if f.Line > 0 {
			res.Locations[0].PhysicalLocation.Region = &sarifRegion{StartLine: f.Line}
		}
		out = append(out, res)
	}
	return out
}

func sarifLevel(s checks.Severity) string {
	switch s {
	case checks.SeverityCritical, checks.SeverityHigh:
		return "error"
	case checks.SeverityMedium:
		return "warning"
	case checks.SeverityLow, checks.SeverityInfo:
		return "note"
	}
	return "warning"
}
