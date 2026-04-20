// Package data provides embedded seed data shipped with the scanner
// (primarily the known-compromised action-SHA list).
package data

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

//go:embed compromised-actions.json
var compromisedJSON []byte

// CompromisedEntry is one row from the compromised-actions list.
type CompromisedEntry struct {
	SHA      string `json:"sha"`
	Action   string `json:"action"`
	Incident string `json:"incident"`
	Date     string `json:"date"`
}

// CompromisedFile is the top-level JSON structure.
type CompromisedFile struct {
	SchemaVersion int                `json:"schema_version"`
	Updated       string             `json:"updated"`
	Compromised   []CompromisedEntry `json:"compromised"`
}

// LoadCompromised returns a sha->description map. If overridePath is non-empty
// the file at that path is used instead of the embedded list.
func LoadCompromised(overridePath string) (map[string]string, error) {
	raw := compromisedJSON
	if overridePath != "" {
		b, err := os.ReadFile(overridePath)
		if err != nil {
			return nil, fmt.Errorf("read compromised list: %w", err)
		}
		raw = b
	}
	var f CompromisedFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("parse compromised list: %w", err)
	}
	out := make(map[string]string, len(f.Compromised))
	for _, e := range f.Compromised {
		sha := strings.ToLower(strings.TrimSpace(e.SHA))
		if len(sha) != 40 {
			continue
		}
		desc := e.Action
		if e.Incident != "" {
			desc = e.Action + " — " + e.Incident
		}
		out[sha] = desc
	}
	return out, nil
}
