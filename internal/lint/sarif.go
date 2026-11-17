package lint

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
)

// WriteSARIF writes findings as SARIF 2.1.0. The rule id is "<label>/<id>",
// so the proven or heuristic label is part of the id.
func WriteSARIF(findings []Finding) ([]byte, error) {
	rules := map[string]sarifRule{}
	var results []sarifResult
	for _, f := range findings {
		ruleID := f.Label + "/" + f.ID
		rules[ruleID] = sarifRule{
			ID:               ruleID,
			Name:             f.ID,
			ShortDescription: sarifText{Text: f.ID},
			Properties:       map[string]string{"label": f.Label},
		}
		level := "warning"
		if f.Label == LabelProven {
			level = "error"
		}
		result := sarifResult{
			RuleID:  ruleID,
			Level:   level,
			Message: sarifText{Text: f.Message},
		}
		if f.File != "" {
			line := f.Line
			if line <= 0 {
				line = 1
			}
			result.Locations = []sarifLocation{{
				PhysicalLocation: sarifPhysical{
					ArtifactLocation: sarifArtifact{URI: f.File},
					Region:           sarifRegion{StartLine: line, StartColumn: colOrOne(f.Column)},
				},
			}}
		}
		results = append(results, result)
	}
	ids := make([]string, 0, len(rules))
	for id := range rules {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	driverRules := make([]sarifRule, 0, len(ids))
	for _, id := range ids {
		driverRules = append(driverRules, rules[id])
	}
	if results == nil {
		results = []sarifResult{}
	}
	doc := sarifDoc{
		Version: "2.1.0",
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Runs: []sarifRun{{
			Tool:    sarifTool{Driver: sarifDriver{Name: "firerunner", Rules: driverRules}},
			Results: results,
		}},
	}
	return json.MarshalIndent(doc, "", "  ")
}

// WriteSARIFFile writes SARIF to path.
func WriteSARIFFile(path string, findings []Finding) error {
	if path == "" {
		return fmt.Errorf("sarif path is empty")
	}
	raw, err := WriteSARIF(findings)
	if err != nil {
		return err
	}
	if !strings.HasSuffix(string(raw), "\n") {
		raw = append(raw, '\n')
	}
	return os.WriteFile(path, raw, 0o644)
}

type sarifDoc struct {
	Version string     `json:"version"`
	Schema  string     `json:"$schema"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name  string      `json:"name"`
	Rules []sarifRule `json:"rules,omitempty"`
}

type sarifRule struct {
	ID               string            `json:"id"`
	Name             string            `json:"name"`
	ShortDescription sarifText         `json:"shortDescription"`
	Properties       map[string]string `json:"properties,omitempty"`
}

type sarifResult struct {
	RuleID    string          `json:"ruleId"`
	Level     string          `json:"level"`
	Message   sarifText       `json:"message"`
	Locations []sarifLocation `json:"locations,omitempty"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           sarifRegion   `json:"region"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn,omitempty"`
}

func colOrOne(col int) int {
	if col < 1 {
		return 1
	}
	return col
}
