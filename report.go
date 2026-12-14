package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const PRCommentMarker = "<!-- opendatagis-catalog-gate -->"

type GateReport struct {
	Contracts  int            `json:"contracts"`
	Violations []Violation    `json:"violations"`
	Impacts    []*ImpactGraph `json:"impacts,omitempty"`
	Synced     []*SyncResult  `json:"synced,omitempty"`
	MaxRisk    string         `json:"max_risk"`
}

var ruleDescriptions = map[string]string{
	"CG001": "Data contract must define an owner or team",
	"CG002": "Data contract must include a non-empty description",
	"CG003": "Contracts with PII must declare confidential or restricted classification",
	"CG004": "Data contract should define SLA or retention terms",
	"CG005": "Column deletion or incompatible type modification detected",
	"CG006": "Catalog metamodel required field is missing",
	"CG101": "Custom required governance field is missing",
	"CG102": "Custom required governance tag is missing",
	"CG103": "Classification outside custom allowed values",
	"CG104": "PII column lacks description",
	"REGO":  "Custom OPA/Rego policy violation",
}

func WriteSARIF(path string, violations []Violation) error {
	type sarifText struct {
		Text string `json:"text"`
	}
	type sarifRule struct {
		ID               string    `json:"id"`
		ShortDescription sarifText `json:"shortDescription"`
	}
	type sarifResult struct {
		RuleID    string    `json:"ruleId"`
		Level     string    `json:"level"`
		Message   sarifText `json:"message"`
		Locations []any     `json:"locations"`
	}

	seenRules := map[string]bool{}
	var rules []sarifRule
	results := make([]sarifResult, 0, len(violations))

	for _, v := range violations {
		if !seenRules[v.RuleID] {
			seenRules[v.RuleID] = true
			desc := ruleDescriptions[v.RuleID]
			if desc == "" {
				desc = "Governance policy violation"
			}
			rules = append(rules, sarifRule{
				ID:               v.RuleID,
				ShortDescription: sarifText{Text: desc},
			})
		}
		lvl := "error"
		if v.Severity == "warning" {
			lvl = "warning"
		}
		uri := strings.TrimPrefix(filepath.ToSlash(v.File), "./")
		if uri == "" {
			uri = "contract.yaml"
		}
		results = append(results, sarifResult{
			RuleID:  v.RuleID,
			Level:   lvl,
			Message: sarifText{Text: fmt.Sprintf("[%s] %s", v.Contract, v.Message)},
			Locations: []any{
				map[string]any{
					"physicalLocation": map[string]any{
						"artifactLocation": map[string]any{"uri": uri},
						"region":           map[string]any{"startLine": 1},
					},
				},
			},
		})
	}
	if rules == nil {
		rules = []sarifRule{}
	}

	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []any{
			map[string]any{
				"tool": map[string]any{
					"driver": map[string]any{
						"name":           "catalog-gate",
						"informationUri": "https://github.com/OpenDataGIS/catalog-gate",
						"rules":          rules,
					},
				},
				"results": results,
			},
		},
	}
	raw, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(raw, '\n'), 0o644)
}

func RenderMarkdown(r GateReport) string {
	var b strings.Builder
	b.WriteString(PRCommentMarker + "\n")
	b.WriteString("## 🛡️ Catalog Gate — Governance Report\n\n")

	errCount, warnCount := countSeverities(r.Violations)
	fmt.Fprintf(&b, "- **Contracts evaluated:** `%d`\n", r.Contracts)
	fmt.Fprintf(&b, "- **Policy status:** `%d` errors, `%d` warnings\n", errCount, warnCount)
	fmt.Fprintf(&b, "- **Blast radius risk:** `%s`\n\n", strings.ToUpper(firstNonEmpty(r.MaxRisk, "low")))

	if len(r.Violations) > 0 {
		b.WriteString("### Policy Violations\n\n")
		b.WriteString("| Rule | Severity | Contract | File | Message |\n")
		b.WriteString("| --- | --- | --- | --- | --- |\n")
		for _, v := range r.Violations {
			fmt.Fprintf(&b, "| `%s` | **%s** | `%s` | `%s` | %s |\n",
				v.RuleID, v.Severity, escMD(v.Contract), escMD(v.File), escMD(v.Message))
		}
		b.WriteString("\n")
	} else {
		b.WriteString("✅ **All governance policies passed.**\n\n")
	}

	var hasDownstream bool
	for _, imp := range r.Impacts {
		if len(imp.Downstream) > 0 {
			hasDownstream = true
			break
		}
	}
	if hasDownstream {
		b.WriteString("### Downstream Lineage Impact\n\n")
		b.WriteString("| Source Contract | Risk | Downstream Asset | Type | Owner |\n")
		b.WriteString("| --- | --- | --- | --- | --- |\n")
		for _, imp := range r.Impacts {
			for _, n := range imp.Downstream {
				fmt.Fprintf(&b, "| `%s` | **%s** | `%s` | `%s` | `%s` |\n",
					escMD(imp.Contract), strings.ToUpper(imp.Risk), escMD(n.Name),
					escMD(firstNonEmpty(n.Type, "-")), escMD(firstNonEmpty(n.Owner, "unassigned")))
			}
		}
		b.WriteString("\n")
	}
	return b.String()
}

func escMD(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "|", "\\|"), "\n", " ")
}

func countSeverities(violations []Violation) (errs, warns int) {
	for _, v := range violations {
		if v.Severity == "warning" {
			warns++
		} else {
			errs++
		}
	}
	return errs, warns
}

func WriteGitHubEnvOutputs(r GateReport, sarifPath string) error {
	if outPath := os.Getenv("GITHUB_OUTPUT"); outPath != "" {
		f, err := os.OpenFile(outPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		_, werr := fmt.Fprintf(f, "violations_count=%d\nrisk_level=%s\nsarif_path=%s\n",
			len(r.Violations), firstNonEmpty(r.MaxRisk, "low"), sarifPath)
		cerr := f.Close()
		if werr != nil {
			return werr
		}
		if cerr != nil {
			return cerr
		}
	}
	if sumPath := os.Getenv("GITHUB_STEP_SUMMARY"); sumPath != "" {
		f, err := os.OpenFile(sumPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
		if err != nil {
			return err
		}
		_, werr := f.WriteString(RenderMarkdown(r))
		cerr := f.Close()
		if werr != nil {
			return werr
		}
		if cerr != nil {
			return cerr
		}
	}
	return nil
}

// UpsertPRComment creates or updates the single catalog-gate comment on a GitHub PR.
func UpsertPRComment(ctx context.Context, apiURL, repo string, prNumber int, token, markdown string) error {
	if prNumber <= 0 || repo == "" || token == "" {
		return nil
	}
	apiURL = strings.TrimRight(firstNonEmpty(apiURL, "https://api.github.com"), "/")
	client := &http.Client{Timeout: 15 * time.Second}

	doGH := func(method, url string, body any) (*http.Response, []byte, error) {
		var rdr io.Reader
		if body != nil {
			b, err := json.Marshal(body)
			if err != nil {
				return nil, nil, err
			}
			rdr = bytes.NewReader(b)
		}
		req, err := http.NewRequestWithContext(ctx, method, url, rdr)
		if err != nil {
			return nil, nil, err
		}
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := client.Do(req)
		if err != nil {
			return nil, nil, err
		}
		defer resp.Body.Close()
		raw, err := io.ReadAll(resp.Body)
		return resp, raw, err
	}

	listURL := fmt.Sprintf("%s/repos/%s/issues/%d/comments?per_page=100", apiURL, repo, prNumber)
	resp, raw, err := doGH(http.MethodGet, listURL, nil)
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		return fmt.Errorf("github list PR comments: status %d", resp.StatusCode)
	}
	var comments []struct {
		ID   int64  `json:"id"`
		Body string `json:"body"`
	}
	if err := json.Unmarshal(raw, &comments); err != nil {
		return err
	}
	for _, c := range comments {
		if strings.Contains(c.Body, PRCommentMarker) {
			patchURL := fmt.Sprintf("%s/repos/%s/issues/comments/%d", apiURL, repo, c.ID)
			pr, _, err := doGH(http.MethodPatch, patchURL, map[string]string{"body": markdown})
			if err != nil {
				return err
			}
			if pr.StatusCode >= 300 {
				return fmt.Errorf("github update PR comment %d: status %d", c.ID, pr.StatusCode)
			}
			return nil
		}
	}

	postURL := fmt.Sprintf("%s/repos/%s/issues/%d/comments", apiURL, repo, prNumber)
	pr, _, err := doGH(http.MethodPost, postURL, map[string]string{"body": markdown})
	if err != nil {
		return err
	}
	if pr.StatusCode >= 300 {
		return fmt.Errorf("github create PR comment: status %d", pr.StatusCode)
	}
	return nil
}

func DetectGitHubPRNumber(eventPath string) int {
	if eventPath == "" {
		return 0
	}
	raw, err := os.ReadFile(eventPath)
	if err != nil {
		return 0
	}
	var ev struct {
		PullRequest struct {
			Number int `json:"number"`
		} `json:"pull_request"`
		Issue struct {
			Number int `json:"number"`
		} `json:"issue"`
	}
	if json.Unmarshal(raw, &ev) != nil {
		return 0
	}
	if ev.PullRequest.Number > 0 {
		return ev.PullRequest.Number
	}
	return ev.Issue.Number
}
