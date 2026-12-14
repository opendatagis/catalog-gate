package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

type Violation struct {
	RuleID   string `json:"rule_id"`
	Severity string `json:"severity"` // "error" | "warning"
	Contract string `json:"contract"`
	File     string `json:"file"`
	Message  string `json:"message"`
}

type SchemaRules struct {
	RequiredFields []string `yaml:"required_fields" json:"required_fields"`
}

type CustomPolicy struct {
	RequiredFields          []string `yaml:"required_fields"`
	RequiredTags            []string `yaml:"required_tags"`
	AllowedClassifications  []string `yaml:"allowed_classifications"`
	RequireColumnDescOnPII  bool     `yaml:"require_column_description_on_pii"`
}

// Evaluate checks builtin governance policies, breaking column diffs vs base, catalog schema rules, and optional policy-dir rules.
// ponytail: pure Go builtin rules + declarative YAML policies (+ optional external `opa` binary for .rego); embed OPA SDK only if runner-less arbitrary Rego becomes mandatory.
func Evaluate(c Contract, prev *Contract, catalogRules *SchemaRules, policyDir string) ([]Violation, error) {
	var v []Violation
	add := func(id, sev, msg string) {
		v = append(v, Violation{
			RuleID:   id,
			Severity: sev,
			Contract: firstNonEmpty(c.Name, c.ID),
			File:     c.SourcePath,
			Message:  msg,
		})
	}

	if strings.TrimSpace(c.Owner) == "" {
		add("CG001", "error", "missing required 'owner' (or 'team' in ODCS)")
	}
	if strings.TrimSpace(c.Description) == "" {
		add("CG002", "error", "missing required contract 'description'")
	}

	hasPII := hasPIITag(c.Tags)
	for _, col := range c.Columns {
		if col.PII {
			hasPII = true
			break
		}
	}
	if hasPII {
		cls := strings.ToLower(strings.TrimSpace(c.Classification))
		if cls != "confidential" && cls != "restricted" {
			add("CG003", "error", fmt.Sprintf("contract contains PII columns/tags but classification is %q (must be 'confidential' or 'restricted')", c.Classification))
		}
	}

	if strings.TrimSpace(c.SLA) == "" {
		add("CG004", "warning", "missing SLA or retention specification")
	}

	if prev != nil {
		currCols := make(map[string]Column, len(c.Columns))
		for _, col := range c.Columns {
			currCols[strings.ToLower(col.Name)] = col
		}
		for _, oldCol := range prev.Columns {
			cur, ok := currCols[strings.ToLower(oldCol.Name)]
			if !ok {
				add("CG005", "error", fmt.Sprintf("breaking change: column %q removed", oldCol.Name))
				continue
			}
			if oldCol.Type != "" && cur.Type != "" && !strings.EqualFold(oldCol.Type, cur.Type) {
				add("CG005", "error", fmt.Sprintf("breaking change: column %q changed type from %q to %q", oldCol.Name, oldCol.Type, cur.Type))
			}
		}
	}

	if catalogRules != nil {
		for _, req := range catalogRules.RequiredFields {
			if !hasContractField(c, req) {
				add("CG006", "error", fmt.Sprintf("missing catalog metamodel required field %q", req))
			}
		}
	}

	if strings.TrimSpace(policyDir) != "" {
		extra, err := evaluatePolicyDir(c, policyDir)
		if err != nil {
			return nil, err
		}
		v = append(v, extra...)
	}

	return v, nil
}

func hasContractField(c Contract, key string) bool {
	switch strings.ToLower(key) {
	case "owner":
		return c.Owner != ""
	case "description":
		return c.Description != ""
	case "classification":
		return c.Classification != ""
	case "sla":
		return c.SLA != ""
	}
	val, ok := c.Fields[key]
	return ok && val != nil && strings.TrimSpace(fmt.Sprint(val)) != ""
}

func evaluatePolicyDir(c Contract, dir string) ([]Violation, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read policy-dir %s: %w", dir, err)
	}
	var out []Violation
	var hasRego bool
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		p := filepath.Join(dir, e.Name())
		switch strings.ToLower(filepath.Ext(e.Name())) {
		case ".yaml", ".yml":
			raw, err := os.ReadFile(p)
			if err != nil {
				return nil, err
			}
			var cp CustomPolicy
			if err := yaml.Unmarshal(raw, &cp); err != nil {
				return nil, fmt.Errorf("%s: invalid policy YAML: %w", p, err)
			}
			for _, f := range cp.RequiredFields {
				if !hasContractField(c, f) {
					out = append(out, Violation{RuleID: "CG101", Severity: "error", Contract: c.Name, File: c.SourcePath, Message: fmt.Sprintf("missing custom required field %q", f)})
				}
			}
			for _, t := range cp.RequiredTags {
				if !slices.ContainsFunc(c.Tags, func(s string) bool { return strings.EqualFold(s, t) }) {
					out = append(out, Violation{RuleID: "CG102", Severity: "error", Contract: c.Name, File: c.SourcePath, Message: fmt.Sprintf("missing required tag %q", t)})
				}
			}
			if len(cp.AllowedClassifications) > 0 && c.Classification != "" {
				if !slices.ContainsFunc(cp.AllowedClassifications, func(s string) bool { return strings.EqualFold(s, c.Classification) }) {
					out = append(out, Violation{RuleID: "CG103", Severity: "error", Contract: c.Name, File: c.SourcePath, Message: fmt.Sprintf("classification %q not in allowed set %v", c.Classification, cp.AllowedClassifications)})
				}
			}
			if cp.RequireColumnDescOnPII {
				for _, col := range c.Columns {
					if col.PII && strings.TrimSpace(col.Description) == "" {
						out = append(out, Violation{RuleID: "CG104", Severity: "error", Contract: c.Name, File: c.SourcePath, Message: fmt.Sprintf("PII column %q lacks description", col.Name)})
					}
				}
			}
		case ".rego":
			hasRego = true
		}
	}
	if hasRego {
		regoViolations, err := evalRegoWithOPACLI(c, dir)
		if err != nil {
			return nil, err
		}
		out = append(out, regoViolations...)
	}
	return out, nil
}

func evalRegoWithOPACLI(c Contract, dir string) ([]Violation, error) {
	opaBin, err := exec.LookPath("opa")
	if err != nil {
		return nil, fmt.Errorf("policy-dir %s contains .rego files, but 'opa' CLI was not found on PATH (use YAML policy files or install opa)", dir)
	}
	input, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(opaBin, "eval", "--format=json", "--stdin-input", "-d", dir, "data.cataloggate.deny")
	cmd.Stdin = bytes.NewReader(input)
	raw, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("opa eval failed: %w (%s)", err, strings.TrimSpace(string(raw)))
	}
	var resp struct {
		Result []struct {
			Expressions []struct {
				Value []string `json:"value"`
			} `json:"expressions"`
		} `json:"result"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, fmt.Errorf("decode opa output: %w", err)
	}
	var out []Violation
	for _, r := range resp.Result {
		for _, expr := range r.Expressions {
			for _, msg := range expr.Value {
				out = append(out, Violation{RuleID: "REGO", Severity: "error", Contract: c.Name, File: c.SourcePath, Message: msg})
			}
		}
	}
	return out, nil
}
