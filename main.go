package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

type Options struct {
	Adapter    string
	CatalogURL string
	APIKey     string
	Sources    string
	PolicyDir  string
	BaseRef    string
	Impact     bool
	Depth      int
	Sync       bool
	SARIFFile  string
	FailOn     string
}

func main() {
	os.Exit(runCLI(os.Args[1:]))
}

func runCLI(args []string) int {
	sub := "run"
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		sub = args[0]
		args = args[1:]
	}
	if sub == "version" || sub == "--version" {
		fmt.Println("catalog-gate dev")
		return 0
	}
	if sub != "run" && sub != "validate" && sub != "impact" && sub != "sync" {
		fmt.Fprintf(os.Stderr, "unknown command %q (expected: run | validate | impact | sync)\n", sub)
		return 2
	}

	fs := flag.NewFlagSet("catalog-gate "+sub, flag.ContinueOnError)
	opts := Options{}
	fs.StringVar(&opts.Adapter, "adapter", "none", "Target catalog: marmot | openmetadata | none")
	fs.StringVar(&opts.CatalogURL, "catalog-url", os.Getenv("CATALOG_URL"), "Base URL of the catalog API")
	fs.StringVar(&opts.APIKey, "api-key", os.Getenv("CATALOG_API_KEY"), "Catalog API token or key")
	fs.StringVar(&opts.Sources, "sources", "contracts/**/*.yaml", "Comma-separated paths or glob patterns for contracts")
	fs.StringVar(&opts.PolicyDir, "policy-dir", "", "Optional directory with custom YAML or Rego policies")
	fs.StringVar(&opts.BaseRef, "base-ref", defaultBaseRef(), "Optional git ref for breaking-change detection")
	fs.BoolVar(&opts.Impact, "impact", sub == "impact", "Query downstream lineage impact")
	fs.IntVar(&opts.Depth, "depth", 2, "Downstream lineage depth")
	fs.BoolVar(&opts.Sync, "sync", sub == "sync", "Sync validated governance metadata to catalog")
	fs.StringVar(&opts.SARIFFile, "sarif", "catalog-gate.sarif", "Path to write SARIF 2.1.0 report (empty to disable)")
	fs.StringVar(&opts.FailOn, "fail-on", "error", "Minimum severity to fail: error | warning | none")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if sub == "validate" {
		opts.Impact = false
		opts.Sync = false
	}

	report, err := ExecuteGate(context.Background(), opts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "catalog-gate error: %v\n", err)
		return 1
	}

	printConsoleSummary(report)

	if shouldFail(report.Violations, opts.FailOn) {
		return 1
	}
	return 0
}

func ExecuteGate(ctx context.Context, opts Options) (GateReport, error) {
	files, err := DiscoverFiles(opts.Sources)
	if err != nil {
		return GateReport{}, err
	}
	if len(files) == 0 {
		return GateReport{}, fmt.Errorf("no contract files matched --sources=%q", opts.Sources)
	}

	cat, err := NewCatalog(opts.Adapter, opts.CatalogURL, opts.APIKey)
	if err != nil {
		return GateReport{}, err
	}

	var schemaRules *SchemaRules
	if cat != nil {
		schemaRules, err = cat.FetchSchemaRules(ctx)
		if err != nil {
			return GateReport{}, err
		}
	}

	report := GateReport{MaxRisk: "low"}
	var allContracts []Contract

	for _, f := range files {
		contracts, err := ParseContractFile(f)
		if err != nil {
			return GateReport{}, err
		}
		prevMap := loadBaseContracts(opts.BaseRef, f)
		for _, c := range contracts {
			allContracts = append(allContracts, c)
			var prev *Contract
			if p, ok := prevMap[strings.ToLower(firstNonEmpty(c.ID, c.Name))]; ok {
				prev = &p
			} else if p, ok := prevMap[strings.ToLower(c.Name)]; ok {
				prev = &p
			}
			vs, err := Evaluate(c, prev, schemaRules, opts.PolicyDir)
			if err != nil {
				return GateReport{}, err
			}
			report.Violations = append(report.Violations, vs...)

			if cat != nil && opts.Impact {
				imp, err := cat.GetDownstreamLineage(ctx, c, opts.Depth)
				if err != nil {
					return GateReport{}, err
				}
				report.Impacts = append(report.Impacts, imp)
				if riskRank(imp.Risk) > riskRank(report.MaxRisk) {
					report.MaxRisk = imp.Risk
				}
			}
		}
	}
	report.Contracts = len(allContracts)

	// Sync only when zero error-level violations exist
	errs, _ := countSeverities(report.Violations)
	if cat != nil && opts.Sync && errs == 0 {
		for _, c := range allContracts {
			res, err := cat.UpsertAsset(ctx, c)
			if err != nil {
				return GateReport{}, err
			}
			report.Synced = append(report.Synced, res)
		}
	}

	if strings.TrimSpace(opts.SARIFFile) != "" {
		if err := WriteSARIF(opts.SARIFFile, report.Violations); err != nil {
			return GateReport{}, fmt.Errorf("write SARIF: %w", err)
		}
	}

	if err := WriteGitHubEnvOutputs(report, opts.SARIFFile); err != nil {
		return GateReport{}, fmt.Errorf("write GitHub outputs: %w", err)
	}

	if prNum := DetectGitHubPRNumber(os.Getenv("GITHUB_EVENT_PATH")); prNum > 0 {
		err := UpsertPRComment(
			ctx,
			os.Getenv("GITHUB_API_URL"),
			os.Getenv("GITHUB_REPOSITORY"),
			prNum,
			os.Getenv("GITHUB_TOKEN"),
			RenderMarkdown(report),
		)
		if err != nil {
			fmt.Fprintf(os.Stderr, "warning: could not update PR comment: %v\n", err)
		}
	}

	return report, nil
}

func defaultBaseRef() string {
	if b := strings.TrimSpace(os.Getenv("GITHUB_BASE_REF")); b != "" {
		return "origin/" + b
	}
	return ""
}

func loadBaseContracts(baseRef, filePath string) map[string]Contract {
	if strings.TrimSpace(baseRef) == "" {
		return nil
	}
	rel := filepath.ToSlash(strings.TrimPrefix(filepath.Clean(filePath), "./"))
	out, err := exec.Command("git", "show", baseRef+":"+rel).Output()
	if err != nil {
		return nil
	}
	prevs, err := ParseContractBytes(out, filePath)
	if err != nil {
		return nil
	}
	m := make(map[string]Contract, len(prevs))
	for _, p := range prevs {
		m[strings.ToLower(firstNonEmpty(p.ID, p.Name))] = p
		if p.Name != "" {
			m[strings.ToLower(p.Name)] = p
		}
	}
	return m
}

func riskRank(r string) int {
	switch strings.ToLower(r) {
	case "high":
		return 3
	case "medium":
		return 2
	default:
		return 1
	}
}

func shouldFail(violations []Violation, failOn string) bool {
	errs, warns := countSeverities(violations)
	switch strings.ToLower(strings.TrimSpace(failOn)) {
	case "none":
		return false
	case "warning":
		return errs > 0 || warns > 0
	default:
		return errs > 0
	}
}

func printConsoleSummary(r GateReport) {
	errs, warns := countSeverities(r.Violations)
	fmt.Printf("catalog-gate: evaluated %d contract(s) — %d error(s), %d warning(s), risk=%s\n",
		r.Contracts, errs, warns, r.MaxRisk)
	for _, v := range r.Violations {
		fmt.Printf("  [%s] %s (%s @ %s): %s\n", strings.ToUpper(v.Severity), v.RuleID, v.Contract, v.File, v.Message)
	}
	for _, s := range r.Synced {
		fmt.Printf("  [SYNC] %s -> %s\n", s.AssetID, s.Action)
	}
}
