package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestODCSValidAndBreakingChanges(t *testing.T) {
	contracts, err := ParseContractFile("testdata/orders.odcs.yaml")
	if err != nil {
		t.Fatalf("ParseContractFile: %v", err)
	}
	if len(contracts) != 1 {
		t.Fatalf("expected 1 contract, got %d", len(contracts))
	}
	base := contracts[0]
	if base.FQN != "prod-postgres.analytics.public.orders" {
		t.Fatalf("unexpected FQN: %q", base.FQN)
	}
	vs, err := Evaluate(base, nil, nil, "")
	if err != nil {
		t.Fatalf("Evaluate: %v", err)
	}
	if len(vs) != 0 {
		t.Fatalf("expected 0 violations on valid ODCS, got %+v", vs)
	}

	// Simulate breaking change: drop total_amount and change order_id type
	mutated := base
	mutated.Columns = []Column{
		{Name: "order_id", Type: "int8"},
		{Name: "customer_email", Type: "varchar(255)", PII: true},
	}
	vs, err = Evaluate(mutated, &base, nil, "")
	if err != nil {
		t.Fatalf("Evaluate breaking: %v", err)
	}
	if len(vs) != 2 || vs[0].RuleID != "CG005" || vs[1].RuleID != "CG005" {
		t.Fatalf("expected 2 CG005 breaking violations, got %+v", vs)
	}
}

func TestDBTAndCustomPolicies(t *testing.T) {
	dbtYAML := `
version: 2
models:
  - name: customers
    description: ""
    meta:
      classification: public
    columns:
      - name: email
        data_type: varchar
        tags: [pii]
`
	contracts, err := ParseContractBytes([]byte(dbtYAML), "models/schema.yml")
	if err != nil || len(contracts) != 1 {
		t.Fatalf("parse dbt: %v (len=%d)", err, len(contracts))
	}

	pdir := t.TempDir()
	policyYAML := `
required_tags: [gdpr]
require_column_description_on_pii: true
`
	if err := os.WriteFile(filepath.Join(pdir, "eu.yaml"), []byte(policyYAML), 0o644); err != nil {
		t.Fatal(err)
	}

	vs, err := Evaluate(contracts[0], nil, nil, pdir)
	if err != nil {
		t.Fatalf("Evaluate dbt: %v", err)
	}
	gotRules := map[string]bool{}
	for _, v := range vs {
		gotRules[v.RuleID] = true
	}
	for _, want := range []string{"CG001", "CG002", "CG003", "CG004", "CG102", "CG104"} {
		if !gotRules[want] {
			t.Errorf("missing expected rule violation %s in %+v", want, vs)
		}
	}
}

func TestMarmotEndToEndAndMetamodelFallback(t *testing.T) {
	var metamodelEnabled atomic.Bool
	var gotIfMatch, gotAPIKey string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAPIKey = r.Header.Get("X-API-Key")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/metamodel":
			if !metamodelEnabled.Load() {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"fields": []map[string]any{
					{"name": "domain", "required": true},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/assets/orders_v1":
			w.Header().Set("ETag", `"v7"`)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":          "orders_v1",
				"mrn":         "mrn://table/postgres/orders",
				"name":        "orders",
				"description": "old",
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/lineage/assets/orders_v1":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"nodes": []map[string]any{
					{"id": "orders_v1", "name": "orders"},
					{"id": "dbt_rev", "name": "mart_revenue", "type": "model", "owner": "finance-team"},
					{"id": "bi_exec", "name": "exec_dashboard", "type": "dashboard", "owner": "bi-team"},
				},
			})
		case r.Method == http.MethodPatch && r.URL.Path == "/api/v1/assets/orders_v1":
			gotIfMatch = r.Header.Get("If-Match")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"id":"orders_v1"}`))
		default:
			t.Errorf("unexpected marmot request: %s %s", r.Method, r.URL.String())
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	tmp := t.TempDir()
	sarifPath := filepath.Join(tmp, "out.sarif")
	ghOut := filepath.Join(tmp, "gh_out")
	ghSum := filepath.Join(tmp, "gh_sum.md")
	t.Setenv("GITHUB_OUTPUT", ghOut)
	t.Setenv("GITHUB_STEP_SUMMARY", ghSum)

	// 1. Run with 404 metamodel (vanilla Marmot)
	rep, err := ExecuteGate(context.Background(), Options{
		Adapter:    "marmot",
		CatalogURL: srv.URL,
		APIKey:     "secret-key",
		Sources:    "testdata/orders.odcs.yaml",
		Impact:     true,
		Depth:      2,
		Sync:       true,
		SARIFFile:  sarifPath,
		FailOn:     "error",
	})
	if err != nil {
		t.Fatalf("ExecuteGate marmot: %v", err)
	}
	if gotAPIKey != "secret-key" {
		t.Fatalf("expected X-API-Key header, got %q", gotAPIKey)
	}
	if gotIfMatch != `"v7"` {
		t.Fatalf("expected If-Match \"v7\", got %q", gotIfMatch)
	}
	if rep.MaxRisk != "high" {
		t.Fatalf("expected high risk (2 distinct downstream owners), got %s", rep.MaxRisk)
	}
	if len(rep.Synced) != 1 {
		t.Fatalf("expected 1 synced asset, got %d", len(rep.Synced))
	}

	// Verify SARIF and GitHub outputs
	sarifRaw, err := os.ReadFile(sarifPath)
	if err != nil || !strings.Contains(string(sarifRaw), `"version": "2.1.0"`) {
		t.Fatalf("invalid SARIF file: %v", err)
	}
	outRaw, _ := os.ReadFile(ghOut)
	if !strings.Contains(string(outRaw), "risk_level=high") {
		t.Fatalf("unexpected GITHUB_OUTPUT: %s", string(outRaw))
	}

	// 2. Enable dynamic metamodel requiring "domain" -> orders.odcs.yaml has domain: commerce so still 0 violations
	metamodelEnabled.Store(true)
	rep2, err := ExecuteGate(context.Background(), Options{
		Adapter:    "marmot",
		CatalogURL: srv.URL,
		APIKey:     "secret-key",
		Sources:    "testdata/orders.odcs.yaml",
	})
	if err != nil || len(rep2.Violations) != 0 {
		t.Fatalf("expected 0 violations with domain present, err=%v vs=%+v", err, rep2.Violations)
	}
}

func TestOpenMetadataAdapterAndIdempotentPRComment(t *testing.T) {
	var gotContentType string
	var patchBody []byte

	omSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v1/tables/name/"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                 "tbl-123",
				"name":               "orders",
				"fullyQualifiedName": "prod-postgres.analytics.public.orders",
				"description":        "old desc",
			})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v1/lineage/table/name/"):
			_ = json.NewEncoder(w).Encode(map[string]any{
				"entity": map[string]any{"id": "tbl-123"},
				"nodes": []map[string]any{
					{"id": "tbl-123", "name": "orders"},
					{"id": "dash-1", "fullyQualifiedName": "superset.orders_kpi", "entityType": "dashboard", "owners": []map[string]any{{"name": "ops"}}},
				},
			})
		case r.Method == http.MethodPatch && r.URL.Path == "/api/v1/tables/tbl-123":
			gotContentType = r.Header.Get("Content-Type")
			patchBody, _ = io.ReadAll(r.Body)
			w.WriteHeader(http.StatusOK)
		default:
			t.Errorf("unexpected openmetadata request: %s %s", r.Method, r.URL.String())
			http.NotFound(w, r)
		}
	}))
	defer omSrv.Close()

	var postCalls, patchCalls int
	var storedBody string
	ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/repos/OpenDataGIS/demo/issues/42/comments":
			if storedBody == "" {
				_, _ = w.Write([]byte(`[]`))
			} else {
				_ = json.NewEncoder(w).Encode([]map[string]any{{"id": 99, "body": storedBody}})
			}
		case r.Method == http.MethodPost && r.URL.Path == "/repos/OpenDataGIS/demo/issues/42/comments":
			postCalls++
			var p map[string]string
			_ = json.NewDecoder(r.Body).Decode(&p)
			storedBody = p["body"]
			w.WriteHeader(http.StatusCreated)
		case r.Method == http.MethodPatch && r.URL.Path == "/repos/OpenDataGIS/demo/issues/comments/99":
			patchCalls++
			var p map[string]string
			_ = json.NewDecoder(r.Body).Decode(&p)
			storedBody = p["body"]
			w.WriteHeader(http.StatusOK)
		default:
			t.Errorf("unexpected github request: %s %s", r.Method, r.URL.String())
			http.NotFound(w, r)
		}
	}))
	defer ghSrv.Close()

	evFile := filepath.Join(t.TempDir(), "event.json")
	_ = os.WriteFile(evFile, []byte(`{"pull_request":{"number":42}}`), 0o644)
	t.Setenv("GITHUB_EVENT_PATH", evFile)
	t.Setenv("GITHUB_REPOSITORY", "OpenDataGIS/demo")
	t.Setenv("GITHUB_TOKEN", "ghs_test")
	t.Setenv("GITHUB_API_URL", ghSrv.URL)

	opts := Options{
		Adapter:    "openmetadata",
		CatalogURL: omSrv.URL,
		APIKey:     "om-jwt",
		Sources:    "testdata/orders.odcs.yaml",
		Impact:     true,
		Sync:       true,
	}
	rep, err := ExecuteGate(context.Background(), opts)
	if err != nil {
		t.Fatalf("ExecuteGate openmetadata 1: %v", err)
	}
	if rep.MaxRisk != "medium" {
		t.Fatalf("expected medium risk, got %s", rep.MaxRisk)
	}
	if gotContentType != "application/json-patch+json" || !strings.Contains(string(patchBody), `"op":"replace"`) {
		t.Fatalf("unexpected JSON-Patch: ct=%q body=%s", gotContentType, string(patchBody))
	}

	// Second execution on same PR must PATCH comment #99 rather than POST a duplicate
	if _, err := ExecuteGate(context.Background(), opts); err != nil {
		t.Fatalf("ExecuteGate openmetadata 2: %v", err)
	}
	if postCalls != 1 || patchCalls != 1 {
		t.Fatalf("expected 1 POST and 1 PATCH on PR comment, got post=%d patch=%d", postCalls, patchCalls)
	}
}
