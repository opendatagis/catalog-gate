package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

type CatalogAsset struct {
	ID          string         `json:"id"`
	Name        string         `json:"name"`
	FQN         string         `json:"fqn,omitempty"`
	Description string         `json:"description,omitempty"`
	Owner       string         `json:"owner,omitempty"`
	Tags        []string       `json:"tags,omitempty"`
	Metadata    map[string]any `json:"metadata,omitempty"`
	ETag        string         `json:"-"`
}

type ImpactNode struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Type  string `json:"type,omitempty"`
	Owner string `json:"owner,omitempty"`
}

type ImpactGraph struct {
	Contract   string       `json:"contract"`
	Risk       string       `json:"risk"` // "low" | "medium" | "high"
	Downstream []ImpactNode `json:"downstream,omitempty"`
	Owners     []string     `json:"owners,omitempty"`
}

type SyncResult struct {
	AssetID string `json:"asset_id"`
	Action  string `json:"action"`
}

type Catalog interface {
	Name() string
	FetchSchemaRules(ctx context.Context) (*SchemaRules, error)
	GetAsset(ctx context.Context, c Contract) (*CatalogAsset, error)
	GetDownstreamLineage(ctx context.Context, c Contract, depth int) (*ImpactGraph, error)
	UpsertAsset(ctx context.Context, c Contract) (*SyncResult, error)
}

func NewCatalog(kind, baseURL, apiKey string) (Catalog, error) {
	kind = strings.ToLower(strings.TrimSpace(kind))
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	client := &http.Client{Timeout: 15 * time.Second}
	switch kind {
	case "", "none", "noop":
		return nil, nil
	case "marmot":
		if baseURL == "" {
			return nil, fmt.Errorf("--catalog-url is required for adapter=marmot")
		}
		return &MarmotCatalog{baseURL: baseURL, apiKey: apiKey, http: client}, nil
	case "openmetadata":
		if baseURL == "" {
			return nil, fmt.Errorf("--catalog-url is required for adapter=openmetadata")
		}
		return &OpenMetadataCatalog{baseURL: baseURL, apiKey: apiKey, http: client}, nil
	default:
		return nil, fmt.Errorf("unknown adapter %q (expected marmot | openmetadata | none)", kind)
	}
}

func CalcImpact(contractName string, nodes []ImpactNode) *ImpactGraph {
	var owners []string
	for _, n := range nodes {
		if o := strings.TrimSpace(n.Owner); o != "" && !slices.Contains(owners, o) {
			owners = append(owners, o)
		}
	}
	risk := "low"
	switch {
	case len(nodes) > 3 || len(owners) >= 2:
		risk = "high"
	case len(nodes) > 0:
		risk = "medium"
	}
	return &ImpactGraph{
		Contract:   contractName,
		Risk:       risk,
		Downstream: nodes,
		Owners:     owners,
	}
}

// --- Marmot Adapter ---

type MarmotCatalog struct {
	baseURL string
	apiKey  string
	http    *http.Client
}

func (m *MarmotCatalog) Name() string { return "marmot" }

func (m *MarmotCatalog) do(ctx context.Context, method, path string, body any, headers map[string]string) (*http.Response, []byte, error) {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, nil, err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, m.baseURL+path, rdr)
	if err != nil {
		return nil, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if k := strings.TrimSpace(m.apiKey); k != "" {
		if strings.HasPrefix(k, "Bearer ") {
			req.Header.Set("Authorization", k)
		} else if strings.HasPrefix(k, "eyJ") {
			req.Header.Set("Authorization", "Bearer "+k)
		} else {
			req.Header.Set("X-API-Key", k)
		}
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := m.http.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	return resp, raw, err
}

func (m *MarmotCatalog) FetchSchemaRules(ctx context.Context) (*SchemaRules, error) {
	resp, raw, err := m.do(ctx, http.MethodGet, "/api/v1/metamodel", nil, nil)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusNotFound {
		return nil, nil // Vanilla Marmot without metamodel endpoint
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("marmot GET /api/v1/metamodel: status %d", resp.StatusCode)
	}
	var payload struct {
		RequiredFields []string `json:"required_fields"`
		Fields         any      `json:"fields"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, fmt.Errorf("marmot decode metamodel: %w", err)
	}
	req := append([]string{}, payload.RequiredFields...)
	switch f := payload.Fields.(type) {
	case []any:
		for _, item := range f {
			if fm, ok := item.(map[string]any); ok && fm["required"] == true {
				if name, _ := fm["name"].(string); name != "" && !slices.Contains(req, name) {
					req = append(req, name)
				}
			}
		}
	case map[string]any:
		for name, val := range f {
			if fm, ok := val.(map[string]any); ok && fm["required"] == true && !slices.Contains(req, name) {
				req = append(req, name)
			}
		}
	}
	return &SchemaRules{RequiredFields: req}, nil
}

func (m *MarmotCatalog) GetAsset(ctx context.Context, c Contract) (*CatalogAsset, error) {
	key := firstNonEmpty(c.ID, c.Name)
	if key != "" && !strings.HasPrefix(key, "mrn://") {
		if a, err := m.getAssetByID(ctx, key); a != nil || err != nil {
			return a, err
		}
	}
	q := url.QueryEscape(firstNonEmpty(c.Name, c.ID))
	resp, raw, err := m.do(ctx, http.MethodGet, "/api/v1/assets/search?q="+q+"&limit=10", nil, nil)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("marmot search assets: status %d", resp.StatusCode)
	}
	var sr struct {
		Assets []struct {
			ID   string `json:"id"`
			MRN  string `json:"mrn"`
			Name string `json:"name"`
		} `json:"assets"`
	}
	if err := json.Unmarshal(raw, &sr); err != nil {
		return nil, err
	}
	for _, item := range sr.Assets {
		if strings.EqualFold(item.Name, c.Name) || strings.EqualFold(item.MRN, c.ID) || strings.EqualFold(item.ID, c.ID) {
			return m.getAssetByID(ctx, item.ID)
		}
	}
	return nil, nil
}

func (m *MarmotCatalog) getAssetByID(ctx context.Context, id string) (*CatalogAsset, error) {
	resp, raw, err := m.do(ctx, http.MethodGet, "/api/v1/assets/"+url.PathEscape(id), nil, nil)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("marmot GET asset %s: status %d", id, resp.StatusCode)
	}
	var payload struct {
		ID          string         `json:"id"`
		MRN         string         `json:"mrn"`
		Name        string         `json:"name"`
		Description string         `json:"description"`
		Tags        []string       `json:"tags"`
		Metadata    map[string]any `json:"metadata"`
		ETag        string         `json:"etag"`
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		return nil, err
	}
	etag := firstNonEmpty(resp.Header.Get("ETag"), payload.ETag)
	return &CatalogAsset{
		ID:          firstNonEmpty(payload.ID, id),
		Name:        payload.Name,
		FQN:         payload.MRN,
		Description: payload.Description,
		Owner:       strFromMap(payload.Metadata, "owner"),
		Tags:        payload.Tags,
		Metadata:    payload.Metadata,
		ETag:        etag,
	}, nil
}

func (m *MarmotCatalog) GetDownstreamLineage(ctx context.Context, c Contract, depth int) (*ImpactGraph, error) {
	asset, err := m.GetAsset(ctx, c)
	if err != nil || asset == nil {
		return CalcImpact(firstNonEmpty(c.Name, c.ID), nil), err
	}
	path := fmt.Sprintf("/api/v1/lineage/assets/%s?direction=downstream&depth=%d", url.PathEscape(asset.ID), depth)
	resp, raw, err := m.do(ctx, http.MethodGet, path, nil, nil)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusNotFound {
		return CalcImpact(firstNonEmpty(c.Name, c.ID), nil), nil
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("marmot GET lineage: status %d", resp.StatusCode)
	}
	var lr struct {
		Nodes []struct {
			ID    string `json:"id"`
			Asset struct {
				ID       string         `json:"id"`
				Name     string         `json:"name"`
				Type     string         `json:"type"`
				Metadata map[string]any `json:"metadata"`
				Owners   []struct {
					Name     string `json:"name"`
					Username string `json:"username"`
				} `json:"owners"`
			} `json:"asset"`
			Name     string         `json:"name"`
			Type     string         `json:"type"`
			Owner    string         `json:"owner"`
			Metadata map[string]any `json:"metadata"`
		} `json:"nodes"`
	}
	if err := json.Unmarshal(raw, &lr); err != nil {
		return nil, err
	}
	var nodes []ImpactNode
	for _, n := range lr.Nodes {
		nid := firstNonEmpty(n.Asset.ID, n.ID)
		if nid == "" || nid == asset.ID {
			continue
		}
		owner := firstNonEmpty(n.Owner, strFromMap(n.Asset.Metadata, "owner"), strFromMap(n.Metadata, "owner"))
		if owner == "" && len(n.Asset.Owners) > 0 {
			owner = firstNonEmpty(n.Asset.Owners[0].Username, n.Asset.Owners[0].Name)
		}
		nodes = append(nodes, ImpactNode{
			ID:    nid,
			Name:  firstNonEmpty(n.Asset.Name, n.Name, nid),
			Type:  firstNonEmpty(n.Asset.Type, n.Type),
			Owner: owner,
		})
	}
	return CalcImpact(firstNonEmpty(c.Name, c.ID), nodes), nil
}

func (m *MarmotCatalog) UpsertAsset(ctx context.Context, c Contract) (*SyncResult, error) {
	asset, err := m.GetAsset(ctx, c)
	if err != nil {
		return nil, err
	}
	fields := mergeMaps(nil, c.Fields)
	if c.Owner != "" {
		fields["owner"] = c.Owner
	}
	if c.Classification != "" {
		fields["classification"] = c.Classification
	}
	if c.SLA != "" {
		fields["sla"] = c.SLA
	}
	if asset == nil {
		return nil, fmt.Errorf("marmot asset %q not found; ingest technical asset before syncing governance metadata", firstNonEmpty(c.ID, c.Name))
	}
	headers := map[string]string{}
	if asset.ETag != "" {
		headers["If-Match"] = asset.ETag
	}
	patchBody := map[string]any{
		"description": c.Description,
		"tags":        c.Tags,
		"fields":      fields,
	}
	resp, raw, err := m.do(ctx, http.MethodPatch, "/api/v1/assets/"+url.PathEscape(asset.ID), patchBody, headers)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusMethodNotAllowed || resp.StatusCode == http.StatusNotFound {
		// Fallback to vanilla Marmot PUT merging existing metadata
		mergedMeta := mergeMaps(asset.Metadata, fields)
		putBody := map[string]any{
			"description": c.Description,
			"tags":        c.Tags,
			"metadata":    mergedMeta,
		}
		resp, raw, err = m.do(ctx, http.MethodPut, "/api/v1/assets/"+url.PathEscape(asset.ID), putBody, nil)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode >= 300 {
			return nil, fmt.Errorf("marmot PUT asset %s: status %d (%s)", asset.ID, resp.StatusCode, strings.TrimSpace(string(raw)))
		}
		return &SyncResult{AssetID: asset.ID, Action: "updated (PUT)"}, nil
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("marmot PATCH asset %s: status %d (%s)", asset.ID, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return &SyncResult{AssetID: asset.ID, Action: "patched"}, nil
}

// --- OpenMetadata Adapter ---

type OpenMetadataCatalog struct {
	baseURL string
	apiKey  string
	http    *http.Client
}

func (o *OpenMetadataCatalog) Name() string { return "openmetadata" }

func (o *OpenMetadataCatalog) do(ctx context.Context, method, path, contentType string, body any) (*http.Response, []byte, error) {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, nil, err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, o.baseURL+path, rdr)
	if err != nil {
		return nil, nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", firstNonEmpty(contentType, "application/json"))
	}
	if k := strings.TrimSpace(o.apiKey); k != "" {
		if strings.HasPrefix(k, "Bearer ") {
			req.Header.Set("Authorization", k)
		} else {
			req.Header.Set("Authorization", "Bearer "+k)
		}
	}
	resp, err := o.http.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	return resp, raw, err
}

func (o *OpenMetadataCatalog) FetchSchemaRules(context.Context) (*SchemaRules, error) {
	return nil, nil
}

func (o *OpenMetadataCatalog) GetAsset(ctx context.Context, c Contract) (*CatalogAsset, error) {
	fqn := firstNonEmpty(c.FQN, c.ID, c.Name)
	path := "/api/v1/tables/name/" + url.PathEscape(fqn) + "?fields=owners,tags"
	resp, raw, err := o.do(ctx, http.MethodGet, path, "", nil)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("openmetadata GET table %s: status %d", fqn, resp.StatusCode)
	}
	var tbl struct {
		ID          string `json:"id"`
		Name        string `json:"name"`
		FQN         string `json:"fullyQualifiedName"`
		Description string `json:"description"`
		Owners      []struct {
			Name string `json:"name"`
		} `json:"owners"`
	}
	if err := json.Unmarshal(raw, &tbl); err != nil {
		return nil, err
	}
	var owner string
	if len(tbl.Owners) > 0 {
		owner = tbl.Owners[0].Name
	}
	return &CatalogAsset{
		ID:          tbl.ID,
		Name:        tbl.Name,
		FQN:         firstNonEmpty(tbl.FQN, fqn),
		Description: tbl.Description,
		Owner:       owner,
	}, nil
}

func (o *OpenMetadataCatalog) GetDownstreamLineage(ctx context.Context, c Contract, depth int) (*ImpactGraph, error) {
	fqn := firstNonEmpty(c.FQN, c.ID, c.Name)
	path := fmt.Sprintf("/api/v1/lineage/table/name/%s?upstreamDepth=0&downstreamDepth=%d", url.PathEscape(fqn), depth)
	resp, raw, err := o.do(ctx, http.MethodGet, path, "", nil)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusNotFound {
		return CalcImpact(firstNonEmpty(c.Name, c.ID), nil), nil
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("openmetadata GET lineage %s: status %d", fqn, resp.StatusCode)
	}
	var lr struct {
		Entity struct {
			ID string `json:"id"`
		} `json:"entity"`
		Nodes []struct {
			ID         string `json:"id"`
			Name       string `json:"name"`
			FQN        string `json:"fullyQualifiedName"`
			EntityType string `json:"entityType"`
			Owners     []struct {
				Name string `json:"name"`
			} `json:"owners"`
		} `json:"nodes"`
	}
	if err := json.Unmarshal(raw, &lr); err != nil {
		return nil, err
	}
	var nodes []ImpactNode
	for _, n := range lr.Nodes {
		if n.ID == "" || n.ID == lr.Entity.ID {
			continue
		}
		var owner string
		if len(n.Owners) > 0 {
			owner = n.Owners[0].Name
		}
		nodes = append(nodes, ImpactNode{
			ID:    n.ID,
			Name:  firstNonEmpty(n.FQN, n.Name, n.ID),
			Type:  n.EntityType,
			Owner: owner,
		})
	}
	return CalcImpact(firstNonEmpty(c.Name, c.ID), nodes), nil
}

func (o *OpenMetadataCatalog) UpsertAsset(ctx context.Context, c Contract) (*SyncResult, error) {
	asset, err := o.GetAsset(ctx, c)
	if err != nil {
		return nil, err
	}
	if asset == nil {
		return nil, fmt.Errorf("openmetadata table %q not found; ingest table before syncing governance metadata", firstNonEmpty(c.FQN, c.ID, c.Name))
	}
	op := "replace"
	if asset.Description == "" {
		op = "add"
	}
	patchOps := []map[string]any{
		{"op": op, "path": "/description", "value": c.Description},
	}
	resp, raw, err := o.do(ctx, http.MethodPatch, "/api/v1/tables/"+url.PathEscape(asset.ID), "application/json-patch+json", patchOps)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 {
		return nil, fmt.Errorf("openmetadata PATCH table %s: status %d (%s)", asset.ID, resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	return &SyncResult{AssetID: asset.ID, Action: "patched (json-patch)"}, nil
}
