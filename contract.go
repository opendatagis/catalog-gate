package main

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

type Column struct {
	Name        string `yaml:"name" json:"name"`
	Type        string `yaml:"type" json:"type"`
	Description string `yaml:"description,omitempty" json:"description,omitempty"`
	PII         bool   `yaml:"pii,omitempty" json:"pii,omitempty"`
}

type Contract struct {
	ID             string         `yaml:"id" json:"id"`
	Name           string         `yaml:"name" json:"name"`
	FQN            string         `yaml:"fqn,omitempty" json:"fqn,omitempty"`
	Service        string         `yaml:"service,omitempty" json:"service,omitempty"`
	Type           string         `yaml:"type,omitempty" json:"type"`
	Description    string         `yaml:"description" json:"description"`
	Owner          string         `yaml:"owner" json:"owner"`
	Classification string         `yaml:"classification,omitempty" json:"classification,omitempty"`
	SLA            string         `yaml:"sla,omitempty" json:"sla,omitempty"`
	Tags           []string       `yaml:"tags,omitempty" json:"tags,omitempty"`
	Fields         map[string]any `yaml:"fields,omitempty" json:"fields,omitempty"`
	Columns        []Column       `yaml:"columns,omitempty" json:"columns,omitempty"`
	SourcePath     string         `yaml:"-" json:"source_path"`
}

// ParseContractFile parses ODCS v3.x, dbt schema.yml (returning 1+ models), or simple declarative YAML.
func ParseContractFile(path string) ([]Contract, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseContractBytes(data, path)
}

func ParseContractBytes(data []byte, sourcePath string) ([]Contract, error) {
	var raw map[string]any
	dec := yaml.NewDecoder(bytes.NewReader(data))
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("%s: invalid YAML: %w", sourcePath, err)
	}
	if len(raw) == 0 {
		return nil, nil
	}

	// 1. dbt schema.yml: has "models" list
	if _, ok := raw["models"]; ok {
		return parseDBT(data, sourcePath)
	}

	// 2. ODCS v3.x: kind == DataContract or apiVersion starts with v3
	kind, _ := raw["kind"].(string)
	apiVer, _ := raw["apiVersion"].(string)
	if strings.EqualFold(kind, "DataContract") || strings.HasPrefix(strings.ToLower(apiVer), "v3") {
		c, err := parseODCS(data, sourcePath)
		if err != nil {
			return nil, err
		}
		return []Contract{c}, nil
	}

	// 3. Simple declarative YAML contract
	var c Contract
	if err := yaml.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("%s: decode contract: %w", sourcePath, err)
	}
	c.SourcePath = sourcePath
	if c.Name == "" {
		c.Name = c.ID
	}
	if c.ID == "" {
		c.ID = c.Name
	}
	if c.Type == "" {
		c.Type = "table"
	}
	return []Contract{c}, nil
}

type odcsDoc struct {
	APIVersion  string   `yaml:"apiVersion"`
	Kind        string   `yaml:"kind"`
	ID          string   `yaml:"id"`
	Name        string   `yaml:"name"`
	Domain      string   `yaml:"domain"`
	Status      string   `yaml:"status"`
	Tags        []string `yaml:"tags"`
	Description any      `yaml:"description"`
	Owner       string   `yaml:"owner"`
	Team        any      `yaml:"team"`
	Servers     []struct {
		Server   string `yaml:"server"`
		Type     string `yaml:"type"`
		Database string `yaml:"database"`
		Schema   string `yaml:"schema"`
	} `yaml:"servers"`
	Schema []struct {
		Name        string `yaml:"name"`
		Physical    string `yaml:"physicalName"`
		Description string `yaml:"description"`
		Properties  []struct {
			Name           string   `yaml:"name"`
			LogicalType    string   `yaml:"logicalType"`
			PhysicalType   string   `yaml:"physicalType"`
			Type           string   `yaml:"type"`
			Description    string   `yaml:"description"`
			Classification string   `yaml:"classification"`
			Tags           []string `yaml:"tags"`
			CustomProps    []struct {
				Property string `yaml:"property"`
				Value    any    `yaml:"value"`
			} `yaml:"customProperties"`
		} `yaml:"properties"`
	} `yaml:"schema"`
	SLAProperties []struct {
		Property string `yaml:"property"`
		Value    any    `yaml:"value"`
		Unit     string `yaml:"unit"`
	} `yaml:"slaProperties"`
	CustomProperties []struct {
		Property string `yaml:"property"`
		Value    any    `yaml:"value"`
	} `yaml:"customProperties"`
}

func parseODCS(data []byte, sourcePath string) (Contract, error) {
	// ponytail: struct validation over 5k-line JSON Schema engine; add jsonschema lib if full ODCS v3 spec strictness is needed.
	var d odcsDoc
	if err := yaml.Unmarshal(data, &d); err != nil {
		return Contract{}, fmt.Errorf("%s: decode ODCS: %w", sourcePath, err)
	}
	c := Contract{
		ID:         firstNonEmpty(d.ID, d.Name),
		Name:       firstNonEmpty(d.Name, d.ID),
		Type:       "table",
		Tags:       d.Tags,
		Owner:      d.Owner,
		Fields:     map[string]any{},
		SourcePath: sourcePath,
	}
	if d.Domain != "" {
		c.Fields["domain"] = d.Domain
	}

	switch desc := d.Description.(type) {
	case string:
		c.Description = strings.TrimSpace(desc)
	case map[string]any:
		for _, k := range []string{"purpose", "usage", "description"} {
			if v, ok := desc[k].(string); ok && strings.TrimSpace(v) != "" {
				c.Description = strings.TrimSpace(v)
				break
			}
		}
	}

	if c.Owner == "" {
		switch t := d.Team.(type) {
		case string:
			c.Owner = strings.TrimSpace(t)
		case map[string]any:
			if n, ok := t["name"].(string); ok {
				c.Owner = strings.TrimSpace(n)
			}
		case []any:
			for _, item := range t {
				if m, ok := item.(map[string]any); ok {
					if u, ok := m["username"].(string); ok && u != "" {
						c.Owner = u
						break
					}
					if n, ok := m["name"].(string); ok && n != "" {
						c.Owner = n
						break
					}
				}
			}
		}
	}

	for _, cp := range d.CustomProperties {
		c.Fields[cp.Property] = cp.Value
		switch strings.ToLower(cp.Property) {
		case "classification", "security_classification", "confidentiality":
			c.Classification = fmt.Sprint(cp.Value)
		case "fqn":
			c.FQN = fmt.Sprint(cp.Value)
		case "service":
			c.Service = fmt.Sprint(cp.Value)
		case "owner":
			if c.Owner == "" {
				c.Owner = fmt.Sprint(cp.Value)
			}
		}
	}
	if c.Classification == "" {
		for _, tag := range d.Tags {
			if v, ok := strings.CutPrefix(strings.ToLower(tag), "classification:"); ok {
				c.Classification = v
			}
		}
	}

	if len(d.SLAProperties) > 0 {
		parts := make([]string, 0, len(d.SLAProperties))
		for _, s := range d.SLAProperties {
			if s.Property != "" && s.Value != nil {
				parts = append(parts, strings.TrimSpace(fmt.Sprintf("%s=%v%s", s.Property, s.Value, s.Unit)))
			}
		}
		c.SLA = strings.Join(parts, ",")
	}

	if len(d.Servers) > 0 {
		srv := d.Servers[0]
		c.Service = firstNonEmpty(c.Service, srv.Type, srv.Server)
		if c.FQN == "" && srv.Database != "" && len(d.Schema) > 0 {
			tbl := firstNonEmpty(d.Schema[0].Physical, d.Schema[0].Name, c.Name)
			if srv.Server != "" && srv.Schema != "" {
				c.FQN = fmt.Sprintf("%s.%s.%s.%s", srv.Server, srv.Database, srv.Schema, tbl)
			}
		}
	}

	for _, obj := range d.Schema {
		if c.Name == "" {
			c.Name = firstNonEmpty(obj.Physical, obj.Name)
		}
		for _, p := range obj.Properties {
			pii := strings.EqualFold(p.Classification, "pii") || hasPIITag(p.Tags)
			for _, cp := range p.CustomProps {
				if strings.EqualFold(cp.Property, "pii") && fmt.Sprint(cp.Value) == "true" {
					pii = true
				}
			}
			c.Columns = append(c.Columns, Column{
				Name:        p.Name,
				Type:        firstNonEmpty(p.PhysicalType, p.LogicalType, p.Type),
				Description: p.Description,
				PII:         pii,
			})
		}
	}
	return c, nil
}

type dbtDoc struct {
	Models []struct {
		Name        string         `yaml:"name"`
		Description string         `yaml:"description"`
		Tags        []string       `yaml:"tags"`
		Meta        map[string]any `yaml:"meta"`
		Config      struct {
			Tags []string       `yaml:"tags"`
			Meta map[string]any `yaml:"meta"`
		} `yaml:"config"`
		Columns []struct {
			Name        string         `yaml:"name"`
			DataType    string         `yaml:"data_type"`
			Type        string         `yaml:"type"`
			Description string         `yaml:"description"`
			Tags        []string       `yaml:"tags"`
			Meta        map[string]any `yaml:"meta"`
		} `yaml:"columns"`
	} `yaml:"models"`
}

func parseDBT(data []byte, sourcePath string) ([]Contract, error) {
	var d dbtDoc
	if err := yaml.Unmarshal(data, &d); err != nil {
		return nil, fmt.Errorf("%s: decode dbt schema: %w", sourcePath, err)
	}
	out := make([]Contract, 0, len(d.Models))
	for _, m := range d.Models {
		meta := mergeMaps(m.Config.Meta, m.Meta)
		tags := append([]string{}, m.Config.Tags...)
		tags = append(tags, m.Tags...)
		c := Contract{
			ID:             m.Name,
			Name:           m.Name,
			Type:           "table",
			Description:    strings.TrimSpace(m.Description),
			Owner:          strFromMap(meta, "owner"),
			Classification: strFromMap(meta, "classification"),
			SLA:            firstNonEmpty(strFromMap(meta, "sla"), strFromMap(meta, "retention")),
			FQN:            strFromMap(meta, "fqn"),
			Service:        strFromMap(meta, "service"),
			Tags:           tags,
			Fields:         meta,
			SourcePath:     sourcePath,
		}
		for _, col := range m.Columns {
			pii := hasPIITag(col.Tags) || fmt.Sprint(col.Meta["pii"]) == "true"
			c.Columns = append(c.Columns, Column{
				Name:        col.Name,
				Type:        firstNonEmpty(col.DataType, col.Type),
				Description: col.Description,
				PII:         pii,
			})
		}
		out = append(out, c)
	}
	return out, nil
}

// DiscoverFiles resolves comma-separated paths or **/*.yaml globs using stdlib WalkDir.
func DiscoverFiles(pattern string) ([]string, error) {
	var matches []string
	seen := map[string]bool{}
	for _, part := range strings.Split(pattern, ",") {
		part = filepath.Clean(strings.TrimSpace(part))
		if part == "" || part == "." {
			continue
		}
		if info, err := os.Stat(part); err == nil && !info.IsDir() {
			if !seen[part] {
				seen[part] = true
				matches = append(matches, part)
			}
			continue
		}
		root := "."
		if idx := strings.IndexAny(part, "*?["); idx > 0 {
			root = filepath.Dir(part[:idx])
		} else if !strings.ContainsAny(part, "*?[") {
			root = part
			part = filepath.Join(part, "**", "*.yaml")
		}
		if _, err := os.Stat(root); os.IsNotExist(err) {
			continue
		}
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			if matchGlob(part, p) && !seen[p] {
				seen[p] = true
				matches = append(matches, p)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return matches, nil
}

func matchGlob(pattern, target string) bool {
	pattern = filepath.ToSlash(pattern)
	target = filepath.ToSlash(target)
	if !strings.Contains(pattern, "**") {
		ok, _ := filepath.Match(pattern, target)
		return ok
	}
	prefix, suffix, _ := strings.Cut(pattern, "**")
	prefix = strings.TrimSuffix(prefix, "/")
	suffix = strings.TrimPrefix(suffix, "/")
	if prefix != "" && target != prefix && !strings.HasPrefix(target, prefix+"/") {
		return false
	}
	if suffix == "" {
		return true
	}
	if !strings.Contains(suffix, "/") {
		ok, _ := filepath.Match(suffix, filepath.Base(target))
		if ok {
			return true
		}
		// Match .yml automatically when pattern asks for *.yaml
		if strings.HasSuffix(suffix, ".yaml") {
			alt := strings.TrimSuffix(suffix, ".yaml") + ".yml"
			ok, _ = filepath.Match(alt, filepath.Base(target))
			return ok
		}
	}
	ok, _ := filepath.Match(suffix, strings.TrimPrefix(strings.TrimPrefix(target, prefix), "/"))
	return ok
}

func hasPIITag(tags []string) bool {
	for _, t := range tags {
		lt := strings.ToLower(strings.TrimSpace(t))
		if lt == "pii" || strings.HasPrefix(lt, "pii:") || strings.HasSuffix(lt, ":pii") {
			return true
		}
	}
	return false
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func mergeMaps(a, b map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		out[k] = v
	}
	return out
}

func strFromMap(m map[string]any, key string) string {
	if v, ok := m[key]; ok && v != nil {
		return strings.TrimSpace(fmt.Sprint(v))
	}
	return ""
}
