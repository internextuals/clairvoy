package catalog

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"gopkg.in/yaml.v3"
)

// Load reads all YAML source directories (providers/, endpoints/, conventions/, harnesses/)
// and optional machine-managed enrichment state (state/endpoint-enrichment.json)
// from root in deterministic filename order.
func Load(root string) (*Catalog, error) {
	cat := &Catalog{
		Enrichment: EnrichmentFile{
			Endpoints: make(map[string]EndpointEnrichment),
		},
	}

	providerFiles, err := sortedYAMLFiles(filepath.Join(root, "providers"))
	if err != nil {
		return nil, err
	}
	for _, path := range providerFiles {
		var p Provider
		if err := readYAML(path, &p); err != nil {
			return nil, err
		}
		p.SourceFile = relPath(root, path)
		cat.Providers = append(cat.Providers, p)
	}

	endpointFiles, err := sortedYAMLFiles(filepath.Join(root, "endpoints"))
	if err != nil {
		return nil, err
	}
	for _, path := range endpointFiles {
		var eps []Endpoint
		if err := readYAML(path, &eps); err != nil {
			return nil, err
		}
		rel := relPath(root, path)
		for i := range eps {
			eps[i].SourceFile = rel
			if len(eps[i].Protocols) == 0 {
				eps[i].Protocols = []string{"https"}
			}
			if len(eps[i].Ports) == 0 {
				eps[i].Ports = []int{443}
			}
			if eps[i].Confidence == "" {
				eps[i].Confidence = "unverified"
			}
		}
		cat.Endpoints = append(cat.Endpoints, eps...)
	}

	conventionFiles, err := sortedYAMLFiles(filepath.Join(root, "conventions"))
	if err != nil {
		return nil, err
	}
	for _, path := range conventionFiles {
		var c Convention
		if err := readYAML(path, &c); err != nil {
			return nil, err
		}
		c.SourceFile = relPath(root, path)
		for i := range c.Artifacts {
			if c.Artifacts[i].Confidence == "" {
				c.Artifacts[i].Confidence = "unverified"
			}
		}
		cat.Conventions = append(cat.Conventions, c)
	}

	harnessFiles, err := sortedYAMLFiles(filepath.Join(root, "harnesses"))
	if err != nil {
		return nil, err
	}
	for _, path := range harnessFiles {
		var h Harness
		if err := readYAML(path, &h); err != nil {
			return nil, err
		}
		h.SourceFile = relPath(root, path)
		if h.Status == "" {
			h.Status = "active"
		}
		for i := range h.Installations {
			if h.Installations[i].Confidence == "" {
				h.Installations[i].Confidence = "unverified"
			}
		}
		for i := range h.Artifacts {
			if h.Artifacts[i].Confidence == "" {
				h.Artifacts[i].Confidence = "unverified"
			}
		}
		for i := range h.Modes {
			if h.Modes[i].Confidence == "" {
				h.Modes[i].Confidence = "unverified"
			}
		}
		cat.Harnesses = append(cat.Harnesses, h)
	}

	enrichPath := filepath.Join(root, "state", "endpoint-enrichment.json")
	if data, err := os.ReadFile(enrichPath); err == nil {
		if err := json.Unmarshal(data, &cat.Enrichment); err != nil {
			return nil, fmt.Errorf("parsing %s: %w", relPath(root, enrichPath), err)
		}
		if cat.Enrichment.Endpoints == nil {
			cat.Enrichment.Endpoints = make(map[string]EndpointEnrichment)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("reading %s: %w", relPath(root, enrichPath), err)
	}

	return cat, nil
}

func sortedYAMLFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("reading directory %s: %w", dir, err)
	}
	var files []string
	for _, entry := range entries {
		if entry.IsDir() || filepath.Ext(entry.Name()) != ".yaml" {
			continue
		}
		files = append(files, filepath.Join(dir, entry.Name()))
	}
	sort.Strings(files)
	return files, nil
}

func readYAML(path string, target any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("reading %s: %w", path, err)
	}
	if err := yaml.Unmarshal(data, target); err != nil {
		return fmt.Errorf("parsing YAML in %s: %w", path, err)
	}
	return nil
}

func relPath(root, path string) string {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return path
	}
	return filepath.ToSlash(rel)
}
