// Package validate runs JSON Schema checks followed by semantic cross-reference
// and canonical path-token linting across the Clairvoy catalog.
package validate

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/internextuals/clairvoy/internal/catalog"
	"github.com/internextuals/clairvoy/internal/schema"
)

// Result summarizes a validation run.
type Result struct {
	Counts schema.ValidationCounts
	Errors []string
}

// Run validates all schemas, cross-references, uniqueness constraints, and
// canonical host path tokens for the catalog at root.
func Run(root string) (*Result, error) {
	counts, schemaErrs, err := schema.ValidateAll(root)
	if err != nil {
		return nil, err
	}
	res := &Result{Counts: counts, Errors: schemaErrs}
	if len(schemaErrs) > 0 {
		// Return early on schema failures so semantic checks don't emit noisy
		// secondary errors on malformed documents.
		return res, nil
	}

	cat, err := catalog.Load(root)
	if err != nil {
		return nil, err
	}

	res.Errors = append(res.Errors, validateCatalog(cat)...)
	return res, nil
}

func validateCatalog(cat *catalog.Catalog) []string {
	var errs []string

	providers := make(map[string]catalog.Provider, len(cat.Providers))
	for _, p := range cat.Providers {
		expected := baseSlug(p.SourceFile)
		if p.ID != expected {
			errs = append(errs, fmt.Sprintf("%s: provider id %q does not match filename slug %q", p.SourceFile, p.ID, expected))
		}
		if _, dup := providers[p.ID]; dup {
			errs = append(errs, fmt.Sprintf("%s: duplicate provider id %q", p.SourceFile, p.ID))
		}
		providers[p.ID] = p
	}

	endpoints := make(map[string]catalog.Endpoint, len(cat.Endpoints))
	seenProviderHost := make(map[string]bool, len(cat.Endpoints))
	for _, ep := range cat.Endpoints {
		expectedProvider := baseSlug(ep.SourceFile)
		if ep.Provider != expectedProvider {
			errs = append(errs, fmt.Sprintf("%s: endpoint %q has provider %q, expected %q from filename", ep.SourceFile, ep.HostPattern, ep.Provider, expectedProvider))
		}
		if _, ok := providers[ep.Provider]; !ok {
			errs = append(errs, fmt.Sprintf("%s: endpoint %q references unknown provider %q", ep.SourceFile, ep.HostPattern, ep.Provider))
		}
		pairKey := ep.Provider + "\x00" + ep.HostPattern
		if seenProviderHost[pairKey] {
			errs = append(errs, fmt.Sprintf("%s: duplicate endpoint (%s, %s)", ep.SourceFile, ep.Provider, ep.HostPattern))
		}
		seenProviderHost[pairKey] = true
		endpoints[ep.HostPattern] = ep
	}

	conventions := make(map[string]catalog.Convention, len(cat.Conventions))
	for _, c := range cat.Conventions {
		expected := baseSlug(c.SourceFile)
		if c.ID != expected {
			errs = append(errs, fmt.Sprintf("%s: convention id %q does not match filename slug %q", c.SourceFile, c.ID, expected))
		}
		if _, dup := conventions[c.ID]; dup {
			errs = append(errs, fmt.Sprintf("%s: duplicate convention id %q", c.SourceFile, c.ID))
		}
		conventions[c.ID] = c
		for i, art := range c.Artifacts {
			errs = append(errs, validateArtifact(c.SourceFile, fmt.Sprintf("artifacts[%d]", i), art)...)
		}
	}

	harnesses := make(map[string]catalog.Harness, len(cat.Harnesses))
	for _, h := range cat.Harnesses {
		expected := baseSlug(h.SourceFile)
		if h.ID != expected {
			errs = append(errs, fmt.Sprintf("%s: harness id %q does not match filename slug %q", h.SourceFile, h.ID, expected))
		}
		if _, dup := harnesses[h.ID]; dup {
			errs = append(errs, fmt.Sprintf("%s: duplicate harness id %q", h.SourceFile, h.ID))
		}
		harnesses[h.ID] = h
	}

	for _, h := range cat.Harnesses {
		errs = append(errs, validateHarness(h, providers, endpoints, conventions, harnesses)...)
	}

	return errs
}

func validateHarness(
	h catalog.Harness,
	providers map[string]catalog.Provider,
	endpoints map[string]catalog.Endpoint,
	conventions map[string]catalog.Convention,
	harnesses map[string]catalog.Harness,
) []string {
	var errs []string
	file := h.SourceFile

	webOnly := len(h.Surfaces) == 1 && h.Surfaces[0] == "web"
	if !webOnly && len(h.Installations) == 0 {
		errs = append(errs, fmt.Sprintf("%s: non-web harness must declare at least one installation", file))
	}

	if len(h.Modes) == 0 && len(h.BYOKProviders) == 0 && !h.SupportsLocalEndpoints {
		errs = append(errs, fmt.Sprintf("%s: harness must declare at least one mode, byok_providers, or supports_local_endpoints", file))
	}

	for _, cID := range h.SupportsConventions {
		if _, ok := conventions[cID]; !ok {
			errs = append(errs, fmt.Sprintf("%s: unknown convention %q in supports_conventions", file, cID))
		}
	}

	for _, pID := range h.BYOKProviders {
		if _, ok := providers[pID]; !ok {
			errs = append(errs, fmt.Sprintf("%s: unknown provider %q in byok_providers", file, pID))
		}
	}

	for _, rh := range h.RelatedHarnesses {
		if rh == h.ID {
			errs = append(errs, fmt.Sprintf("%s: related_harnesses cannot reference self (%q)", file, rh))
		} else if _, ok := harnesses[rh]; !ok {
			errs = append(errs, fmt.Sprintf("%s: unknown harness %q in related_harnesses", file, rh))
		}
	}

	for i, inst := range h.Installations {
		if !slices.Contains(h.Surfaces, inst.Surface) {
			errs = append(errs, fmt.Sprintf("%s: installations[%d].surface %q is not listed in harness surfaces %v", file, i, inst.Surface, h.Surfaces))
		}
		if len(inst.Paths) == 0 && inst.BundleID == "" && inst.PackageID == "" && inst.URL == "" {
			errs = append(errs, fmt.Sprintf("%s: installations[%d] must specify at least one of paths, bundle_id, package_id, or url", file, i))
		}
		if len(inst.Paths) > 0 {
			hasWin := slices.Contains(inst.OS, "windows")
			hasUnix := slices.Contains(inst.OS, "macos") || slices.Contains(inst.OS, "linux")
			if hasWin && hasUnix {
				errs = append(errs, fmt.Sprintf("%s: installations[%d] mixes windows and unix OSes with filesystem paths; split into separate entries", file, i))
			} else if hasWin {
				for _, p := range inst.Paths {
					if err := ValidatePath(p, "windows", "installation"); err != nil {
						errs = append(errs, fmt.Sprintf("%s: installations[%d]: %v", file, i, err))
					}
				}
			} else if hasUnix {
				for _, p := range inst.Paths {
					if err := ValidatePath(p, "unix", "installation"); err != nil {
						errs = append(errs, fmt.Sprintf("%s: installations[%d]: %v", file, i, err))
					}
				}
			}
		}
	}

	for i, art := range h.Artifacts {
		errs = append(errs, validateArtifact(file, fmt.Sprintf("artifacts[%d]", i), art)...)
	}

	for i, m := range h.Modes {
		for _, host := range m.Endpoints {
			if _, ok := endpoints[host]; !ok {
				errs = append(errs, fmt.Sprintf("%s: modes[%d] (%s) references unknown endpoint %q", file, i, m.ID, host))
			}
		}
	}

	return errs
}

func validateArtifact(file, label string, art catalog.Artifact) []string {
	var errs []string
	pm := art.Paths

	if len(pm.Unix) > 0 && (len(pm.MacOS) > 0 || len(pm.Linux) > 0) {
		errs = append(errs, fmt.Sprintf("%s: %s.paths cannot combine 'unix' with 'macos' or 'linux'", file, label))
	}
	if len(pm.All) > 0 {
		if art.Scope != "workspace" {
			errs = append(errs, fmt.Sprintf("%s: %s.paths.all is only allowed when scope is 'workspace'", file, label))
		}
		if len(pm.Unix) > 0 || len(pm.MacOS) > 0 || len(pm.Linux) > 0 || len(pm.Windows) > 0 {
			errs = append(errs, fmt.Sprintf("%s: %s.paths.all cannot be combined with OS-specific keys", file, label))
		}
	}

	for _, p := range pm.Unix {
		if err := ValidatePath(p, "unix", art.Type); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %s.paths.unix: %v", file, label, err))
		}
	}
	for _, p := range pm.MacOS {
		if err := ValidatePath(p, "macos", art.Type); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %s.paths.macos: %v", file, label, err))
		}
	}
	for _, p := range pm.Linux {
		if err := ValidatePath(p, "linux", art.Type); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %s.paths.linux: %v", file, label, err))
		}
	}
	for _, p := range pm.Windows {
		if err := ValidatePath(p, "windows", art.Type); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %s.paths.windows: %v", file, label, err))
		}
	}
	for _, p := range pm.All {
		if err := ValidatePath(p, "all", art.Type); err != nil {
			errs = append(errs, fmt.Sprintf("%s: %s.paths.all: %v", file, label, err))
		}
	}

	return errs
}

// ValidatePath enforces canonical OS path tokens so compiled SIEM/osquery outputs
// never contain ambiguous or user-specific paths.
func ValidatePath(p, osKey, artifactType string) error {
	lower := strings.ToLower(p)
	forbidden := []string{"$home", "${home}", "/users/", "/home/", `c:\users\`}
	for _, bad := range forbidden {
		if strings.Contains(lower, bad) {
			return fmt.Errorf("path %q contains hardcoded or non-canonical home prefix %q", p, bad)
		}
	}

	switch osKey {
	case "all":
		if !strings.HasPrefix(p, "<workspace>/") {
			return fmt.Errorf("workspace 'all' path %q must start with '<workspace>/'", p)
		}
		if strings.Contains(p, `\`) {
			return fmt.Errorf("workspace 'all' path %q must use forward slashes", p)
		}
	case "unix", "macos", "linux":
		if strings.Contains(p, `\`) {
			return fmt.Errorf("unix path %q must not contain backslashes", p)
		}
		if osKey == "macos" && artifactType == "credentials" && strings.HasPrefix(p, "keychain:") {
			return nil
		}
		if !strings.HasPrefix(p, "~/") && !strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "<workspace>/") {
			return fmt.Errorf("unix path %q must start with '~/', '/', or '<workspace>/'", p)
		}
	case "windows":
		if strings.HasPrefix(p, "wincred:") || strings.HasPrefix(p, "registry:") {
			return nil
		}
		if strings.Contains(p, "/") {
			return fmt.Errorf("windows filesystem path %q must use backslashes", p)
		}
		validWinPrefixes := []string{
			`%USERPROFILE%\`,
			`%LOCALAPPDATA%\`,
			`%APPDATA%\`,
			`%PROGRAMFILES%\`,
			`%PROGRAMFILES(X86)%\`,
			`%PROGRAMDATA%\`,
			`<workspace>\`,
		}
		ok := false
		for _, prefix := range validWinPrefixes {
			if strings.HasPrefix(p, prefix) {
				ok = true
				break
			}
		}
		if !ok {
			return fmt.Errorf("windows path %q must start with a canonical Windows env token (e.g. %%LOCALAPPDATA%%\\, %%USERPROFILE%%\\) or '<workspace>\\'", p)
		}
	default:
		return fmt.Errorf("unsupported path OS key %q", osKey)
	}

	return nil
}

func baseSlug(relPath string) string {
	base := filepath.Base(relPath)
	return strings.TrimSuffix(base, filepath.Ext(base))
}
