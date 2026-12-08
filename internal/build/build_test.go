package build

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/internextuals/clairvoy/internal/catalog"
)

func TestCompileBYOKExpansionAndStrictDomains(t *testing.T) {
	cat := &catalog.Catalog{
		Providers: []catalog.Provider{
			{ID: "anthropic", Name: "Anthropic", Categories: []string{"frontier_lab_api"}, Homepage: "https://anthropic.com"},
			{ID: "cdn", Name: "CDN", Categories: []string{"frontier_lab_ui"}, Homepage: "https://example.com"},
		},
		Endpoints: []catalog.Endpoint{
			{
				HostPattern:      "api.anthropic.com",
				MatchType:        "exact",
				Provider:         "anthropic",
				ProviderCategory: "frontier_lab_api",
				EndpointPurpose:  "inference",
				Confidence:       "verified_vendor_docs",
				Protocols:        []string{"https"},
				Ports:            []int{443},
			},
			{
				HostPattern:          "cdn.example.com",
				MatchType:            "suffix",
				Provider:             "cdn",
				ProviderCategory:     "frontier_lab_ui",
				EndpointPurpose:      "cdn_assets",
				SharedInfrastructure: true,
				Confidence:           "verified_observed",
				Protocols:            []string{"https"},
				Ports:                []int{443},
			},
		},
		Conventions: []catalog.Convention{
			{
				ID:   "agent-skills",
				Name: "Agent Skills",
				Artifacts: []catalog.Artifact{
					{
						Type:  "skills",
						Scope: "user",
						Paths: catalog.PathMap{Unix: []string{"~/.agents/skills"}},
					},
				},
			},
		},
		Harnesses: []catalog.Harness{
			{
				ID:                  "pi",
				Vendor:              "badlogic",
				Status:              "active",
				SupportsConventions: []string{"agent-skills"},
				BYOKProviders:       []string{"anthropic"},
				Installations: []catalog.Installation{
					{Surface: "cli", Method: "npm", OS: []string{"macos", "linux"}, PackageID: "@mariozechner/pi-coding-agent"},
				},
			},
		},
	}

	files, sum, err := Compile(cat)
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	if sum.EndpointInversions != 1 {
		t.Fatalf("expected 1 endpoint inversion from BYOK expansion, got %d", sum.EndpointInversions)
	}

	var epMap map[string][]EndpointHarnessRef
	if err := json.Unmarshal(files["json/endpoint-to-harnesses.json"], &epMap); err != nil {
		t.Fatal(err)
	}
	refs := epMap["api.anthropic.com"]
	if len(refs) != 1 || refs[0].ModeID != "byok_anthropic" || refs[0].AttributionTier != "shared_api" {
		t.Fatalf("unexpected BYOK endpoint inversion: %+v", refs)
	}

	allDomains := string(files["lists/domains.txt"])
	strictDomains := string(files["lists/domains-strict.txt"])
	if !strings.Contains(allDomains, "*.cdn.example.com") {
		t.Fatalf("expected *.cdn.example.com in domains.txt, got %q", allDomains)
	}
	if strings.Contains(strictDomains, "cdn.example.com") {
		t.Fatalf("did not expect shared_infrastructure host in domains-strict.txt, got %q", strictDomains)
	}

	if !strings.Contains(string(files["tables/harness_artifacts.csv"]), "/.agents/skills") {
		t.Fatal("expected expanded convention path ~/.agents/skills in harness_artifacts.csv")
	}

	// Deterministic check
	files2, _, err := Compile(cat)
	if err != nil {
		t.Fatal(err)
	}
	if string(files["osquery/clairvoy-ai.pack.json"]) != string(files2["osquery/clairvoy-ai.pack.json"]) {
		t.Fatal("expected deterministic osquery pack output")
	}
}

func TestCompileDeduplicatesOverlappingConventionArtifacts(t *testing.T) {
	cat := &catalog.Catalog{
		Conventions: []catalog.Convention{
			{
				ID:   "agents-md",
				Name: "AGENTS.md",
				Artifacts: []catalog.Artifact{
					{
						Type:  "rules_instructions",
						Scope: "workspace",
						Paths: catalog.PathMap{All: []string{"<workspace>/AGENTS.md"}},
					},
				},
			},
		},
		Harnesses: []catalog.Harness{
			{
				ID:                  "amp",
				Vendor:              "sourcegraph",
				Status:              "active",
				SupportsConventions: []string{"agents-md"},
				Artifacts: []catalog.Artifact{
					{
						Type:  "rules_instructions",
						Scope: "workspace",
						Paths: catalog.PathMap{All: []string{"<workspace>/AGENTS.md"}},
					},
				},
			},
		},
	}

	files, _, err := Compile(cat)
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}

	csvText := string(files["tables/harness_artifacts.csv"])
	if got := strings.Count(csvText, "<workspace>/AGENTS.md"); got != 1 {
		t.Fatalf("expected 1 deduplicated <workspace>/AGENTS.md row in harness_artifacts.csv, got %d:\n%s", got, csvText)
	}
	if !strings.Contains(csvText, "agents-md") {
		t.Fatalf("expected deduplicated row to retain source_convention=agents-md:\n%s", csvText)
	}

	var pathMap map[string][]PathHarnessRef
	if err := json.Unmarshal(files["json/path-to-harnesses.json"], &pathMap); err != nil {
		t.Fatal(err)
	}
	if got := len(pathMap["<workspace>/AGENTS.md"]); got != 1 {
		t.Fatalf("expected 1 path-to-harnesses ref for <workspace>/AGENTS.md, got %d", got)
	}
}
