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
				Confidence:       "verified_docs",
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
	if len(refs) != 1 || refs[0].ModeID != "byok_anthropic" || refs[0].AttributionTier != "shared_api" || refs[0].Confidence != "unverified" {
		t.Fatalf("unexpected BYOK endpoint inversion: %+v", refs)
	}

	allDomains := string(files["lists/domains.txt"])
	strictDomains := string(files["lists/domains-strict.txt"])
	if !strings.Contains(allDomains, "\ncdn.example.com\n") && !strings.HasPrefix(allDomains, "cdn.example.com\n") {
		t.Fatalf("expected bare apex cdn.example.com in domains.txt for suffix match, got %q", allDomains)
	}
	if !strings.Contains(allDomains, "*.cdn.example.com") {
		t.Fatalf("expected *.cdn.example.com in domains.txt, got %q", allDomains)
	}
	if strings.Contains(strictDomains, "cdn.example.com") {
		t.Fatalf("did not expect shared_infrastructure host in domains-strict.txt, got %q", strictDomains)
	}

	if !strings.Contains(string(files["tables/harness_artifacts.csv"]), "/.agents/skills,unverified,agent-skills") {
		t.Fatalf("expected expanded convention path ~/.agents/skills with default unverified confidence in harness_artifacts.csv, got:\n%s", string(files["tables/harness_artifacts.csv"]))
	}
	if !strings.Contains(string(files["tables/harness_installations.csv"]), "@mariozechner/pi-coding-agent,,,unverified") {
		t.Fatalf("expected omitted installation confidence to default to unverified in harness_installations.csv, got:\n%s", string(files["tables/harness_installations.csv"]))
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

func TestAttributionTierAndDuplicateBYOKSuppression(t *testing.T) {
	cat := &catalog.Catalog{
		Providers: []catalog.Provider{
			{ID: "cline", Name: "Cline", Categories: []string{"coding_assistant", "aggregator"}, Homepage: "https://cline.bot"},
			{ID: "github", Name: "GitHub", Categories: []string{"coding_assistant"}, Homepage: "https://github.com"},
		},
		Endpoints: []catalog.Endpoint{
			{
				HostPattern:      "api.cline.bot",
				MatchType:        "exact",
				Provider:         "cline",
				ProviderCategory: "aggregator",
				EndpointPurpose:  "inference",
				Confidence:       "unverified",
			},
			{
				HostPattern:      "api.githubcopilot.com",
				MatchType:        "exact",
				Provider:         "github",
				ProviderCategory: "coding_assistant",
				EndpointPurpose:  "inference",
				Confidence:       "unverified",
			},
		},
		Harnesses: []catalog.Harness{
			{
				ID:            "cline",
				Vendor:        "cline",
				Status:        "active",
				BYOKProviders: []string{"cline"},
				Modes: []catalog.Mode{
					{ID: "default", Description: "First-party router", Endpoints: []string{"api.cline.bot"}},
				},
			},
			{
				ID:     "github-copilot",
				Vendor: "github",
				Status: "active",
				Modes: []catalog.Mode{
					{ID: "default", Description: "Managed Copilot", Endpoints: []string{"api.githubcopilot.com"}},
				},
			},
			{
				ID:            "goose",
				Vendor:        "aaif-goose",
				Status:        "active",
				BYOKProviders: []string{"github"},
			},
		},
	}

	files, _, err := Compile(cat)
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}

	var epMap map[string][]EndpointHarnessRef
	if err := json.Unmarshal(files["json/endpoint-to-harnesses.json"], &epMap); err != nil {
		t.Fatal(err)
	}

	clineRefs := epMap["api.cline.bot"]
	if len(clineRefs) != 1 || clineRefs[0].ModeID != "default" || clineRefs[0].AttributionTier != "high" {
		t.Fatalf("expected single high-tier first-party ref for api.cline.bot, got %+v", clineRefs)
	}

	copilotRefs := epMap["api.githubcopilot.com"]
	if len(copilotRefs) != 2 || copilotRefs[0].AttributionTier != "shared_api" {
		t.Fatalf("expected multi-vendor endpoint api.githubcopilot.com to be shared_api, got %+v", copilotRefs)
	}
}

func TestOsqueryProgramFilesX86AndNumericPortSort(t *testing.T) {
	cat := &catalog.Catalog{
		Harnesses: []catalog.Harness{
			{
				ID:     "sample",
				Vendor: "sample",
				Status: "active",
				ListeningPorts: []catalog.ListeningPort{
					{Port: 18789, Protocol: "tcp", Description: "Gateway"},
					{Port: 3284, Protocol: "tcp", Description: "Server"},
				},
				Installations: []catalog.Installation{
					{
						Surface: "desktop_app",
						Method:  "msi_exe",
						OS:      []string{"windows"},
						Paths:   []string{`%PROGRAMFILES(X86)%\Sample\Sample.exe`},
					},
				},
				Artifacts: []catalog.Artifact{
					{
						Type:  "hooks",
						Scope: "user",
						Paths: catalog.PathMap{Unix: []string{"~/.sample/hooks.json"}},
					},
				},
			},
		},
	}

	files, _, err := Compile(cat)
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}
	pack := string(files["osquery/clairvoy-ai.pack.json"])
	if !strings.Contains(pack, `path = 'C:\\Program Files (x86)\\Sample\\Sample.exe'`) {
		t.Fatalf("expected exact Program Files (x86) predicate without LIKE wildcards, got:\n%s", pack)
	}
	if !strings.Contains(pack, "WHERE lp.port IN (3284, 18789);") {
		t.Fatalf("expected numeric port sort (3284, 18789), got:\n%s", pack)
	}
	if !strings.Contains(pack, "/Users/%/.sample/hooks.json") {
		t.Fatalf("expected hooks artifact to be included in osquery pack, got:\n%s", pack)
	}
}
