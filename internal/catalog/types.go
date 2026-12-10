// Package catalog defines the typed Go representation of Clairvoy's YAML
// source files (providers, endpoints, conventions, harnesses) and the machine-managed
// DNS/TLS enrichment state.
package catalog

// Provider represents an organization operating AI network endpoints.
type Provider struct {
	ID           string   `yaml:"id" json:"id"`
	Name         string   `yaml:"name" json:"name"`
	Categories   []string `yaml:"categories" json:"categories"`
	Headquarters string   `yaml:"headquarters,omitempty" json:"headquarters,omitempty"`
	Homepage     string   `yaml:"homepage" json:"homepage"`
	DocsRoot     string   `yaml:"docs_root,omitempty" json:"docs_root,omitempty"`
	TrustCenter  string   `yaml:"trust_center,omitempty" json:"trust_center,omitempty"`
	Notes        string   `yaml:"notes,omitempty" json:"notes,omitempty"`

	// SourceFile records the relative repo path for diagnostics; excluded from JSON/YAML.
	SourceFile string `yaml:"-" json:"-"`
}

// Endpoint represents a network host or pattern operated by a Provider.
type Endpoint struct {
	ID                   string   `yaml:"id,omitempty" json:"id,omitempty"`
	HostPattern          string   `yaml:"host_pattern" json:"host_pattern"`
	MatchType            string   `yaml:"match_type" json:"match_type"`
	Protocols            []string `yaml:"protocols,omitempty" json:"protocols,omitempty"`
	Ports                []int    `yaml:"ports,omitempty" json:"ports,omitempty"`
	Provider             string   `yaml:"provider" json:"provider"`
	ProviderCategory     string   `yaml:"provider_category" json:"provider_category"`
	EndpointPurpose      string   `yaml:"endpoint_purpose" json:"endpoint_purpose"`
	SharedInfrastructure bool     `yaml:"shared_infrastructure,omitempty" json:"shared_infrastructure"`
	Confidence           string   `yaml:"confidence,omitempty" json:"confidence"`
	AuthDependencies     []string `yaml:"auth_dependencies,omitempty" json:"auth_dependencies,omitempty"`
	FirstAdded           string   `yaml:"first_added,omitempty" json:"first_added,omitempty"`
	LastVerified         string   `yaml:"last_verified,omitempty" json:"last_verified,omitempty"`
	DeprecatedAt         *string  `yaml:"deprecated_at,omitempty" json:"deprecated_at,omitempty"`
	Sources              []string `yaml:"sources" json:"sources"`
	Notes                string   `yaml:"notes,omitempty" json:"notes,omitempty"`

	// Enriched fields merged at build time from state/endpoint-enrichment.json.
	CIDRRanges     []string `yaml:"-" json:"cidr_ranges,omitempty"`
	TLSSANPatterns []string `yaml:"-" json:"tls_san_patterns,omitempty"`
	LastResolvedAt string   `yaml:"-" json:"last_resolved_at,omitempty"`

	SourceFile string `yaml:"-" json:"-"`
}

// Convention describes a shared cross-harness filesystem standard such as
// ~/.agents/skills or <workspace>/AGENTS.md.
type Convention struct {
	ID          string     `yaml:"id" json:"id"`
	Name        string     `yaml:"name" json:"name"`
	Description string     `yaml:"description" json:"description"`
	Homepage    string     `yaml:"homepage,omitempty" json:"homepage,omitempty"`
	Artifacts   []Artifact `yaml:"artifacts" json:"artifacts"`
	Sources     []string   `yaml:"sources" json:"sources"`
	Notes       string     `yaml:"notes,omitempty" json:"notes,omitempty"`

	SourceFile string `yaml:"-" json:"-"`
}

// Harness represents an AI coding harness, desktop app, IDE, extension, or local runtime.
type Harness struct {
	ID                       string          `yaml:"id" json:"id"`
	Name                     string          `yaml:"name" json:"name"`
	Vendor                   string          `yaml:"vendor" json:"vendor"`
	Status                   string          `yaml:"status,omitempty" json:"status,omitempty"`
	StatusNotes              string          `yaml:"status_notes,omitempty" json:"status_notes,omitempty"`
	Homepage                 string          `yaml:"homepage" json:"homepage"`
	Repository               string          `yaml:"repository,omitempty" json:"repository,omitempty"`
	OpenSource               *bool           `yaml:"open_source,omitempty" json:"open_source,omitempty"`
	Categories               []string        `yaml:"categories" json:"categories"`
	Surfaces                 []string        `yaml:"surfaces" json:"surfaces"`
	RelatedHarnesses         []string        `yaml:"related_harnesses,omitempty" json:"related_harnesses,omitempty"`
	SupportsConventions      []string        `yaml:"supports_conventions,omitempty" json:"supports_conventions,omitempty"`
	ListeningPorts           []ListeningPort `yaml:"listening_ports,omitempty" json:"listening_ports,omitempty"`
	Installations            []Installation  `yaml:"installations,omitempty" json:"installations,omitempty"`
	Artifacts                []Artifact      `yaml:"artifacts,omitempty" json:"artifacts,omitempty"`
	Modes                    []Mode          `yaml:"modes,omitempty" json:"modes,omitempty"`
	BYOKProviders            []string        `yaml:"byok_providers,omitempty" json:"byok_providers,omitempty"`
	SupportsLocalEndpoints   bool            `yaml:"supports_local_endpoints,omitempty" json:"supports_local_endpoints,omitempty"`
	SupportsCustomOpenAIBase bool            `yaml:"supports_custom_openai_base_url,omitempty" json:"supports_custom_openai_base_url,omitempty"`
	Sources                  []string        `yaml:"sources" json:"sources"`
	FirstAdded               string          `yaml:"first_added,omitempty" json:"first_added,omitempty"`
	LastVerified             string          `yaml:"last_verified,omitempty" json:"last_verified,omitempty"`
	Notes                    string          `yaml:"notes,omitempty" json:"notes,omitempty"`

	SourceFile string `yaml:"-" json:"-"`
}

// ListeningPort describes a local TCP/UDP port bound by a tool (e.g., Ollama).
type ListeningPort struct {
	Port        int    `yaml:"port" json:"port"`
	Protocol    string `yaml:"protocol" json:"protocol"`
	BindScope   string `yaml:"bind_scope,omitempty" json:"bind_scope,omitempty"`
	Description string `yaml:"description" json:"description"`
}

// Installation describes one OS/method installation footprint for a tool surface.
type Installation struct {
	Surface      string   `yaml:"surface" json:"surface"`
	Method       string   `yaml:"method" json:"method"`
	OS           []string `yaml:"os" json:"os"`
	Paths        []string `yaml:"paths,omitempty" json:"paths,omitempty"`
	BundleID     string   `yaml:"bundle_id,omitempty" json:"bundle_id,omitempty"`
	PackageID    string   `yaml:"package_id,omitempty" json:"package_id,omitempty"`
	URL          string   `yaml:"url,omitempty" json:"url,omitempty"`
	ProcessNames []string `yaml:"process_names,omitempty" json:"process_names,omitempty"`
	Confidence   string   `yaml:"confidence,omitempty" json:"confidence,omitempty"`
	Notes        string   `yaml:"notes,omitempty" json:"notes,omitempty"`
}

// PathMap groups canonical filesystem paths by OS family.
type PathMap struct {
	Unix    []string `yaml:"unix,omitempty" json:"unix,omitempty"`
	MacOS   []string `yaml:"macos,omitempty" json:"macos,omitempty"`
	Linux   []string `yaml:"linux,omitempty" json:"linux,omitempty"`
	Windows []string `yaml:"windows,omitempty" json:"windows,omitempty"`
	All     []string `yaml:"all,omitempty" json:"all,omitempty"`
}

// Artifact describes a non-binary host footprint (MCP config, skills, hooks, policy, etc.).
type Artifact struct {
	Type       string  `yaml:"type" json:"type"`
	Scope      string  `yaml:"scope" json:"scope"`
	Format     string  `yaml:"format,omitempty" json:"format,omitempty"`
	Paths      PathMap `yaml:"paths" json:"paths"`
	Confidence string  `yaml:"confidence,omitempty" json:"confidence,omitempty"`
	Notes      string  `yaml:"notes,omitempty" json:"notes,omitempty"`
}

// Mode describes a distinct network execution path for a tool.
type Mode struct {
	ID          string   `yaml:"id" json:"id"`
	Description string   `yaml:"description" json:"description"`
	Endpoints   []string `yaml:"endpoints" json:"endpoints"`
	Confidence  string   `yaml:"confidence,omitempty" json:"confidence,omitempty"`
	Notes       string   `yaml:"notes,omitempty" json:"notes,omitempty"`
}

// EnrichmentFile is the machine-managed sidecar stored at state/endpoint-enrichment.json.
// Keeping probed IPs and SANs out of endpoints/*.yaml prevents nightly CI from
// causing merge conflicts or stripping comments from human-authored YAML.
type EnrichmentFile struct {
	Endpoints map[string]EndpointEnrichment `json:"endpoints"`
}

// EndpointEnrichment holds CI-probed DNS and TLS metadata for a single host_pattern.
type EndpointEnrichment struct {
	Provider            string   `json:"provider,omitempty"`
	CIDRRanges          []string `json:"cidr_ranges,omitempty"`
	TLSSANPatterns      []string `json:"tls_san_patterns,omitempty"`
	LastResolvedAt      string   `json:"last_resolved_at,omitempty"`
	LastSuccess         string   `json:"last_success,omitempty"`
	ConsecutiveFailures int      `json:"consecutive_failures,omitempty"`
}

// Catalog holds the full in-memory Clairvoy dataset loaded from disk.
type Catalog struct {
	Providers   []Provider
	Endpoints   []Endpoint
	Conventions []Convention
	Harnesses   []Harness
	Enrichment  EnrichmentFile
}
