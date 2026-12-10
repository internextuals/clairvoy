// Package build compiles the YAML catalog and enrichment state into deterministic
// dist/ artifacts for SIEMs, MDMs, osquery, and Security Data Lakes.
package build

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/internextuals/clairvoy/internal/catalog"
)

// Summary reports compiled artifact counts.
type Summary struct {
	Providers          int
	Endpoints          int
	Conventions        int
	Harnesses          int
	EndpointInversions int
	PathInversions     int
	FilesWritten       int
}

// EndpointHarnessRef links a network endpoint to a harness mode and attribution tier.
type EndpointHarnessRef struct {
	HarnessID       string `json:"harness_id"`
	ModeID          string `json:"mode_id"`
	Relationship    string `json:"relationship"`
	AttributionTier string `json:"attribution_tier"`
	Confidence      string `json:"confidence"`
}

// PathHarnessRef links a host path, bundle ID, or package ID to a harness footprint.
type PathHarnessRef struct {
	HarnessID        string `json:"harness_id"`
	Kind             string `json:"kind"`
	Surface          string `json:"surface,omitempty"`
	Method           string `json:"method,omitempty"`
	ArtifactType     string `json:"artifact_type,omitempty"`
	Scope            string `json:"scope,omitempty"`
	OS               string `json:"os"`
	SourceConvention string `json:"source_convention,omitempty"`
}

// Compile produces a deterministic map of relative dist/ file paths to bytes.
func Compile(cat *catalog.Catalog) (map[string][]byte, Summary, error) {
	files := make(map[string][]byte)

	providers := slices.Clone(cat.Providers)
	sort.Slice(providers, func(i, j int) bool { return providers[i].ID < providers[j].ID })

	conventions := slices.Clone(cat.Conventions)
	sort.Slice(conventions, func(i, j int) bool { return conventions[i].ID < conventions[j].ID })
	convMap := make(map[string]catalog.Convention, len(conventions))
	for _, c := range conventions {
		convMap[c.ID] = c
	}

	harnesses := slices.Clone(cat.Harnesses)
	sort.Slice(harnesses, func(i, j int) bool { return harnesses[i].ID < harnesses[j].ID })

	endpoints := slices.Clone(cat.Endpoints)
	for i := range endpoints {
		endpoints[i].Confidence = normalizeConfidence(endpoints[i].Confidence)
		if enr, ok := cat.Enrichment.Endpoints[endpoints[i].HostPattern]; ok {
			endpoints[i].CIDRRanges = enr.CIDRRanges
			endpoints[i].TLSSANPatterns = enr.TLSSANPatterns
			endpoints[i].LastResolvedAt = enr.LastResolvedAt
		}
	}
	sort.Slice(endpoints, func(i, j int) bool {
		if endpoints[i].Provider != endpoints[j].Provider {
			return endpoints[i].Provider < endpoints[j].Provider
		}
		return endpoints[i].HostPattern < endpoints[j].HostPattern
	})

	var err error
	if files["json/providers.json"], err = marshalPrettyJSON(providers); err != nil {
		return nil, Summary{}, err
	}
	if files["json/endpoints.json"], err = marshalPrettyJSON(endpoints); err != nil {
		return nil, Summary{}, err
	}
	if files["json/conventions.json"], err = marshalPrettyJSON(conventions); err != nil {
		return nil, Summary{}, err
	}
	if files["json/harnesses.json"], err = marshalPrettyJSON(harnesses); err != nil {
		return nil, Summary{}, err
	}

	epToHarnesses := invertEndpoints(harnesses, endpoints)
	if files["json/endpoint-to-harnesses.json"], err = marshalPrettyJSON(epToHarnesses); err != nil {
		return nil, Summary{}, err
	}

	pathToHarnesses, instRows, artRows := compileHostTables(harnesses, convMap)
	if files["json/path-to-harnesses.json"], err = marshalPrettyJSON(pathToHarnesses); err != nil {
		return nil, Summary{}, err
	}

	if files["tables/endpoints.csv"], files["tables/endpoints.jsonl"], err = encodeEndpointTables(endpoints); err != nil {
		return nil, Summary{}, err
	}
	if files["tables/harness_installations.csv"], files["tables/harness_installations.jsonl"], err = encodeInstallationTables(instRows); err != nil {
		return nil, Summary{}, err
	}
	if files["tables/harness_artifacts.csv"], files["tables/harness_artifacts.jsonl"], err = encodeArtifactTables(artRows); err != nil {
		return nil, Summary{}, err
	}

	files["lists/domains.txt"] = buildDomainsList(endpoints, false)
	files["lists/domains-strict.txt"] = buildDomainsList(endpoints, true)

	if files["osquery/clairvoy-ai.pack.json"], err = buildOsqueryPack(harnesses, instRows, artRows); err != nil {
		return nil, Summary{}, err
	}

	sum := Summary{
		Providers:          len(providers),
		Endpoints:          len(endpoints),
		Conventions:        len(conventions),
		Harnesses:          len(harnesses),
		EndpointInversions: len(epToHarnesses),
		PathInversions:     len(pathToHarnesses),
		FilesWritten:       len(files),
	}
	return files, sum, nil
}

// BuildToDir writes compiled artifacts to distDir and removes stale files.
func BuildToDir(cat *catalog.Catalog, distDir string) (Summary, error) {
	files, sum, err := Compile(cat)
	if err != nil {
		return Summary{}, err
	}

	if err := os.RemoveAll(distDir); err != nil {
		return Summary{}, fmt.Errorf("cleaning %s: %w", distDir, err)
	}
	for rel, content := range files {
		full := filepath.Join(distDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			return Summary{}, fmt.Errorf("creating directory for %s: %w", rel, err)
		}
		if err := os.WriteFile(full, content, 0o644); err != nil {
			return Summary{}, fmt.Errorf("writing %s: %w", rel, err)
		}
	}
	return sum, nil
}

// CheckDir verifies that distDir matches the compiled output byte-for-byte with
// no missing, modified, or extra stale files.
func CheckDir(cat *catalog.Catalog, distDir string) error {
	expected, _, err := Compile(cat)
	if err != nil {
		return err
	}

	actual := make(map[string][]byte)
	err = filepath.WalkDir(distDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(distDir, path)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		actual[filepath.ToSlash(rel)] = data
		return nil
	})
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("dist directory %s does not exist; run 'clairvoy build'", distDir)
		}
		return fmt.Errorf("walking %s: %w", distDir, err)
	}

	var diffs []string
	for rel, expBytes := range expected {
		actBytes, ok := actual[rel]
		if !ok {
			diffs = append(diffs, fmt.Sprintf("missing %s", rel))
			continue
		}
		if !bytes.Equal(expBytes, actBytes) {
			diffs = append(diffs, fmt.Sprintf("out-of-date %s", rel))
		}
	}
	for rel := range actual {
		if _, ok := expected[rel]; !ok {
			diffs = append(diffs, fmt.Sprintf("stale file %s", rel))
		}
	}
	sort.Strings(diffs)
	if len(diffs) > 0 {
		return fmt.Errorf("dist/ is out of sync (%s); run 'clairvoy build'", strings.Join(diffs, ", "))
	}
	return nil
}

func invertEndpoints(harnesses []catalog.Harness, endpoints []catalog.Endpoint) map[string][]EndpointHarnessRef {
	epMap := make(map[string]catalog.Endpoint, len(endpoints))
	byProviderInference := make(map[string][]catalog.Endpoint)
	for _, ep := range endpoints {
		epMap[ep.HostPattern] = ep
		if ep.EndpointPurpose == "inference" {
			byProviderInference[ep.Provider] = append(byProviderInference[ep.Provider], ep)
		}
	}

	type rawRef struct {
		host         string
		harnessID    string
		vendor       string
		modeID       string
		relationship string
		confidence   string
	}
	var refs []rawRef
	seen := make(map[string]bool)
	seenHarnessHost := make(map[string]bool)

	for _, h := range harnesses {
		for _, m := range h.Modes {
			rel := modeRelationship(m.ID)
			conf := normalizeConfidence(m.Confidence)
			for _, host := range m.Endpoints {
				key := host + "\x00" + h.ID + "\x00" + m.ID
				if seen[key] {
					continue
				}
				seen[key] = true
				seenHarnessHost[host+"\x00"+h.ID] = true
				refs = append(refs, rawRef{
					host:         host,
					harnessID:    h.ID,
					vendor:       h.Vendor,
					modeID:       m.ID,
					relationship: rel,
					confidence:   conf,
				})
			}
		}
		for _, pID := range h.BYOKProviders {
			modeID := "byok_" + pID
			for _, ep := range byProviderInference[pID] {
				// Skip generic BYOK expansion when the harness already declared an
				// explicit mode (e.g., default, platform_managed_*, or byok_*) for this host.
				if seenHarnessHost[ep.HostPattern+"\x00"+h.ID] {
					continue
				}
				key := ep.HostPattern + "\x00" + h.ID + "\x00" + modeID
				if seen[key] {
					continue
				}
				seen[key] = true
				seenHarnessHost[ep.HostPattern+"\x00"+h.ID] = true
				refs = append(refs, rawRef{
					host:         ep.HostPattern,
					harnessID:    h.ID,
					vendor:       h.Vendor,
					modeID:       modeID,
					relationship: "byok",
					confidence:   "unverified",
				})
			}
		}
	}

	grouped := make(map[string][]rawRef)
	for _, r := range refs {
		grouped[r.host] = append(grouped[r.host], r)
	}

	out := make(map[string][]EndpointHarnessRef, len(grouped))
	for host, group := range grouped {
		ep := epMap[host]
		vendors := make(map[string]bool, len(group))
		hasNonBYOK := false
		for _, r := range group {
			vendors[r.vendor] = true
			if r.relationship != "byok" {
				hasNonBYOK = true
			}
		}
		tier := computeAttributionTier(ep, len(vendors), hasNonBYOK)
		rows := make([]EndpointHarnessRef, 0, len(group))
		for _, r := range group {
			rows = append(rows, EndpointHarnessRef{
				HarnessID:       r.harnessID,
				ModeID:          r.modeID,
				Relationship:    r.relationship,
				AttributionTier: tier,
				Confidence:      r.confidence,
			})
		}
		sort.Slice(rows, func(i, j int) bool {
			if rows[i].HarnessID != rows[j].HarnessID {
				return rows[i].HarnessID < rows[j].HarnessID
			}
			return rows[i].ModeID < rows[j].ModeID
		})
		out[host] = rows
	}

	return out
}

func computeAttributionTier(ep catalog.Endpoint, distinctVendors int, hasNonBYOK bool) string {
	if ep.SharedInfrastructure || ep.EndpointPurpose == "cdn_assets" {
		return "shared_cdn"
	}
	if ep.ProviderCategory == "frontier_lab_api" || ep.ProviderCategory == "hyperscaler_ai" {
		return "shared_api"
	}
	// An endpoint is high-signal in network logs only when all referencing
	// harnesses belong to a single vendor and at least one is non-BYOK
	// (preventing multi-vendor gateways like OpenRouter or OAuth-reused APIs
	// from over-attributing traffic to a single tool).
	if distinctVendors == 1 && hasNonBYOK {
		return "high"
	}
	return "shared_api"
}

// normalizeConfidence defaults omitted confidence to "unverified" so compiled
// outputs never emit blank verification cells or inflate unverified drafts.
func normalizeConfidence(c string) string {
	if c == "" {
		return "unverified"
	}
	return c
}

func modeRelationship(modeID string) string {
	switch {
	case modeID == "default":
		return "first_party"
	case modeID == "proxied":
		return "vendor_proxy"
	case modeID == "self_hosted":
		return "self_hosted"
	case strings.HasPrefix(modeID, "platform_managed"):
		return "platform_managed"
	case strings.HasPrefix(modeID, "byok"):
		return "byok"
	default:
		return "first_party"
	}
}

type installationRow struct {
	HarnessID    string `json:"harness_id"`
	Vendor       string `json:"vendor"`
	Status       string `json:"status"`
	Surface      string `json:"surface"`
	Method       string `json:"method"`
	OS           string `json:"os"`
	Path         string `json:"path,omitempty"`
	BundleID     string `json:"bundle_id,omitempty"`
	PackageID    string `json:"package_id,omitempty"`
	URL          string `json:"url,omitempty"`
	ProcessNames string `json:"process_names,omitempty"`
	Confidence   string `json:"confidence,omitempty"`
}

type artifactRow struct {
	HarnessID        string `json:"harness_id"`
	Vendor           string `json:"vendor"`
	ArtifactType     string `json:"artifact_type"`
	Scope            string `json:"scope"`
	Format           string `json:"format,omitempty"`
	OS               string `json:"os"`
	Path             string `json:"path"`
	Confidence       string `json:"confidence,omitempty"`
	SourceConvention string `json:"source_convention,omitempty"`
}

func compileHostTables(harnesses []catalog.Harness, conventions map[string]catalog.Convention) (map[string][]PathHarnessRef, []installationRow, []artifactRow) {
	pathMap := make(map[string][]PathHarnessRef)
	var instRows []installationRow
	var artRows []artifactRow

	seenPathRef := make(map[string]map[PathHarnessRef]bool)
	addPathRef := func(key string, ref PathHarnessRef) {
		bucket, ok := seenPathRef[key]
		if !ok {
			bucket = make(map[PathHarnessRef]bool)
			seenPathRef[key] = bucket
		}
		if bucket[ref] {
			return
		}
		bucket[ref] = true
		pathMap[key] = append(pathMap[key], ref)
	}

	for _, h := range harnesses {
		for _, inst := range h.Installations {
			procJoined := strings.Join(inst.ProcessNames, "|")
			for _, osSlug := range inst.OS {
				if inst.BundleID != "" {
					addPathRef("bundle_id:"+inst.BundleID, PathHarnessRef{
						HarnessID: h.ID,
						Kind:      "installation",
						Surface:   inst.Surface,
						Method:    inst.Method,
						OS:        osSlug,
					})
				}
				if inst.PackageID != "" {
					addPathRef("package:"+inst.Method+":"+inst.PackageID, PathHarnessRef{
						HarnessID: h.ID,
						Kind:      "installation",
						Surface:   inst.Surface,
						Method:    inst.Method,
						OS:        osSlug,
					})
				}
				if len(inst.Paths) == 0 {
					instRows = append(instRows, installationRow{
						HarnessID:    h.ID,
						Vendor:       h.Vendor,
						Status:       h.Status,
						Surface:      inst.Surface,
						Method:       inst.Method,
						OS:           osSlug,
						BundleID:     inst.BundleID,
						PackageID:    inst.PackageID,
						URL:          inst.URL,
						ProcessNames: procJoined,
						Confidence:   normalizeConfidence(inst.Confidence),
					})
					continue
				}
				for _, p := range inst.Paths {
					addPathRef(p, PathHarnessRef{
						HarnessID: h.ID,
						Kind:      "installation",
						Surface:   inst.Surface,
						Method:    inst.Method,
						OS:        osSlug,
					})
					instRows = append(instRows, installationRow{
						HarnessID:    h.ID,
						Vendor:       h.Vendor,
						Status:       h.Status,
						Surface:      inst.Surface,
						Method:       inst.Method,
						OS:           osSlug,
						Path:         p,
						BundleID:     inst.BundleID,
						PackageID:    inst.PackageID,
						URL:          inst.URL,
						ProcessNames: procJoined,
						Confidence:   normalizeConfidence(inst.Confidence),
					})
				}
			}
		}

		seenArtifact := make(map[string]bool)
		collectArtifact := func(art catalog.Artifact, convID string) {
			for _, entry := range expandPathMap(art.Paths) {
				dedupKey := art.Type + "\x00" + art.Scope + "\x00" + entry.os + "\x00" + entry.path
				if seenArtifact[dedupKey] {
					continue
				}
				seenArtifact[dedupKey] = true
				addPathRef(entry.path, PathHarnessRef{
					HarnessID:        h.ID,
					Kind:             "artifact",
					ArtifactType:     art.Type,
					Scope:            art.Scope,
					OS:               entry.os,
					SourceConvention: convID,
				})
				artRows = append(artRows, artifactRow{
					HarnessID:        h.ID,
					Vendor:           h.Vendor,
					ArtifactType:     art.Type,
					Scope:            art.Scope,
					Format:           art.Format,
					OS:               entry.os,
					Path:             entry.path,
					Confidence:       normalizeConfidence(art.Confidence),
					SourceConvention: convID,
				})
			}
		}

		// Expand shared conventions first so overlapping native artifacts retain
		// their source_convention provenance and aren't emitted twice.
		for _, convID := range h.SupportsConventions {
			if conv, ok := conventions[convID]; ok {
				for _, art := range conv.Artifacts {
					collectArtifact(art, convID)
				}
			}
		}
		for _, art := range h.Artifacts {
			collectArtifact(art, "")
		}
	}

	for k, refs := range pathMap {
		sort.Slice(refs, func(i, j int) bool {
			if refs[i].HarnessID != refs[j].HarnessID {
				return refs[i].HarnessID < refs[j].HarnessID
			}
			if refs[i].Kind != refs[j].Kind {
				return refs[i].Kind < refs[j].Kind
			}
			if refs[i].OS != refs[j].OS {
				return refs[i].OS < refs[j].OS
			}
			return refs[i].ArtifactType < refs[j].ArtifactType
		})
		pathMap[k] = refs
	}

	sort.Slice(instRows, func(i, j int) bool {
		a, b := instRows[i], instRows[j]
		if a.HarnessID != b.HarnessID {
			return a.HarnessID < b.HarnessID
		}
		if a.OS != b.OS {
			return a.OS < b.OS
		}
		if a.Method != b.Method {
			return a.Method < b.Method
		}
		return a.Path+a.PackageID < b.Path+b.PackageID
	})

	sort.Slice(artRows, func(i, j int) bool {
		a, b := artRows[i], artRows[j]
		if a.HarnessID != b.HarnessID {
			return a.HarnessID < b.HarnessID
		}
		if a.ArtifactType != b.ArtifactType {
			return a.ArtifactType < b.ArtifactType
		}
		if a.OS != b.OS {
			return a.OS < b.OS
		}
		return a.Path < b.Path
	})

	return pathMap, instRows, artRows
}

type osPath struct {
	os   string
	path string
}

func expandPathMap(pm catalog.PathMap) []osPath {
	var out []osPath
	for _, p := range pm.Unix {
		out = append(out, osPath{os: "macos", path: p}, osPath{os: "linux", path: p})
	}
	for _, p := range pm.MacOS {
		out = append(out, osPath{os: "macos", path: p})
	}
	for _, p := range pm.Linux {
		out = append(out, osPath{os: "linux", path: p})
	}
	for _, p := range pm.Windows {
		out = append(out, osPath{os: "windows", path: p})
	}
	for _, p := range pm.All {
		out = append(out, osPath{os: "all", path: p})
	}
	return out
}

func encodeEndpointTables(endpoints []catalog.Endpoint) ([]byte, []byte, error) {
	var csvBuf bytes.Buffer
	w := csv.NewWriter(&csvBuf)
	header := []string{"host_pattern", "match_type", "provider", "provider_category", "endpoint_purpose", "shared_infrastructure", "confidence", "protocols", "ports"}
	if err := w.Write(header); err != nil {
		return nil, nil, err
	}
	var jsonlBuf bytes.Buffer
	for _, ep := range endpoints {
		portStrs := make([]string, len(ep.Ports))
		for i, p := range ep.Ports {
			portStrs[i] = strconv.Itoa(p)
		}
		row := []string{
			ep.HostPattern,
			ep.MatchType,
			ep.Provider,
			ep.ProviderCategory,
			ep.EndpointPurpose,
			strconv.FormatBool(ep.SharedInfrastructure),
			ep.Confidence,
			strings.Join(ep.Protocols, "|"),
			strings.Join(portStrs, "|"),
		}
		if err := w.Write(row); err != nil {
			return nil, nil, err
		}
		line, err := json.Marshal(ep)
		if err != nil {
			return nil, nil, err
		}
		jsonlBuf.Write(line)
		jsonlBuf.WriteByte('\n')
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return nil, nil, err
	}
	return csvBuf.Bytes(), jsonlBuf.Bytes(), nil
}

func encodeInstallationTables(rows []installationRow) ([]byte, []byte, error) {
	var csvBuf bytes.Buffer
	w := csv.NewWriter(&csvBuf)
	header := []string{"harness_id", "vendor", "status", "surface", "method", "os", "path", "bundle_id", "package_id", "url", "process_names", "confidence"}
	if err := w.Write(header); err != nil {
		return nil, nil, err
	}
	var jsonlBuf bytes.Buffer
	for _, r := range rows {
		if err := w.Write([]string{r.HarnessID, r.Vendor, r.Status, r.Surface, r.Method, r.OS, r.Path, r.BundleID, r.PackageID, r.URL, r.ProcessNames, r.Confidence}); err != nil {
			return nil, nil, err
		}
		line, err := json.Marshal(r)
		if err != nil {
			return nil, nil, err
		}
		jsonlBuf.Write(line)
		jsonlBuf.WriteByte('\n')
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return nil, nil, err
	}
	return csvBuf.Bytes(), jsonlBuf.Bytes(), nil
}

func encodeArtifactTables(rows []artifactRow) ([]byte, []byte, error) {
	var csvBuf bytes.Buffer
	w := csv.NewWriter(&csvBuf)
	header := []string{"harness_id", "vendor", "artifact_type", "scope", "format", "os", "path", "confidence", "source_convention"}
	if err := w.Write(header); err != nil {
		return nil, nil, err
	}
	var jsonlBuf bytes.Buffer
	for _, r := range rows {
		if err := w.Write([]string{r.HarnessID, r.Vendor, r.ArtifactType, r.Scope, r.Format, r.OS, r.Path, r.Confidence, r.SourceConvention}); err != nil {
			return nil, nil, err
		}
		line, err := json.Marshal(r)
		if err != nil {
			return nil, nil, err
		}
		jsonlBuf.Write(line)
		jsonlBuf.WriteByte('\n')
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return nil, nil, err
	}
	return csvBuf.Bytes(), jsonlBuf.Bytes(), nil
}

func buildDomainsList(endpoints []catalog.Endpoint, strict bool) []byte {
	seen := make(map[string]bool)
	var lines []string
	for _, ep := range endpoints {
		if ep.DeprecatedAt != nil && *ep.DeprecatedAt != "" {
			continue
		}
		if ep.MatchType == "regex" {
			continue
		}
		if strict && ep.SharedInfrastructure {
			continue
		}
		addHost := func(h string) {
			if !seen[h] {
				seen[h] = true
				lines = append(lines, h)
			}
		}
		if ep.MatchType == "suffix" {
			// Suffix matches both the apex domain and all subdomains; standard proxy
			// wildcard lists require both entries because *.example.com skips example.com.
			addHost(ep.HostPattern)
			addHost("*." + ep.HostPattern)
		} else {
			addHost(ep.HostPattern)
		}
	}
	sort.Strings(lines)
	if len(lines) == 0 {
		return []byte("")
	}
	return []byte(strings.Join(lines, "\n") + "\n")
}

func buildOsqueryPack(harnesses []catalog.Harness, instRows []installationRow, artRows []artifactRow) ([]byte, error) {
	bundleSet := make(map[string]bool)
	for _, r := range instRows {
		if r.BundleID != "" {
			bundleSet[r.BundleID] = true
		}
	}
	var bundles []string
	for b := range bundleSet {
		bundles = append(bundles, b)
	}
	sort.Strings(bundles)

	instPreds := collectOsqueryFilePredicates(instRowsToPaths(instRows))
	artPreds := collectOsqueryFilePredicates(artRowsToPaths(artRows))

	portSet := make(map[int]bool)
	for _, h := range harnesses {
		for _, lp := range h.ListeningPorts {
			portSet[lp.Port] = true
		}
	}
	var portNums []int
	for p := range portSet {
		portNums = append(portNums, p)
	}
	sort.Ints(portNums)
	ports := make([]string, len(portNums))
	for i, p := range portNums {
		ports[i] = strconv.Itoa(p)
	}

	queries := make(map[string]map[string]any)
	if len(bundles) > 0 {
		quoted := make([]string, len(bundles))
		for i, b := range bundles {
			quoted[i] = "'" + sqlEscape(b) + "'"
		}
		queries["clairvoy_macos_ai_apps"] = map[string]any{
			"query":       fmt.Sprintf("SELECT name, bundle_identifier, bundle_short_version, path FROM apps WHERE bundle_identifier IN (%s);", strings.Join(quoted, ", ")),
			"interval":    3600,
			"platform":    "darwin",
			"description": "Detect installed AI desktop apps and IDEs on macOS via bundle_identifier.",
		}
	}
	if len(instPreds) > 0 {
		queries["clairvoy_ai_install_paths"] = map[string]any{
			"query":       fmt.Sprintf("SELECT path, filename, size, mtime FROM file WHERE %s;", strings.Join(instPreds, " OR ")),
			"interval":    3600,
			"platform":    "all",
			"description": "Detect AI CLI binaries and desktop installs across macOS, Linux, and Windows (skips repo-relative <workspace>/ paths).",
		}
	}
	if len(artPreds) > 0 {
		queries["clairvoy_ai_mcp_and_skills"] = map[string]any{
			"query":       fmt.Sprintf("SELECT path, filename, size, mtime FROM file WHERE %s;", strings.Join(artPreds, " OR ")),
			"interval":    3600,
			"platform":    "all",
			"description": "Detect user/system MCP configs, skills, plugins, hooks, managed policies, and credential files (skips <workspace>/, keychain:, wincred:, registry:).",
		}
	}
	if len(ports) > 0 {
		queries["clairvoy_ai_listening_ports"] = map[string]any{
			"query":       fmt.Sprintf("SELECT lp.pid, p.name, lp.port, lp.address FROM listening_ports lp JOIN processes p USING (pid) WHERE lp.port IN (%s);", strings.Join(ports, ", ")),
			"interval":    900,
			"platform":    "all",
			"description": "Detect local AI agent servers and gateways listening on known ports.",
		}
	} else {
		queries["clairvoy_ai_listening_ports"] = map[string]any{
			"query":       "SELECT lp.pid, p.name, lp.port, lp.address FROM listening_ports lp JOIN processes p USING (pid) WHERE lp.port IN (11434, 1234);",
			"interval":    900,
			"platform":    "all",
			"description": "Default local AI runtime port check (11434 Ollama, 1234 LM Studio) until local runtime harnesses are added.",
		}
	}

	pack := map[string]any{
		"platform": "all",
		"queries":  queries,
	}
	return marshalPrettyJSON(pack)
}

func instRowsToPaths(rows []installationRow) []osPath {
	out := make([]osPath, 0, len(rows))
	for _, r := range rows {
		if r.Path != "" {
			out = append(out, osPath{os: r.OS, path: r.Path})
		}
	}
	return out
}

func artRowsToPaths(rows []artifactRow) []osPath {
	out := make([]osPath, 0, len(rows))
	for _, r := range rows {
		switch r.ArtifactType {
		case "mcp_config", "skills", "plugins_extensions", "hooks", "managed_policy", "credentials":
			out = append(out, osPath{os: r.OS, path: r.Path})
		}
	}
	return out
}

func collectOsqueryFilePredicates(items []osPath) []string {
	seen := make(map[string]bool)
	var preds []string
	for _, item := range items {
		p := item.path
		if strings.HasPrefix(p, "<workspace>") || strings.HasPrefix(p, "keychain:") || strings.HasPrefix(p, "wincred:") || strings.HasPrefix(p, "registry:") {
			continue
		}
		var pattern string
		switch {
		case strings.HasPrefix(p, "~/"):
			rest := strings.TrimPrefix(p, "~/")
			if item.os == "macos" {
				pattern = "/Users/%/" + rest
			} else {
				pattern = "/home/%/" + rest
			}
		case strings.HasPrefix(p, `%USERPROFILE%\`):
			pattern = `C:\Users\%\` + strings.TrimPrefix(p, `%USERPROFILE%\`)
		case strings.HasPrefix(p, `%LOCALAPPDATA%\`):
			pattern = `C:\Users\%\AppData\Local\` + strings.TrimPrefix(p, `%LOCALAPPDATA%\`)
		case strings.HasPrefix(p, `%APPDATA%\`):
			pattern = `C:\Users\%\AppData\Roaming\` + strings.TrimPrefix(p, `%APPDATA%\`)
		case strings.HasPrefix(p, `%PROGRAMFILES%\`):
			pattern = `C:\Program Files\` + strings.TrimPrefix(p, `%PROGRAMFILES%\`)
		case strings.HasPrefix(p, `%PROGRAMFILES(X86)%\`):
			pattern = `C:\Program Files (x86)\` + strings.TrimPrefix(p, `%PROGRAMFILES(X86)%\`)
		case strings.HasPrefix(p, `%PROGRAMDATA%\`):
			pattern = `C:\ProgramData\` + strings.TrimPrefix(p, `%PROGRAMDATA%\`)
		default:
			pattern = p
		}
		pattern = strings.ReplaceAll(pattern, "*", "%")
		var pred string
		if strings.Contains(pattern, "%") {
			pred = fmt.Sprintf("path LIKE '%s'", sqlEscape(pattern))
		} else {
			pred = fmt.Sprintf("path = '%s'", sqlEscape(pattern))
		}
		if !seen[pred] {
			seen[pred] = true
			preds = append(preds, pred)
		}
	}
	sort.Strings(preds)
	return preds
}

func sqlEscape(s string) string {
	return strings.ReplaceAll(s, "'", "''")
}

func marshalPrettyJSON(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
