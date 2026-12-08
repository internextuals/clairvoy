// Package resolve performs bounded concurrent DNS (A/AAAA) and TLS SAN
// probing for exact-match endpoints, writing results to state/endpoint-enrichment.json
// without mutating human-authored YAML files.
package resolve

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/internextuals/clairvoy/internal/catalog"
	"golang.org/x/sync/errgroup"
	"gopkg.in/yaml.v3"
)

// ProbeResult holds the DNS CIDR ranges and TLS SAN patterns discovered for one host.
type ProbeResult struct {
	HostPattern    string   `yaml:"host_pattern" json:"host_pattern"`
	CIDRRanges     []string `yaml:"cidr_ranges" json:"cidr_ranges"`
	TLSSANPatterns []string `yaml:"tls_san_patterns" json:"tls_san_patterns"`
	LastResolvedAt string   `yaml:"last_resolved_at" json:"last_resolved_at"`
}

// StaleEndpoint describes an endpoint that has exceeded the failure threshold.
type StaleEndpoint struct {
	HostPattern string `json:"host_pattern"`
	Provider    string `json:"provider"`
	Failures    int    `json:"failures"`
}

// ProbeHost resolves A/AAAA records and fetches TLS leaf certificate DNS SANs for host.
// It retries once on transient lookup/dial failure.
func ProbeHost(ctx context.Context, host string, timeout time.Duration) (cidrs []string, sans []string, err error) {
	for attempt := 0; attempt < 2; attempt++ {
		c, s, probeErr := probeOnce(ctx, host, timeout)
		if probeErr == nil {
			return c, s, nil
		}
		err = probeErr
	}
	return nil, nil, err
}

func probeOnce(ctx context.Context, host string, timeout time.Duration) ([]string, []string, error) {
	probeCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	resolver := &net.Resolver{}
	ips, err := resolver.LookupIP(probeCtx, "ip", host)
	if err != nil {
		return nil, nil, fmt.Errorf("DNS lookup for %s: %w", host, err)
	}

	cidrSet := make(map[string]bool, len(ips))
	for _, ip := range ips {
		if v4 := ip.To4(); v4 != nil {
			cidrSet[v4.String()+"/32"] = true
		} else if ip.To16() != nil {
			cidrSet[ip.String()+"/128"] = true
		}
	}
	cidrs := sortedKeys(cidrSet)

	sans, _ := FetchTLSSANs(probeCtx, net.JoinHostPort(host, "443"), host)
	return cidrs, sans, nil
}

// FetchTLSSANs connects over TLS to addr using serverName for SNI and returns
// sorted unique DNS Subject Alternative Names from the leaf certificate.
func FetchTLSSANs(ctx context.Context, addr, serverName string) ([]string, error) {
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{},
		Config: &tls.Config{
			ServerName: serverName,
			MinVersion: tls.VersionTLS12,
		},
	}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("TLS dial %s: %w", addr, err)
	}
	defer conn.Close()

	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return nil, fmt.Errorf("unexpected connection type for %s", addr)
	}
	state := tlsConn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		return nil, nil
	}
	sanSet := make(map[string]bool)
	for _, dnsName := range state.PeerCertificates[0].DNSNames {
		sanSet[dnsName] = true
	}
	return sortedKeys(sanSet), nil
}

// PRDiff resolves exact-match endpoints in files changed relative to baseRef and
// returns YAML-encoded ProbeResult entries.
func PRDiff(ctx context.Context, root, baseRef string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "git", "-C", root, "diff", "--name-only", baseRef, "--", "endpoints/")
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("running git diff against %s: %w", baseRef, err)
	}

	var targets []string
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if line == "" || !strings.HasSuffix(line, ".yaml") {
			continue
		}
		full := filepath.Join(root, line)
		data, err := os.ReadFile(full)
		if err != nil {
			continue
		}
		var eps []catalog.Endpoint
		if err := yaml.Unmarshal(data, &eps); err != nil {
			return nil, fmt.Errorf("parsing %s: %w", line, err)
		}
		for _, ep := range eps {
			if ep.MatchType == "exact" {
				targets = append(targets, ep.HostPattern)
			}
		}
	}
	if len(targets) == 0 {
		return nil, nil
	}

	results := make([]ProbeResult, 0, len(targets))
	var mu sync.Mutex
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(16)

	for _, host := range targets {
		host := host
		g.Go(func() error {
			cidrs, sans, err := ProbeHost(gctx, host, 5*time.Second)
			if err != nil {
				// Non-fatal in PR comment helper: emit empty lists so reviewers see the failure.
				cidrs, sans = nil, nil
			}
			mu.Lock()
			results = append(results, ProbeResult{
				HostPattern:    host,
				CIDRRanges:     cidrs,
				TLSSANPatterns: sans,
				LastResolvedAt: time.Now().UTC().Format(time.RFC3339),
			})
			mu.Unlock()
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return nil, err
	}
	sort.Slice(results, func(i, j int) bool { return results[i].HostPattern < results[j].HostPattern })
	return yaml.Marshal(results)
}

// All re-probes every exact-match endpoint in the catalog and optionally writes
// updated state/endpoint-enrichment.json.
func All(ctx context.Context, root string, updateState bool) (int, error) {
	cat, err := catalog.Load(root)
	if err != nil {
		return 0, err
	}

	state := cat.Enrichment
	if state.Endpoints == nil {
		state.Endpoints = make(map[string]catalog.EndpointEnrichment)
	}

	var mu sync.Mutex
	failures := 0
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(16)

	for _, ep := range cat.Endpoints {
		if ep.MatchType != "exact" {
			continue
		}
		ep := ep
		g.Go(func() error {
			cidrs, sans, probeErr := ProbeHost(gctx, ep.HostPattern, 5*time.Second)
			now := time.Now().UTC().Format(time.RFC3339)

			mu.Lock()
			defer mu.Unlock()
			entry := state.Endpoints[ep.HostPattern]
			entry.Provider = ep.Provider
			if probeErr == nil && len(cidrs) > 0 {
				entry.CIDRRanges = cidrs
				entry.TLSSANPatterns = sans
				entry.LastResolvedAt = now
				entry.LastSuccess = now
				entry.ConsecutiveFailures = 0
			} else {
				entry.ConsecutiveFailures++
				failures++
			}
			state.Endpoints[ep.HostPattern] = entry
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return failures, err
	}

	if updateState {
		statePath := filepath.Join(root, "state", "endpoint-enrichment.json")
		if err := os.MkdirAll(filepath.Dir(statePath), 0o755); err != nil {
			return failures, err
		}
		data, err := json.MarshalIndent(state, "", "  ")
		if err != nil {
			return failures, err
		}
		if err := os.WriteFile(statePath, append(data, '\n'), 0o644); err != nil {
			return failures, fmt.Errorf("writing %s: %w", statePath, err)
		}
	}
	return failures, nil
}

// ReportStale returns all endpoints whose consecutive_failures >= threshold.
func ReportStale(root string, threshold int) ([]StaleEndpoint, error) {
	cat, err := catalog.Load(root)
	if err != nil {
		return nil, err
	}
	var stale []StaleEndpoint
	for host, meta := range cat.Enrichment.Endpoints {
		if meta.ConsecutiveFailures >= threshold {
			stale = append(stale, StaleEndpoint{
				HostPattern: host,
				Provider:    meta.Provider,
				Failures:    meta.ConsecutiveFailures,
			})
		}
	}
	sort.Slice(stale, func(i, j int) bool { return stale[i].HostPattern < stale[j].HostPattern })
	return stale, nil
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
