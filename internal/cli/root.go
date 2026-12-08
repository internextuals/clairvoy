// Package cli implements the shared Cobra command tree for the Clairvoy CLI,
// supporting invocation as either "clairvoy" or the short alias "clv".
package cli

import (
	"fmt"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
)

const (
	// Version is the semantic version reported by the CLI.
	Version = "2.0.0-dev"
	// DefaultBinaryName is the primary CLI binary name.
	DefaultBinaryName = "clairvoy"
	// AliasBinaryName is the short alias binary name for Clairvoy.
	AliasBinaryName = "clv"
)

// rootOptions holds persistent flags shared across all subcommands.
// Passing an options struct into command constructors avoids package-level
// mutable globals, keeping CLI tests isolated and parallel-safe.
type rootOptions struct {
	root string
}

// ResolveBinaryName normalizes os.Args[0] into either "clv" or "clairvoy".
// Normalizing path separators and case-insensitive .exe suffixes lets a single
// CLI implementation—including a clv -> clairvoy symlink—emit accurate help
// usage strings and shell completion headers while falling back to "clairvoy"
// for unknown or temporary go-build binary names.
func ResolveBinaryName(arg0 string) string {
	trimmed := strings.TrimSpace(arg0)
	if trimmed == "" {
		return DefaultBinaryName
	}
	// Handle both Unix and Windows separators regardless of host OS.
	normalized := strings.ReplaceAll(trimmed, "\\", "/")
	base := filepath.Base(normalized)
	lower := strings.ToLower(base)
	lower = strings.TrimSuffix(lower, ".exe")
	if lower == AliasBinaryName {
		return AliasBinaryName
	}
	return DefaultBinaryName
}

// NewRootCmd builds the root Cobra command configured for the invoked binary
// name ("clairvoy" or "clv") and attaches all subcommands.
func NewRootCmd(invokedAs string) *cobra.Command {
	opts := &rootOptions{root: "."}
	bin := ResolveBinaryName(invokedAs)

	cmd := &cobra.Command{
		Use:     bin,
		Short:   "Validate, compile, and probe the Clairvoy Shadow AI catalog",
		Long:    "Clairvoy (clAIrvoy) compiles human-authored YAML catalogs (providers, endpoints, conventions, harnesses) into SIEM, MDM, osquery, and Security Data Lake artifacts. Invokable as 'clairvoy' or 'clv'.",
		Version: Version,
		// SilenceUsage prevents Cobra from dumping --help on every validation error;
		// main.go prints the returned error once to stderr.
		SilenceUsage:  true,
		SilenceErrors: true,
	}

	// Keep --version output consistent regardless of whether invoked as clairvoy or clv.
	cmd.SetVersionTemplate("clairvoy {{.Version}}\n")
	cmd.PersistentFlags().StringVarP(&opts.root, "root", "r", ".", "repository root directory")

	cmd.AddCommand(
		newValidateCmd(opts),
		newBuildCmd(opts),
		newResolveCmd(opts),
		newVersionCmd(),
	)

	return cmd
}

// Execute runs the Clairvoy CLI using invokedAs (typically os.Args[0] or an
// explicit binary name) to configure usage and completion output.
func Execute(invokedAs string) error {
	return NewRootCmd(invokedAs).Execute()
}

func newVersionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the Clairvoy CLI version",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, _ []string) {
			fmt.Fprintf(cmd.OutOrStdout(), "clairvoy %s\n", Version)
		},
	}
}
