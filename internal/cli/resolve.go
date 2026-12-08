package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/internextuals/clairvoy/internal/resolve"
	"github.com/spf13/cobra"
)

func newResolveCmd(opts *rootOptions) *cobra.Command {
	var (
		prDiff      bool
		all         bool
		updateState bool
		reportStale bool
		baseRef     string
		threshold   int
		output      string
	)

	cmd := &cobra.Command{
		Use:   "resolve",
		Short: "Probe DNS and TLS SANs into state/endpoint-enrichment.json",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			ctx := cmd.Context()
			if ctx == nil {
				ctx = context.Background()
			}

			switch {
			case reportStale:
				stale, err := resolve.ReportStale(opts.root, threshold)
				if err != nil {
					return err
				}
				payload, err := json.MarshalIndent(stale, "", "  ")
				if err != nil {
					return err
				}
				payload = append(payload, '\n')
				return writeOrPrint(cmd, output, payload)

			case prDiff:
				payload, err := resolve.PRDiff(ctx, opts.root, baseRef)
				if err != nil {
					return err
				}
				return writeOrPrint(cmd, output, payload)

			case all:
				failures, err := resolve.All(ctx, opts.root, updateState)
				if err != nil {
					return err
				}
				fmt.Fprintf(cmd.OutOrStdout(), "Resolved endpoints (%d probe failures).\n", failures)
				return nil

			default:
				return errors.New("specify one mode: --pr-diff, --all, or --report-stale")
			}
		},
	}

	cmd.Flags().BoolVar(&prDiff, "pr-diff", false, "resolve only exact endpoints changed in current PR")
	cmd.Flags().BoolVar(&all, "all", false, "re-resolve all exact endpoints")
	cmd.Flags().BoolVar(&updateState, "update-state", false, "write results to state/endpoint-enrichment.json")
	cmd.Flags().BoolVar(&reportStale, "report-stale", false, "emit JSON report of endpoints failing >= threshold")
	cmd.Flags().StringVar(&baseRef, "base-ref", "origin/main", "git base ref for --pr-diff")
	cmd.Flags().IntVar(&threshold, "threshold", 7, "consecutive failure threshold for --report-stale")
	cmd.Flags().StringVarP(&output, "output", "o", "", "optional output file path")

	cmd.MarkFlagsMutuallyExclusive("pr-diff", "all", "report-stale")
	return cmd
}

func writeOrPrint(cmd *cobra.Command, output string, payload []byte) error {
	if output != "" {
		return os.WriteFile(output, payload, 0o644)
	}
	if len(payload) > 0 {
		_, err := cmd.OutOrStdout().Write(payload)
		return err
	}
	return nil
}
