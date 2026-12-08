package cli

import (
	"fmt"

	"github.com/internextuals/clairvoy/internal/validate"
	"github.com/spf13/cobra"
)

func newValidateCmd(opts *rootOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "validate",
		Short: "Schema-validate and lint all YAML source files",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			res, err := validate.Run(opts.root)
			if err != nil {
				return err
			}
			if len(res.Errors) > 0 {
				for _, e := range res.Errors {
					fmt.Fprintf(cmd.ErrOrStderr(), "FAIL: %s\n", e)
				}
				return fmt.Errorf("%d validation error(s)", len(res.Errors))
			}

			fmt.Fprintf(
				cmd.OutOrStdout(),
				"OK: providers %d, endpoints %d, conventions %d, harnesses %d files validated.\n",
				res.Counts["providers"],
				res.Counts["endpoints"],
				res.Counts["conventions"],
				res.Counts["harnesses"],
			)
			return nil
		},
	}
}
