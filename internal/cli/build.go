package cli

import (
	"fmt"
	"path/filepath"

	"github.com/internextuals/clairvoy/internal/build"
	"github.com/internextuals/clairvoy/internal/catalog"
	"github.com/internextuals/clairvoy/internal/validate"
	"github.com/spf13/cobra"
)

func newBuildCmd(opts *rootOptions) *cobra.Command {
	var check bool

	cmd := &cobra.Command{
		Use:   "build",
		Short: "Compile dist/ artifacts from YAML sources",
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

			cat, err := catalog.Load(opts.root)
			if err != nil {
				return err
			}

			distDir := filepath.Join(opts.root, "dist")
			if check {
				if err := build.CheckDir(cat, distDir); err != nil {
					return err
				}
				fmt.Fprintln(cmd.OutOrStdout(), "OK: dist/ is up to date.")
				return nil
			}

			sum, err := build.BuildToDir(cat, distDir)
			if err != nil {
				return err
			}
			fmt.Fprintf(
				cmd.OutOrStdout(),
				"Built %d providers, %d endpoints, %d conventions, %d harnesses -> %d endpoint inversions, %d path inversions (%d files).\n",
				sum.Providers, sum.Endpoints, sum.Conventions, sum.Harnesses,
				sum.EndpointInversions, sum.PathInversions, sum.FilesWritten,
			)
			return nil
		},
	}

	cmd.Flags().BoolVarP(&check, "check", "c", false, "verify dist/ is up to date without modifying files")
	return cmd
}
