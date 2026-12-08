// Command clv is the short CLI alias for clairvoy.
package main

import (
	"fmt"
	"os"

	"github.com/internextuals/clairvoy/internal/cli"
)

func main() {
	if err := cli.Execute(cli.AliasBinaryName); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}
