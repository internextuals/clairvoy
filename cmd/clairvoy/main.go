// Command clairvoy validates, compiles, and probes the Clairvoy Shadow AI catalog.
package main

import (
	"fmt"
	"os"

	"github.com/internextuals/clairvoy/internal/cli"
)

func main() {
	if err := cli.Execute(os.Args[0]); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}
