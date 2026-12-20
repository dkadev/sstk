package main

import (
	"os"

	"github.com/dkadev/sstk/internal/cli"
)

func main() {
	if err := cli.Execute(); err != nil {
		os.Exit(1)
	}
}
