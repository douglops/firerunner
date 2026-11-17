package main

import (
	"os"

	"github.com/nullniverse/firerunner/internal/cli"
)

func main() {
	os.Exit(cli.Main(os.Args[1:]))
}
