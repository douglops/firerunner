package main

import (
	"os"

	"github.com/douglops/firerunner/internal/cli"
)

func main() {
	os.Exit(cli.Main(os.Args[1:]))
}
