package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/nullniverse/firerunner/internal/model"
)

func main() {
	out := flag.String("o", "", "write the schema to this path instead of stdout")
	flag.Parse()
	data, err := model.SchemaJSON()
	if err != nil {
		fmt.Fprintf(os.Stderr, "gen-schema: %v\n", err)
		os.Exit(1)
	}
	if *out == "" {
		if _, err := os.Stdout.Write(data); err != nil {
			fmt.Fprintf(os.Stderr, "gen-schema: %v\n", err)
			os.Exit(1)
		}
		return
	}
	if err := os.MkdirAll(filepath.Dir(*out), 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "gen-schema: %v\n", err)
		os.Exit(1)
	}
	if err := os.WriteFile(*out, data, 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "gen-schema: %v\n", err)
		os.Exit(1)
	}
}
