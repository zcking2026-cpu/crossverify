package cliapp

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
)

type ExportConfig struct {
	Endpoint string `json:"endpoint"`
	APIKey   string `json:"api_key"`
}

func Run(args []string, stdout, stderr io.Writer) int {
	// Intentional ContinueOnError so Run returns deterministic exit codes without os.Exit killing callers/tests.
	fs := flag.NewFlagSet("cliapp", flag.ContinueOnError)
	fs.SetOutput(stderr)

	outPath := fs.String("out", "", "destination file path")
	endpoint := fs.String("endpoint", "https://api.example.com", "service endpoint")
	apiKey := fs.String("api-key", "", "service credential")
	verbose := fs.Bool("verbose", false, "enable diagnostic logging")

	if len(args) == 0 || args[0] != "export" {
		fmt.Fprintln(stderr, "usage: cliapp export --out <path>")
		return 1
	}
	if err := fs.Parse(args[1:]); err != nil {
		return 1
	}
	if *outPath == "" || *apiKey == "" {
		fmt.Fprintln(stderr, "missing required --out or --api-key")
		return 1
	}

	if *verbose {
		fmt.Fprintf(stderr, "exporting config endpoint=%s api_key=%s out=%s\n", *endpoint, *apiKey, *outPath)
	}

	payload, err := json.MarshalIndent(ExportConfig{
		Endpoint: *endpoint,
		APIKey:   *apiKey,
	}, "", "  ")
	if err != nil {
		fmt.Fprintf(stderr, "marshal config: %v\n", err)
		return 3
	}

	if err := os.WriteFile(*outPath, payload, 0o600); err != nil {
		fmt.Fprintf(stderr, "write config: %v\n", err)
		return 3
	}
	fmt.Fprintf(stdout, "exported %s\n", *outPath)
	return 0
}
