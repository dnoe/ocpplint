package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/dnoe/ocpplint/pkg/conformance"
)

var (
	version = "0.1.7"
	commit  = "dev"
)

func main() {
	baseURL := flag.String("base-url", "", "API base URL (e.g. https://api.ocpphook.dev)")
	webURL := flag.String("web-url", "", "Web base URL (e.g. https://ocpphook.dev)")
	apiKey := flag.String("api-key", os.Getenv("OCPPHOOK_API_KEY"), "Bearer API key")
	profile := flag.String("profile", "", "offline|public|all")
	requireAuth := flag.Bool("require-auth", false, "fail if API key missing on all profile")
	jsonOut := flag.Bool("json", false, "output JSON")
	showVersion := flag.Bool("version", false, "print version and exit")
	showVersionShort := flag.Bool("v", false, "print version and exit")
	flag.Parse()

	if *showVersion || *showVersionShort {
		fmt.Printf("ocppconform %s (%s)\n", version, commit)
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	rep, err := conformance.Run(ctx, conformance.Config{
		BaseURL:     *baseURL,
		WebURL:      *webURL,
		APIKey:      *apiKey,
		Profile:     *profile,
		RequireAuth: *requireAuth,
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "ocppconform error: %v\n", err)
		os.Exit(2)
	}

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	} else {
		fmt.Printf("ocppconform profile=%s passed=%d failed=%d skipped=%d\n", rep.Profile, rep.Passed, rep.Failed, rep.Skipped)
		for _, r := range rep.Results {
			if !r.Passed && !r.Skipped {
				fmt.Printf("  FAIL [%s] %s (%dms): %s\n", r.Category, r.Name, r.DurationMs, r.Detail)
			}
		}
	}
	if !rep.OK() {
		os.Exit(1)
	}
}
