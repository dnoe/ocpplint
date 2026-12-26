package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/dnoe/ocpplint/pkg/ocpi"
)

func cmdOCPI(args []string, stdin io.Reader, stdout, stderr io.Writer, client *http.Client) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: ocpplint ocpi <check|sim-emsp> [flags]")
		return 2
	}
	sub := args[0]
	rest := args[1:]
	switch sub {
	case "check":
		return cmdOCPICheck(rest, stdin, stdout, stderr)
	case "sim-emsp":
		return cmdOCPISimEMSP(rest, stdout, stderr, client)
	default:
		fmt.Fprintf(stderr, "unknown ocpi subcommand %q (expected check or sim-emsp)\n", sub)
		return 2
	}
}

func cmdOCPICheck(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("ocpi check", flag.ContinueOnError)
	fs.SetOutput(stderr)
	module := fs.String("module", "auto", "OCPI 2.2.1 module: auto|location|session|cdr|tariff|token|command|credentials")
	asJSON := fs.Bool("json", false, "output JSON report")
	if err := fs.Parse(reorderFlags(fs, args)); err != nil {
		return 2
	}
	raw, err := readArgOrFile(fs.Args(), stdin)
	if err != nil {
		fmt.Fprintf(stderr, "error reading input: %v\n", err)
		return 2
	}
	rep := ocpi.Validate(raw, *module)
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	} else if rep.OK {
		fmt.Fprintf(stdout, "PASS  ocpi2.2.1 module=%s (0 errors)\n", rep.Module)
	} else {
		fmt.Fprintf(stdout, "FAIL  ocpi2.2.1 module=%s (%d errors)\n", rep.Module, len(rep.Diagnostics))
		for _, d := range rep.Diagnostics {
			if d.Field != "" {
				fmt.Fprintf(stdout, "  [%s] %s: %s\n", d.Code, d.Field, d.Message)
			} else {
				fmt.Fprintf(stdout, "  [%s] %s\n", d.Code, d.Message)
			}
		}
	}
	if !rep.OK {
		return 1
	}
	return 0
}

func cmdOCPISimEMSP(args []string, stdout, stderr io.Writer, client *http.Client) int {
	fs := flag.NewFlagSet("ocpi sim-emsp", flag.ContinueOnError)
	fs.SetOutput(stderr)
	listen := fs.String("listen", "127.0.0.1:9090", "HTTP listen address")
	publicURL := fs.String("public-url", "", "Public base URL advertised to CPO (defaults to http://<listen>)")
	country := fs.String("country", "US", "ISO-3166 alpha-2 country code")
	party := fs.String("party", "EMS", "3-char OCPI party ID")
	registerURL := fs.String("register", "", "Optional CPO /versions URL to initiate handshake on startup")
	tokenA := fs.String("token-a", "", "TOKEN_A for --register handshake")
	allowToken := fs.String("allow-token", "", "Comma-separated token UIDs to ALLOW (empty = allow all)")
	if err := fs.Parse(reorderFlags(fs, args)); err != nil {
		return 2
	}
	pub := strings.TrimSpace(*publicURL)
	if pub == "" {
		pub = "http://" + *listen
	}
	var allowed map[string]bool
	if raw := strings.TrimSpace(*allowToken); raw != "" {
		allowed = make(map[string]bool)
		for _, tok := range strings.Split(raw, ",") {
			if t := strings.TrimSpace(tok); t != "" {
				allowed[t] = true
			}
		}
	}
	enc := json.NewEncoder(stdout)
	emsp := ocpi.NewMockEMSP(ocpi.MockEMSPConfig{
		PublicURL:     pub,
		CountryCode:   *country,
		PartyID:       *party,
		AllowedTokens: allowed,
		HTTPClient:    client,
		OnEvent: func(ev ocpi.CapturedEvent) {
			_ = enc.Encode(ev)
		},
	})
	srv := &http.Server{
		Addr:              *listen,
		Handler:           emsp,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	errCh := make(chan error, 1)
	go func() {
		errCh <- srv.ListenAndServe()
	}()
	fmt.Fprintf(stderr, "ocpplint sim-emsp listening on %s (public=%s party=%s-%s token_b=%s)\n", *listen, pub, strings.ToUpper(*country), strings.ToUpper(*party), emsp.InboundToken())

	if reg := strings.TrimSpace(*registerURL); reg != "" {
		rctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		cred, err := emsp.RegisterWithCPO(rctx, reg, strings.TrimSpace(*tokenA))
		cancel()
		if err != nil {
			fmt.Fprintf(stderr, "handshake failed: %v\n", err)
			_ = srv.Close()
			return 1
		}
		fmt.Fprintf(stderr, "registered with CPO %s (commands=%s)\n", cred.URL, emsp.EndpointURL("commands"))
	}

	select {
	case <-ctx.Done():
		shCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = srv.Shutdown(shCtx)
		cancel()
		return 0
	case err := <-errCh:
		if errors.Is(err, http.ErrServerClosed) {
			return 0
		}
		fmt.Fprintf(stderr, "server error: %v\n", err)
		return 1
	}
}
