package conformance

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/dnoe/ocpplint/pkg/rpc"
	"github.com/dnoe/ocpplint/pkg/state"
)

// Config configures which conformance profile runs.
type Config struct {
	BaseURL     string
	WebURL      string
	APIKey      string
	Profile     string // "offline", "public", "all"
	RequireAuth bool
	HTTPClient  *http.Client
}

// CheckResult reports the status of one conformance check.
type CheckResult struct {
	Name       string `json:"name"`
	Category   string `json:"category"`
	Passed     bool   `json:"passed"`
	Skipped    bool   `json:"skipped,omitempty"`
	DurationMs int64  `json:"duration_ms"`
	Detail     string `json:"detail,omitempty"`
}

// Report aggregates all conformance results.
type Report struct {
	TargetURL string        `json:"target_url,omitempty"`
	Profile   string        `json:"profile"`
	Passed    int           `json:"passed"`
	Failed    int           `json:"failed"`
	Skipped   int           `json:"skipped"`
	Results   []CheckResult `json:"results"`
}

func (r *Report) OK() bool {
	return r != nil && r.Failed == 0 && r.Passed > 0
}

// Run executes offline golden vectors plus optional live ocpphook HTTP checks.
func Run(ctx context.Context, cfg Config) (*Report, error) {
	corpus, err := LoadCorpus()
	if err != nil {
		return nil, err
	}
	prof := strings.ToLower(strings.TrimSpace(cfg.Profile))
	if prof == "" {
		if cfg.BaseURL != "" && cfg.APIKey != "" {
			prof = "all"
		} else if cfg.BaseURL != "" || cfg.WebURL != "" {
			prof = "public"
		} else {
			prof = "offline"
		}
	}

	switch prof {
	case "offline", "public", "all":
	default:
		return nil, fmt.Errorf("invalid profile %q (expected offline, public, or all)", cfg.Profile)
	}

	webURL := strings.TrimRight(strings.TrimSpace(cfg.WebURL), "/")
	apiURL := strings.TrimRight(strings.TrimSpace(cfg.BaseURL), "/")
	if webURL == "" {
		webURL = apiURL
	}
	if apiURL == "" {
		apiURL = webURL
	}
	if (prof == "public" || prof == "all") && webURL == "" && apiURL == "" {
		return nil, fmt.Errorf("profile %q requires --base-url or --web-url", prof)
	}

	rep := &Report{
		TargetURL: strings.TrimRight(cfg.BaseURL, "/"),
		Profile:   prof,
	}
	record := func(res CheckResult) {
		rep.Results = append(rep.Results, res)
		switch {
		case res.Skipped:
			rep.Skipped++
		case res.Passed:
			rep.Passed++
		default:
			rep.Failed++
		}
	}

	runOfflineChecks(corpus, record)

	if prof == "public" || prof == "all" {
		cli := cfg.HTTPClient
		if cli == nil {
			cli = &http.Client{Timeout: 10 * time.Second}
		}
		if webURL != "" {
			runPublicChecks(ctx, cli, webURL, record)
		}
		if prof == "all" && apiURL != "" {
			if cfg.APIKey != "" {
				runAuthChecks(ctx, cli, apiURL, cfg.APIKey, record)
			} else if cfg.RequireAuth {
				record(CheckResult{Name: "auth_required", Category: "auth", Passed: false, Detail: "missing API key"})
			} else {
				record(CheckResult{Name: "auth_checks", Category: "auth", Skipped: true, Detail: "no API key provided"})
			}
		}
	}

	return rep, nil
}

func runOfflineChecks(corpus *Corpus, record func(CheckResult)) {
	for _, tc := range corpus.Cases {
		start := time.Now()
		if tc.Mode == "trace" {
			rep := state.LintJSONL([]byte(tc.Input), tc.Proto)
			ok := rep.OK == tc.ExpectOK
			detail := ""
			if !ok {
				detail = fmt.Sprintf("trace OK=%v want %v (errors=%d)", rep.OK, tc.ExpectOK, rep.Errors)
			} else if tc.ExpectDiagCode != "" {
				found := false
				for _, d := range rep.Diagnostics {
					if d.Code == tc.ExpectDiagCode {
						found = true
						break
					}
				}
				if !found {
					ok = false
					detail = fmt.Sprintf("missing expected diag %s", tc.ExpectDiagCode)
				}
			}
			record(CheckResult{
				Name:       tc.Name,
				Category:   tc.Category,
				Passed:     ok,
				DurationMs: time.Since(start).Milliseconds(),
				Detail:     detail,
			})
			continue
		}

		msg, err := rpc.ParseMessage([]byte(tc.Input))
		if !tc.ExpectOK {
			ok := err != nil
			detail := ""
			if !ok && (msg.TypeID == rpc.MessageTypeCall || msg.TypeID == rpc.MessageTypeCallError) {
				// Also check if linter rejects it
				rep := state.LintJSONL([]byte(tc.Input), tc.Proto)
				ok = !rep.OK
				if ok && tc.ExpectDiagCode != "" {
					found := false
					for _, d := range rep.Diagnostics {
						if d.Code == tc.ExpectDiagCode {
							found = true
							break
						}
					}
					if !found {
						ok = false
						detail = fmt.Sprintf("missing expected diag %s", tc.ExpectDiagCode)
					}
				}
			}
			if !ok && detail == "" {
				detail = "expected failure but frame passed"
			}
			record(CheckResult{
				Name:       tc.Name,
				Category:   tc.Category,
				Passed:     ok,
				DurationMs: time.Since(start).Milliseconds(),
				Detail:     detail,
			})
			continue
		}

		if err != nil {
			record(CheckResult{Name: tc.Name, Category: tc.Category, Passed: false, Detail: err.Error()})
			continue
		}
		if msg.TypeID != rpc.MessageTypeCall {
			ok := true
			detail := ""
			if tc.ExpectQuirk != "" {
				found := false
				for _, q := range msg.QuirksRepaired {
					if q == tc.ExpectQuirk {
						found = true
						break
					}
				}
				if !found {
					ok = false
					detail = fmt.Sprintf("missing quirk %q in %v", tc.ExpectQuirk, msg.QuirksRepaired)
				}
			}
			record(CheckResult{Name: tc.Name, Category: tc.Category, Passed: ok, DurationMs: time.Since(start).Milliseconds(), Detail: detail})
			continue
		}
		nf, err := rpc.NormalizeCall(tc.Proto, msg)
		if err != nil {
			record(CheckResult{Name: tc.Name, Category: tc.Category, Passed: false, Detail: err.Error()})
			continue
		}
		ok := true
		detail := ""
		if tc.ExpectEventType != "" && nf.EventType != tc.ExpectEventType {
			ok = false
			detail = fmt.Sprintf("event_type=%q want %q", nf.EventType, tc.ExpectEventType)
		}
		if ok && tc.ExpectEnergyWh != nil && nf.Metrics.EnergyRegisterWh != *tc.ExpectEnergyWh {
			ok = false
			detail = fmt.Sprintf("energy_wh=%d want %d", nf.Metrics.EnergyRegisterWh, *tc.ExpectEnergyWh)
		}
		if ok && tc.ExpectPowerMw != nil && nf.Metrics.PowerActiveImportMw != *tc.ExpectPowerMw {
			ok = false
			detail = fmt.Sprintf("power_mw=%d want %d", nf.Metrics.PowerActiveImportMw, *tc.ExpectPowerMw)
		}
		if ok && tc.ExpectPowerKW != "" && nf.Metrics.PowerKW != tc.ExpectPowerKW {
			ok = false
			detail = fmt.Sprintf("power_kw=%q want %q", nf.Metrics.PowerKW, tc.ExpectPowerKW)
		}
		if ok && tc.ExpectCurrentMa != nil && nf.Metrics.CurrentImportMa != *tc.ExpectCurrentMa {
			ok = false
			detail = fmt.Sprintf("current_ma=%d want %d", nf.Metrics.CurrentImportMa, *tc.ExpectCurrentMa)
		}
		if ok && tc.ExpectVoltageMv != nil && nf.Metrics.VoltageMv != *tc.ExpectVoltageMv {
			ok = false
			detail = fmt.Sprintf("voltage_mv=%d want %d", nf.Metrics.VoltageMv, *tc.ExpectVoltageMv)
		}
		if ok && tc.ExpectFrequencyMhz != nil && nf.Metrics.FrequencyMhz != *tc.ExpectFrequencyMhz {
			ok = false
			detail = fmt.Sprintf("frequency_mhz=%d want %d", nf.Metrics.FrequencyMhz, *tc.ExpectFrequencyMhz)
		}
		if ok && tc.ExpectSoCBp != nil && nf.Metrics.SoCBp != *tc.ExpectSoCBp {
			ok = false
			detail = fmt.Sprintf("soc_bp=%d want %d", nf.Metrics.SoCBp, *tc.ExpectSoCBp)
		}
		if ok && tc.ExpectTempCX100 != nil && nf.Metrics.TempCX100 != *tc.ExpectTempCX100 {
			ok = false
			detail = fmt.Sprintf("temp_c_x100=%d want %d", nf.Metrics.TempCX100, *tc.ExpectTempCX100)
		}
		if ok && tc.ExpectTimestamp != "" && nf.ChargerTimestamp != tc.ExpectTimestamp {
			ok = false
			detail = fmt.Sprintf("charger_timestamp=%q want %q", nf.ChargerTimestamp, tc.ExpectTimestamp)
		}
		if ok && tc.ExpectQuirk != "" {
			found := false
			for _, q := range nf.QuirksRepaired {
				if q == tc.ExpectQuirk {
					found = true
					break
				}
			}
			if !found {
				ok = false
				detail = fmt.Sprintf("missing quirk %q in %v", tc.ExpectQuirk, nf.QuirksRepaired)
			}
		}
		record(CheckResult{
			Name:       tc.Name,
			Category:   tc.Category,
			Passed:     ok,
			DurationMs: time.Since(start).Milliseconds(),
			Detail:     detail,
		})
	}
}

const maxConformanceBodyBytes = 1 << 20

func runPublicChecks(ctx context.Context, cli *http.Client, webURL string, record func(CheckResult)) {
	for _, p := range []string{"/healthz", "/llms.txt", "/openapi.json", "/sitemap.xml", "/robots.txt"} {
		start := time.Now()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, webURL+p, nil)
		resp, err := cli.Do(req)
		ok := err == nil && resp.StatusCode == http.StatusOK
		if resp != nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxConformanceBodyBytes))
			resp.Body.Close()
		}
		record(CheckResult{Name: "public_get_" + strings.Trim(p, "/"), Category: "public", Passed: ok, DurationMs: time.Since(start).Milliseconds()})
	}
	for _, check := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/varz"},
		{http.MethodGet, "/statusz"},
		{http.MethodPost, "/internal/cron/flush-meters"},
	} {
		start := time.Now()
		req, _ := http.NewRequestWithContext(ctx, check.method, webURL+check.path, nil)
		resp, err := cli.Do(req)
		ok := err == nil && resp.StatusCode == http.StatusForbidden
		if resp != nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxConformanceBodyBytes))
			resp.Body.Close()
		}
		record(CheckResult{Name: "fail_closed_" + strings.Trim(check.path, "/"), Category: "public", Passed: ok, DurationMs: time.Since(start).Milliseconds()})
	}
	start := time.Now()
	demoBody := []byte(`{"packet":"[2,\"1\",\"BootNotification\",{\"chargePointVendor\":\"Wallbox\",\"chargePointModel\":\"PulsarPlus\"}]"}`)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, webURL+"/v1/demo/inspect", bytes.NewReader(demoBody))
	req.Header.Set("Content-Type", "application/json")
	resp, err := cli.Do(req)
	ok := err == nil && resp.StatusCode == http.StatusOK
	if resp != nil {
		var out map[string]any
		_ = json.NewDecoder(io.LimitReader(resp.Body, maxConformanceBodyBytes)).Decode(&out)
		resp.Body.Close()
		if v, _ := out["ok"].(bool); !v {
			ok = false
		}
	}
	record(CheckResult{Name: "demo_inspect_boot", Category: "public", Passed: ok, DurationMs: time.Since(start).Milliseconds()})
}

func runAuthChecks(ctx context.Context, cli *http.Client, apiURL, apiKey string, record func(CheckResult)) {
	start := time.Now()
	body := []byte(`[2,"c1","TransactionEvent",{"eventType":"Updated","timestamp":"2026-12-09 23:40:04","seqNo":1,"meterValue":[{"sampledValue":[{"value":"11.04","measurand":"Power.Active.Import","unit":"kW"}]}]}]`)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, apiURL+"/v1/normalize", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Content-Type", "application/json")
	resp, err := cli.Do(req)
	ok := err == nil && resp.StatusCode == http.StatusOK
	if resp != nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxConformanceBodyBytes))
		resp.Body.Close()
	}
	record(CheckResult{Name: "auth_normalize_201", Category: "auth", Passed: ok, DurationMs: time.Since(start).Milliseconds()})
}
