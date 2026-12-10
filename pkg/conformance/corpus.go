package conformance

import (
	"embed"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/dnoe/ocpplint/pkg/rpc"
)

//go:embed testdata/*
var testdataFS embed.FS

// GoldenCase represents one OCPP 1.6-J / 2.0.1 conformance vector or trace fixture.
type GoldenCase struct {
	Name            string      `json:"name"`
	Category        string      `json:"category"` // "ocpp16", "ocpp201", "quirk", "negative"
	Proto           rpc.Version `json:"proto,omitempty"`
	Input           string      `json:"input"`
	Mode            string      `json:"mode,omitempty"` // "frame" (default) or "trace"
	ExpectOK        bool        `json:"expect_ok"`
	ExpectDiagCode  string      `json:"expect_diag_code,omitempty"`
	ExpectEventType string      `json:"expect_event_type,omitempty"`
	ExpectEnergyWh  int64       `json:"expect_energy_wh,omitempty"`
	ExpectPowerMw   int64       `json:"expect_power_mw,omitempty"`
	ExpectQuirk     string      `json:"expect_quirk,omitempty"`
}

// Corpus holds all embedded conformance test vectors (60+ cases).
type Corpus struct {
	Cases []GoldenCase
}

// LoadCorpus loads the embedded golden conformance vectors.
func LoadCorpus() (*Corpus, error) {
	entries, err := testdataFS.ReadDir("testdata")
	if err != nil {
		return nil, fmt.Errorf("read testdata: %w", err)
	}
	var all []GoldenCase
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".json") {
			continue
		}
		raw, err := testdataFS.ReadFile(filepath.Join("testdata", ent.Name()))
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", ent.Name(), err)
		}
		var batch []GoldenCase
		if err := json.Unmarshal(raw, &batch); err != nil {
			return nil, fmt.Errorf("decode %s: %w", ent.Name(), err)
		}
		all = append(all, batch...)
	}
	return &Corpus{Cases: all}, nil
}
