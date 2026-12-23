package conformance

import (
	"testing"

	"github.com/dnoe/ocpplint/pkg/rpc"
)

func i64Ptr(v int64) *int64 { return &v }

func TestNIT_CRJ_ZeroValueMetricExpectations(t *testing.T) {
	corpus := &Corpus{
		Cases: []GoldenCase{
			{
				Name:            "zero_energy_mismatch_fails",
				Category:        "ocpp16",
				Proto:           rpc.Version16,
				Input:           `[2,"c1","MeterValues",{"connectorId":1,"meterValue":[{"timestamp":"2026-12-09T12:00:00Z","sampledValue":[{"value":"100","measurand":"Energy.Active.Import.Register","unit":"Wh"}]}]}]`,
				ExpectOK:        true,
				ExpectEnergyWh:  i64Ptr(0),
				ExpectTempCX100: nil,
			},
			{
				Name:            "zero_temp_matches_273_15K",
				Category:        "ocpp16",
				Proto:           rpc.Version16,
				Input:           `[2,"c2","MeterValues",{"connectorId":1,"meterValue":[{"timestamp":"2026-12-09T12:00:00Z","sampledValue":[{"value":"273.15","measurand":"Temperature","unit":"K"}]}]}]`,
				ExpectOK:        true,
				ExpectTempCX100: i64Ptr(0),
			},
		},
	}

	var results []CheckResult
	runOfflineChecks(corpus, func(r CheckResult) {
		results = append(results, r)
	})
	if len(results) != 2 {
		t.Fatalf("expected 2 results, got %d", len(results))
	}
	if results[0].Passed {
		t.Fatalf("expected zero_energy_mismatch_fails to fail when energy_wh=100 and expect=0")
	}
	if !results[1].Passed {
		t.Fatalf("expected zero_temp_matches_273_15K to pass, detail=%s", results[1].Detail)
	}
}
