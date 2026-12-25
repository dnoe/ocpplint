package state

import (
	"testing"

	"github.com/dnoe/ocpplint/pkg/rpc"
)

func TestNIT_DCV_StopTransactionFractionalUnits(t *testing.T) {
	t.Run("fractional kWh below meterStop passes", func(t *testing.T) {
		trace := `[2,"s1","StopTransaction",{"transactionId":1,"meterStop":12600,"timestamp":"2026-12-09T12:00:00Z","transactionData":[{"timestamp":"2026-12-09T11:59:00Z","sampledValue":[{"value":"12.5","measurand":"Energy.Active.Import.Register","unit":"kWh"}]}]}]`
		rep := LintJSONL([]byte(trace), rpc.Version16)
		for _, d := range rep.Diagnostics {
			if d.Code == "ERR_METER_REGISTER_REGRESSION" {
				t.Fatalf("unexpected ERR_METER_REGISTER_REGRESSION: %+v", d)
			}
		}
	})

	t.Run("fractional kWh above meterStop fails", func(t *testing.T) {
		trace := `[2,"s2","StopTransaction",{"transactionId":1,"meterStop":12600,"timestamp":"2026-12-09T12:00:00Z","transactionData":[{"timestamp":"2026-12-09T11:59:00Z","sampledValue":[{"value":"12.7","measurand":"Energy.Active.Import.Register","unit":"kWh"}]}]}]`
		rep := LintJSONL([]byte(trace), rpc.Version16)
		found := false
		for _, d := range rep.Diagnostics {
			if d.Code == "ERR_METER_REGISTER_REGRESSION" {
				found = true
			}
		}
		if !found {
			t.Fatalf("expected ERR_METER_REGISTER_REGRESSION for 12.7 kWh > 12600 Wh, got %+v", rep.Diagnostics)
		}
	})

	t.Run("MWh and mWh scaled accurately", func(t *testing.T) {
		trace := `[2,"s3","StopTransaction",{"transactionId":1,"meterStop":2000001,"timestamp":"2026-12-09T12:00:00Z","transactionData":[{"timestamp":"2026-12-09T11:58:00Z","sampledValue":[{"value":"1500","measurand":"Energy.Active.Import.Register","unit":"mWh"}]},{"timestamp":"2026-12-09T11:59:00Z","sampledValue":[{"value":"2.000001","measurand":"Energy.Active.Import.Register","unit":"MWh"}]}]}]`
		rep := LintJSONL([]byte(trace), rpc.Version16)
		for _, d := range rep.Diagnostics {
			if d.Code == "ERR_METER_REGISTER_REGRESSION" {
				t.Fatalf("unexpected ERR_METER_REGISTER_REGRESSION: %+v", d)
			}
		}
	})
}
