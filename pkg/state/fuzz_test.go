package state

import (
	"testing"

	"github.com/dnoe/ocpplint/pkg/rpc"
)

func FuzzLintJSONL(f *testing.F) {
	f.Add([]byte(`[2,"1","BootNotification",{"chargePointVendor":"Wallbox","chargePointModel":"Pulsar"}]
[3,"1",{"status":"Accepted","currentTime":"2026-12-09T23:00:00Z","interval":300}]
[2,"2","StartTransaction",{"connectorId":1,"idTag":"TAG1","meterStart":100,"timestamp":"2026-12-09T23:01:00Z"}]
[3,"2",{"idTagInfo":{"status":"Accepted"},"transactionId":7}]
[2,"3","StopTransaction",{"transactionId":7,"meterStop":500,"timestamp":"2026-12-09T23:05:00Z"}]
[3,"3",{"idTagInfo":{"status":"Accepted"}}]`), byte(1))
	f.Add([]byte(`{"dir":"cp->csms","frame":[2,"1","TransactionEvent",{"eventType":"Started","evse":{"id":1,"connectorId":1},"transactionInfo":{"transactionId":"t1"},"meterValue":[{"sampledValue":[{"value":100,"measurand":"Energy.Active.Import.Register","unit":"Wh"}]}]}]}
{"dir":"csms->cp","frame":[3,"1",{}]}`), byte(2))
	f.Add([]byte(`# comment line
[2,"bad","SetChargingProfile",{"connectorId":1,"csChargingProfiles":{"stackLevel":1,"chargingProfilePurpose":"TxProfile","chargingProfileKind":"Absolute","chargingSchedule":{"chargingRateUnit":"W","chargingSchedulePeriod":[{"startPeriod":0,"limit":1000}]}}}]`), byte(0))

	f.Fuzz(func(t *testing.T, data []byte, hintSel byte) {
		if len(data) > 64*1024 {
			return
		}
		var hint rpc.Version
		switch hintSel % 3 {
		case 1:
			hint = rpc.Version16
		case 2:
			hint = rpc.Version201
		default:
			hint = rpc.VersionUnknown
		}

		rep1 := LintJSONL(data, hint)
		rep2 := LintJSONL(data, hint)
		if rep1 == nil || rep2 == nil {
			t.Fatal("LintJSONL returned nil Report")
		}
		if rep1.OK != rep2.OK || rep1.Frames != rep2.Frames || rep1.Errors != rep2.Errors || rep1.Warnings != rep2.Warnings {
			t.Fatalf("non-deterministic LintJSONL report: %+v vs %+v", rep1, rep2)
		}
		if rep1.Frames < 0 || rep1.Errors < 0 || rep1.Warnings < 0 || rep1.QuirksCount < 0 {
			t.Fatalf("negative count in report: %+v", rep1)
		}
		if rep1.OK != (rep1.Errors == 0 && rep1.Frames > 0) {
			t.Fatalf("Report.OK=%v disagrees with Errors=%d Frames=%d", rep1.OK, rep1.Errors, rep1.Frames)
		}
	})
}
