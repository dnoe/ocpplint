package state

import (
	"strings"
	"testing"

	"github.com/dnoe/ocpplint/pkg/rpc"
)

func TestLintValidSessionAndFailures(t *testing.T) {
	validTrace := `
[2,"1","BootNotification",{"chargePointVendor":"Wallbox","chargePointModel":"PulsarPlus"}]
[3,"1",{"status":"Accepted","currentTime":"2026-12-09T23:00:00Z","interval":300}]
[2,"2","StatusNotification",{"connectorId":1,"errorCode":"NoError","status":"Available"}]
[3,"2",{}]
[2,"3","StatusNotification",{"connectorId":1,"errorCode":"NoError","status":"Preparing"}]
[3,"3",{}]
[2,"4","StartTransaction",{"connectorId":1,"idTag":"TAG001","meterStart":1000,"timestamp":"2026-12-09T23:01:00Z"}]
[3,"4",{"idTagInfo":{"status":"Accepted"},"transactionId":42}]
[2,"5","StatusNotification",{"connectorId":1,"errorCode":"NoError","status":"Charging"}]
[3,"5",{}]
[2,"6","MeterValues",{"connectorId":1,"transactionId":42,"meterValue":[{"timestamp":"2026-12-09T23:02:00Z","sampledValue":[{"value":"1500","measurand":"Energy.Active.Import.Register","unit":"Wh"}]}]}]
[3,"6",{}]
[2,"7","StopTransaction",{"transactionId":42,"meterStop":2100,"timestamp":"2026-12-09T23:05:00Z","reason":"Local"}]
[3,"7",{"idTagInfo":{"status":"Accepted"}}]
`
	rep := LintJSONL([]byte(validTrace), rpc.Version16)
	if !rep.OK || rep.Errors != 0 {
		t.Fatalf("expected valid trace OK, got %+v", rep)
	}
	if rep.LastEnergyWh["evse:1:conn:1"] != 2100 {
		t.Fatalf("LastEnergyWh = %d, want 2100", rep.LastEnergyWh["evse:1:conn:1"])
	}

	// Concurrent CALL violation + illegal transition + meter regression + invalid SetChargingProfile
	badTrace := `
[2,"10","BootNotification",{"chargePointVendor":"ABB","chargePointModel":"Terra"}]
[2,"11","Heartbeat",{}]
[3,"10",{"status":"Accepted","currentTime":"2026-12-09T23:00:00Z","interval":300}]
[3,"11",{"currentTime":"2026-12-09T23:00:01Z"}]
[2,"12","StatusNotification",{"connectorId":1,"errorCode":"GroundFailure","status":"Faulted"}]
[3,"12",{}]
[2,"13","StatusNotification",{"connectorId":1,"errorCode":"NoError","status":"Charging"}]
[3,"13",{}]
[2,"14","MeterValues",{"connectorId":1,"meterValue":[{"timestamp":"2026-12-09T23:02:00Z","sampledValue":[{"value":"5000","measurand":"Energy.Active.Import.Register","unit":"Wh"}]}]}]
[3,"14",{}]
[2,"15","MeterValues",{"connectorId":1,"meterValue":[{"timestamp":"2026-12-09T23:03:00Z","sampledValue":[{"value":"4800","measurand":"Energy.Active.Import.Register","unit":"Wh"}]}]}]
[3,"15",{}]
[2,"16","SetChargingProfile",{"connectorId":1,"csChargingProfiles":{"stackLevel":-1,"chargingProfilePurpose":"InvalidPurpose","chargingProfileKind":"Absolute","chargingSchedule":{"chargingRateUnit":"W","chargingSchedulePeriod":[{"startPeriod":10,"limit":-5}]}}}]
[3,"16",{"status":"Rejected"}]
`
	badRep := LintJSONL([]byte(badTrace), rpc.Version16)
	if badRep.OK {
		t.Fatalf("expected bad trace to fail")
	}
	codes := map[string]bool{}
	for _, d := range badRep.Diagnostics {
		codes[d.Code] = true
	}
	for _, want := range []string{"ERR_CONCURRENT_CALL", "ERR_ILLEGAL_STATE_TRANSITION", "ERR_METER_REGISTER_REGRESSION", "ERR_INVALID_CHARGING_PROFILE"} {
		if !codes[want] {
			t.Fatalf("missing expected diagnostic %s; got %+v", want, badRep.Diagnostics)
		}
	}
}

func TestVersionSpecificEnumsCallErrorsFullDuplexAndUnansweredWarn(t *testing.T) {
	// 2.0.1: Available -> Reserved -> Occupied -> Available + full-duplex ReserveNow + GetBaseReport.
	ok201 := `
[2,"1","BootNotification",{"reason":"PowerUp","chargingStation":{"model":"TerraDC","vendorName":"ABB"}}]
[3,"1",{"status":"Accepted","currentTime":"2026-12-09T23:00:00Z","interval":300}]
[2,"2","StatusNotification",{"timestamp":"2026-12-09T23:00:00Z","connectorStatus":"Available","evseId":1,"connectorId":1}]
[3,"2",{}]
[2,"cp1","Heartbeat",{}]
[2,"srv1","ReserveNow",{"id":1,"evseId":1}]
[3,"cp1",{"currentTime":"2026-12-09T23:00:01Z"}]
[3,"srv1",{"status":"Accepted"}]
[2,"cp2","Heartbeat",{}]
[2,"srv2","GetBaseReport",{"requestId":1,"reportBase":"SummaryInventory"}]
[3,"cp2",{"currentTime":"2026-12-09T23:00:02Z"}]
[3,"srv2",{"status":"Accepted"}]
[2,"3","StatusNotification",{"timestamp":"2026-12-09T23:01:00Z","connectorStatus":"Reserved","evseId":1,"connectorId":1}]
[3,"3",{}]
[2,"4","StatusNotification",{"timestamp":"2026-12-09T23:02:00Z","connectorStatus":"Occupied","evseId":1,"connectorId":1}]
[3,"4",{}]
[2,"5","StatusNotification",{"timestamp":"2026-12-09T23:03:00Z","connectorStatus":"Available","evseId":1,"connectorId":1}]
[3,"5",{}]
`
	rep201 := LintJSONL([]byte(ok201), rpc.Version201)
	if !rep201.OK || rep201.Errors != 0 || rep201.Warnings != 0 {
		t.Fatalf("expected valid 2.0.1 trace, got %+v", rep201)
	}

	// Unanswered CALL at EOF emits WARN_UNANSWERED_CALL.
	unanswered := `[2,"u1","Heartbeat",{}]`
	repWarn := LintJSONL([]byte(unanswered), rpc.Version16)
	if !repWarn.OK || repWarn.Warnings != 1 || repWarn.Diagnostics[0].Code != "WARN_UNANSWERED_CALL" {
		t.Fatalf("expected WARN_UNANSWERED_CALL, got %+v", repWarn)
	}

	// Version-specific CALLERROR rejection + Preparing rejected on 2.0.1 frame 1 + BootNotification required fields.
	bad201 := `
[2,"b1","BootNotification",{"reason":"PowerUp"}]
[3,"b1",{}]
[2,"s1","StatusNotification",{"timestamp":"2026-12-09T23:00:00Z","connectorStatus":"Preparing","evseId":1,"connectorId":1}]
[3,"s1",{}]
[4,"x1","FormationViolation","bad",{}]
`
	repBad201 := LintJSONL([]byte(bad201), rpc.Version201)
	if repBad201.OK {
		t.Fatalf("expected bad 2.0.1 trace to fail")
	}
	seen := map[string]bool{}
	for _, d := range repBad201.Diagnostics {
		seen[d.Code] = true
	}
	for _, want := range []string{"ERR_MISSING_REQUIRED_FIELD", "ERR_INVALID_STATUS", "ERR_INVALID_CALLERROR_CODE"} {
		if !seen[want] {
			t.Fatalf("missing %s in %+v", want, repBad201.Diagnostics)
		}
	}
}

func TestLintQuirkCountAutoDetectHeartbeatAndChargingProfileValidation(t *testing.T) {
	// 1. Quirks counted once (1 coerced_null_payload), leading Heartbeat does not lock --proto auto to 1.6 before 2.0.1 TransactionEvent.
	trace := `[2,"hb1","Heartbeat",null]
[3,"hb1",{"currentTime":"2026-12-10T10:00:00Z"}]
[2,"tx1","TransactionEvent",{"eventType":"Started","timestamp":"2026-12-10T10:00:01Z","triggerReason":"Authorized","seqNo":0,"evse":{"id":1,"connectorId":1},"transactionInfo":{"transactionId":"tx-auto"}}]
[3,"tx1",{}]
`
	rep := LintJSONL([]byte(trace), rpc.VersionUnknown)
	if !rep.OK {
		t.Fatalf("expected valid trace, got %+v", rep)
	}
	if rep.Protocol != rpc.Version201 {
		t.Fatalf("Protocol = %q, want 2.0.1", rep.Protocol)
	}
	if rep.QuirksCount != 1 {
		t.Fatalf("QuirksCount = %d, want 1 (no double count)", rep.QuirksCount)
	}

	// 2. SetChargingProfile rejects omitted startPeriod, invalid numberPhases, and ChargingStationExternalConstraints with evseId!=0.
	badProfiles := `[2,"cp1","SetChargingProfile",{"evseId":1,"chargingProfile":{"id":1,"stackLevel":0,"chargingProfilePurpose":"ChargingStationExternalConstraints","chargingProfileKind":"Relative","chargingSchedule":[{"chargingRateUnit":"A","chargingSchedulePeriod":[{"limit":16,"numberPhases":5}]}]}}]
[3,"cp1",{"status":"Accepted"}]
`
	repProf := LintJSONL([]byte(badProfiles), rpc.Version201)
	if repProf.OK {
		t.Fatalf("expected invalid SetChargingProfile trace to fail")
	}
	var msgs []string
	for _, d := range repProf.Diagnostics {
		msgs = append(msgs, d.Message)
	}
	joined := strings.Join(msgs, " | ")
	for _, substr := range []string{"ChargingStationExternalConstraints requires evseId == 0", "startPeriod is required", "numberPhases"} {
		if !strings.Contains(joined, substr) {
			t.Fatalf("expected diagnostic containing %q, got %q", substr, joined)
		}
	}
}

func TestNIT982AutoDetectLockSecurityEventDataTransferAndEVSEWh(t *testing.T) {
	// 1. SecurityEventNotification in 1.6 SP2 trace does not lock proto auto to 2.0.1.
	trace16 := `[2,"s1","SecurityEventNotification",{"type":"FirmwareUpdated","timestamp":"2026-12-09T23:00:00Z"}]
[3,"s1",{}]
[2,"s2","StatusNotification",{"connectorId":1,"errorCode":"NoError","status":"Preparing"}]
[3,"s2",{}]
`
	if rep := LintJSONL([]byte(trace16), rpc.VersionUnknown); !rep.OK || rep.Protocol != rpc.Version16 {
		t.Fatalf("expected 1.6 SP2 trace to pass as 1.6, got OK=%v proto=%s diags=%+v", rep.OK, rep.Protocol, rep.Diagnostics)
	}

	// 2. Once locked to 2.0.1 in auto mode, subsequent 1.6 StatusNotification is rejected.
	trace201Lock := `[2,"1","BootNotification",{"reason":"PowerUp","chargingStation":{"model":"M","vendorName":"V"}}]
[3,"1",{"currentTime":"2026-12-09T23:00:00Z","interval":60,"status":"Accepted"}]
[2,"2","StatusNotification",{"timestamp":"2026-12-09T23:00:01Z","connectorStatus":"Preparing","evseId":1,"connectorId":1}]
[3,"2",{}]
`
	repLock := LintJSONL([]byte(trace201Lock), rpc.VersionUnknown)
	if repLock.OK || repLock.Protocol != rpc.Version201 {
		t.Fatalf("expected locked 2.0.1 to reject Preparing, got OK=%v proto=%s diags=%+v", repLock.OK, repLock.Protocol, repLock.Diagnostics)
	}

	// 3. Full-duplex DataTransfer while CP CALL is in flight does not trigger ERR_CONCURRENT_CALL.
	traceDT := `[2,"cp1","Heartbeat",{}]
[2,"csms1","DataTransfer",{"vendorId":"V","messageId":"Ping"}]
[3,"csms1",{"status":"Accepted"}]
[3,"cp1",{"currentTime":"2026-12-09T23:00:00Z"}]
`
	if rep := LintJSONL([]byte(traceDT), rpc.Version16); !rep.OK {
		t.Fatalf("expected duplex DataTransfer to pass, got diags=%+v", rep.Diagnostics)
	}

	// 4. OCPP 2.0.1 TransactionEvent(Updated) omitting connectorId still detects Wh regression.
	traceWh := `[2,"t1","TransactionEvent",{"eventType":"Started","timestamp":"2026-12-09T23:00:00Z","seqNo":0,"evse":{"id":1,"connectorId":1},"transactionInfo":{"transactionId":"tx-9"},"meterValue":[{"sampledValue":[{"value":5000,"measurand":"Energy.Active.Import.Register","unitOfMeasure":{"unit":"Wh"}}]}]}]
[3,"t1",{}]
[2,"t2","TransactionEvent",{"eventType":"Updated","timestamp":"2026-12-09T23:01:00Z","seqNo":1,"evse":{"id":1},"transactionInfo":{"transactionId":"tx-9"},"meterValue":[{"sampledValue":[{"value":4000,"measurand":"Energy.Active.Import.Register","unitOfMeasure":{"unit":"Wh"}}]}]}]
[3,"t2",{}]
`
	repWh := LintJSONL([]byte(traceWh), rpc.Version201)
	if repWh.OK {
		t.Fatalf("expected Wh regression across evse:{id:1,connectorId:1} -> evse:{id:1} to fail")
	}

	// 5. OCPP 1.6 connectorId 0 rejects Charging status.
	traceConn0 := `[2,"c0","StatusNotification",{"connectorId":0,"errorCode":"NoError","status":"Charging"}]
[3,"c0",{}]
`
	if rep := LintJSONL([]byte(traceConn0), rpc.Version16); rep.OK {
		t.Fatalf("expected connectorId 0 Charging to fail")
	}

	// 6. TxDefaultProfile rejects negative evseId.
	traceTxDef := `[2,"p1","SetChargingProfile",{"evseId":-1,"chargingProfile":{"id":1,"stackLevel":0,"chargingProfilePurpose":"TxDefaultProfile","chargingProfileKind":"Relative","chargingSchedule":[{"chargingRateUnit":"A","chargingSchedulePeriod":[{"startPeriod":0,"limit":16}]}]}}]
[3,"p1",{"status":"Accepted"}]
`
	if rep := LintJSONL([]byte(traceTxDef), rpc.Version201); rep.OK {
		t.Fatalf("expected TxDefaultProfile with evseId -1 to fail")
	}
}
