package state

import (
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
