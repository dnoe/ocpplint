package dict

import "testing"

func TestDictionaryCoverageAndExplain(t *testing.T) {
	if len(AllMeasurands()) < 25 {
		t.Fatalf("expected >= 25 measurands, got %d", len(AllMeasurands()))
	}
	if len(AllCallErrorCodes()) < 10 {
		t.Fatalf("expected >= 10 CALLERROR codes, got %d", len(AllCallErrorCodes()))
	}
	if len(AllChargePointErrorCodes()) < 15 {
		t.Fatalf("expected >= 15 ChargePointErrorCodes, got %d", len(AllChargePointErrorCodes()))
	}

	vendors := map[string]bool{}
	for _, vf := range AllVendorFaults() {
		vendors[vf.Vendor] = true
	}
	for _, want := range []string{"Wallbox", "ABB", "Autel", "Kempower", "Alpitronic", "Schneider"} {
		if !vendors[want] {
			t.Fatalf("missing vendor fault entries for %s", want)
		}
	}

	for _, q := range []string{
		"BootNotification", "FormationViolation", "OccurenceConstraintViolation",
		"RpcFrameworkError", "MessageTypeNotSupported", "ReserveNow", "GetBaseReport",
		"SetDisplayMessage", "SignedUpdateFirmware", "GroundFailure",
		"Energy.Active.Import.Register", "Wallbox", "ABB", "Autel", "Kempower", "Alpitronic", "Schneider",
	} {
		matches := Explain(q)
		if len(matches) == 0 {
			t.Fatalf("Explain(%q) returned 0 matches", q)
		}
	}
	if len(AllActions()) < 70 {
		t.Fatalf("expected >= 70 OCPP 1.6/SP2/2.0.1 actions, got %d", len(AllActions()))
	}
}
