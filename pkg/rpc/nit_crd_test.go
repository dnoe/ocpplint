package rpc

import (
	"testing"
)

func TestNITCRDUnitsEvseIDStrictTypeIDKelvinAndSciNotation(t *testing.T) {
	// 1. MW vs mW (10^9x separation)
	mw, err := ConvertPowerMilliwatts("1.5", "MW")
	if err != nil || mw != 1_500_000_000 {
		t.Fatalf("ConvertPowerMilliwatts(1.5, MW) = (%d, %v), want 1500000000", mw, err)
	}
	milliW, err := ConvertPowerMilliwatts("1.5", "mW")
	if err != nil || milliW != 2 {
		t.Fatalf("ConvertPowerMilliwatts(1.5, mW) = (%d, %v), want 2", milliW, err)
	}

	// 2. MWh vs mWh (10^9x separation)
	mwh, err := ConvertEnergyWh("2", "MWh")
	if err != nil || mwh != 2_000_000 {
		t.Fatalf("ConvertEnergyWh(2, MWh) = (%d, %v), want 2000000", mwh, err)
	}
	milliWh, err := ConvertEnergyWh("1500", "mWh")
	if err != nil || milliWh != 2 {
		t.Fatalf("ConvertEnergyWh(1500, mWh) = (%d, %v), want 2", milliWh, err)
	}

	// 3. OCPP 2.0.1 MeterValues extracts evseId
	msg, err := ParseMessage([]byte(`[2,"mv1","MeterValues",{"evseId":2,"meterValue":[{"timestamp":"2026-12-22T10:00:00Z","sampledValue":[{"value":1234,"measurand":"Energy.Active.Import.Register","unitOfMeasure":{"unit":"Wh"}}]}]}]`))
	if err != nil {
		t.Fatalf("ParseMessage: %v", err)
	}
	nf, err := NormalizeCall(Version201, msg)
	if err != nil {
		t.Fatalf("NormalizeCall: %v", err)
	}
	if nf.EVSEID != 2 {
		t.Fatalf("EVSEID = %d, want 2", nf.EVSEID)
	}

	// 4. Fractional MessageTypeId rejected; whitespace-only UniqueId rejected
	if _, err := ParseMessage([]byte(`[2.4,"1","Heartbeat",{}]`)); err == nil {
		t.Fatal("expected fractional MessageTypeId 2.4 to fail")
	}
	if _, err := ParseMessage([]byte(`[2,"   ","Heartbeat",{}]`)); err == nil {
		t.Fatal("expected whitespace-only uniqueId to fail")
	}

	// 5. Kelvin underflow rejected
	if _, err := ConvertTempCx100("-92233720368547758", "K"); err == nil {
		t.Fatal("expected Kelvin underflow error")
	}

	// 6. Scientific notation accepted without floats
	sci, err := ParseDecimalScaled("1.5e3", 0)
	if err != nil || sci != 1500 {
		t.Fatalf("ParseDecimalScaled(1.5e3, 0) = (%d, %v), want 1500", sci, err)
	}
}
