package rpc

import (
	"slices"
	"testing"
)

func TestUnitConversionsAndFormatting(t *testing.T) {
	if v, err := ConvertEnergyWh("4821.540", "kWh"); err != nil || v != 4821540 {
		t.Fatalf("ConvertEnergyWh(4821.540 kWh) = %d, %v", v, err)
	}
	if v, err := ConvertPowerMilliwatts("11.04", "kW"); err != nil || v != 11040000 {
		t.Fatalf("ConvertPowerMilliwatts(11.04 kW) = %d, %v", v, err)
	}
	if got := FormatScaled(11040000/1000, 3); got != "11.040" {
		t.Fatalf("FormatScaled = %q, want 11.040", got)
	}
	if v, err := ConvertCurrentMilliamps("46.0", "A"); err != nil || v != 46000 {
		t.Fatalf("ConvertCurrentMilliamps = %d, %v", v, err)
	}
	if v, err := ConvertVoltageMillivolts("240.1", "V"); err != nil || v != 240100 {
		t.Fatalf("ConvertVoltageMillivolts = %d, %v", v, err)
	}
	if v, err := ConvertFrequencyMillihertz("60.00", "Hz"); err != nil || v != 60000 {
		t.Fatalf("ConvertFrequencyMillihertz = %d, %v", v, err)
	}
	if v, err := ConvertSoCBasisPoints("68.00", "%"); err != nil || v != 6800 || FormatScaled(v, 2) != "68.00" {
		t.Fatalf("ConvertSoCBasisPoints = %d, %v", v, err)
	}
	if v, err := ConvertTempCx100("-12.34", "Celsius"); err != nil || v != -1234 || FormatScaled(v, 2) != "-12.34" {
		t.Fatalf("ConvertTempCx100 = %d, %v", v, err)
	}
}

func TestParseAndNormalizeLenientQuirks(t *testing.T) {
	raw := []byte(`[2,"msg_1092","TransactionEvent",{
		"eventType":"Updated",
		"timestamp":"2026-12-09 23:40:04",
		"seqNo":18,
		"offline":false,
		"evse":{"id":"1","connectorId":1},
		"transactionInfo":{"transactionId":"tx_88412"},
		"meterValue":[{
			"timestamp":"2026-12-09 23:40:04",
			"sampledValue":[
				{"value":"4821.540","measurand":"Energy.Active.Import.Register","unit":"kWh"},
				{"value":"11.04","measurand":"Power.Active.Import","unit":"kW"},
				{"value":"46","measurand":"Current.Import","unit":"A"},
				{"value":240.1,"measurand":"Voltage","unit":"V"},
				{"value":"68","measurand":"SoC","unit":"%"},
				{"value":"34.5","measurand":"Temperature","unit":"Celsius"}
			]
		}]
	}]`)

	msg, err := ParseMessage(raw)
	if err != nil {
		t.Fatalf("ParseMessage: %v", err)
	}
	nf, err := NormalizeCall(VersionUnknown, msg)
	if err != nil {
		t.Fatalf("NormalizeCall: %v", err)
	}
	if nf.OCPPVersion != Version201 {
		t.Fatalf("OCPPVersion = %q, want 2.0.1", nf.OCPPVersion)
	}
	if nf.ChargerTimestamp != "2026-12-09T23:40:04Z" {
		t.Fatalf("ChargerTimestamp = %q", nf.ChargerTimestamp)
	}
	if nf.Metrics.EnergyRegisterWh != 4821540 {
		t.Fatalf("EnergyRegisterWh = %d, want 4821540", nf.Metrics.EnergyRegisterWh)
	}
	if nf.Metrics.PowerActiveImportMw != 11040000 || nf.Metrics.PowerKW != "11.040" {
		t.Fatalf("Power = %d / %q", nf.Metrics.PowerActiveImportMw, nf.Metrics.PowerKW)
	}
	if nf.Metrics.CurrentImportMa != 46000 || nf.Metrics.VoltageMv != 240100 {
		t.Fatalf("Current=%d Voltage=%d", nf.Metrics.CurrentImportMa, nf.Metrics.VoltageMv)
	}
	if nf.Metrics.SoCBp != 6800 || nf.Metrics.SoCPct != "68.00" || nf.Metrics.TempCX100 != 3450 {
		t.Fatalf("SoC=%d (%q) Temp=%d", nf.Metrics.SoCBp, nf.Metrics.SoCPct, nf.Metrics.TempCX100)
	}
	if !slices.Contains(nf.QuirksRepaired, "coerced_string_measurand") ||
		!slices.Contains(nf.QuirksRepaired, "repaired_non_iso_timestamp") ||
		!slices.Contains(nf.QuirksRepaired, "coerced_string_integer") {
		t.Fatalf("missing expected quirks_repaired: %v", nf.QuirksRepaired)
	}
	if len(nf.RawFrame) == 0 {
		t.Fatal("expected lossless raw_frame")
	}
}

func TestBuildCallAndResultAndError(t *testing.T) {
	c, err := BuildCall("u1", "Heartbeat", nil)
	if err != nil {
		t.Fatal(err)
	}
	m, err := ParseMessage(c)
	if err != nil || m.TypeID != MessageTypeCall || m.Action != "Heartbeat" {
		t.Fatalf("parsed call = %+v, %v", m, err)
	}
	r, err := BuildCallResult("u1", map[string]string{"currentTime": "2026-12-09T23:40:05Z"})
	if err != nil {
		t.Fatal(err)
	}
	mr, err := ParseMessage(r)
	if err != nil || mr.TypeID != MessageTypeCallResult {
		t.Fatalf("parsed result = %+v, %v", mr, err)
	}
	e, err := BuildCallError("u1", "FormationViolation", "bad json", nil)
	if err != nil {
		t.Fatal(err)
	}
	me, err := ParseMessage(e)
	if err != nil || me.TypeID != MessageTypeCallError || me.ErrorCode != "FormationViolation" {
		t.Fatalf("parsed error = %+v, %v", me, err)
	}
}

func TestFormatScaledLargeDecimals(t *testing.T) {
	if got := FormatScaled(123, 0); got != "123" {
		t.Fatalf("decimals=0 got %q", got)
	}
	if got := FormatScaled(-45, 2); got != "-0.45" {
		t.Fatalf("decimals=2 negative got %q", got)
	}
	if got := FormatScaled(1234567890123456789, 18); got != "1.234567890123456789" {
		t.Fatalf("decimals=18 got %q", got)
	}
	if got := FormatScaled(42, 64); len(got) == 0 || got[:2] != "0." || got[len(got)-2:] != "42" {
		t.Fatalf("decimals=64 got %q", got)
	}
	if got := FormatScaled(-9223372036854775808, 64); got[0] != '-' {
		t.Fatalf("decimals=64 MinInt64 got %q", got)
	}
	if got := FormatScaled(7, 1000); got == "" {
		t.Fatal("decimals=1000 returned empty string")
	}
}
