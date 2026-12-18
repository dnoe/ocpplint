package rpc

import (
	"errors"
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

func TestMultiplierConversionsAndPowerRounding(t *testing.T) {
	if v, err := ConvertEnergyWhWithMultiplier("48.215", "Wh", 3); err != nil || v != 48215 {
		t.Fatalf("ConvertEnergyWhWithMultiplier(48.215 Wh, +3) = %d, %v", v, err)
	}
	if v, err := ConvertPowerMilliwattsWithMultiplier("11.04", "W", 3); err != nil || v != 11040000 {
		t.Fatalf("ConvertPowerMilliwattsWithMultiplier(11.04 W, +3) = %d, %v", v, err)
	}
	if v, err := ConvertCurrentMilliampsWithMultiplier("165", "A", -1); err != nil || v != 16500 {
		t.Fatalf("ConvertCurrentMilliampsWithMultiplier(165 A, -1) = %d, %v", v, err)
	}
	// Negative effectiveScale with Half-Up rounding and large intermediate value (no overflow).
	if v, err := ConvertEnergyWhWithMultiplier("48500", "Wh", -3); err != nil || v != 49 {
		t.Fatalf("ConvertEnergyWhWithMultiplier(48500 Wh, -3) = %d, want 49, err=%v", v, err)
	}
	if v, err := ConvertEnergyWhWithMultiplier("48499.9", "Wh", -3); err != nil || v != 48 {
		t.Fatalf("ConvertEnergyWhWithMultiplier(48499.9 Wh, -3) = %d, want 48, err=%v", v, err)
	}
	if v, err := ConvertEnergyWhWithMultiplier("9223372036854775807000", "Wh", -3); err != nil || v != 9223372036854775807 {
		t.Fatalf("large negative multiplier shift = %d, %v", v, err)
	}
	// Clamped multiplier [-9, 9].
	if v, err := ConvertEnergyWhWithMultiplier("1", "Wh", 99); err != nil || v != 1000000000 {
		t.Fatalf("clamped +99 multiplier = %d, %v", v, err)
	}
	if v, err := ConvertEnergyWhWithMultiplier("1000000000", "Wh", -99); err != nil || v != 1 {
		t.Fatalf("clamped -99 multiplier = %d, %v", v, err)
	}

	// PowerKW half-up rounding vs truncation (11040500 mW -> 11.041 kW).
	raw := []byte(`[2,"p1","MeterValues",{"connectorId":1,"meterValue":[{"timestamp":"2026-12-09T23:40:04Z","sampledValue":[{"value":"11040500","measurand":"Power.Active.Import","unit":"mW"}]}]}]`)
	msg, err := ParseMessage(raw)
	if err != nil {
		t.Fatal(err)
	}
	nf, err := NormalizeCall(Version16, msg)
	if err != nil {
		t.Fatal(err)
	}
	if nf.Metrics.PowerActiveImportMw != 11040500 || nf.Metrics.PowerKW != "11.041" {
		t.Fatalf("PowerKW = %q (%d mW), want 11.041", nf.Metrics.PowerKW, nf.Metrics.PowerActiveImportMw)
	}
}

func TestMultiPhaseStopTransactionAndLatestTimestamp(t *testing.T) {
	// Unphased + L1/L2/L3=0 preserves unphased.
	rawUnphased := []byte(`[2,"m1","MeterValues",{"connectorId":1,"meterValue":[{"timestamp":"2026-12-09T23:10:00Z","sampledValue":[{"value":"7360","measurand":"Power.Active.Import","unit":"W"},{"value":"3680","measurand":"Power.Active.Import","phase":"L1","unit":"W"},{"value":"3680","measurand":"Power.Active.Import","phase":"L2","unit":"W"},{"value":"0","measurand":"Power.Active.Import","phase":"L3","unit":"W"},{"value":"32","measurand":"Current.Import","unit":"A"},{"value":"0","measurand":"Current.Import","phase":"L3","unit":"A"}]}]}]`)
	m1, err := ParseMessage(rawUnphased)
	if err != nil {
		t.Fatal(err)
	}
	nf1, err := NormalizeCall(Version16, m1)
	if err != nil {
		t.Fatal(err)
	}
	if nf1.Metrics.PowerActiveImportMw != 7360000 || nf1.Metrics.CurrentImportMa != 32000 {
		t.Fatalf("unphased preference failed: power=%d current=%d", nf1.Metrics.PowerActiveImportMw, nf1.Metrics.CurrentImportMa)
	}

	// Phased-only sums power across distinct phases and takes max for current/voltage/frequency.
	rawPhased := []byte(`[2,"m2","MeterValues",{"connectorId":1,"meterValue":[{"timestamp":"2026-12-09T23:10:00Z","sampledValue":[{"value":"3680","measurand":"Power.Active.Import","phase":"L1","unit":"W"}]},{"timestamp":"2026-12-09T23:15:00Z","sampledValue":[{"value":"3680","measurand":"Power.Active.Import","phase":"L2","unit":"W"},{"value":"0","measurand":"Power.Active.Import","phase":"L3","unit":"W"},{"value":"16","measurand":"Current.Import","phase":"L1","unit":"A"},{"value":"0","measurand":"Current.Import","phase":"L3","unit":"A"},{"value":"232","measurand":"Voltage","phase":"L1","unit":"V"},{"value":"0","measurand":"Voltage","phase":"L3","unit":"V"},{"value":"50","measurand":"Frequency","phase":"L1","unit":"Hz"},{"value":"0","measurand":"Frequency","phase":"L3","unit":"Hz"}]}]}]`)
	m2, err := ParseMessage(rawPhased)
	if err != nil {
		t.Fatal(err)
	}
	nf2, err := NormalizeCall(Version16, m2)
	if err != nil {
		t.Fatal(err)
	}
	if nf2.Metrics.PowerActiveImportMw != 7360000 || nf2.Metrics.CurrentImportMa != 16000 || nf2.Metrics.VoltageMv != 232000 || nf2.Metrics.FrequencyMhz != 50000 {
		t.Fatalf("phased aggregation failed: %+v", nf2.Metrics)
	}
	if nf2.ChargerTimestamp != "2026-12-09T23:15:00Z" {
		t.Fatalf("ChargerTimestamp = %q, want latest 2026-12-09T23:15:00Z", nf2.ChargerTimestamp)
	}

	// StopTransaction meterStop must not be clobbered by transactionData.
	rawStop := []byte(`[2,"s1","StopTransaction",{"transactionId":42,"meterStop":15500,"timestamp":"2026-12-09T23:30:00Z","transactionData":[{"timestamp":"2026-12-09T23:00:00Z","sampledValue":[{"value":"1000","context":"Transaction.Begin","measurand":"Energy.Active.Import.Register","unit":"Wh"}]}]}]`)
	ms, err := ParseMessage(rawStop)
	if err != nil {
		t.Fatal(err)
	}
	nfs, err := NormalizeCall(Version16, ms)
	if err != nil {
		t.Fatal(err)
	}
	if nfs.Metrics.EnergyRegisterWh != 15500 {
		t.Fatalf("StopTransaction EnergyRegisterWh = %d, want 15500", nfs.Metrics.EnergyRegisterWh)
	}
}

func TestFramingValidationAndParseMessageForGateway(t *testing.T) {
	// UniqueID > 36 rejected, but ParseMessageForGateway returns extracted UniqueID and TypeID.
	longID := "1234567890123456789012345678901234567"
	_, uid, tid, err := ParseMessageForGateway([]byte(`[2,"` + longID + `","Heartbeat",{}]`))
	if !errors.Is(err, ErrInvalidFrame) || uid != longID || tid != MessageTypeCall {
		t.Fatalf("long uniqueId: uid=%q tid=%d err=%v", uid, tid, err)
	}

	// Non-object payload rejected while preserving UniqueID.
	_, uid, tid, err = ParseMessageForGateway([]byte(`[2,"u-arr","BootNotification",[1,2,3]]`))
	var pe *ParseError
	if !errors.Is(err, ErrInvalidFrame) || !errors.As(err, &pe) || uid != "u-arr" || tid != MessageTypeCall || pe.Code != "FormationViolation" {
		t.Fatalf("array payload: uid=%q tid=%d pe=%+v err=%v", uid, tid, pe, err)
	}

	// Unsupported TypeID returns ErrUnsupportedTypeID + UniqueID.
	_, uid, tid, err = ParseMessageForGateway([]byte(`[9,"u-bad","Heartbeat",{}]`))
	if !errors.Is(err, ErrUnsupportedTypeID) || uid != "u-bad" || tid != 9 {
		t.Fatalf("bad typeId: uid=%q tid=%d err=%v", uid, tid, err)
	}

	// Non-string ErrorDescription rejected.
	if _, err := ParseMessage([]byte(`[4,"u1","GenericError",123,{}]`)); !errors.Is(err, ErrInvalidFrame) {
		t.Fatalf("expected ErrInvalidFrame for int errorDescription, got %v", err)
	}

	// Null payload and 4-element CALLERROR record quirks.
	mNull, err := ParseMessage([]byte(`[2,"q1","Heartbeat",null]`))
	if err != nil || string(mNull.Payload) != `{}` || !slices.Contains(mNull.QuirksRepaired, "coerced_null_payload") {
		t.Fatalf("null payload quirk failed: %+v err=%v", mNull, err)
	}
	m4, err := ParseMessage([]byte(`[4,"q2","GenericError","busy"]`))
	if err != nil || string(m4.ErrorDetails) != `{}` || !slices.Contains(m4.QuirksRepaired, "coerced_4elem_callerror") {
		t.Fatalf("4-elem CALLERROR quirk failed: %+v err=%v", m4, err)
	}
}

func TestApplyMeterValuesRegisterPhaseContextOrderingAndIntervalSum(t *testing.T) {
	// 1. 3-phase MeterValues where unphased total register is 12000 Wh followed by phase L3 = 0 Wh -> 12000 Wh.
	rawPhase := []byte(`[2,"ph1","MeterValues",{"connectorId":1,"transactionId":9,"meterValue":[{"timestamp":"2026-12-10T10:00:00Z","sampledValue":[{"value":"12000","measurand":"Energy.Active.Import.Register","unit":"Wh"},{"value":"4000","measurand":"Energy.Active.Import.Register","phase":"L1","unit":"Wh"},{"value":"8000","measurand":"Energy.Active.Import.Register","phase":"L2","unit":"Wh"},{"value":"0","measurand":"Energy.Active.Import.Register","phase":"L3","unit":"Wh"}]}]}]`)
	mPhase, err := ParseMessage(rawPhase)
	if err != nil {
		t.Fatal(err)
	}
	nfPhase, err := NormalizeCall(Version16, mPhase)
	if err != nil {
		t.Fatal(err)
	}
	if !nfPhase.Metrics.HasEnergyRegister || nfPhase.Metrics.EnergyRegisterWh != 12000 {
		t.Fatalf("EnergyRegisterWh = %d (has=%v), want 12000", nfPhase.Metrics.EnergyRegisterWh, nfPhase.Metrics.HasEnergyRegister)
	}

	// 2. Unsorted TransactionEvent(Ended) with Transaction.End before Transaction.Begin -> 15000 Wh.
	rawEnded := []byte(`[2,"txe1","TransactionEvent",{"eventType":"Ended","timestamp":"2026-12-10T10:30:05Z","evse":{"id":1,"connectorId":1},"transactionInfo":{"transactionId":"tx-order"},"meterValue":[{"timestamp":"2026-12-10T10:30:00Z","sampledValue":[{"value":"15000","context":"Transaction.End","measurand":"Energy.Active.Import.Register","unit":"Wh"}]},{"timestamp":"2026-12-10T10:00:00Z","sampledValue":[{"value":"10000","context":"Transaction.Begin","measurand":"Energy.Active.Import.Register","unit":"Wh"}]}]}]`)
	mEnded, err := ParseMessage(rawEnded)
	if err != nil {
		t.Fatal(err)
	}
	nfEnded, err := NormalizeCall(Version201, mEnded)
	if err != nil {
		t.Fatal(err)
	}
	if !nfEnded.Metrics.HasEnergyRegister || nfEnded.Metrics.EnergyRegisterWh != 15000 {
		t.Fatalf("TransactionEvent Ended EnergyRegisterWh = %d (has=%v), want 15000", nfEnded.Metrics.EnergyRegisterWh, nfEnded.Metrics.HasEnergyRegister)
	}

	// 3. Unsorted multi-timestamp MeterValues (10:15 before 10:05) -> latest 5000 Wh.
	rawUnsorted := []byte(`[2,"mv1","MeterValues",{"connectorId":1,"transactionId":10,"meterValue":[{"timestamp":"2026-12-10T10:15:00Z","sampledValue":[{"value":"5000","measurand":"Energy.Active.Import.Register","unit":"Wh"}]},{"timestamp":"2026-12-10T10:05:00Z","sampledValue":[{"value":"2000","measurand":"Energy.Active.Import.Register","unit":"Wh"}]}]}]`)
	mUnsorted, err := ParseMessage(rawUnsorted)
	if err != nil {
		t.Fatal(err)
	}
	nfUnsorted, err := NormalizeCall(Version16, mUnsorted)
	if err != nil {
		t.Fatal(err)
	}
	if nfUnsorted.Metrics.EnergyRegisterWh != 5000 {
		t.Fatalf("unsorted MeterValues EnergyRegisterWh = %d, want 5000", nfUnsorted.Metrics.EnergyRegisterWh)
	}

	// 4. Multi-sample Energy.Active.Import.Interval sums all unphased intervals (500 + 600 + 400 = 1500) and ignores phased duplicates.
	rawInterval := []byte(`[2,"iv1","MeterValues",{"connectorId":1,"transactionId":11,"meterValue":[{"timestamp":"2026-12-10T10:05:00Z","sampledValue":[{"value":"500","measurand":"Energy.Active.Import.Interval","unit":"Wh"},{"value":"500","measurand":"Energy.Active.Import.Interval","phase":"L1","unit":"Wh"}]},{"timestamp":"2026-12-10T10:10:00Z","sampledValue":[{"value":"0.600","measurand":"Energy.Active.Import.Interval","unit":"kWh"}]},{"timestamp":"2026-12-10T10:15:00Z","sampledValue":[{"value":"400","measurand":"Energy.Active.Import.Interval","unit":"Wh"}]}]}]`)
	mInterval, err := ParseMessage(rawInterval)
	if err != nil {
		t.Fatal(err)
	}
	nfInterval, err := NormalizeCall(Version16, mInterval)
	if err != nil {
		t.Fatal(err)
	}
	if !nfInterval.Metrics.HasSessionEnergy || nfInterval.Metrics.SessionEnergyWh != 1500 {
		t.Fatalf("Interval sum SessionEnergyWh = %d (has=%v), want 1500", nfInterval.Metrics.SessionEnergyWh, nfInterval.Metrics.HasSessionEnergy)
	}
}

func TestSoCAndTemperatureMultiplierAndCelciusSpelling(t *testing.T) {
	raw := []byte(`[2,"m2","TransactionEvent",{"eventType":"Updated","timestamp":"2026-12-10T10:00:00Z","evse":{"id":1,"connectorId":1},"transactionInfo":{"transactionId":"tx-temp"},"meterValue":[{"timestamp":"2026-12-10T10:00:00Z","sampledValue":[{"value":"725","measurand":"SoC","unitOfMeasure":{"unit":"Percent","multiplier":-1}},{"value":"254","measurand":"Temperature","unitOfMeasure":{"unit":"Celcius","multiplier":-1}}]}]}]`)
	msg, err := ParseMessage(raw)
	if err != nil {
		t.Fatal(err)
	}
	nf, err := NormalizeCall(Version201, msg)
	if err != nil {
		t.Fatal(err)
	}
	if !nf.Metrics.HasSoC || nf.Metrics.SoCBp != 7250 || nf.Metrics.SoCPct != "72.50" {
		t.Fatalf("SoC with multiplier=-1 got bp=%d pct=%q, want 7250 / 72.50", nf.Metrics.SoCBp, nf.Metrics.SoCPct)
	}
	if !nf.Metrics.HasTemp || nf.Metrics.TempCX100 != 2540 {
		t.Fatalf("Temperature Celcius with multiplier=-1 got %d, want 2540", nf.Metrics.TempCX100)
	}
}

func TestNIT980Fixes(t *testing.T) {
	// 1. OCPP 1.6 string value is valid schema (no coerced_string_measurand), SignedData string is not flagged either,
	// whereas OCPP 1.6 numeric value records coerced_numeric_measurand and OCPP 2.0.1 string value records coerced_string_measurand.
	raw16Str := []byte(`[2,"m1","MeterValues",{"connectorId":1,"meterValue":[{"timestamp":"2026-12-09T23:02:00Z","sampledValue":[{"value":"1500","measurand":"Energy.Active.Import.Register","unit":"Wh"},{"value":"OCMF|{\"FV\":\"1.0\"}|{}","measurand":"Energy.Active.Import.Register","format":"SignedData"}]}]}]`)
	msg16Str, err := ParseMessage(raw16Str)
	if err != nil {
		t.Fatal(err)
	}
	nf16Str, err := NormalizeCall(Version16, msg16Str)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(nf16Str.QuirksRepaired, "coerced_string_measurand") {
		t.Fatalf("OCPP 1.6 string measurand must not flag coerced_string_measurand: %v", nf16Str.QuirksRepaired)
	}

	raw16Num := []byte(`[2,"m2","MeterValues",{"connectorId":1,"meterValue":[{"timestamp":"2026-12-09T23:02:00Z","sampledValue":[{"value":1500,"measurand":"Energy.Active.Import.Register","unit":"Wh"}]}]}]`)
	msg16Num, _ := ParseMessage(raw16Num)
	nf16Num, err := NormalizeCall(Version16, msg16Num)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(nf16Num.QuirksRepaired, "coerced_numeric_measurand") {
		t.Fatalf("expected coerced_numeric_measurand for OCPP 1.6 numeric value, got %v", nf16Num.QuirksRepaired)
	}

	// 2. RFC3339 offset/lowercase-z timestamps must not trigger repaired_non_iso_timestamp; space+TZ must repair; sub-second order preserved.
	for _, ts := range []string{"2026-12-09T18:40:04-05:00", "2026-12-09T23:40:04+00:00", "2026-12-09T23:40:04z"} {
		norm, repaired, err := RepairTimestamp(ts)
		if err != nil || repaired || norm != "2026-12-09T23:40:04Z" {
			t.Fatalf("RepairTimestamp(%q) = (%q, %v, %v), want (2026-12-09T23:40:04Z, false, nil)", ts, norm, repaired, err)
		}
	}
	for _, ts := range []string{"2026-12-09 23:40:04Z", "2026-12-09 23:40:04z", "2026-12-09 23:40:04+01:00"} {
		norm, repaired, err := RepairTimestamp(ts)
		if err != nil || !repaired || norm == "" {
			t.Fatalf("RepairTimestamp(%q) = (%q, %v, %v), want repaired=true", ts, norm, repaired, err)
		}
	}

	rawSubSec := []byte(`[2,"ss1","MeterValues",{"connectorId":1,"meterValue":[{"timestamp":"2026-12-09T23:40:05.900Z","sampledValue":[{"value":"1010","measurand":"Energy.Active.Import.Register","unit":"Wh"}]},{"timestamp":"2026-12-09T23:40:05.100Z","sampledValue":[{"value":"1000","measurand":"Energy.Active.Import.Register","unit":"Wh"}]}]}]`)
	msgSub, _ := ParseMessage(rawSubSec)
	nfSub, err := NormalizeCall(Version16, msgSub)
	if err != nil {
		t.Fatal(err)
	}
	if nfSub.Metrics.EnergyRegisterWh != 1010 {
		t.Fatalf("sub-second latest EnergyRegisterWh = %d, want 1010", nfSub.Metrics.EnergyRegisterWh)
	}

	// 3. Hertz unit and Fahrenheit rounding + overflow safety.
	if f, err := ConvertFrequencyMillihertz("50.05", "Hertz"); err != nil || f != 50050 {
		t.Fatalf("ConvertFrequencyMillihertz(Hertz) = %d, %v", f, err)
	}
	if tc, err := ConvertTempCx100("32.5", "Fahrenheit"); err != nil || tc != 28 {
		t.Fatalf("ConvertTempCx100(32.5 F) = %d, want 28, err=%v", tc, err)
	}
	if tc, err := ConvertTempCx100("92233720368547758", "Fahrenheit"); err != nil || tc < 0 {
		t.Fatalf("ConvertTempCx100(large F) = %d, %v", tc, err)
	}

	// 4. Interval & phased power sums do not wrap negative on overflow.
	rawOvf := []byte(`[2,"ov1","MeterValues",{"connectorId":1,"meterValue":[{"timestamp":"2026-12-09T23:40:05Z","sampledValue":[{"value":"9223372036854775000","measurand":"Energy.Active.Import.Interval","unit":"Wh"},{"value":"5000","measurand":"Energy.Active.Import.Interval","unit":"Wh"},{"value":"9223372036854775000","measurand":"Power.Active.Import","phase":"L1","unit":"mW"},{"value":"5000","measurand":"Power.Active.Import","phase":"L2","unit":"mW"}]}]}]`)
	msgOvf, _ := ParseMessage(rawOvf)
	nfOvf, err := NormalizeCall(Version16, msgOvf)
	if err != nil {
		t.Fatal(err)
	}
	if nfOvf.Metrics.SessionEnergyWh < 0 || nfOvf.Metrics.PowerActiveImportMw < 0 {
		t.Fatalf("overflow wrapped negative: session=%d power=%d", nfOvf.Metrics.SessionEnergyWh, nfOvf.Metrics.PowerActiveImportMw)
	}

	// 5. BuildCall* validates uniqueId 1..36 and rejects non-object payloads.
	longID := "1234567890123456789012345678901234567"
	if _, err := BuildCall(longID, "Heartbeat", nil); err == nil {
		t.Fatal("expected BuildCall to reject >36 char uniqueId")
	}
	if _, err := BuildCallResult("", nil); err == nil {
		t.Fatal("expected BuildCallResult to reject empty uniqueId")
	}
	if _, err := BuildCallError(longID, "GenericError", "d", nil); err == nil {
		t.Fatal("expected BuildCallError to reject >36 char uniqueId")
	}
	if _, err := BuildCall("u1", "Heartbeat", []int{1, 2}); err == nil {
		t.Fatal("expected BuildCall to reject array payload")
	}
	if _, err := BuildCallResult("u1", "string-payload"); err == nil {
		t.Fatal("expected BuildCallResult to reject string payload")
	}
	if _, err := BuildCallError("u1", "GenericError", "d", []string{"bad"}); err == nil {
		t.Fatal("expected BuildCallError to reject array details")
	}
}
