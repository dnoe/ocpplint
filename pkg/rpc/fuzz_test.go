package rpc

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"
)

func FuzzParseMessageAndGateway(f *testing.F) {
	f.Add([]byte(`[2,"1","Heartbeat",{}]`))
	f.Add([]byte(`[2,"msg_1092","TransactionEvent",{"eventType":"Updated","timestamp":"2026-12-09 23:40:04","seqNo":18,"evse":{"id":"1","connectorId":1},"transactionInfo":{"transactionId":"tx_88412"},"meterValue":[{"timestamp":"2026-12-09 23:40:04","sampledValue":[{"value":"4821.540","measurand":"Energy.Active.Import.Register","unit":"kWh"},{"value":"11.04","measurand":"Power.Active.Import","unit":"kW"}]}]}]`))
	f.Add([]byte(`[3,"1",{"status":"Accepted","currentTime":"2026-12-09T23:00:00Z","interval":300}]`))
	f.Add([]byte(`[4,"err1","FormationViolation","bad",{"detail":"x"}]`))
	f.Add([]byte(`[4,"err2","InternalError","oops"]`))
	f.Add([]byte(`["2",123,"StartTransaction",null]`))
	f.Add([]byte(`{"not":"an array"}`))
	f.Add([]byte(`[9,"u1","X",{}]`))
	f.Add([]byte(`[2,"` + strings.Repeat("a", 40) + `","Heartbeat",{}]`))

	f.Fuzz(func(t *testing.T, raw []byte) {
		if len(raw) > 64*1024 {
			return
		}
		msg, uid, typeID, err := ParseMessageForGateway(raw)
		msg2, err2 := ParseMessage(raw)
		if (err == nil) != (err2 == nil) {
			t.Fatalf("ParseMessageForGateway vs ParseMessage error mismatch: %v vs %v", err, err2)
		}
		if err != nil {
			if msg != nil {
				t.Fatalf("non-nil msg on error %v", err)
			}
			// If uniqueId exceeded 36 chars or typeId was unsupported, gateway metadata should still reflect it when extractable.
			_ = uid
			_ = typeID
			return
		}
		if msg == nil || msg2 == nil {
			t.Fatal("nil msg with nil error")
		}
		if msg.UniqueID == "" || len(msg.UniqueID) > 36 {
			t.Fatalf("accepted invalid UniqueID %q (len=%d)", msg.UniqueID, len(msg.UniqueID))
		}
		if msg.UniqueID != uid || msg.TypeID != typeID {
			t.Fatalf("gateway metadata mismatch: got (%q,%d) want (%q,%d)", uid, typeID, msg.UniqueID, msg.TypeID)
		}

		switch msg.TypeID {
		case MessageTypeCall:
			_ = DetectVersion(VersionUnknown, msg.Action, msg.Payload)
			nf, nerr := NormalizeCall(VersionUnknown, msg)
			if nerr == nil && nf != nil {
				if nf.UniqueID != msg.UniqueID || nf.Action != msg.Action {
					t.Fatalf("NormalizeCall altered identity: (%q,%q) vs (%q,%q)", nf.UniqueID, nf.Action, msg.UniqueID, msg.Action)
				}
			}
			rebuilt, berr := BuildCall(msg.UniqueID, msg.Action, msg.Payload)
			if berr == nil {
				rt, rerr := ParseMessage(rebuilt)
				if rerr != nil {
					t.Fatalf("BuildCall output failed ParseMessage: %v (%s)", rerr, rebuilt)
				}
				if rt.UniqueID != msg.UniqueID || rt.Action != msg.Action {
					t.Fatalf("BuildCall round-trip mismatch: (%q,%q) vs (%q,%q)", rt.UniqueID, rt.Action, msg.UniqueID, msg.Action)
				}
			}
		case MessageTypeCallResult:
			rebuilt, berr := BuildCallResult(msg.UniqueID, msg.Payload)
			if berr == nil {
				if _, rerr := ParseMessage(rebuilt); rerr != nil {
					t.Fatalf("BuildCallResult output failed ParseMessage: %v (%s)", rerr, rebuilt)
				}
			}
		case MessageTypeCallError:
			rebuilt, berr := BuildCallError(msg.UniqueID, msg.ErrorCode, msg.ErrorDescription, msg.ErrorDetails)
			if berr == nil {
				if _, rerr := ParseMessage(rebuilt); rerr != nil {
					t.Fatalf("BuildCallError output failed ParseMessage: %v (%s)", rerr, rebuilt)
				}
			}
		default:
			t.Fatalf("accepted unsupported TypeID %d", msg.TypeID)
		}

		// Ensure Message marshals cleanly as JSON without error.
		if b, merr := json.Marshal(msg); merr != nil || !json.Valid(b) {
			t.Fatalf("Message JSON marshal invalid: %v", merr)
		}
	})
}

func FuzzRepairTimestamp(f *testing.F) {
	f.Add("2026-12-09T23:40:05Z")
	f.Add("2026-12-09T23:40:05.123456Z")
	f.Add("2026-12-09 23:40:04")
	f.Add("2026/01/02 15:04:05")
	f.Add("2026-12-09T23:40:04-0500")
	f.Add("20261209234004")
	f.Add("")
	f.Add("not-a-timestamp")

	f.Fuzz(func(t *testing.T, raw string) {
		norm1, _, err := RepairTimestamp(raw)
		if err != nil {
			return
		}
		parsed, perr := time.Parse(time.RFC3339, norm1)
		if perr != nil {
			t.Fatalf("RepairTimestamp(%q) returned non-RFC3339 %q: %v", raw, norm1, perr)
		}
		if parsed.Location() != time.UTC && !strings.HasSuffix(norm1, "Z") {
			t.Fatalf("RepairTimestamp(%q) returned non-UTC %q", raw, norm1)
		}
		norm2, repaired2, err2 := RepairTimestamp(norm1)
		if err2 != nil || norm2 != norm1 || repaired2 {
			t.Fatalf("RepairTimestamp not idempotent: %q -> %q -> (%q, repaired=%v, err=%v)", raw, norm1, norm2, repaired2, err2)
		}
	})
}

func FuzzConvertEnergyWh(f *testing.F) {
	f.Add("4821.540", "kWh", 0)
	f.Add("100", "Wh", 3)
	f.Add("1.5", "MWh", -3)
	f.Add("9223372036854775807", "Wh", 0)
	f.Add("9223372036854775808", "Wh", 0)
	f.Add("-9223372036854775808", "Wh", 0)
	f.Add("-0", "Wh", 0)
	f.Add(".5", "kWh", 0)
	f.Add("1e30", "Wh", 0)
	f.Add("NaN", "Wh", 0)
	f.Add("100", "F", 0)

	f.Fuzz(func(t *testing.T, valStr, unit string, mult int) {
		if len(valStr) > 128 || len(unit) > 32 {
			return
		}
		v1, err1 := ConvertEnergyWhWithMultiplier(valStr, unit, mult)
		v2, err2 := ConvertEnergyWhWithMultiplier(valStr, unit, mult)
		if (err1 == nil) != (err2 == nil) || v1 != v2 {
			t.Fatalf("non-deterministic ConvertEnergyWhWithMultiplier(%q,%q,%d)", valStr, unit, mult)
		}
		if mult == 0 {
			ve, eerr := ConvertEnergyWh(valStr, unit)
			if (eerr == nil) != (err1 == nil) || ve != v1 {
				t.Fatalf("ConvertEnergyWh mismatch with mult=0")
			}
		}
		// Reject huge overflow strings like 10^25.
		if strings.TrimSpace(valStr) == "99999999999999999999999999" && err1 == nil {
			t.Fatalf("accepted overflowing decimal %q", valStr)
		}

		// Also exercise power, current, voltage, frequency, SoC, and temperature converters for overflow/panic.
		_, _ = ConvertPowerMilliwattsWithMultiplier(valStr, unit, mult)
		_, _ = ConvertCurrentMilliampsWithMultiplier(valStr, unit, mult)
		_, _ = ConvertVoltageMillivoltsWithMultiplier(valStr, unit, mult)
		_, _ = ConvertFrequencyMillihertzWithMultiplier(valStr, unit, mult)
		_, _ = ConvertSoCBasisPointsWithMultiplier(valStr, unit, mult)
		_, _ = ConvertTempCx100WithMultiplier(valStr, unit, mult)
		_ = FormatScaled(v1, mult%20)
		_ = FormatScaled(math.MinInt64, 2)
	})
}
