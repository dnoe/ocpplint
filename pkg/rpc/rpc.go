// Package rpc implements zero-dependency, zero-float OCPP-J 1.6 and 2.0.1
// JSON-RPC framing, lenient hardware-quirk normalization, and fixed-point int64 unit conversions.
package rpc

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Version identifies an OCPP-J protocol dialect.
type Version string

const (
	VersionUnknown Version = ""
	Version16      Version = "1.6"
	Version201     Version = "2.0.1"
)

// OCPP-J MessageTypeId constants.
const (
	MessageTypeCall       = 2
	MessageTypeCallResult = 3
	MessageTypeCallError  = 4
)

var (
	ErrInvalidFrame      = errors.New("rpc: invalid OCPP-J frame")
	ErrUnsupportedTypeID = errors.New("rpc: unsupported MessageTypeId")
)

// Message represents a decoded OCPP-J CALL, CALLRESULT, or CALLERROR frame.
type Message struct {
	TypeID           int             `json:"type_id"`
	UniqueID         string          `json:"unique_id"`
	Action           string          `json:"action,omitempty"`
	Payload          json.RawMessage `json:"payload,omitempty"`
	ErrorCode        string          `json:"error_code,omitempty"`
	ErrorDescription string          `json:"error_description,omitempty"`
	ErrorDetails     json.RawMessage `json:"error_details,omitempty"`
	RawFrame         json.RawMessage `json:"raw_frame,omitempty"`
	QuirksRepaired   []string        `json:"quirks_repaired,omitempty"`
}

// Metrics holds exact int64 fixed-point electrical and session measurements (zero floats).
type Metrics struct {
	HasEnergyRegister   bool   `json:"-"`
	EnergyRegisterWh    int64  `json:"energy_register_wh,omitempty"`
	HasSessionEnergy    bool   `json:"-"`
	SessionEnergyWh     int64  `json:"session_energy_wh,omitempty"`
	HasPowerActive      bool   `json:"-"`
	PowerActiveImportMw int64  `json:"power_active_import_mw,omitempty"`
	PowerKW             string `json:"power_kw,omitempty"`
	HasCurrentImport    bool   `json:"-"`
	CurrentImportMa     int64  `json:"current_import_ma,omitempty"`
	HasVoltage          bool   `json:"-"`
	VoltageMv           int64  `json:"voltage_mv,omitempty"`
	HasFrequency        bool   `json:"-"`
	FrequencyMhz        int64  `json:"frequency_mhz,omitempty"`
	HasSoC              bool   `json:"-"`
	SoCBp               int64  `json:"soc_bp,omitempty"`
	SoCPct              string `json:"soc_pct,omitempty"`
	HasTemp             bool   `json:"-"`
	TempCX100           int64  `json:"temp_c_x100,omitempty"`
}

// NormalizedFrame captures the protocol-normalized attributes of one OCPP-J CALL.
type NormalizedFrame struct {
	OCPPVersion      Version         `json:"ocpp_version"`
	Action           string          `json:"action"`
	UniqueID         string          `json:"unique_id"`
	EventType        string          `json:"event_type"`
	EVSEID           int             `json:"evse_id,omitempty"`
	ConnectorID      int             `json:"connector_id,omitempty"`
	TransactionID    string          `json:"transaction_id,omitempty"`
	ChargerTimestamp string          `json:"charger_timestamp,omitempty"`
	OfflineReplay    bool            `json:"offline_replay"`
	Status           string          `json:"status,omitempty"`
	ErrorCode        string          `json:"error_code,omitempty"`
	VendorErrorCode  string          `json:"vendor_error_code,omitempty"`
	IDTag            string          `json:"id_tag,omitempty"`
	IDTokenType      string          `json:"id_token_type,omitempty"`
	StopReason       string          `json:"stop_reason,omitempty"`
	HeartbeatSec     int64           `json:"heartbeat_interval_sec,omitempty"`
	Metrics          Metrics         `json:"metrics"`
	QuirksRepaired   []string        `json:"quirks_repaired,omitempty"`
	RawFrame         json.RawMessage `json:"raw_frame,omitempty"`
}

// ParseMessage decodes a raw OCPP-J JSON array without using floating-point numbers.
func ParseMessage(raw []byte) (*Message, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return nil, ErrInvalidFrame
	}

	var elems []json.RawMessage
	if err := json.Unmarshal(trimmed, &elems); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidFrame, err)
	}
	if len(elems) < 3 {
		return nil, fmt.Errorf("%w: expected at least 3 elements, got %d", ErrInvalidFrame, len(elems))
	}

	typeID, coercedType, err := parseIntLenient(elems[0])
	if err != nil {
		return nil, fmt.Errorf("%w: messageTypeId: %v", ErrInvalidFrame, err)
	}
	var quirks []string
	if coercedType {
		quirks = append(quirks, "coerced_string_message_type_id")
	}

	var uniqueID string
	if err := json.Unmarshal(elems[1], &uniqueID); err != nil {
		// Lenient fallback for numeric uniqueId quirk.
		if n, _, err2 := parseIntLenient(elems[1]); err2 == nil {
			uniqueID = strconv.FormatInt(n, 10)
			quirks = append(quirks, "coerced_numeric_unique_id")
		} else {
			return nil, fmt.Errorf("%w: uniqueId: %v", ErrInvalidFrame, err)
		}
	}
	if uniqueID == "" {
		return nil, fmt.Errorf("%w: empty uniqueId", ErrInvalidFrame)
	}

	msg := &Message{
		TypeID:         int(typeID),
		UniqueID:       uniqueID,
		RawFrame:       json.RawMessage(append([]byte(nil), trimmed...)),
		QuirksRepaired: quirks,
	}

	switch msg.TypeID {
	case MessageTypeCall:
		if len(elems) != 4 {
			return nil, fmt.Errorf("%w: CALL requires 4 elements, got %d", ErrInvalidFrame, len(elems))
		}
		if err := json.Unmarshal(elems[2], &msg.Action); err != nil || strings.TrimSpace(msg.Action) == "" {
			return nil, fmt.Errorf("%w: invalid action", ErrInvalidFrame)
		}
		msg.Payload = normalizeJSONObject(elems[3])
	case MessageTypeCallResult:
		if len(elems) != 3 {
			return nil, fmt.Errorf("%w: CALLRESULT requires 3 elements, got %d", ErrInvalidFrame, len(elems))
		}
		msg.Payload = normalizeJSONObject(elems[2])
	case MessageTypeCallError:
		if len(elems) < 4 || len(elems) > 5 {
			return nil, fmt.Errorf("%w: CALLERROR requires 4 or 5 elements, got %d", ErrInvalidFrame, len(elems))
		}
		if err := json.Unmarshal(elems[2], &msg.ErrorCode); err != nil || msg.ErrorCode == "" {
			return nil, fmt.Errorf("%w: invalid errorCode", ErrInvalidFrame)
		}
		if err := json.Unmarshal(elems[3], &msg.ErrorDescription); err != nil {
			msg.ErrorDescription = ""
		}
		if len(elems) == 5 {
			msg.ErrorDetails = normalizeJSONObject(elems[4])
		} else {
			msg.ErrorDetails = json.RawMessage(`{}`)
		}
	default:
		return nil, fmt.Errorf("%w: %d", ErrUnsupportedTypeID, msg.TypeID)
	}
	return msg, nil
}

func normalizeJSONObject(raw json.RawMessage) json.RawMessage {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || bytes.Equal(t, []byte("null")) {
		return json.RawMessage(`{}`)
	}
	return json.RawMessage(append([]byte(nil), t...))
}

// BuildCall builds an OCPP-J CALL frame [2, uniqueId, action, payload].
func BuildCall(uniqueID, action string, payload any) ([]byte, error) {
	pRaw, err := marshalPayload(payload)
	if err != nil {
		return nil, err
	}
	return json.Marshal([]any{MessageTypeCall, uniqueID, action, pRaw})
}

// BuildCallResult builds an OCPP-J CALLRESULT frame [3, uniqueId, payload].
func BuildCallResult(uniqueID string, payload any) ([]byte, error) {
	pRaw, err := marshalPayload(payload)
	if err != nil {
		return nil, err
	}
	return json.Marshal([]any{MessageTypeCallResult, uniqueID, pRaw})
}

// BuildCallError builds an OCPP-J CALLERROR frame [4, uniqueId, errorCode, errorDescription, errorDetails].
func BuildCallError(uniqueID, errorCode, errorDescription string, details any) ([]byte, error) {
	dRaw, err := marshalPayload(details)
	if err != nil {
		return nil, err
	}
	return json.Marshal([]any{MessageTypeCallError, uniqueID, errorCode, errorDescription, dRaw})
}

func marshalPayload(v any) (json.RawMessage, error) {
	if v == nil {
		return json.RawMessage(`{}`), nil
	}
	if r, ok := v.(json.RawMessage); ok {
		return normalizeJSONObject(r), nil
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	return normalizeJSONObject(b), nil
}

// DetectVersion infers OCPP 1.6 vs 2.0.1 from action name and payload shape.
func DetectVersion(hint Version, action string, payload json.RawMessage) Version {
	if hint == Version16 || hint == Version201 {
		return hint
	}
	switch action {
	case "TransactionEvent", "RequestStartTransaction", "RequestStopTransaction", "SetVariables", "GetVariables", "NotifyEvent", "SecurityEventNotification":
		return Version201
	case "StartTransaction", "StopTransaction", "RemoteStartTransaction", "RemoteStopTransaction", "MeterValues":
		return Version16
	}
	if len(payload) > 0 {
		var m map[string]json.RawMessage
		if json.Unmarshal(payload, &m) == nil {
			if _, ok := m["chargingStation"]; ok {
				return Version201
			}
			if _, ok := m["evseId"]; ok {
				return Version201
			}
			if _, ok := m["idToken"]; ok {
				return Version201
			}
			if _, ok := m["idTag"]; ok {
				return Version16
			}
			if _, ok := m["chargePointVendor"]; ok {
				return Version16
			}
		}
	}
	return Version16
}

// NormalizeCall parses an OCPP-J CALL message into a canonical NormalizedFrame,
// repairing common charger firmware quirks without floating-point arithmetic.
func NormalizeCall(hint Version, msg *Message) (*NormalizedFrame, error) {
	if msg == nil || msg.TypeID != MessageTypeCall {
		return nil, fmt.Errorf("%w: expected CALL message", ErrInvalidFrame)
	}
	ver := DetectVersion(hint, msg.Action, msg.Payload)
	nf := &NormalizedFrame{
		OCPPVersion:    ver,
		Action:         msg.Action,
		UniqueID:       msg.UniqueID,
		QuirksRepaired: append([]string(nil), msg.QuirksRepaired...),
		RawFrame:       msg.RawFrame,
	}

	var payload map[string]json.RawMessage
	if err := json.Unmarshal(msg.Payload, &payload); err != nil {
		return nil, fmt.Errorf("%w: payload object: %v", ErrInvalidFrame, err)
	}

	addQuirk := func(q string) {
		for _, existing := range nf.QuirksRepaired {
			if existing == q {
				return
			}
		}
		nf.QuirksRepaired = append(nf.QuirksRepaired, q)
	}

	// Timestamp repair across standard fields.
	for _, k := range []string{"timestamp", "time"} {
		if rawTS, ok := payload[k]; ok {
			var s string
			if json.Unmarshal(rawTS, &s) == nil && strings.TrimSpace(s) != "" {
				normTS, repaired, err := RepairTimestamp(s)
				if err == nil {
					nf.ChargerTimestamp = normTS
					if repaired {
						addQuirk("repaired_non_iso_timestamp")
					}
				}
			}
		}
	}

	switch msg.Action {
	case "BootNotification":
		nf.EventType = "charger.booted"
	case "Heartbeat":
		nf.EventType = "charger.heartbeat"
	case "Authorize":
		nf.EventType = "authorization.requested"
		if rawTag, ok := payload["idTag"]; ok {
			nf.IDTag = unquoteString(rawTag)
			nf.IDTokenType = "ISO14443"
		} else if rawTok, ok := payload["idToken"]; ok {
			var tok struct {
				IDToken string `json:"idToken"`
				Type    string `json:"type"`
			}
			if json.Unmarshal(rawTok, &tok) == nil {
				nf.IDTag = tok.IDToken
				nf.IDTokenType = tok.Type
			}
		}
	case "StatusNotification":
		nf.EventType = "connector.status_changed"
		nf.ConnectorID = int(extractInt(payload, "connectorId", addQuirk))
		nf.EVSEID = int(extractInt(payload, "evseId", addQuirk))
		if nf.EVSEID == 0 && nf.ConnectorID > 0 {
			nf.EVSEID = nf.ConnectorID
		}
		nf.Status = unquoteString(firstRaw(payload, "status", "connectorStatus"))
		nf.ErrorCode = unquoteString(payload["errorCode"])
		nf.VendorErrorCode = unquoteString(payload["vendorErrorCode"])
		if strings.EqualFold(nf.Status, "Faulted") || (nf.ErrorCode != "" && nf.ErrorCode != "NoError") {
			nf.EventType = "charger.faulted"
		}
	case "StartTransaction":
		nf.EventType = "session.started"
		nf.ConnectorID = int(extractInt(payload, "connectorId", addQuirk))
		nf.EVSEID = nf.ConnectorID
		nf.IDTag = unquoteString(payload["idTag"])
		if v, ok := payload["meterStart"]; ok {
			n, coerced, err := parseIntLenient(v)
			if err == nil {
				nf.Metrics.HasEnergyRegister = true
				nf.Metrics.EnergyRegisterWh = n
				if coerced {
					addQuirk("coerced_string_integer")
				}
			}
		}
	case "StopTransaction":
		nf.EventType = "session.stopped"
		nf.TransactionID = extractIDString(payload["transactionId"], addQuirk)
		nf.IDTag = unquoteString(payload["idTag"])
		nf.StopReason = unquoteString(payload["reason"])
		if v, ok := payload["meterStop"]; ok {
			n, coerced, err := parseIntLenient(v)
			if err == nil {
				nf.Metrics.HasEnergyRegister = true
				nf.Metrics.EnergyRegisterWh = n
				if coerced {
					addQuirk("coerced_string_integer")
				}
			}
		}
		if rawTD, ok := payload["transactionData"]; ok {
			var mvList []meterValueRaw
			if json.Unmarshal(rawTD, &mvList) == nil {
				applyMeterValues(mvList, &nf.Metrics, nf, addQuirk)
			}
		}
	case "MeterValues":
		nf.EventType = "meter.updated"
		nf.ConnectorID = int(extractInt(payload, "connectorId", addQuirk))
		nf.EVSEID = nf.ConnectorID
		nf.TransactionID = extractIDString(payload["transactionId"], addQuirk)
		if rawMV, ok := payload["meterValue"]; ok {
			var mvList []meterValueRaw
			if json.Unmarshal(rawMV, &mvList) == nil {
				applyMeterValues(mvList, &nf.Metrics, nf, addQuirk)
			}
		}
	case "TransactionEvent":
		evType := unquoteString(payload["eventType"])
		switch evType {
		case "Started":
			nf.EventType = "session.started"
		case "Ended":
			nf.EventType = "session.stopped"
		default:
			nf.EventType = "meter.updated"
		}
		if rawOffline, ok := payload["offline"]; ok {
			var b bool
			if json.Unmarshal(rawOffline, &b) == nil {
				nf.OfflineReplay = b
			}
		}
		if rawEVSE, ok := payload["evse"]; ok {
			var evseObj map[string]json.RawMessage
			if json.Unmarshal(rawEVSE, &evseObj) == nil {
				nf.EVSEID = int(extractInt(evseObj, "id", addQuirk))
				nf.ConnectorID = int(extractInt(evseObj, "connectorId", addQuirk))
			}
		}
		if rawTx, ok := payload["transactionInfo"]; ok {
			var txInfo map[string]json.RawMessage
			if json.Unmarshal(rawTx, &txInfo) == nil {
				nf.TransactionID = extractIDString(txInfo["transactionId"], addQuirk)
				nf.StopReason = unquoteString(txInfo["stoppedReason"])
			}
		}
		if rawTok, ok := payload["idToken"]; ok {
			var tok struct {
				IDToken string `json:"idToken"`
				Type    string `json:"type"`
			}
			if json.Unmarshal(rawTok, &tok) == nil {
				nf.IDTag = tok.IDToken
				nf.IDTokenType = tok.Type
			}
		}
		if rawMV, ok := payload["meterValue"]; ok {
			var mvList []meterValueRaw
			if json.Unmarshal(rawMV, &mvList) == nil {
				applyMeterValues(mvList, &nf.Metrics, nf, addQuirk)
			}
		}
	default:
		nf.EventType = "ocpp." + strings.ToLower(msg.Action)
	}

	return nf, nil
}

type meterValueRaw struct {
	Timestamp    string            `json:"timestamp"`
	SampledValue []sampledValueRaw `json:"sampledValue"`
}

type sampledValueRaw struct {
	Value     json.RawMessage `json:"value"`
	Context   string          `json:"context"`
	Measurand string          `json:"measurand"`
	Phase     string          `json:"phase"`
	Location  string          `json:"location"`
	Unit      string          `json:"unit"`
	UnitOfM   *struct {
		Unit       string `json:"unit"`
		Multiplier int    `json:"multiplier"`
	} `json:"unitOfMeasure"`
}

func applyMeterValues(mvList []meterValueRaw, m *Metrics, nf *NormalizedFrame, addQuirk func(string)) {
	for _, mv := range mvList {
		if mv.Timestamp != "" && nf.ChargerTimestamp == "" {
			if normTS, repaired, err := RepairTimestamp(mv.Timestamp); err == nil {
				nf.ChargerTimestamp = normTS
				if repaired {
					addQuirk("repaired_non_iso_timestamp")
				}
			}
		}
		for _, sv := range mv.SampledValue {
			valStr, isStr, ok := rawScalarToString(sv.Value)
			if !ok {
				continue
			}
			if isStr {
				addQuirk("coerced_string_measurand")
			}

			unit := strings.TrimSpace(sv.Unit)
			if unit == "" && sv.UnitOfM != nil {
				unit = strings.TrimSpace(sv.UnitOfM.Unit)
			}
			meas := strings.TrimSpace(sv.Measurand)
			if meas == "" {
				meas = "Energy.Active.Import.Register"
				addQuirk("defaulted_missing_measurand")
			}

			switch meas {
			case "Energy.Active.Import.Register":
				if unit == "" {
					unit = "Wh"
					addQuirk("defaulted_missing_unit")
				}
				if v, err := ConvertEnergyWh(valStr, unit); err == nil {
					m.HasEnergyRegister = true
					m.EnergyRegisterWh = v
				}
			case "Energy.Active.Import.Interval":
				if unit == "" {
					unit = "Wh"
				}
				if v, err := ConvertEnergyWh(valStr, unit); err == nil {
					m.HasSessionEnergy = true
					m.SessionEnergyWh = v
				}
			case "Power.Active.Import":
				if unit == "" {
					unit = "W"
					addQuirk("defaulted_missing_unit")
				}
				if v, err := ConvertPowerMilliwatts(valStr, unit); err == nil {
					m.HasPowerActive = true
					m.PowerActiveImportMw = v
					m.PowerKW = FormatScaled(v/1000, 3)
				}
			case "Current.Import":
				if unit == "" {
					unit = "A"
				}
				if v, err := ConvertCurrentMilliamps(valStr, unit); err == nil {
					m.HasCurrentImport = true
					m.CurrentImportMa = v
				}
			case "Voltage":
				if unit == "" {
					unit = "V"
				}
				if v, err := ConvertVoltageMillivolts(valStr, unit); err == nil {
					m.HasVoltage = true
					m.VoltageMv = v
				}
			case "Frequency":
				if unit == "" {
					unit = "Hz"
				}
				if v, err := ConvertFrequencyMillihertz(valStr, unit); err == nil {
					m.HasFrequency = true
					m.FrequencyMhz = v
				}
			case "SoC":
				if unit == "" {
					unit = "%"
				}
				if v, err := ConvertSoCBasisPoints(valStr, unit); err == nil {
					m.HasSoC = true
					m.SoCBp = v
					m.SoCPct = FormatScaled(v, 2)
				}
			case "Temperature":
				if unit == "" {
					unit = "Celsius"
				}
				if v, err := ConvertTempCx100(valStr, unit); err == nil {
					m.HasTemp = true
					m.TempCX100 = v
				}
			}
		}
	}
}

func rawScalarToString(raw json.RawMessage) (val string, wasString bool, ok bool) {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || bytes.Equal(t, []byte("null")) {
		return "", false, false
	}
	if t[0] == '"' {
		var s string
		if err := json.Unmarshal(t, &s); err != nil {
			return "", false, false
		}
		return strings.TrimSpace(s), true, true
	}
	return string(t), false, true
}

func extractInt(m map[string]json.RawMessage, key string, addQuirk func(string)) int64 {
	raw, ok := m[key]
	if !ok {
		return 0
	}
	n, coerced, err := parseIntLenient(raw)
	if err != nil {
		return 0
	}
	if coerced && addQuirk != nil {
		addQuirk("coerced_string_integer")
	}
	return n
}

func extractIDString(raw json.RawMessage, addQuirk func(string)) string {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || bytes.Equal(t, []byte("null")) {
		return ""
	}
	if t[0] == '"' {
		var s string
		if json.Unmarshal(t, &s) == nil {
			return strings.TrimSpace(s)
		}
	}
	if addQuirk != nil {
		addQuirk("coerced_numeric_transaction_id")
	}
	return string(t)
}

func unquoteString(raw json.RawMessage) string {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || bytes.Equal(t, []byte("null")) {
		return ""
	}
	var s string
	if json.Unmarshal(t, &s) == nil {
		return strings.TrimSpace(s)
	}
	return strings.Trim(string(t), `"`)
}

func firstRaw(m map[string]json.RawMessage, keys ...string) json.RawMessage {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			return v
		}
	}
	return nil
}

func parseIntLenient(raw json.RawMessage) (val int64, coerced bool, err error) {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 {
		return 0, false, errors.New("empty integer")
	}
	if t[0] == '"' {
		var s string
		if err := json.Unmarshal(t, &s); err != nil {
			return 0, false, err
		}
		n, err := ParseDecimalScaled(s, 0)
		if err != nil {
			return 0, false, err
		}
		return n, true, nil
	}
	n, err := ParseDecimalScaled(string(t), 0)
	return n, false, err
}

// RepairTimestamp normalizes non-standard EVSE clock strings into canonical RFC3339 UTC.
func RepairTimestamp(raw string) (normalized string, repaired bool, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false, errors.New("empty timestamp")
	}
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil {
		utc := t.UTC().Format(time.RFC3339)
		return utc, utc != s && !strings.HasSuffix(s, "Z"), nil
	}
	layouts := []string{
		"2006-01-02 15:04:05",
		"2006-01-02T15:04:05",
		"2006/01/02 15:04:05",
		"2006-01-02 15:04:05-0700",
		"2006-01-02T15:04:05-0700",
		"20060102150405",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC().Format(time.RFC3339), true, nil
		}
	}
	return "", false, fmt.Errorf("unrecognized timestamp %q", raw)
}

// ConvertEnergyWh converts an exact decimal string in Wh, kWh, or MWh to int64 Wh.
func ConvertEnergyWh(valStr, unit string) (int64, error) {
	switch strings.ToLower(strings.TrimSpace(unit)) {
	case "", "wh":
		return ParseDecimalScaled(valStr, 0)
	case "kwh":
		return ParseDecimalScaled(valStr, 3)
	case "mwh":
		return ParseDecimalScaled(valStr, 6)
	default:
		return 0, fmt.Errorf("unsupported energy unit %q", unit)
	}
}

// ConvertPowerMilliwatts converts W, kW, or mW to int64 milliwatts.
func ConvertPowerMilliwatts(valStr, unit string) (int64, error) {
	switch strings.ToLower(strings.TrimSpace(unit)) {
	case "", "w":
		return ParseDecimalScaled(valStr, 3)
	case "kw":
		return ParseDecimalScaled(valStr, 6)
	case "mw":
		return ParseDecimalScaled(valStr, 0)
	default:
		return 0, fmt.Errorf("unsupported power unit %q", unit)
	}
}

// ConvertCurrentMilliamps converts A or mA to int64 milliamps.
func ConvertCurrentMilliamps(valStr, unit string) (int64, error) {
	switch strings.ToLower(strings.TrimSpace(unit)) {
	case "", "a":
		return ParseDecimalScaled(valStr, 3)
	case "ma":
		return ParseDecimalScaled(valStr, 0)
	default:
		return 0, fmt.Errorf("unsupported current unit %q", unit)
	}
}

// ConvertVoltageMillivolts converts V or mV to int64 millivolts.
func ConvertVoltageMillivolts(valStr, unit string) (int64, error) {
	switch strings.ToLower(strings.TrimSpace(unit)) {
	case "", "v":
		return ParseDecimalScaled(valStr, 3)
	case "mv":
		return ParseDecimalScaled(valStr, 0)
	default:
		return 0, fmt.Errorf("unsupported voltage unit %q", unit)
	}
}

// ConvertFrequencyMillihertz converts Hz or kHz to int64 millihertz.
func ConvertFrequencyMillihertz(valStr, unit string) (int64, error) {
	switch strings.ToLower(strings.TrimSpace(unit)) {
	case "", "hz":
		return ParseDecimalScaled(valStr, 3)
	case "khz":
		return ParseDecimalScaled(valStr, 6)
	default:
		return 0, fmt.Errorf("unsupported frequency unit %q", unit)
	}
}

// ConvertSoCBasisPoints converts percentage (%) to basis points (0..10000).
func ConvertSoCBasisPoints(valStr, unit string) (int64, error) {
	switch strings.ToLower(strings.TrimSpace(unit)) {
	case "", "%", "percent":
		return ParseDecimalScaled(valStr, 2)
	default:
		return 0, fmt.Errorf("unsupported SoC unit %q", unit)
	}
}

// ConvertTempCx100 converts Celsius, Kelvin, or Fahrenheit to int64 centi-degrees Celsius.
func ConvertTempCx100(valStr, unit string) (int64, error) {
	switch strings.ToLower(strings.TrimSpace(unit)) {
	case "", "c", "celsius", "°c":
		return ParseDecimalScaled(valStr, 2)
	case "k", "kelvin":
		kx100, err := ParseDecimalScaled(valStr, 2)
		if err != nil {
			return 0, err
		}
		return kx100 - 27315, nil
	case "f", "fahrenheit", "°f":
		fx100, err := ParseDecimalScaled(valStr, 2)
		if err != nil {
			return 0, err
		}
		return (fx100 - 3200) * 5 / 9, nil
	default:
		return 0, fmt.Errorf("unsupported temperature unit %q", unit)
	}
}

// FormatScaled converts a fixed-point integer scaled by 10^decimals into a decimal string without floats.
func FormatScaled(val int64, decimals int) string {
	if decimals <= 0 {
		return strconv.FormatInt(val, 10)
	}
	sign := ""
	u := uint64(val)
	if val < 0 {
		sign = "-"
		u = uint64(-val)
	}
	if decimals <= 18 {
		scale := uint64(1)
		for i := 0; i < decimals; i++ {
			scale *= 10
		}
		whole := u / scale
		frac := u % scale
		return fmt.Sprintf("%s%d.%0*d", sign, whole, decimals, frac)
	}
	if decimals > 64 {
		decimals = 64
	}
	digits := strconv.FormatUint(u, 10)
	if len(digits) <= decimals {
		return sign + "0." + strings.Repeat("0", decimals-len(digits)) + digits
	}
	split := len(digits) - decimals
	return sign + digits[:split] + "." + digits[split:]
}

// ParseDecimalScaled parses a base-10 string like "11.040" into integer units * 10^decimals
// without IEEE-754 floating-point math.
func ParseDecimalScaled(s string, decimals int) (int64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, errors.New("empty decimal value")
	}
	if decimals < 0 || decimals > 12 {
		return 0, fmt.Errorf("unsupported scale %d", decimals)
	}
	neg := false
	switch s[0] {
	case '-':
		neg = true
		s = s[1:]
	case '+':
		s = s[1:]
	}
	if s == "" {
		return 0, errors.New("empty decimal digits")
	}

	wholeStr, fracStr, hasDot := strings.Cut(s, ".")
	if hasDot && strings.ContainsRune(fracStr, '.') {
		return 0, errors.New("multiple decimal points")
	}
	if wholeStr == "" && fracStr == "" {
		return 0, errors.New("missing digits")
	}
	for i := 0; i < len(wholeStr); i++ {
		if wholeStr[i] < '0' || wholeStr[i] > '9' {
			return 0, fmt.Errorf("invalid digit %q", wholeStr[i])
		}
	}
	for i := 0; i < len(fracStr); i++ {
		if fracStr[i] < '0' || fracStr[i] > '9' {
			return 0, fmt.Errorf("invalid fractional digit %q", fracStr[i])
		}
	}

	var whole uint64
	if wholeStr != "" {
		w, err := strconv.ParseUint(wholeStr, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("integer overflow: %w", err)
		}
		whole = w
	}

	roundUp := false
	if len(fracStr) > decimals {
		if fracStr[decimals] >= '5' {
			roundUp = true
		}
		fracStr = fracStr[:decimals]
	}
	for len(fracStr) < decimals {
		fracStr += "0"
	}

	var frac uint64
	if fracStr != "" {
		f, err := strconv.ParseUint(fracStr, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("fraction overflow: %w", err)
		}
		frac = f
	}
	scale := uint64(1)
	for i := 0; i < decimals; i++ {
		scale *= 10
	}
	if whole > (uint64(1<<62) / scale) {
		return 0, errors.New("scaled value overflow")
	}
	total := whole*scale + frac
	if roundUp {
		total++
	}
	if total > uint64(1<<63-1) {
		return 0, errors.New("int64 overflow")
	}
	if neg {
		return -int64(total), nil
	}
	return int64(total), nil
}
