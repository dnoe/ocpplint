// Package rpc implements zero-dependency, zero-float OCPP-J 1.6 and 2.0.1
// JSON-RPC framing, lenient hardware-quirk normalization, and fixed-point int64 unit conversions.
package rpc

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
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

// ParseError describes an OCPP-J framing failure while preserving any extracted
// UniqueID and MessageTypeId so gateways can reply with a targeted CALLERROR.
type ParseError struct {
	UniqueID string
	TypeID   int
	Code     string
	Err      error
}

func (e *ParseError) Error() string {
	if e == nil || e.Err == nil {
		return ""
	}
	return e.Err.Error()
}

func (e *ParseError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.Err
}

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
	msg, _, _, err := ParseMessageForGateway(raw)
	return msg, err
}

// ParseMessageForGateway decodes an OCPP-J frame and also returns any extracted
// UniqueID and MessageTypeId on error so WebSocket gateways can emit a valid CALLERROR.
func ParseMessageForGateway(raw []byte) (*Message, string, int, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return nil, "", 0, &ParseError{Code: "FormationViolation", Err: ErrInvalidFrame}
	}

	var elems []json.RawMessage
	if err := json.Unmarshal(trimmed, &elems); err != nil {
		return nil, "", 0, &ParseError{Code: "FormationViolation", Err: fmt.Errorf("%w: %v", ErrInvalidFrame, err)}
	}

	var typeID int64
	var coercedType bool
	var typeErr error
	if len(elems) >= 1 {
		typeID, coercedType, typeErr = parseIntLenient(elems[0])
	}

	var uniqueID string
	var uniqueErr error
	var coercedUnique bool
	if len(elems) >= 2 {
		tUID := bytes.TrimSpace(elems[1])
		if len(tUID) > 0 && tUID[0] == '"' {
			uniqueErr = json.Unmarshal(tUID, &uniqueID)
		} else {
			// Lenient fallback for numeric uniqueId quirk.
			if n, _, err2 := parseIntLenient(elems[1]); err2 == nil {
				uniqueID = strconv.FormatInt(n, 10)
				coercedUnique = true
			} else {
				uniqueErr = errors.New("uniqueId must be string")
			}
		}
	}

	if len(elems) < 3 {
		return nil, uniqueID, int(typeID), &ParseError{
			UniqueID: uniqueID,
			TypeID:   int(typeID),
			Code:     "ProtocolError",
			Err:      fmt.Errorf("%w: expected at least 3 elements, got %d", ErrInvalidFrame, len(elems)),
		}
	}
	if typeErr != nil {
		return nil, uniqueID, 0, &ParseError{
			UniqueID: uniqueID,
			Code:     "ProtocolError",
			Err:      fmt.Errorf("%w: messageTypeId: %v", ErrInvalidFrame, typeErr),
		}
	}
	if uniqueErr != nil {
		return nil, "", int(typeID), &ParseError{
			TypeID: int(typeID),
			Code:   "FormationViolation",
			Err:    fmt.Errorf("%w: uniqueId: %v", ErrInvalidFrame, uniqueErr),
		}
	}
	if strings.TrimSpace(uniqueID) == "" {
		return nil, "", int(typeID), &ParseError{
			TypeID: int(typeID),
			Code:   "FormationViolation",
			Err:    fmt.Errorf("%w: empty uniqueId", ErrInvalidFrame),
		}
	}
	if utf8.RuneCountInString(uniqueID) > 36 {
		return nil, uniqueID, int(typeID), &ParseError{
			UniqueID: uniqueID,
			TypeID:   int(typeID),
			Code:     "FormationViolation",
			Err:      fmt.Errorf("%w: uniqueId length %d exceeds 36", ErrInvalidFrame, utf8.RuneCountInString(uniqueID)),
		}
	}
	if typeID < math.MinInt32 || typeID > math.MaxInt32 {
		return nil, uniqueID, 0, &ParseError{
			UniqueID: uniqueID,
			Code:     "ProtocolError",
			Err:      fmt.Errorf("%w: unsupported messageTypeId %d", ErrInvalidFrame, typeID),
		}
	}

	var quirks []string
	if coercedType {
		quirks = append(quirks, "coerced_string_message_type_id")
	}
	if coercedUnique {
		quirks = append(quirks, "coerced_numeric_unique_id")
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
			return nil, uniqueID, msg.TypeID, &ParseError{
				UniqueID: uniqueID,
				TypeID:   msg.TypeID,
				Code:     "FormationViolation",
				Err:      fmt.Errorf("%w: CALL requires 4 elements, got %d", ErrInvalidFrame, len(elems)),
			}
		}
		tAct := bytes.TrimSpace(elems[2])
		if len(tAct) == 0 || tAct[0] != '"' || json.Unmarshal(tAct, &msg.Action) != nil || strings.TrimSpace(msg.Action) == "" {
			return nil, uniqueID, msg.TypeID, &ParseError{
				UniqueID: uniqueID,
				TypeID:   msg.TypeID,
				Code:     "FormationViolation",
				Err:      fmt.Errorf("%w: invalid action", ErrInvalidFrame),
			}
		}
		p, q, err := normalizeJSONObjectStrict(elems[3])
		if err != nil {
			return nil, uniqueID, msg.TypeID, &ParseError{
				UniqueID: uniqueID,
				TypeID:   msg.TypeID,
				Code:     "FormationViolation",
				Err:      err,
			}
		}
		msg.Payload = p
		if q != "" {
			msg.QuirksRepaired = append(msg.QuirksRepaired, q)
		}
	case MessageTypeCallResult:
		if len(elems) != 3 {
			return nil, uniqueID, msg.TypeID, &ParseError{
				UniqueID: uniqueID,
				TypeID:   msg.TypeID,
				Code:     "FormationViolation",
				Err:      fmt.Errorf("%w: CALLRESULT requires 3 elements, got %d", ErrInvalidFrame, len(elems)),
			}
		}
		p, q, err := normalizeJSONObjectStrict(elems[2])
		if err != nil {
			return nil, uniqueID, msg.TypeID, &ParseError{
				UniqueID: uniqueID,
				TypeID:   msg.TypeID,
				Code:     "FormationViolation",
				Err:      err,
			}
		}
		msg.Payload = p
		if q != "" {
			msg.QuirksRepaired = append(msg.QuirksRepaired, q)
		}
	case MessageTypeCallError:
		if len(elems) < 4 || len(elems) > 5 {
			return nil, uniqueID, msg.TypeID, &ParseError{
				UniqueID: uniqueID,
				TypeID:   msg.TypeID,
				Code:     "FormationViolation",
				Err:      fmt.Errorf("%w: CALLERROR requires 4 or 5 elements, got %d", ErrInvalidFrame, len(elems)),
			}
		}
		tCode := bytes.TrimSpace(elems[2])
		if len(tCode) == 0 || tCode[0] != '"' || json.Unmarshal(tCode, &msg.ErrorCode) != nil || strings.TrimSpace(msg.ErrorCode) == "" {
			return nil, uniqueID, msg.TypeID, &ParseError{
				UniqueID: uniqueID,
				TypeID:   msg.TypeID,
				Code:     "FormationViolation",
				Err:      fmt.Errorf("%w: invalid errorCode", ErrInvalidFrame),
			}
		}
		tDesc := bytes.TrimSpace(elems[3])
		if len(tDesc) == 0 || tDesc[0] != '"' || json.Unmarshal(tDesc, &msg.ErrorDescription) != nil {
			return nil, uniqueID, msg.TypeID, &ParseError{
				UniqueID: uniqueID,
				TypeID:   msg.TypeID,
				Code:     "FormationViolation",
				Err:      fmt.Errorf("%w: errorDescription must be a JSON string", ErrInvalidFrame),
			}
		}
		if len(elems) == 5 {
			d, q, err := normalizeJSONObjectStrict(elems[4])
			if err != nil {
				return nil, uniqueID, msg.TypeID, &ParseError{
					UniqueID: uniqueID,
					TypeID:   msg.TypeID,
					Code:     "FormationViolation",
					Err:      err,
				}
			}
			msg.ErrorDetails = d
			if q != "" {
				msg.QuirksRepaired = append(msg.QuirksRepaired, q)
			}
		} else {
			msg.ErrorDetails = json.RawMessage(`{}`)
			msg.QuirksRepaired = append(msg.QuirksRepaired, "coerced_4elem_callerror")
		}
	default:
		return nil, uniqueID, msg.TypeID, &ParseError{
			UniqueID: uniqueID,
			TypeID:   msg.TypeID,
			Code:     "MessageTypeNotSupported",
			Err:      fmt.Errorf("%w: %d", ErrUnsupportedTypeID, msg.TypeID),
		}
	}
	return msg, msg.UniqueID, msg.TypeID, nil
}

func normalizeJSONObjectStrict(raw json.RawMessage) (json.RawMessage, string, error) {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || bytes.Equal(t, []byte("null")) {
		return json.RawMessage(`{}`), "coerced_null_payload", nil
	}
	if t[0] != '{' {
		return nil, "", fmt.Errorf("%w: payload/details must be a JSON object", ErrInvalidFrame)
	}
	return json.RawMessage(append([]byte(nil), t...)), "", nil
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
	if len(uniqueID) == 0 || len(uniqueID) > 36 {
		return nil, fmt.Errorf("%w: uniqueId length must be 1..36, got %d", ErrInvalidFrame, len(uniqueID))
	}
	if strings.TrimSpace(action) == "" {
		return nil, fmt.Errorf("%w: empty action", ErrInvalidFrame)
	}
	pRaw, err := marshalPayload(payload)
	if err != nil {
		return nil, err
	}
	return json.Marshal([]any{MessageTypeCall, uniqueID, action, pRaw})
}

// BuildCallResult builds an OCPP-J CALLRESULT frame [3, uniqueId, payload].
func BuildCallResult(uniqueID string, payload any) ([]byte, error) {
	if len(uniqueID) == 0 || len(uniqueID) > 36 {
		return nil, fmt.Errorf("%w: uniqueId length must be 1..36, got %d", ErrInvalidFrame, len(uniqueID))
	}
	pRaw, err := marshalPayload(payload)
	if err != nil {
		return nil, err
	}
	return json.Marshal([]any{MessageTypeCallResult, uniqueID, pRaw})
}

// BuildCallError builds an OCPP-J CALLERROR frame [4, uniqueId, errorCode, errorDescription, errorDetails].
func BuildCallError(uniqueID, errorCode, errorDescription string, details any) ([]byte, error) {
	if len(uniqueID) == 0 || len(uniqueID) > 36 {
		return nil, fmt.Errorf("%w: uniqueId length must be 1..36, got %d", ErrInvalidFrame, len(uniqueID))
	}
	if strings.TrimSpace(errorCode) == "" {
		return nil, fmt.Errorf("%w: empty errorCode", ErrInvalidFrame)
	}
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
	var raw json.RawMessage
	if r, ok := v.(json.RawMessage); ok {
		raw = r
	} else {
		b, err := json.Marshal(v)
		if err != nil {
			return nil, err
		}
		raw = b
	}
	obj, _, err := normalizeJSONObjectStrict(raw)
	if err != nil {
		return nil, err
	}
	if !json.Valid(obj) {
		return nil, fmt.Errorf("%w: invalid JSON payload object", ErrInvalidFrame)
	}
	return obj, nil
}

// DetectVersion infers OCPP 1.6 vs 2.0.1 from action name and payload shape.
func DetectVersion(hint Version, action string, payload json.RawMessage) Version {
	if hint == Version16 || hint == Version201 {
		return hint
	}
	switch action {
	case "TransactionEvent", "RequestStartTransaction", "RequestStopTransaction",
		"SetVariables", "GetVariables", "NotifyEvent",
		"GetBaseReport", "SetDisplayMessage", "ClearDisplayMessage", "GetDisplayMessages",
		"NotifyDisplayMessages", "NotifyReport", "NotifyMonitoringReport",
		"GetMonitoringReport", "GetReport", "GetTransactionStatus", "GetChargingProfiles",
		"ReportChargingProfiles", "ReservationStatusUpdate", "ClearedChargingLimit",
		"NotifyChargingLimit", "NotifyEVChargingNeeds", "NotifyEVChargingSchedule",
		"NotifyCustomerInformation", "CustomerInformation", "CostUpdated",
		"SetMonitoringBase", "SetMonitoringLevel", "SetNetworkProfile",
		"SetVariableMonitoring", "ClearVariableMonitoring", "PublishFirmware",
		"PublishFirmwareStatusNotification", "UnpublishFirmware",
		"Get15118EVCertificate", "GetCertificateStatus":
		return Version201
	case "StartTransaction", "StopTransaction", "RemoteStartTransaction", "RemoteStopTransaction",
		"GetConfiguration", "ChangeConfiguration", "GetDiagnostics",
		"DiagnosticsStatusNotification", "ExtendedTriggerMessage", "SignedUpdateFirmware",
		"SignedFirmwareStatusNotification":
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
			if _, ok := m["connectorStatus"]; ok {
				return Version201
			}
			if _, ok := m["idToken"]; ok {
				return Version201
			}
			if _, ok := m["customData"]; ok {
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
	topLevelHasTS := nf.ChargerTimestamp != ""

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
		hasMeterStop := false
		var meterStopWh int64
		if v, ok := payload["meterStop"]; ok {
			n, coerced, err := parseIntLenient(v)
			if err == nil {
				hasMeterStop = true
				meterStopWh = n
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
				applyMeterValues(mvList, &nf.Metrics, nf, topLevelHasTS, addQuirk)
			}
		}
		if hasMeterStop {
			nf.Metrics.HasEnergyRegister = true
			nf.Metrics.EnergyRegisterWh = meterStopWh
		}
	case "MeterValues":
		nf.EventType = "meter.updated"
		if _, hasEVSE := payload["evseId"]; hasEVSE {
			nf.EVSEID = int(extractInt(payload, "evseId", addQuirk))
			nf.ConnectorID = int(extractInt(payload, "connectorId", addQuirk))
		} else {
			nf.ConnectorID = int(extractInt(payload, "connectorId", addQuirk))
			nf.EVSEID = nf.ConnectorID
		}
		nf.TransactionID = extractIDString(payload["transactionId"], addQuirk)
		if rawMV, ok := payload["meterValue"]; ok {
			var mvList []meterValueRaw
			if json.Unmarshal(rawMV, &mvList) == nil {
				applyMeterValues(mvList, &nf.Metrics, nf, topLevelHasTS, addQuirk)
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
				applyMeterValues(mvList, &nf.Metrics, nf, topLevelHasTS, addQuirk)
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

func energyRegisterContextPriority(eventType, context string) int {
	ctx := strings.TrimSpace(context)
	switch eventType {
	case "session.stopped":
		if ctx == "Transaction.End" {
			return 2
		}
		if ctx == "Transaction.Begin" {
			return 0
		}
		return 1
	case "session.started":
		if ctx == "Transaction.Begin" {
			return 2
		}
		return 1
	default:
		return 1
	}
}

func applyMeterValues(mvList []meterValueRaw, m *Metrics, nf *NormalizedFrame, topLevelHasTS bool, addQuirk func(string)) {
	var bestTS time.Time
	hasBestTS := false

	bestRegPrio := -1
	var bestRegTS time.Time
	bestRegHasTS := false

	var hasUnphasedPower, hasUnphasedCurrent, hasUnphasedVoltage, hasUnphasedFreq bool
	var phasedPower map[string]int64
	var phasedCurrent map[string]int64
	var phasedVoltage map[string]int64
	var phasedFreq map[string]int64

	for _, mv := range mvList {
		var mvTS time.Time
		hasMVTS := false
		if mv.Timestamp != "" {
			if normTS, repaired, err := RepairTimestamp(mv.Timestamp); err == nil {
				if parsedTS, perr := time.Parse(time.RFC3339Nano, normTS); perr == nil {
					mvTS = parsedTS
					hasMVTS = true
					if !topLevelHasTS && (!hasBestTS || !parsedTS.Before(bestTS)) {
						bestTS = parsedTS
						hasBestTS = true
						nf.ChargerTimestamp = normTS
					}
				} else if !topLevelHasTS && nf.ChargerTimestamp == "" {
					nf.ChargerTimestamp = normTS
				}
				if repaired && !topLevelHasTS {
					addQuirk("repaired_non_iso_timestamp")
				}
			}
		}
		for _, sv := range mv.SampledValue {
			valStr, isStr, ok := rawScalarToString(sv.Value)
			if !ok {
				continue
			}
			noteMeasurandQuirk := func() {
				if nf.OCPPVersion == Version201 && isStr {
					addQuirk("coerced_string_measurand")
				} else if nf.OCPPVersion == Version16 && !isStr {
					addQuirk("coerced_numeric_measurand")
				}
			}

			unit := strings.TrimSpace(sv.Unit)
			multiplier := 0
			if sv.UnitOfM != nil {
				if unit == "" {
					unit = strings.TrimSpace(sv.UnitOfM.Unit)
				}
				multiplier = sv.UnitOfM.Multiplier
			}
			meas := strings.TrimSpace(sv.Measurand)
			if meas == "" {
				meas = "Energy.Active.Import.Register"
				addQuirk("defaulted_missing_measurand")
			}
			phase := strings.TrimSpace(sv.Phase)

			switch meas {
			case "Energy.Active.Import.Register":
				if phase != "" {
					continue
				}
				if unit == "" {
					unit = "Wh"
					addQuirk("defaulted_missing_unit")
				}
				if v, err := ConvertEnergyWhWithMultiplier(valStr, unit, multiplier); err == nil {
					noteMeasurandQuirk()
					prio := energyRegisterContextPriority(nf.EventType, sv.Context)
					replace := false
					if !m.HasEnergyRegister || prio > bestRegPrio {
						replace = true
					} else if prio == bestRegPrio {
						if hasMVTS && bestRegHasTS {
							if nf.EventType == "session.started" {
								replace = mvTS.Before(bestRegTS)
							} else {
								replace = !mvTS.Before(bestRegTS)
							}
						} else if hasMVTS && !bestRegHasTS {
							replace = true
						} else if !hasMVTS && !bestRegHasTS {
							replace = true
						}
					}
					if replace {
						m.HasEnergyRegister = true
						m.EnergyRegisterWh = v
						bestRegPrio = prio
						bestRegTS = mvTS
						bestRegHasTS = hasMVTS
					}
				}
			case "Energy.Active.Import.Interval":
				if phase != "" {
					continue
				}
				if unit == "" {
					unit = "Wh"
				}
				if v, err := ConvertEnergyWhWithMultiplier(valStr, unit, multiplier); err == nil {
					noteMeasurandQuirk()
					if !m.HasSessionEnergy {
						m.HasSessionEnergy = true
						m.SessionEnergyWh = v
					} else {
						m.SessionEnergyWh = saturatingAddInt64(m.SessionEnergyWh, v)
					}
				}
			case "Power.Active.Import":
				if unit == "" {
					unit = "W"
					addQuirk("defaulted_missing_unit")
				}
				if v, err := ConvertPowerMilliwattsWithMultiplier(valStr, unit, multiplier); err == nil {
					noteMeasurandQuirk()
					if phase == "" {
						hasUnphasedPower = true
						m.HasPowerActive = true
						m.PowerActiveImportMw = v
						m.PowerKW = FormatScaled(divRoundHalfUp(v, 1000), 3)
					} else if !hasUnphasedPower {
						if phasedPower == nil {
							phasedPower = make(map[string]int64)
						}
						phasedPower[phase] = v
					}
				}
			case "Current.Import":
				if unit == "" {
					unit = "A"
				}
				if v, err := ConvertCurrentMilliampsWithMultiplier(valStr, unit, multiplier); err == nil {
					noteMeasurandQuirk()
					if phase == "" {
						hasUnphasedCurrent = true
						m.HasCurrentImport = true
						m.CurrentImportMa = v
					} else if !hasUnphasedCurrent {
						if phasedCurrent == nil {
							phasedCurrent = make(map[string]int64)
						}
						phasedCurrent[phase] = v
					}
				}
			case "Voltage":
				if unit == "" {
					unit = "V"
				}
				if v, err := ConvertVoltageMillivoltsWithMultiplier(valStr, unit, multiplier); err == nil {
					noteMeasurandQuirk()
					if phase == "" {
						hasUnphasedVoltage = true
						m.HasVoltage = true
						m.VoltageMv = v
					} else if !hasUnphasedVoltage {
						if phasedVoltage == nil {
							phasedVoltage = make(map[string]int64)
						}
						phasedVoltage[phase] = v
					}
				}
			case "Frequency":
				if unit == "" {
					unit = "Hz"
				}
				if v, err := ConvertFrequencyMillihertzWithMultiplier(valStr, unit, multiplier); err == nil {
					noteMeasurandQuirk()
					if phase == "" {
						hasUnphasedFreq = true
						m.HasFrequency = true
						m.FrequencyMhz = v
					} else if !hasUnphasedFreq {
						if phasedFreq == nil {
							phasedFreq = make(map[string]int64)
						}
						phasedFreq[phase] = v
					}
				}
			case "SoC":
				if unit == "" {
					unit = "%"
				}
				if v, err := ConvertSoCBasisPointsWithMultiplier(valStr, unit, multiplier); err == nil {
					noteMeasurandQuirk()
					m.HasSoC = true
					m.SoCBp = v
					m.SoCPct = FormatScaled(v, 2)
				}
			case "Temperature":
				if unit == "" {
					unit = "Celsius"
				}
				if v, err := ConvertTempCx100WithMultiplier(valStr, unit, multiplier); err == nil {
					noteMeasurandQuirk()
					m.HasTemp = true
					m.TempCX100 = v
				}
			}
		}
	}

	if !hasUnphasedPower && len(phasedPower) > 0 {
		var sum int64
		for _, v := range phasedPower {
			sum = saturatingAddInt64(sum, v)
		}
		m.HasPowerActive = true
		m.PowerActiveImportMw = sum
		m.PowerKW = FormatScaled(divRoundHalfUp(sum, 1000), 3)
	}
	if !hasUnphasedCurrent && len(phasedCurrent) > 0 {
		m.HasCurrentImport = true
		m.CurrentImportMa = maxMapVal(phasedCurrent)
	}
	if !hasUnphasedVoltage && len(phasedVoltage) > 0 {
		m.HasVoltage = true
		m.VoltageMv = maxMapVal(phasedVoltage)
	}
	if !hasUnphasedFreq && len(phasedFreq) > 0 {
		m.HasFrequency = true
		m.FrequencyMhz = maxMapVal(phasedFreq)
	}
}

func saturatingAddInt64(a, b int64) int64 {
	if b > 0 && a > math.MaxInt64-b {
		return math.MaxInt64
	}
	if b < 0 && a < math.MinInt64-b {
		return math.MinInt64
	}
	return a + b
}

func maxMapVal(m map[string]int64) int64 {
	first := true
	var best int64
	for _, v := range m {
		if first || v > best {
			best = v
			first = false
		}
	}
	return best
}

func divRoundHalfUp(v, d int64) int64 {
	q := v / d
	r := v % d
	if r < 0 {
		r = -r
	}
	if r*2 >= d {
		if v >= 0 {
			q++
		} else {
			q--
		}
	}
	return q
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

func parseStrictInt64String(s string) (int64, error) {
	trimmed := strings.TrimSpace(s)
	if trimmed == "" {
		return 0, errors.New("empty integer")
	}
	return strconv.ParseInt(trimmed, 10, 64)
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
		n, err := parseStrictInt64String(s)
		if err != nil {
			return 0, false, err
		}
		return n, true, nil
	}
	n, err := parseStrictInt64String(string(t))
	return n, false, err
}

// RepairTimestamp normalizes non-standard EVSE clock strings into canonical RFC3339 UTC.
func RepairTimestamp(raw string) (normalized string, repaired bool, err error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false, errors.New("empty timestamp")
	}
	rfcCandidate := s
	if len(rfcCandidate) > 10 && rfcCandidate[10] == 't' {
		b := []byte(rfcCandidate)
		b[10] = 'T'
		rfcCandidate = string(b)
	}
	if strings.HasSuffix(rfcCandidate, "z") {
		rfcCandidate = rfcCandidate[:len(rfcCandidate)-1] + "Z"
	}
	if t, err := time.Parse(time.RFC3339Nano, rfcCandidate); err == nil {
		return t.UTC().Format(time.RFC3339Nano), false, nil
	}
	candidate := s
	if strings.HasSuffix(candidate, "z") {
		candidate = candidate[:len(candidate)-1] + "Z"
	}
	layouts := []string{
		"2006-01-02 15:04:05.999999999Z07:00",
		"2006-01-02 15:04:05Z07:00",
		"2006-01-02 15:04:05.999999999-0700",
		"2006-01-02 15:04:05-0700",
		"2006-01-02 15:04:05.999999999",
		"2006-01-02 15:04:05",
		"2006-01-02T15:04:05.999999999",
		"2006-01-02T15:04:05",
		"2006/01/02 15:04:05",
		"2006-01-02T15:04:05.999999999-0700",
		"2006-01-02T15:04:05-0700",
		"20060102150405",
	}
	for _, layout := range layouts {
		if t, err := time.Parse(layout, candidate); err == nil {
			return t.UTC().Format(time.RFC3339Nano), true, nil
		}
	}
	return "", false, fmt.Errorf("unrecognized timestamp %q", raw)
}

func clampMultiplier(m int) int {
	if m < -9 {
		return -9
	}
	if m > 9 {
		return 9
	}
	return m
}

// ConvertEnergyWh converts an exact decimal string in Wh, kWh, or MWh to int64 Wh.
func ConvertEnergyWh(valStr, unit string) (int64, error) {
	return ConvertEnergyWhWithMultiplier(valStr, unit, 0)
}

// ConvertEnergyWhWithMultiplier converts an exact decimal string in mWh, Wh, kWh, or MWh
// scaled by 10^multiplier (clamped to [-9, 9]) to int64 Wh.
func ConvertEnergyWhWithMultiplier(valStr, unit string, multiplier int) (int64, error) {
	trimmed := strings.TrimSpace(unit)
	var base int
	switch trimmed {
	case "mWh":
		base = -3
	case "MWh":
		base = 6
	default:
		switch strings.ToLower(trimmed) {
		case "", "wh":
			base = 0
		case "kwh":
			base = 3
		case "mwh":
			base = 6
		default:
			return 0, fmt.Errorf("unsupported energy unit %q", unit)
		}
	}
	return parseDecimalWithScale(valStr, base+clampMultiplier(multiplier))
}

// ConvertPowerMilliwatts converts W, kW, MW, or mW to int64 milliwatts.
func ConvertPowerMilliwatts(valStr, unit string) (int64, error) {
	return ConvertPowerMilliwattsWithMultiplier(valStr, unit, 0)
}

// ConvertPowerMilliwattsWithMultiplier converts W, kW, MW, or mW scaled by 10^multiplier
// (clamped to [-9, 9]) to int64 milliwatts.
func ConvertPowerMilliwattsWithMultiplier(valStr, unit string, multiplier int) (int64, error) {
	trimmed := strings.TrimSpace(unit)
	var base int
	switch trimmed {
	case "MW":
		base = 9
	case "mW":
		base = 0
	default:
		switch strings.ToLower(trimmed) {
		case "", "w":
			base = 3
		case "kw":
			base = 6
		case "mw":
			base = 0
		default:
			return 0, fmt.Errorf("unsupported power unit %q", unit)
		}
	}
	return parseDecimalWithScale(valStr, base+clampMultiplier(multiplier))
}

// ConvertCurrentMilliamps converts A or mA to int64 milliamps.
func ConvertCurrentMilliamps(valStr, unit string) (int64, error) {
	return ConvertCurrentMilliampsWithMultiplier(valStr, unit, 0)
}

// ConvertCurrentMilliampsWithMultiplier converts A or mA scaled by 10^multiplier
// (clamped to [-9, 9]) to int64 milliamps.
func ConvertCurrentMilliampsWithMultiplier(valStr, unit string, multiplier int) (int64, error) {
	var base int
	switch strings.ToLower(strings.TrimSpace(unit)) {
	case "", "a":
		base = 3
	case "ma":
		base = 0
	default:
		return 0, fmt.Errorf("unsupported current unit %q", unit)
	}
	return parseDecimalWithScale(valStr, base+clampMultiplier(multiplier))
}

// ConvertVoltageMillivolts converts V or mV to int64 millivolts.
func ConvertVoltageMillivolts(valStr, unit string) (int64, error) {
	return ConvertVoltageMillivoltsWithMultiplier(valStr, unit, 0)
}

// ConvertVoltageMillivoltsWithMultiplier converts V or mV scaled by 10^multiplier
// (clamped to [-9, 9]) to int64 millivolts.
func ConvertVoltageMillivoltsWithMultiplier(valStr, unit string, multiplier int) (int64, error) {
	var base int
	switch strings.ToLower(strings.TrimSpace(unit)) {
	case "", "v":
		base = 3
	case "mv":
		base = 0
	default:
		return 0, fmt.Errorf("unsupported voltage unit %q", unit)
	}
	return parseDecimalWithScale(valStr, base+clampMultiplier(multiplier))
}

// ConvertFrequencyMillihertz converts Hz or kHz to int64 millihertz.
func ConvertFrequencyMillihertz(valStr, unit string) (int64, error) {
	return ConvertFrequencyMillihertzWithMultiplier(valStr, unit, 0)
}

// ConvertFrequencyMillihertzWithMultiplier converts Hz or kHz scaled by 10^multiplier
// (clamped to [-9, 9]) to int64 millihertz.
func ConvertFrequencyMillihertzWithMultiplier(valStr, unit string, multiplier int) (int64, error) {
	var base int
	switch strings.ToLower(strings.TrimSpace(unit)) {
	case "", "hz", "hertz":
		base = 3
	case "khz":
		base = 6
	default:
		return 0, fmt.Errorf("unsupported frequency unit %q", unit)
	}
	return parseDecimalWithScale(valStr, base+clampMultiplier(multiplier))
}

// ConvertSoCBasisPoints converts percentage (%) to basis points (0..10000).
func ConvertSoCBasisPoints(valStr, unit string) (int64, error) {
	return ConvertSoCBasisPointsWithMultiplier(valStr, unit, 0)
}

// ConvertSoCBasisPointsWithMultiplier converts percentage (%) scaled by 10^multiplier
// (clamped to [-9, 9]) to basis points (0..10000).
func ConvertSoCBasisPointsWithMultiplier(valStr, unit string, multiplier int) (int64, error) {
	switch strings.ToLower(strings.TrimSpace(unit)) {
	case "", "%", "percent":
		return parseDecimalWithScale(valStr, 2+clampMultiplier(multiplier))
	default:
		return 0, fmt.Errorf("unsupported SoC unit %q", unit)
	}
}

// ConvertTempCx100 converts Celsius, Kelvin, or Fahrenheit to int64 centi-degrees Celsius.
func ConvertTempCx100(valStr, unit string) (int64, error) {
	return ConvertTempCx100WithMultiplier(valStr, unit, 0)
}

// ConvertTempCx100WithMultiplier converts Celsius, Kelvin, or Fahrenheit scaled by 10^multiplier
// (clamped to [-9, 9]) to int64 centi-degrees Celsius.
func ConvertTempCx100WithMultiplier(valStr, unit string, multiplier int) (int64, error) {
	scale := 2 + clampMultiplier(multiplier)
	switch strings.ToLower(strings.TrimSpace(unit)) {
	case "", "c", "celsius", "celcius", "°c":
		return parseDecimalWithScale(valStr, scale)
	case "k", "kelvin":
		kx100, err := parseDecimalWithScale(valStr, scale)
		if err != nil {
			return 0, err
		}
		if kx100 < math.MinInt64+27315 {
			return 0, errors.New("temperature conversion underflow")
		}
		return kx100 - 27315, nil
	case "f", "fahrenheit", "°f":
		fx100, err := parseDecimalWithScale(valStr, scale)
		if err != nil {
			return 0, err
		}
		num := new(big.Int).Sub(big.NewInt(fx100), big.NewInt(3200))
		num.Mul(num, big.NewInt(5))
		nine := big.NewInt(9)
		q, r := new(big.Int).QuoRem(num, nine, new(big.Int))
		absR := new(big.Int).Abs(r)
		if new(big.Int).Lsh(absR, 1).Cmp(nine) >= 0 {
			if num.Sign() >= 0 {
				q.Add(q, big.NewInt(1))
			} else {
				q.Sub(q, big.NewInt(1))
			}
		}
		if !q.IsInt64() {
			return 0, errors.New("temperature conversion overflow")
		}
		return q.Int64(), nil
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

func splitAndValidateDecimal(s string) (neg bool, wholeStr, fracStr string, err error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return false, "", "", errors.New("empty decimal value")
	}
	switch s[0] {
	case '-':
		neg = true
		s = s[1:]
	case '+':
		s = s[1:]
	}
	if s == "" {
		return false, "", "", errors.New("empty decimal digits")
	}
	exp := 0
	if ei := strings.IndexAny(s, "eE"); ei >= 0 {
		expPart := s[ei+1:]
		s = s[:ei]
		if expPart == "" {
			return false, "", "", errors.New("empty exponent")
		}
		ev, eerr := strconv.Atoi(expPart)
		if eerr != nil || ev < -32 || ev > 32 {
			return false, "", "", errors.New("exponent out of bounds")
		}
		exp = ev
	}
	var hasDot bool
	wholeStr, fracStr, hasDot = strings.Cut(s, ".")
	if hasDot && strings.ContainsRune(fracStr, '.') {
		return false, "", "", errors.New("multiple decimal points")
	}
	if wholeStr == "" && fracStr == "" {
		return false, "", "", errors.New("missing digits")
	}
	for i := 0; i < len(wholeStr); i++ {
		if wholeStr[i] < '0' || wholeStr[i] > '9' {
			return false, "", "", fmt.Errorf("invalid digit %q", wholeStr[i])
		}
	}
	for i := 0; i < len(fracStr); i++ {
		if fracStr[i] < '0' || fracStr[i] > '9' {
			return false, "", "", fmt.Errorf("invalid fractional digit %q", fracStr[i])
		}
	}
	if exp > 0 {
		if exp <= len(fracStr) {
			wholeStr += fracStr[:exp]
			fracStr = fracStr[exp:]
		} else {
			wholeStr += fracStr + strings.Repeat("0", exp-len(fracStr))
			fracStr = ""
		}
	} else if exp < 0 {
		shift := -exp
		if shift <= len(wholeStr) {
			split := len(wholeStr) - shift
			fracStr = wholeStr[split:] + fracStr
			wholeStr = wholeStr[:split]
		} else {
			fracStr = strings.Repeat("0", shift-len(wholeStr)) + wholeStr + fracStr
			wholeStr = "0"
		}
	}
	return neg, wholeStr, fracStr, nil
}

func parseDecimalWithScale(s string, decimals int) (int64, error) {
	if decimals >= 0 {
		return ParseDecimalScaled(s, decimals)
	}
	neg, wholeStr, fracStr, err := splitAndValidateDecimal(s)
	if err != nil {
		return 0, err
	}
	shift := -decimals
	var shiftedWhole, shiftedFrac string
	if len(wholeStr) <= shift {
		shiftedWhole = "0"
		shiftedFrac = strings.Repeat("0", shift-len(wholeStr)) + wholeStr + fracStr
	} else {
		split := len(wholeStr) - shift
		shiftedWhole = wholeStr[:split]
		shiftedFrac = wholeStr[split:] + fracStr
	}
	roundUp := len(shiftedFrac) > 0 && shiftedFrac[0] >= '5'
	var total uint64
	if shiftedWhole != "" {
		w, err := strconv.ParseUint(shiftedWhole, 10, 64)
		if err != nil {
			return 0, fmt.Errorf("integer overflow: %w", err)
		}
		total = w
	}
	if roundUp {
		if total == ^uint64(0) {
			return 0, errors.New("int64 overflow")
		}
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

// ParseDecimalScaled parses a base-10 string like "11.040" into integer units * 10^decimals
// without IEEE-754 floating-point math.
func ParseDecimalScaled(s string, decimals int) (int64, error) {
	if decimals < 0 || decimals > 18 {
		return 0, fmt.Errorf("unsupported scale %d", decimals)
	}
	neg, wholeStr, fracStr, err := splitAndValidateDecimal(s)
	if err != nil {
		return 0, err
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
	maxInt := uint64(1<<63 - 1)
	if whole > maxInt/scale {
		return 0, errors.New("scaled value overflow")
	}
	total := whole*scale + frac
	if roundUp {
		total++
	}
	if total > maxInt {
		return 0, errors.New("int64 overflow")
	}
	if neg {
		return -int64(total), nil
	}
	return int64(total), nil
}
