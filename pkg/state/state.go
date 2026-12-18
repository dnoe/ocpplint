// Package state implements a stateful OCPP 1.6-J and 2.0.1 .jsonl trace linter
// checking per-direction 1-in-flight CALL mutexes, connector/EVSE state transitions,
// Energy.Active.Import.Register Wh monotonicity, and SetChargingProfile validity.
package state

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/dnoe/ocpplint/pkg/rpc"
)

// Direction indicates whether an OCPP-J frame travels from charger->CSMS or CSMS->charger.
type Direction string

const (
	DirCPToCSMS Direction = "cp->csms"
	DirCSMSToCP Direction = "csms->cp"
)

// Diagnostic reports one trace linting error or warning.
type Diagnostic struct {
	Line     int    `json:"line"`
	Severity string `json:"severity"` // "error" or "warn"
	Code     string `json:"code"`
	Message  string `json:"message"`
}

// Report summarizes linting results across a .jsonl OCPP trace.
type Report struct {
	OK           bool              `json:"ok"`
	Frames       int               `json:"frames"`
	Protocol     rpc.Version       `json:"protocol"`
	Errors       int               `json:"errors"`
	Warnings     int               `json:"warnings"`
	QuirksCount  int               `json:"quirks_count"`
	Diagnostics  []Diagnostic      `json:"diagnostics,omitempty"`
	FinalStates  map[string]string `json:"final_states,omitempty"`
	LastEnergyWh map[string]int64  `json:"last_energy_wh,omitempty"`
}

// TraceEntry represents a single .jsonl line (either wrapped {"dir":"...","frame":[...]} or bare OCPP-J array).
type TraceEntry struct {
	Dir   string          `json:"dir"`
	From  string          `json:"from"`
	Frame json.RawMessage `json:"frame"`
}

type inFlightCall struct {
	uniqueID string
	action   string
	line     int
	connKey  string
}

type energyTrack struct {
	wh        int64
	timestamp string
}

// Linter validates sequential OCPP-J frames across a session trace.
type Linter struct {
	ProtoHint   rpc.Version
	inFlight    map[Direction]*inFlightCall
	connStates  map[string]string
	lastEnergy  map[string]energyTrack
	txConn      map[string]string
	frames      int
	detectedVer rpc.Version
	quirksCount int
	diagnostics []Diagnostic
}

// NewLinter constructs a stateful OCPP trace linter.
func NewLinter(hint rpc.Version) *Linter {
	return &Linter{
		ProtoHint:   hint,
		inFlight:    make(map[Direction]*inFlightCall),
		connStates:  make(map[string]string),
		lastEnergy:  make(map[string]energyTrack),
		txConn:      make(map[string]string),
		detectedVer: hint,
	}
}

// LintJSONL lints a multi-line .jsonl trace of OCPP-J frames or {"dir":...,"frame":...} envelopes.
func LintJSONL(input []byte, hint rpc.Version) *Report {
	l := NewLinter(hint)
	scanner := bufio.NewScanner(bytes.NewReader(input))
	scanner.Buffer(make([]byte, 0, 64*1024), 4<<20)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 || bytes.HasPrefix(line, []byte("#")) || bytes.HasPrefix(line, []byte("//")) {
			continue
		}
		l.FeedLine(lineNo, line)
	}
	if err := scanner.Err(); err != nil {
		l.addDiag(lineNo, "error", "ERR_READ_TRACE", err.Error())
	}
	return l.Report()
}

// FeedLine parses and validates one trace line.
func (l *Linter) FeedLine(lineNo int, line []byte) {
	trimmed := bytes.TrimSpace(line)
	if len(trimmed) == 0 {
		return
	}

	var dirHint Direction
	frameBytes := trimmed
	if trimmed[0] == '{' {
		var env TraceEntry
		if err := json.Unmarshal(trimmed, &env); err != nil || len(env.Frame) == 0 {
			l.addDiag(lineNo, "error", "ERR_INVALID_TRACE_LINE", "expected OCPP-J JSON array or {dir, frame} envelope")
			return
		}
		dirHint = parseDir(env.Dir, env.From)
		frameBytes = env.Frame
	}

	msg, err := rpc.ParseMessage(frameBytes)
	if err != nil {
		l.addDiag(lineNo, "error", "ERR_MALFORMED_OCPP_FRAME", err.Error())
		return
	}
	l.frames++
	l.quirksCount += len(msg.QuirksRepaired)

	switch msg.TypeID {
	case rpc.MessageTypeCall:
		dir := dirHint
		if dir == "" {
			if msg.Action == "DataTransfer" && l.inFlight[DirCPToCSMS] != nil && l.inFlight[DirCSMSToCP] == nil {
				dir = DirCSMSToCP
			} else {
				dir = inferCallDirection(msg.Action)
			}
		}
		if prev := l.inFlight[dir]; prev != nil {
			l.addDiag(lineNo, "error", "ERR_CONCURRENT_CALL",
				fmt.Sprintf("direction %s sent %s (id=%s) while %s (id=%s from line %d) is still in-flight",
					dir, msg.Action, msg.UniqueID, prev.action, prev.uniqueID, prev.line))
		}
		l.inFlight[dir] = &inFlightCall{uniqueID: msg.UniqueID, action: msg.Action, line: lineNo}

		nf, err := rpc.NormalizeCall(l.effectiveVersion(rpc.VersionUnknown), msg)
		if err != nil {
			l.addDiag(lineNo, "error", "ERR_INVALID_PAYLOAD", err.Error())
			return
		}
		if nf.EVSEID > 0 || nf.ConnectorID > 0 {
			l.inFlight[dir].connKey = fmt.Sprintf("evse:%d:conn:%d", nf.EVSEID, nf.ConnectorID)
		}
		if nf.TransactionID != "" && (nf.EVSEID > 0 || nf.ConnectorID > 0) {
			if _, exists := l.txConn[nf.TransactionID]; !exists || nf.ConnectorID > 0 {
				l.txConn[nf.TransactionID] = fmt.Sprintf("evse:%d:conn:%d", nf.EVSEID, nf.ConnectorID)
			}
		}
		if l.detectedVer == rpc.VersionUnknown {
			if det := detectExplicitVersion(msg.Action, msg.Payload); det != rpc.VersionUnknown {
				l.detectedVer = det
			}
		}
		if delta := len(nf.QuirksRepaired) - len(msg.QuirksRepaired); delta > 0 {
			l.quirksCount += delta
		}

		if msg.Action == "BootNotification" {
			l.checkBootNotification(lineNo, nf.OCPPVersion, msg.Payload)
		}
		if msg.Action == "StatusNotification" {
			l.checkStatusTransition(lineNo, nf)
		}
		if msg.Action == "StartTransaction" || msg.Action == "MeterValues" || msg.Action == "StopTransaction" || msg.Action == "TransactionEvent" {
			l.checkMeterMonotonicity(lineNo, nf)
		}
		if msg.Action == "SetChargingProfile" {
			l.checkChargingProfile(lineNo, msg.Payload)
		}

	case rpc.MessageTypeCallResult, rpc.MessageTypeCallError:
		if msg.TypeID == rpc.MessageTypeCallError {
			l.checkCallErrorCode(lineNo, msg.ErrorCode)
		}
		matchedDir := l.findInFlightDir(dirHint, msg.UniqueID)
		if matchedDir == "" {
			l.addDiag(lineNo, "warn", "WARN_UNMATCHED_RESPONSE",
				fmt.Sprintf("received type %d response for unknown uniqueId %q", msg.TypeID, msg.UniqueID))
			return
		}
		if msg.TypeID == rpc.MessageTypeCallResult && l.inFlight[matchedDir].action == "StartTransaction" && l.inFlight[matchedDir].connKey != "" {
			var res struct {
				TransactionID json.RawMessage `json:"transactionId"`
			}
			if json.Unmarshal(msg.Payload, &res) == nil && len(res.TransactionID) > 0 {
				txID := strings.Trim(string(res.TransactionID), `"`)
				if txID != "" && txID != "null" {
					l.txConn[txID] = l.inFlight[matchedDir].connKey
				}
			}
		}
		delete(l.inFlight, matchedDir)
	}
}

func (l *Linter) findInFlightDir(dirHint Direction, uniqueID string) Direction {
	if dirHint != "" {
		// Response travels opposite to the original CALL direction.
		orig := DirCPToCSMS
		if dirHint == DirCPToCSMS {
			orig = DirCSMSToCP
		}
		if c := l.inFlight[orig]; c != nil && c.uniqueID == uniqueID {
			return orig
		}
	}
	for _, d := range []Direction{DirCPToCSMS, DirCSMSToCP} {
		if c := l.inFlight[d]; c != nil && c.uniqueID == uniqueID {
			return d
		}
	}
	return ""
}

func (l *Linter) effectiveVersion(frameVer rpc.Version) rpc.Version {
	if l.ProtoHint == rpc.Version16 || l.ProtoHint == rpc.Version201 {
		return l.ProtoHint
	}
	if l.detectedVer == rpc.Version16 || l.detectedVer == rpc.Version201 {
		return l.detectedVer
	}
	return frameVer
}

func (l *Linter) checkCallErrorCode(lineNo int, code string) {
	ver := l.effectiveVersion(rpc.VersionUnknown)
	switch code {
	case "NotImplemented", "NotSupported", "InternalError", "ProtocolError",
		"SecurityError", "PropertyConstraintViolation", "TypeConstraintViolation", "GenericError":
		return
	case "FormationViolation", "OccurenceConstraintViolation":
		if ver == rpc.Version201 {
			l.addDiag(lineNo, "error", "ERR_INVALID_CALLERROR_CODE",
				fmt.Sprintf("CALLERROR code %q is OCPP 1.6-only and invalid in OCPP 2.0.1", code))
		}
		return
	case "FormatViolation", "OccurrenceConstraintViolation", "RpcFrameworkError", "MessageTypeNotSupported":
		if ver == rpc.Version16 {
			l.addDiag(lineNo, "error", "ERR_INVALID_CALLERROR_CODE",
				fmt.Sprintf("CALLERROR code %q is OCPP 2.0.1-only and invalid in OCPP 1.6", code))
		}
		return
	default:
		l.addDiag(lineNo, "error", "ERR_INVALID_CALLERROR_CODE",
			fmt.Sprintf("unknown OCPP-J CALLERROR code %q", code))
	}
}

func (l *Linter) checkBootNotification(lineNo int, frameVer rpc.Version, rawPayload json.RawMessage) {
	ver := l.effectiveVersion(frameVer)
	if ver == rpc.Version201 {
		var b struct {
			Reason          string `json:"reason"`
			ChargingStation *struct {
				Model      string `json:"model"`
				VendorName string `json:"vendorName"`
			} `json:"chargingStation"`
		}
		if err := json.Unmarshal(rawPayload, &b); err != nil {
			l.addDiag(lineNo, "error", "ERR_MISSING_REQUIRED_FIELD", "invalid OCPP 2.0.1 BootNotification payload")
			return
		}
		if strings.TrimSpace(b.Reason) == "" || b.ChargingStation == nil ||
			strings.TrimSpace(b.ChargingStation.Model) == "" || strings.TrimSpace(b.ChargingStation.VendorName) == "" {
			l.addDiag(lineNo, "error", "ERR_MISSING_REQUIRED_FIELD",
				"OCPP 2.0.1 BootNotification requires reason, chargingStation.model, and chargingStation.vendorName")
		}
		return
	}
	var b struct {
		ChargePointVendor string `json:"chargePointVendor"`
		ChargePointModel  string `json:"chargePointModel"`
	}
	if err := json.Unmarshal(rawPayload, &b); err != nil {
		l.addDiag(lineNo, "error", "ERR_MISSING_REQUIRED_FIELD", "invalid OCPP 1.6 BootNotification payload")
		return
	}
	if strings.TrimSpace(b.ChargePointVendor) == "" || strings.TrimSpace(b.ChargePointModel) == "" {
		l.addDiag(lineNo, "error", "ERR_MISSING_REQUIRED_FIELD",
			"OCPP 1.6 BootNotification requires chargePointVendor and chargePointModel")
	}
}

func (l *Linter) checkStatusTransition(lineNo int, nf *rpc.NormalizedFrame) {
	ver := l.effectiveVersion(nf.OCPPVersion)
	if nf.Status == "" {
		l.addDiag(lineNo, "error", "ERR_INVALID_STATUS", "StatusNotification missing status/connectorStatus")
		return
	}
	if !isValidStatus(ver, nf.Status) {
		l.addDiag(lineNo, "error", "ERR_INVALID_STATUS",
			fmt.Sprintf("status %q is invalid for OCPP %s", nf.Status, verLabel(ver)))
		return
	}
	if (ver == rpc.Version16 || ver == rpc.VersionUnknown) && nf.EVSEID == 0 && nf.ConnectorID == 0 {
		switch nf.Status {
		case "Available", "Unavailable", "Faulted":
		default:
			l.addDiag(lineNo, "error", "ERR_INVALID_STATUS",
				fmt.Sprintf("status %q is invalid for OCPP 1.6 connectorId 0 (expected Available, Unavailable, or Faulted)", nf.Status))
			return
		}
	}
	key := fmt.Sprintf("evse:%d:conn:%d", nf.EVSEID, nf.ConnectorID)
	prev, exists := l.connStates[key]
	if !exists {
		l.connStates[key] = nf.Status
		return
	}
	if !isLegalTransition(ver, prev, nf.Status) {
		l.addDiag(lineNo, "error", "ERR_ILLEGAL_STATE_TRANSITION",
			fmt.Sprintf("%s transitioned illegally from %q to %q", key, prev, nf.Status))
	}
	l.connStates[key] = nf.Status
}

func verLabel(ver rpc.Version) string {
	if ver == rpc.VersionUnknown {
		return "1.6"
	}
	return string(ver)
}

func isValidStatus(ver rpc.Version, status string) bool {
	if ver == rpc.Version201 {
		switch status {
		case "Available", "Occupied", "Reserved", "Unavailable", "Faulted":
			return true
		default:
			return false
		}
	}
	switch status {
	case "Available", "Preparing", "Charging", "SuspendedEV", "SuspendedEVSE", "Finishing", "Reserved", "Unavailable", "Faulted":
		return true
	default:
		return false
	}
}

func isLegalTransition(ver rpc.Version, from, to string) bool {
	if !isValidStatus(ver, from) || !isValidStatus(ver, to) {
		return false
	}
	if strings.EqualFold(from, to) {
		return true
	}
	var legal map[string][]string
	if ver == rpc.Version201 {
		legal = map[string][]string{
			"Available":   {"Occupied", "Reserved", "Unavailable", "Faulted"},
			"Occupied":    {"Available", "Reserved", "Unavailable", "Faulted"},
			"Reserved":    {"Available", "Occupied", "Unavailable", "Faulted"},
			"Unavailable": {"Available", "Occupied", "Reserved", "Faulted"},
			"Faulted":     {"Available", "Unavailable"},
		}
	} else {
		legal = map[string][]string{
			"Available":     {"Preparing", "Charging", "Reserved", "Unavailable", "Faulted"},
			"Preparing":     {"Available", "Charging", "SuspendedEV", "SuspendedEVSE", "Finishing", "Unavailable", "Faulted"},
			"Charging":      {"Available", "SuspendedEV", "SuspendedEVSE", "Finishing", "Unavailable", "Faulted"},
			"SuspendedEV":   {"Available", "Charging", "SuspendedEVSE", "Finishing", "Unavailable", "Faulted"},
			"SuspendedEVSE": {"Available", "Charging", "SuspendedEV", "Finishing", "Unavailable", "Faulted"},
			"Finishing":     {"Available", "Preparing", "Unavailable", "Faulted"},
			"Reserved":      {"Available", "Preparing", "Unavailable", "Faulted"},
			"Unavailable":   {"Available", "Preparing", "Faulted"},
			"Faulted":       {"Available", "Unavailable", "Preparing"},
		}
	}
	allowed, ok := legal[from]
	if !ok {
		return false
	}
	for _, cand := range allowed {
		if strings.EqualFold(cand, to) {
			return true
		}
	}
	return false
}

func (l *Linter) checkMeterMonotonicity(lineNo int, nf *rpc.NormalizedFrame) {
	if !nf.Metrics.HasEnergyRegister {
		return
	}
	key := fmt.Sprintf("evse:%d:conn:%d", nf.EVSEID, nf.ConnectorID)
	if nf.TransactionID != "" && nf.ConnectorID == 0 {
		if mapped, ok := l.txConn[nf.TransactionID]; ok {
			key = mapped
		}
	}
	prev, ok := l.lastEnergy[key]
	if !ok {
		l.lastEnergy[key] = energyTrack{wh: nf.Metrics.EnergyRegisterWh, timestamp: nf.ChargerTimestamp}
		return
	}

	// If offline replay is out of order in time (strictly older timestamp), skip regression error.
	if nf.OfflineReplay && nf.ChargerTimestamp != "" && prev.timestamp != "" {
		tNew, err1 := time.Parse(time.RFC3339, nf.ChargerTimestamp)
		tOld, err2 := time.Parse(time.RFC3339, prev.timestamp)
		if err1 == nil && err2 == nil && tNew.Before(tOld) {
			return
		}
	}

	if nf.Metrics.EnergyRegisterWh < prev.wh {
		l.addDiag(lineNo, "error", "ERR_METER_REGISTER_REGRESSION",
			fmt.Sprintf("%s Energy.Active.Import.Register regressed from %d Wh to %d Wh", key, prev.wh, nf.Metrics.EnergyRegisterWh))
		return
	}
	l.lastEnergy[key] = energyTrack{wh: nf.Metrics.EnergyRegisterWh, timestamp: nf.ChargerTimestamp}
}

func (l *Linter) checkChargingProfile(lineNo int, rawPayload json.RawMessage) {
	var p struct {
		ConnectorID        *int            `json:"connectorId"`
		EvseID             *int            `json:"evseId"`
		CSChargingProfiles json.RawMessage `json:"csChargingProfiles"`
		ChargingProfile    json.RawMessage `json:"chargingProfile"`
	}
	if err := json.Unmarshal(rawPayload, &p); err != nil {
		l.addDiag(lineNo, "error", "ERR_INVALID_CHARGING_PROFILE", "invalid SetChargingProfile payload")
		return
	}
	var targetID int
	hasTargetID := false
	if p.ConnectorID != nil {
		targetID = *p.ConnectorID
		hasTargetID = true
	} else if p.EvseID != nil {
		targetID = *p.EvseID
		hasTargetID = true
	}
	profRaw := p.ChargingProfile
	if len(profRaw) == 0 {
		profRaw = p.CSChargingProfiles
	}
	if len(profRaw) == 0 {
		l.addDiag(lineNo, "error", "ERR_INVALID_CHARGING_PROFILE", "missing chargingProfile / csChargingProfiles")
		return
	}
	var prof struct {
		ChargingProfileID      *int            `json:"chargingProfileId"`
		ID                     *int            `json:"id"`
		TransactionID          json.RawMessage `json:"transactionId"`
		StackLevel             *int            `json:"stackLevel"`
		ChargingProfilePurpose string          `json:"chargingProfilePurpose"`
		ChargingProfileKind    string          `json:"chargingProfileKind"`
		RecurrencyKind         string          `json:"recurrencyKind"`
		ChargingSchedule       *struct {
			ChargingRateUnit       string `json:"chargingRateUnit"`
			ChargingSchedulePeriod []struct {
				StartPeriod  *int64      `json:"startPeriod"`
				Limit        json.Number `json:"limit"`
				NumberPhases *int        `json:"numberPhases"`
			} `json:"chargingSchedulePeriod"`
		} `json:"chargingSchedule"`
		ChargingScheduleList []struct {
			ChargingRateUnit       string `json:"chargingRateUnit"`
			ChargingSchedulePeriod []struct {
				StartPeriod  *int64      `json:"startPeriod"`
				Limit        json.Number `json:"limit"`
				NumberPhases *int        `json:"numberPhases"`
			} `json:"chargingSchedulePeriod"`
		} `json:"chargingScheduleList"` // fallback
	}
	// Also support OCPP 2.0.1 array chargingProfile.chargingSchedule[].
	var prof201 struct {
		ChargingProfileID      *int            `json:"chargingProfileId"`
		ID                     *int            `json:"id"`
		TransactionID          json.RawMessage `json:"transactionId"`
		StackLevel             *int            `json:"stackLevel"`
		ChargingProfilePurpose string          `json:"chargingProfilePurpose"`
		ChargingProfileKind    string          `json:"chargingProfileKind"`
		RecurrencyKind         string          `json:"recurrencyKind"`
		ChargingSchedule       []struct {
			ChargingRateUnit       string `json:"chargingRateUnit"`
			ChargingSchedulePeriod []struct {
				StartPeriod  *int64      `json:"startPeriod"`
				Limit        json.Number `json:"limit"`
				NumberPhases *int        `json:"numberPhases"`
			} `json:"chargingSchedulePeriod"`
		} `json:"chargingSchedule"`
	}

	if err := json.Unmarshal(profRaw, &prof); err == nil && prof.ChargingSchedule != nil {
		l.validateProfileMeta(lineNo, hasTargetID, targetID, prof.ChargingProfileID, prof.ID, prof.TransactionID, prof.ChargingProfilePurpose, prof.ChargingProfileKind, prof.RecurrencyKind)
		l.validateProfileFields(lineNo, prof.StackLevel, prof.ChargingProfilePurpose, prof.ChargingProfileKind,
			prof.ChargingSchedule.ChargingRateUnit, toPeriods(prof.ChargingSchedule.ChargingSchedulePeriod))
		return
	}
	if err := json.Unmarshal(profRaw, &prof201); err == nil && len(prof201.ChargingSchedule) > 0 {
		l.validateProfileMeta(lineNo, hasTargetID, targetID, prof201.ChargingProfileID, prof201.ID, prof201.TransactionID, prof201.ChargingProfilePurpose, prof201.ChargingProfileKind, prof201.RecurrencyKind)
		for _, sched := range prof201.ChargingSchedule {
			l.validateProfileFields(lineNo, prof201.StackLevel, prof201.ChargingProfilePurpose, prof201.ChargingProfileKind,
				sched.ChargingRateUnit, toPeriods(sched.ChargingSchedulePeriod))
		}
		return
	}
	l.addDiag(lineNo, "error", "ERR_INVALID_CHARGING_PROFILE", "missing or invalid chargingSchedule in SetChargingProfile")
}

func (l *Linter) validateProfileMeta(lineNo int, hasTargetID bool, targetID int, profileID, id201 *int, txIDRaw json.RawMessage, purpose, kind, recurrency string) {
	if profileID == nil && id201 == nil {
		l.addDiag(lineNo, "error", "ERR_INVALID_CHARGING_PROFILE", "missing chargingProfileId / id")
	}
	if kind == "Recurring" && recurrency != "Daily" && recurrency != "Weekly" {
		l.addDiag(lineNo, "error", "ERR_INVALID_CHARGING_PROFILE", fmt.Sprintf("Recurring chargingProfileKind requires recurrencyKind Daily or Weekly, got %q", recurrency))
	}
	switch purpose {
	case "TxProfile":
		if !hasTargetID || targetID <= 0 {
			l.addDiag(lineNo, "error", "ERR_INVALID_CHARGING_PROFILE", "TxProfile requires connectorId/evseId > 0")
		}
		if !hasNonEmptyRawID(txIDRaw) {
			l.addDiag(lineNo, "error", "ERR_INVALID_CHARGING_PROFILE", "TxProfile requires transactionId")
		}
	case "TxDefaultProfile":
		if !hasTargetID || targetID < 0 {
			l.addDiag(lineNo, "error", "ERR_INVALID_CHARGING_PROFILE", "TxDefaultProfile requires connectorId/evseId >= 0")
		}
	case "ChargePointMaxProfile", "ChargingStationMaxProfile", "ChargingStationExternalConstraints":
		if !hasTargetID || targetID != 0 {
			l.addDiag(lineNo, "error", "ERR_INVALID_CHARGING_PROFILE", fmt.Sprintf("%s requires connectorId/evseId == 0", purpose))
		}
	}
}

func hasNonEmptyRawID(raw json.RawMessage) bool {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || bytes.Equal(t, []byte("null")) || bytes.Equal(t, []byte(`""`)) {
		return false
	}
	return true
}

type schedPeriod struct {
	StartPeriod  *int64
	Limit        json.Number
	NumberPhases *int
}

func toPeriods(in []struct {
	StartPeriod  *int64      `json:"startPeriod"`
	Limit        json.Number `json:"limit"`
	NumberPhases *int        `json:"numberPhases"`
}) []schedPeriod {
	out := make([]schedPeriod, len(in))
	for i := range in {
		out[i] = schedPeriod{
			StartPeriod:  in[i].StartPeriod,
			Limit:        in[i].Limit,
			NumberPhases: in[i].NumberPhases,
		}
	}
	return out
}

func (l *Linter) validateProfileFields(lineNo int, stackLevel *int, purpose, kind, rateUnit string, periods []schedPeriod) {
	if stackLevel == nil || *stackLevel < 0 {
		l.addDiag(lineNo, "error", "ERR_INVALID_CHARGING_PROFILE", "stackLevel must be >= 0")
	}
	switch purpose {
	case "ChargePointMaxProfile", "TxDefaultProfile", "TxProfile", "ChargingStationMaxProfile", "ChargingStationExternalConstraints":
	default:
		l.addDiag(lineNo, "error", "ERR_INVALID_CHARGING_PROFILE", fmt.Sprintf("invalid chargingProfilePurpose %q", purpose))
	}
	switch kind {
	case "Absolute", "Recurring", "Relative":
	default:
		l.addDiag(lineNo, "error", "ERR_INVALID_CHARGING_PROFILE", fmt.Sprintf("invalid chargingProfileKind %q", kind))
	}
	if rateUnit != "W" && rateUnit != "A" {
		l.addDiag(lineNo, "error", "ERR_INVALID_CHARGING_PROFILE", fmt.Sprintf("chargingRateUnit must be W or A, got %q", rateUnit))
	}
	if len(periods) == 0 {
		l.addDiag(lineNo, "error", "ERR_INVALID_CHARGING_PROFILE", "chargingSchedulePeriod must not be empty")
		return
	}
	prev := int64(-1)
	for i, per := range periods {
		if per.StartPeriod == nil {
			l.addDiag(lineNo, "error", "ERR_INVALID_CHARGING_PROFILE", fmt.Sprintf("period[%d].startPeriod is required", i))
		} else {
			if i == 0 && *per.StartPeriod != 0 {
				l.addDiag(lineNo, "error", "ERR_INVALID_CHARGING_PROFILE", "first chargingSchedulePeriod must have startPeriod == 0")
			}
			if *per.StartPeriod <= prev {
				l.addDiag(lineNo, "error", "ERR_INVALID_CHARGING_PROFILE", fmt.Sprintf("period[%d].startPeriod (%d) must be strictly increasing", i, *per.StartPeriod))
			}
			prev = *per.StartPeriod
		}
		if per.NumberPhases != nil && (*per.NumberPhases < 1 || *per.NumberPhases > 3) {
			l.addDiag(lineNo, "error", "ERR_INVALID_CHARGING_PROFILE", fmt.Sprintf("period[%d].numberPhases (%d) must be between 1 and 3", i, *per.NumberPhases))
		}
		lim, err := rpc.ParseDecimalScaled(per.Limit.String(), 3)
		if err != nil || lim < 0 {
			l.addDiag(lineNo, "error", "ERR_INVALID_CHARGING_PROFILE", fmt.Sprintf("period[%d].limit (%q) must be non-negative decimal", i, per.Limit.String()))
		}
	}
}

func (l *Linter) addDiag(line int, sev, code, msg string) {
	l.diagnostics = append(l.diagnostics, Diagnostic{
		Line:     line,
		Severity: sev,
		Code:     code,
		Message:  msg,
	})
}

// Report returns the final trace linting report.
func (l *Linter) Report() *Report {
	diags := append([]Diagnostic(nil), l.diagnostics...)
	if len(l.inFlight) > 0 {
		type pending struct {
			dir Direction
			c   *inFlightCall
		}
		var list []pending
		for d, c := range l.inFlight {
			if c != nil {
				list = append(list, pending{dir: d, c: c})
			}
		}
		sort.Slice(list, func(i, j int) bool {
			if list[i].c.line != list[j].c.line {
				return list[i].c.line < list[j].c.line
			}
			return list[i].dir < list[j].dir
		})
		for _, p := range list {
			diags = append(diags, Diagnostic{
				Line:     p.c.line,
				Severity: "warn",
				Code:     "WARN_UNANSWERED_CALL",
				Message:  fmt.Sprintf("unanswered %s CALL %s (id=%s) at end of trace", p.dir, p.c.action, p.c.uniqueID),
			})
		}
	}

	var errs, warns int
	for _, d := range diags {
		if d.Severity == "error" {
			errs++
		} else {
			warns++
		}
	}
	finalEnergy := make(map[string]int64, len(l.lastEnergy))
	for k, v := range l.lastEnergy {
		finalEnergy[k] = v.wh
	}
	finalStates := make(map[string]string, len(l.connStates))
	for k, v := range l.connStates {
		finalStates[k] = v
	}
	ver := l.detectedVer
	if ver == rpc.VersionUnknown {
		ver = rpc.Version16
	}
	return &Report{
		OK:           errs == 0 && l.frames > 0,
		Frames:       l.frames,
		Protocol:     ver,
		Errors:       errs,
		Warnings:     warns,
		QuirksCount:  l.quirksCount,
		Diagnostics:  diags,
		FinalStates:  finalStates,
		LastEnergyWh: finalEnergy,
	}
}

func parseDir(dir, from string) Direction {
	s := strings.ToLower(strings.TrimSpace(dir))
	if s == "" {
		s = strings.ToLower(strings.TrimSpace(from))
	}
	switch s {
	case "cp->csms", "in", "uplink", "cp", "charger", "evse":
		return DirCPToCSMS
	case "csms->cp", "out", "downlink", "csms", "server":
		return DirCSMSToCP
	default:
		return ""
	}
}

func detectExplicitVersion(action string, payload json.RawMessage) rpc.Version {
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
		return rpc.Version201
	case "StartTransaction", "StopTransaction", "RemoteStartTransaction", "RemoteStopTransaction",
		"GetConfiguration", "ChangeConfiguration", "GetDiagnostics",
		"DiagnosticsStatusNotification", "ExtendedTriggerMessage", "SignedUpdateFirmware",
		"SignedFirmwareStatusNotification":
		return rpc.Version16
	}
	if len(payload) > 0 {
		var m map[string]json.RawMessage
		if json.Unmarshal(payload, &m) == nil {
			for _, k := range []string{"chargingStation", "evseId", "connectorStatus", "idToken", "customData"} {
				if _, ok := m[k]; ok {
					return rpc.Version201
				}
			}
			for _, k := range []string{"idTag", "chargePointVendor"} {
				if _, ok := m[k]; ok {
					return rpc.Version16
				}
			}
			if _, ok := m["connectorId"]; ok {
				return rpc.Version16
			}
		}
	}
	return rpc.VersionUnknown
}

func inferCallDirection(action string) Direction {
	switch action {
	case "CancelReservation", "CertificateSigned", "ChangeAvailability",
		"ChangeConfiguration", "ClearCache", "ClearChargingProfile",
		"ClearDisplayMessage", "ClearVariableMonitoring", "CostUpdated",
		"CustomerInformation", "DeleteCertificate", "ExtendedTriggerMessage",
		"GetBaseReport", "GetChargingProfiles", "GetCompositeSchedule",
		"GetConfiguration", "GetDiagnostics", "GetDisplayMessages",
		"GetInstalledCertificateIds", "GetLocalListVersion", "GetLog",
		"GetMonitoringReport", "GetReport", "GetTransactionStatus",
		"GetVariables", "InstallCertificate", "PublishFirmware",
		"RemoteStartTransaction", "RemoteStopTransaction",
		"RequestStartTransaction", "RequestStopTransaction",
		"ReserveNow", "Reset", "SendLocalList", "SetChargingProfile",
		"SetDisplayMessage", "SetMonitoringBase", "SetMonitoringLevel",
		"SetNetworkProfile", "SetVariableMonitoring", "SetVariables",
		"SignedUpdateFirmware", "TriggerMessage", "UnlockConnector",
		"UnpublishFirmware", "UpdateFirmware":
		return DirCSMSToCP
	default:
		return DirCPToCSMS
	}
}
