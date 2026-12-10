// Package state implements a stateful OCPP 1.6-J and 2.0.1 .jsonl trace linter
// checking per-direction 1-in-flight CALL mutexes, connector/EVSE state transitions,
// Energy.Active.Import.Register Wh monotonicity, and SetChargingProfile validity.
package state

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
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
			dir = inferCallDirection(msg.Action)
		}
		if prev := l.inFlight[dir]; prev != nil {
			l.addDiag(lineNo, "error", "ERR_CONCURRENT_CALL",
				fmt.Sprintf("direction %s sent %s (id=%s) while %s (id=%s from line %d) is still in-flight",
					dir, msg.Action, msg.UniqueID, prev.action, prev.uniqueID, prev.line))
		}
		l.inFlight[dir] = &inFlightCall{uniqueID: msg.UniqueID, action: msg.Action, line: lineNo}

		nf, err := rpc.NormalizeCall(l.ProtoHint, msg)
		if err != nil {
			l.addDiag(lineNo, "error", "ERR_INVALID_PAYLOAD", err.Error())
			return
		}
		if nf.EVSEID > 0 || nf.ConnectorID > 0 {
			l.inFlight[dir].connKey = fmt.Sprintf("evse:%d:conn:%d", nf.EVSEID, nf.ConnectorID)
		}
		if nf.TransactionID != "" && (nf.EVSEID > 0 || nf.ConnectorID > 0) {
			l.txConn[nf.TransactionID] = fmt.Sprintf("evse:%d:conn:%d", nf.EVSEID, nf.ConnectorID)
		}
		if l.detectedVer == rpc.VersionUnknown {
			l.detectedVer = nf.OCPPVersion
		}
		l.quirksCount += len(nf.QuirksRepaired)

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

func (l *Linter) checkStatusTransition(lineNo int, nf *rpc.NormalizedFrame) {
	if nf.Status == "" {
		return
	}
	key := fmt.Sprintf("evse:%d:conn:%d", nf.EVSEID, nf.ConnectorID)
	prev, exists := l.connStates[key]
	if !exists {
		l.connStates[key] = nf.Status
		return
	}
	if !isLegalTransition(prev, nf.Status) {
		l.addDiag(lineNo, "error", "ERR_ILLEGAL_STATE_TRANSITION",
			fmt.Sprintf("%s transitioned illegally from %q to %q", key, prev, nf.Status))
	}
	l.connStates[key] = nf.Status
}

func isLegalTransition(from, to string) bool {
	if strings.EqualFold(from, to) {
		return true
	}
	legal := map[string][]string{
		"Available":     {"Preparing", "Charging", "Reserved", "Unavailable", "Faulted", "Occupied"},
		"Preparing":     {"Available", "Charging", "SuspendedEV", "SuspendedEVSE", "Finishing", "Unavailable", "Faulted"},
		"Charging":      {"Available", "SuspendedEV", "SuspendedEVSE", "Finishing", "Unavailable", "Faulted"},
		"SuspendedEV":   {"Available", "Charging", "SuspendedEVSE", "Finishing", "Unavailable", "Faulted"},
		"SuspendedEVSE": {"Available", "Charging", "SuspendedEV", "Finishing", "Unavailable", "Faulted"},
		"Finishing":     {"Available", "Preparing", "Unavailable", "Faulted"},
		"Reserved":      {"Available", "Preparing", "Unavailable", "Faulted"},
		"Unavailable":   {"Available", "Preparing", "Faulted"},
		"Faulted":       {"Available", "Unavailable", "Preparing"},
		"Occupied":      {"Available", "Unavailable", "Faulted", "Reserved"},
	}
	allowed, ok := legal[from]
	if !ok {
		return true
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
	if nf.EVSEID == 0 && nf.ConnectorID == 0 && nf.TransactionID != "" {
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
	profRaw := p.ChargingProfile
	if len(profRaw) == 0 {
		profRaw = p.CSChargingProfiles
	}
	if len(profRaw) == 0 {
		l.addDiag(lineNo, "error", "ERR_INVALID_CHARGING_PROFILE", "missing chargingProfile / csChargingProfiles")
		return
	}
	var prof struct {
		StackLevel             *int   `json:"stackLevel"`
		ChargingProfilePurpose string `json:"chargingProfilePurpose"`
		ChargingProfileKind    string `json:"chargingProfileKind"`
		ChargingSchedule       *struct {
			ChargingRateUnit       string `json:"chargingRateUnit"`
			ChargingSchedulePeriod []struct {
				StartPeriod int64       `json:"startPeriod"`
				Limit       json.Number `json:"limit"`
			} `json:"chargingSchedulePeriod"`
		} `json:"chargingSchedule"`
		ChargingScheduleList []struct {
			ChargingRateUnit       string `json:"chargingRateUnit"`
			ChargingSchedulePeriod []struct {
				StartPeriod int64       `json:"startPeriod"`
				Limit       json.Number `json:"limit"`
			} `json:"chargingSchedulePeriod"`
		} `json:"chargingScheduleList"` // fallback
	}
	// Also support OCPP 2.0.1 array chargingProfile.chargingSchedule[].
	var prof201 struct {
		StackLevel             *int   `json:"stackLevel"`
		ChargingProfilePurpose string `json:"chargingProfilePurpose"`
		ChargingProfileKind    string `json:"chargingProfileKind"`
		ChargingSchedule       []struct {
			ChargingRateUnit       string `json:"chargingRateUnit"`
			ChargingSchedulePeriod []struct {
				StartPeriod int64       `json:"startPeriod"`
				Limit       json.Number `json:"limit"`
			} `json:"chargingSchedulePeriod"`
		} `json:"chargingSchedule"`
	}

	if err := json.Unmarshal(profRaw, &prof); err == nil && prof.ChargingSchedule != nil {
		l.validateProfileFields(lineNo, prof.StackLevel, prof.ChargingProfilePurpose, prof.ChargingProfileKind,
			prof.ChargingSchedule.ChargingRateUnit, toPeriods(prof.ChargingSchedule.ChargingSchedulePeriod))
		return
	}
	if err := json.Unmarshal(profRaw, &prof201); err == nil && len(prof201.ChargingSchedule) > 0 {
		for _, sched := range prof201.ChargingSchedule {
			l.validateProfileFields(lineNo, prof201.StackLevel, prof201.ChargingProfilePurpose, prof201.ChargingProfileKind,
				sched.ChargingRateUnit, toPeriods(sched.ChargingSchedulePeriod))
		}
		return
	}
	l.addDiag(lineNo, "error", "ERR_INVALID_CHARGING_PROFILE", "missing or invalid chargingSchedule in SetChargingProfile")
}

type schedPeriod struct {
	StartPeriod int64
	Limit       json.Number
}

func toPeriods(in []struct {
	StartPeriod int64       `json:"startPeriod"`
	Limit       json.Number `json:"limit"`
}) []schedPeriod {
	out := make([]schedPeriod, len(in))
	for i := range in {
		out[i] = schedPeriod{StartPeriod: in[i].StartPeriod, Limit: in[i].Limit}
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
	if periods[0].StartPeriod != 0 {
		l.addDiag(lineNo, "error", "ERR_INVALID_CHARGING_PROFILE", "first chargingSchedulePeriod must have startPeriod == 0")
	}
	prev := int64(-1)
	for i, per := range periods {
		if per.StartPeriod <= prev {
			l.addDiag(lineNo, "error", "ERR_INVALID_CHARGING_PROFILE", fmt.Sprintf("period[%d].startPeriod (%d) must be strictly increasing", i, per.StartPeriod))
		}
		prev = per.StartPeriod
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
	var errs, warns int
	for _, d := range l.diagnostics {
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
		Diagnostics:  l.diagnostics,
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

func inferCallDirection(action string) Direction {
	switch action {
	case "RemoteStartTransaction", "RequestStartTransaction",
		"RemoteStopTransaction", "RequestStopTransaction",
		"SetChargingProfile", "ClearChargingProfile",
		"ChangeAvailability", "Reset", "UnlockConnector",
		"TriggerMessage", "GetConfiguration", "ChangeConfiguration",
		"GetVariables", "SetVariables", "SendLocalList", "ClearCache":
		return DirCSMSToCP
	default:
		return DirCPToCSMS
	}
}
