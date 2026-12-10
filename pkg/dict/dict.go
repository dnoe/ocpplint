// Package dict provides an offline encyclopedia of OCPP 1.6-J & 2.0.1 actions,
// CALLERROR codes, ChargePointErrorCodes, 25+ Measurands, stop Reasons,
// and hardware vendorErrorCode tables (Wallbox, ABB, Autel, Kempower, Alpitronic, Schneider).
package dict

import (
	"slices"
	"strings"
)

// Entry describes one dictionary item for ocpplint explain, MCP, and SEO datasheets.
type Entry struct {
	Category    string `json:"category"` // "action", "callerror", "error_code", "measurand", "stop_reason", "vendor_fault"
	Code        string `json:"code"`
	Name        string `json:"name"`
	Version     string `json:"version,omitempty"` // "1.6", "2.0.1", "1.6 / 2.0.1"
	Vendor      string `json:"vendor,omitempty"`
	Unit        string `json:"unit,omitempty"`
	Description string `json:"description"`
	Remediation string `json:"remediation,omitempty"`
}

var actions = []Entry{
	{Category: "action", Code: "BootNotification", Name: "BootNotification", Version: "1.6 / 2.0.1", Description: "Sent by the charger after power-up or reconnect with vendor, model, serial, and firmware version. CSMS replies Accepted/Pending/Rejected + heartbeat interval."},
	{Category: "action", Code: "Heartbeat", Name: "Heartbeat", Version: "1.6 / 2.0.1", Description: "Periodic keep-alive sent by the charger so CSMS returns authoritative UTC currentTime. Absorbed in edge memory by ocpphook."},
	{Category: "action", Code: "Authorize", Name: "Authorize", Version: "1.6 / 2.0.1", Description: "Validates a driver RFID idTag (1.6) or idToken (2.0.1) before energy transfer begins."},
	{Category: "action", Code: "StatusNotification", Name: "StatusNotification", Version: "1.6 / 2.0.1", Description: "Reports connector/EVSE operational state (Available, Preparing, Charging, SuspendedEV, SuspendedEVSE, Finishing, Reserved, Unavailable, Faulted) and fault codes."},
	{Category: "action", Code: "StartTransaction", Name: "StartTransaction", Version: "1.6", Description: "OCPP 1.6-J call starting a charging session with connectorId, idTag, meterStart (Wh), and timestamp; returns numeric transactionId."},
	{Category: "action", Code: "StopTransaction", Name: "StopTransaction", Version: "1.6", Description: "OCPP 1.6-J call ending a charging session with transactionId, meterStop (Wh), timestamp, reason, and optional transactionData."},
	{Category: "action", Code: "MeterValues", Name: "MeterValues", Version: "1.6 / 2.0.1", Description: "Streams sampled electrical measurements (Energy.Active.Import.Register, Power.Active.Import, Current.Import, Voltage, SoC, Temperature) during a session."},
	{Category: "action", Code: "TransactionEvent", Name: "TransactionEvent", Version: "2.0.1", Description: "Unified OCPP 2.0.1 transaction lifecycle message (eventType: Started | Updated | Ended, seqNo, offline flag, evse, transactionInfo, meterValue)."},
	{Category: "action", Code: "RemoteStartTransaction", Name: "RemoteStartTransaction", Version: "1.6", Description: "CSMS-to-charger command to start charging on connectorId for idTag with optional chargingProfile."},
	{Category: "action", Code: "RequestStartTransaction", Name: "RequestStartTransaction", Version: "2.0.1", Description: "OCPP 2.0.1 CSMS-to-charger command to start charging on evseId for idToken with remoteStartId."},
	{Category: "action", Code: "RemoteStopTransaction", Name: "RemoteStopTransaction", Version: "1.6", Description: "CSMS-to-charger command to stop an active transactionId."},
	{Category: "action", Code: "RequestStopTransaction", Name: "RequestStopTransaction", Version: "2.0.1", Description: "OCPP 2.0.1 CSMS-to-charger command to stop an active transactionId."},
	{Category: "action", Code: "SetChargingProfile", Name: "SetChargingProfile", Version: "1.6 / 2.0.1", Description: "Pushes smart-charging power (W) or current (A) limits using stackLevel and ChargePointMaxProfile / TxDefaultProfile / TxProfile."},
	{Category: "action", Code: "ClearChargingProfile", Name: "ClearChargingProfile", Version: "1.6 / 2.0.1", Description: "Removes active smart-charging profiles matching id, connectorId/evseId, purpose, or stackLevel."},
	{Category: "action", Code: "ChangeAvailability", Name: "ChangeAvailability", Version: "1.6 / 2.0.1", Description: "Transitions a charger or EVSE/connector between Operative and Inoperative states."},
	{Category: "action", Code: "Reset", Name: "Reset", Version: "1.6 / 2.0.1", Description: "Reboots the charger (1.6: Soft/Hard; 2.0.1: Immediate/OnIdle)."},
	{Category: "action", Code: "UnlockConnector", Name: "UnlockConnector", Version: "1.6 / 2.0.1", Description: "Releases a stuck Type 2 cable lock on connectorId / evseId."},
	{Category: "action", Code: "TriggerMessage", Name: "TriggerMessage", Version: "1.6 / 2.0.1", Description: "Requests the charger to emit BootNotification, StatusNotification, MeterValues, or Heartbeat immediately."},
	{Category: "action", Code: "GetConfiguration", Name: "GetConfiguration", Version: "1.6", Description: "Reads OCPP 1.6-J charger configuration keys (e.g., HeartbeatInterval, MeterValueSampleInterval)."},
	{Category: "action", Code: "ChangeConfiguration", Name: "ChangeConfiguration", Version: "1.6", Description: "Updates an OCPP 1.6-J configuration key/value."},
	{Category: "action", Code: "GetVariables", Name: "GetVariables", Version: "2.0.1", Description: "Reads Device Model Component/Variable attributes in OCPP 2.0.1."},
	{Category: "action", Code: "SetVariables", Name: "SetVariables", Version: "2.0.1", Description: "Sets Device Model Component/Variable attributes in OCPP 2.0.1."},
	{Category: "action", Code: "NotifyEvent", Name: "NotifyEvent", Version: "2.0.1", Description: "Reports Device Model monitoring events and alerts in OCPP 2.0.1."},
	{Category: "action", Code: "SecurityEventNotification", Name: "SecurityEventNotification", Version: "2.0.1", Description: "Reports security events such as invalid Basic Auth attempts or firmware verification alerts."},
}

var callErrors = []Entry{
	{Category: "callerror", Code: "NotImplemented", Name: "Action Not Implemented", Version: "1.6 / 2.0.1", Description: "Requested Action is unknown or not implemented by the receiver.", Remediation: "Verify OCPP subprotocol version (1.6 vs 2.0.1) and charger firmware feature flags."},
	{Category: "callerror", Code: "NotSupported", Name: "Action Not Supported", Version: "1.6 / 2.0.1", Description: "Requested Action is recognized but unsupported in the current firmware configuration.", Remediation: "Check charger capability keys (e.g., SmartChargingSupported or LocalAuthListEnabled)."},
	{Category: "callerror", Code: "InternalError", Name: "Internal Error", Version: "1.6 / 2.0.1", Description: "An internal error occurred in the receiver preventing execution.", Remediation: "Retry after backoff; inspect charger syslog if persistent."},
	{Category: "callerror", Code: "ProtocolError", Name: "Protocol Error", Version: "1.6 / 2.0.1", Description: "Payload for Action is incomplete or violates OCPP-J framing rules (e.g., concurrent in-flight CALL).", Remediation: "Enforce 1-in-flight CALL mutex per direction before sending the next CALL."},
	{Category: "callerror", Code: "SecurityError", Name: "Security Error", Version: "1.6 / 2.0.1", Description: "Security issue prevented processing the message.", Remediation: "Check Basic Auth credentials, TLS profile, or signed firmware state."},
	{Category: "callerror", Code: "FormationViolation", Name: "Formation Violation", Version: "1.6 / 2.0.1", Description: "Payload for Action is syntactically incorrect or not conformant to the JSON schema (1.6 FormationViolation / 2.0.1 FormatViolation).", Remediation: "Validate required JSON keys and array tuple structure."},
	{Category: "callerror", Code: "FormatViolation", Name: "Format Violation (2.0.1)", Version: "2.0.1", Description: "OCPP 2.0.1 equivalent of FormationViolation: payload is syntactically invalid or fails JSON schema validation.", Remediation: "Ensure payload conforms strictly to OCPP 2.0.1 JSON schema."},
	{Category: "callerror", Code: "PropertyConstraintViolation", Name: "Property Constraint Violation", Version: "1.6 / 2.0.1", Description: "Payload is syntactically valid but a field violates a constraint (e.g., string too long, invalid enum).", Remediation: "Clamp idTag <= 20 chars (1.6) and verify valid enum values."},
	{Category: "callerror", Code: "OccurrenceConstraintViolation", Name: "Occurrence Constraint Violation", Version: "1.6 / 2.0.1", Description: "Payload is syntactically valid but violates cardinality (minItems/maxItems or missing conditionally required field).", Remediation: "Check required arrays like chargingSchedulePeriod or sampledValue."},
	{Category: "callerror", Code: "TypeConstraintViolation", Name: "Type Constraint Violation", Version: "1.6 / 2.0.1", Description: "Payload field has the wrong JSON type (e.g., string passed where integer expected).", Remediation: "Check numeric vs string types; note ocpplint/ocpphook leniently repair incoming charger quirks."},
	{Category: "callerror", Code: "GenericError", Name: "Generic Error", Version: "1.6 / 2.0.1", Description: "Any other error not covered by a specific CALLERROR code (often emitted by chargers on concurrent CALL mutex collision).", Remediation: "Serialize downlink calls with 1-in-flight queue."},
}

var cpErrorCodes = []Entry{
	{Category: "error_code", Code: "ConnectorLockFailure", Name: "Connector Lock Failure", Version: "1.6", Description: "Failure to lock or unlock the Type 2 cable retention actuator.", Remediation: "Inspect solenoid wiring or send UnlockConnector while gently relieving cable tension."},
	{Category: "error_code", Code: "EVCommunicationError", Name: "EV Communication Error", Version: "1.6", Description: "Control Pilot (CP) PWM or ISO 15118 PLC handshake failed with the vehicle.", Remediation: "Check CP/PP pin cleanliness, ground continuity, and vehicle charge-port lock."},
	{Category: "error_code", Code: "GroundFailure", Name: "Ground Failure", Version: "1.6", Description: "Missing protective earth (PE) or ground-fault current detected by RCD/CCID.", Remediation: "Verify PE wiring and insulation resistance before resetting charger."},
	{Category: "error_code", Code: "HighTemperature", Name: "High Temperature", Version: "1.6", Description: "Internal power electronics or connector sensor exceeded thermal derating threshold.", Remediation: "Check cabinet cooling fan/air filters and ambient airflow."},
	{Category: "error_code", Code: "InternalError", Name: "Internal Hardware Error", Version: "1.6", Description: "Error in internal hardware or firmware logic.", Remediation: "Inspect vendorErrorCode and reboot via Reset."},
	{Category: "error_code", Code: "LocalListConflict", Name: "Local List Conflict", Version: "1.6", Description: "Authorization conflict between Local Authorization List and central CSMS.", Remediation: "Re-sync SendLocalList version."},
	{Category: "error_code", Code: "NoError", Name: "No Error", Version: "1.6", Description: "Normal operational state; no fault present.", Remediation: "None."},
	{Category: "error_code", Code: "OtherError", Name: "Other Error", Version: "1.6", Description: "Hardware-specific error reported in vendorErrorCode.", Remediation: "Look up vendorErrorCode using ocpplint explain."},
	{Category: "error_code", Code: "OverCurrentFailure", Name: "Over Current Failure", Version: "1.6", Description: "EV drew current exceeding pilot limit or breaker threshold.", Remediation: "Verify SetChargingProfile limits and CT clamp calibration."},
	{Category: "error_code", Code: "OverVoltage", Name: "Over Voltage", Version: "1.6", Description: "AC line or DC bus voltage exceeded upper safety limit.", Remediation: "Inspect grid transformer tap and neutral bonding."},
	{Category: "error_code", Code: "PowerMeterFailure", Name: "Power Meter Failure", Version: "1.6", Description: "Internal MID/Modbus energy meter stopped responding or failed CRC.", Remediation: "Check internal RS-485 meter bus and power supply."},
	{Category: "error_code", Code: "PowerSwitchFailure", Name: "Power Switch / Contactor Failure", Version: "1.6", Description: "Main contactor welded or failed to close/open on command.", Remediation: "Requires field technician inspection; do not force reset repeatedly."},
	{Category: "error_code", Code: "ReaderFailure", Name: "RFID Reader Failure", Version: "1.6", Description: "NFC/RFID card reader module failed self-test.", Remediation: "Power-cycle unit or use remote start."},
	{Category: "error_code", Code: "ResetFailure", Name: "Reset Failure", Version: "1.6", Description: "Charger unable to perform requested reboot.", Remediation: "Perform power breaker cycle."},
	{Category: "error_code", Code: "UnderVoltage", Name: "Under Voltage", Version: "1.6", Description: "AC supply voltage sagged below operating minimum.", Remediation: "Check feeder breaker voltage drop under load."},
	{Category: "error_code", Code: "WeakSignal", Name: "Weak Cellular/Wi-Fi Signal", Version: "1.6", Description: "Modem RSSI below reliable threshold.", Remediation: "Check external LTE antenna placement or SIM APN."},
}

var measurands = []Entry{
	{Category: "measurand", Code: "Current.Export", Name: "Export Current", Version: "1.6 / 2.0.1", Unit: "A", Description: "Instantaneous current flowing from EV to EVSE (V2G)."},
	{Category: "measurand", Code: "Current.Import", Name: "Import Current", Version: "1.6 / 2.0.1", Unit: "A", Description: "Instantaneous current flowing from EVSE to EV (normalized to current_import_ma)."},
	{Category: "measurand", Code: "Current.Offered", Name: "Offered Current", Version: "1.6 / 2.0.1", Unit: "A", Description: "Maximum current advertised to the EV via Control Pilot PWM."},
	{Category: "measurand", Code: "Energy.Active.Export.Register", Name: "Active Export Energy Register", Version: "1.6 / 2.0.1", Unit: "Wh", Description: "Cumulative active energy exported by the EV (V2G)."},
	{Category: "measurand", Code: "Energy.Active.Import.Register", Name: "Active Import Energy Register", Version: "1.6 / 2.0.1", Unit: "Wh", Description: "Cumulative active energy imported by the EV (normalized to energy_register_wh)."},
	{Category: "measurand", Code: "Energy.Reactive.Export.Register", Name: "Reactive Export Energy Register", Version: "1.6 / 2.0.1", Unit: "varh", Description: "Cumulative reactive energy exported."},
	{Category: "measurand", Code: "Energy.Reactive.Import.Register", Name: "Reactive Import Energy Register", Version: "1.6 / 2.0.1", Unit: "varh", Description: "Cumulative reactive energy imported."},
	{Category: "measurand", Code: "Energy.Active.Export.Interval", Name: "Active Export Energy Interval", Version: "1.6 / 2.0.1", Unit: "Wh", Description: "Active energy exported during the sample interval."},
	{Category: "measurand", Code: "Energy.Active.Import.Interval", Name: "Active Import Energy Interval", Version: "1.6 / 2.0.1", Unit: "Wh", Description: "Active energy imported during the sample interval (delta Wh)."},
	{Category: "measurand", Code: "Energy.Reactive.Export.Interval", Name: "Reactive Export Energy Interval", Version: "1.6 / 2.0.1", Unit: "varh", Description: "Reactive energy exported during the sample interval."},
	{Category: "measurand", Code: "Energy.Reactive.Import.Interval", Name: "Reactive Import Energy Interval", Version: "1.6 / 2.0.1", Unit: "varh", Description: "Reactive energy imported during the sample interval."},
	{Category: "measurand", Code: "Energy.Active.Net", Name: "Net Active Energy", Version: "2.0.1", Unit: "Wh", Description: "Net active energy (Import minus Export) in OCPP 2.0.1."},
	{Category: "measurand", Code: "Energy.Reactive.Net", Name: "Net Reactive Energy", Version: "2.0.1", Unit: "varh", Description: "Net reactive energy in OCPP 2.0.1."},
	{Category: "measurand", Code: "Energy.Apparent.Net", Name: "Net Apparent Energy", Version: "2.0.1", Unit: "VAh", Description: "Net apparent energy in OCPP 2.0.1."},
	{Category: "measurand", Code: "Energy.Apparent.Import", Name: "Apparent Import Energy", Version: "2.0.1", Unit: "VAh", Description: "Apparent energy imported in OCPP 2.0.1."},
	{Category: "measurand", Code: "Energy.Apparent.Export", Name: "Apparent Export Energy", Version: "2.0.1", Unit: "VAh", Description: "Apparent energy exported in OCPP 2.0.1."},
	{Category: "measurand", Code: "Frequency", Name: "Grid Frequency", Version: "1.6 / 2.0.1", Unit: "Hz", Description: "Instantaneous AC line frequency (normalized to frequency_mhz)."},
	{Category: "measurand", Code: "Power.Active.Export", Name: "Active Export Power", Version: "1.6 / 2.0.1", Unit: "W", Description: "Instantaneous active power exported by EV."},
	{Category: "measurand", Code: "Power.Active.Import", Name: "Active Import Power", Version: "1.6 / 2.0.1", Unit: "W", Description: "Instantaneous active power imported by EV (normalized to power_active_import_mw + power_kw)."},
	{Category: "measurand", Code: "Power.Factor", Name: "Power Factor", Version: "1.6 / 2.0.1", Unit: "", Description: "Instantaneous power factor of total energy flow."},
	{Category: "measurand", Code: "Power.Offered", Name: "Offered Power", Version: "1.6 / 2.0.1", Unit: "W", Description: "Maximum power offered to EV."},
	{Category: "measurand", Code: "Power.Reactive.Export", Name: "Reactive Export Power", Version: "1.6 / 2.0.1", Unit: "var", Description: "Instantaneous reactive power exported."},
	{Category: "measurand", Code: "Power.Reactive.Import", Name: "Reactive Import Power", Version: "1.6 / 2.0.1", Unit: "var", Description: "Instantaneous reactive power imported."},
	{Category: "measurand", Code: "RPM", Name: "Cooling Fan Speed", Version: "1.6", Unit: "RPM", Description: "Fan speed in revolutions per minute."},
	{Category: "measurand", Code: "SoC", Name: "State of Charge", Version: "1.6 / 2.0.1", Unit: "%", Description: "EV battery state of charge in percent (normalized to soc_bp basis points and soc_pct)."},
	{Category: "measurand", Code: "Temperature", Name: "Internal / Connector Temperature", Version: "1.6 / 2.0.1", Unit: "Celsius", Description: "Temperature reading inside charger or DC plug (normalized to temp_c_x100)."},
	{Category: "measurand", Code: "Voltage", Name: "Line / Bus Voltage", Version: "1.6 / 2.0.1", Unit: "V", Description: "Instantaneous AC RMS or DC bus voltage (normalized to voltage_mv)."},
}

var stopReasons = []Entry{
	{Category: "stop_reason", Code: "EmergencyStop", Name: "Emergency Stop", Version: "1.6 / 2.0.1", Description: "Emergency stop button pressed."},
	{Category: "stop_reason", Code: "EVDisconnected", Name: "EV Disconnected", Version: "1.6 / 2.0.1", Description: "Vehicle unplugged or Control Pilot state transitioned away from charging."},
	{Category: "stop_reason", Code: "HardReset", Name: "Hard Reset", Version: "1.6 / 2.0.1", Description: "Session ended due to hard reset command."},
	{Category: "stop_reason", Code: "Local", Name: "Local Stop", Version: "1.6 / 2.0.1", Description: "Driver tapped RFID card or pressed stop locally."},
	{Category: "stop_reason", Code: "Other", Name: "Other Reason", Version: "1.6 / 2.0.1", Description: "Any other reason not listed."},
	{Category: "stop_reason", Code: "PowerLoss", Name: "Power Loss", Version: "1.6 / 2.0.1", Description: "Complete loss of input power during session."},
	{Category: "stop_reason", Code: "Reboot", Name: "Reboot", Version: "1.6 / 2.0.1", Description: "Charger rebooted (firmware update or watchdog)."},
	{Category: "stop_reason", Code: "Remote", Name: "Remote Stop", Version: "1.6 / 2.0.1", Description: "CSMS sent RemoteStopTransaction / RequestStopTransaction."},
	{Category: "stop_reason", Code: "SoftReset", Name: "Soft Reset", Version: "1.6 / 2.0.1", Description: "Session ended due to soft reset command."},
	{Category: "stop_reason", Code: "UnlockCommand", Name: "Unlock Command", Version: "1.6 / 2.0.1", Description: "CSMS sent UnlockConnector."},
	{Category: "stop_reason", Code: "DeAuthorized", Name: "De-Authorized", Version: "1.6 / 2.0.1", Description: "Authorization revoked or parentIdTag mismatch."},
	{Category: "stop_reason", Code: "EnergyLimitReached", Name: "Energy Limit Reached", Version: "2.0.1", Description: "Pre-authorized energy limit reached."},
	{Category: "stop_reason", Code: "SOCLimitReached", Name: "SoC Limit Reached", Version: "2.0.1", Description: "Target battery state of charge reached."},
	{Category: "stop_reason", Code: "StoppedByEV", Name: "Stopped By EV", Version: "2.0.1", Description: "Vehicle BMS terminated charging cleanly."},
}

var vendorFaults = []Entry{
	{Category: "vendor_fault", Vendor: "Wallbox", Code: "WB-001", Name: "Wallbox Pulsar Residual Current Trip (RCD)", Description: "6mA DC / 30mA AC leakage detected on Wallbox Pulsar Plus / Commander.", Remediation: "Unplug vehicle, inspect cable for moisture, and power-cycle breaker."},
	{Category: "vendor_fault", Vendor: "Wallbox", Code: "WB-004", Name: "Wallbox Power Boost / CT Clamp Offline", Description: "External MID/Carlo Gavazzi meter RS-485 bus lost communication.", Remediation: "Verify A/B RS-485 polarity and termination resistor."},
	{Category: "vendor_fault", Vendor: "Wallbox", Code: "WB-012", Name: "Wallbox Contactor Weld / Relay Fault", Description: "Relay feedback sense mismatch during pre-charge.", Remediation: "Contact Wallbox support for hardware RMA."},
	{Category: "vendor_fault", Vendor: "ABB", Code: "ABB-201", Name: "ABB Terra AC Ground Fault / CCID20", Description: "CCID20 self-test or ground leakage fault on ABB Terra AC.", Remediation: "Inspect protective earth impedance and cycle input breaker."},
	{Category: "vendor_fault", Vendor: "ABB", Code: "ABB-504", Name: "ABB Terra DC Isolation Test Failure", Description: "DC output cable insulation resistance below threshold before contactor close.", Remediation: "Inspect CCS cable jacket and vehicle inlet; retry isolation check."},
	{Category: "vendor_fault", Vendor: "ABB", Code: "ABB-610", Name: "ABB Terra Emergency Stop Loop Open", Description: "External E-stop dry contact loop open.", Remediation: "Reset mushroom E-stop button or inspect NC loop jumper."},
	{Category: "vendor_fault", Vendor: "Autel", Code: "AUT-103", Name: "Autel MaxiCharger CP Voltage Out of Range", Description: "Control Pilot +12V/-12V oscillation error.", Remediation: "Reseat J1772/Type 2 plug and verify EVSE grounding."},
	{Category: "vendor_fault", Vendor: "Autel", Code: "AUT-208", Name: "Autel MaxiCharger Over-Temperature Derate", Description: "Internal relay/PCB temp sensor >80C.", Remediation: "Check shading, ambient temp, and cooling vents."},
	{Category: "vendor_fault", Vendor: "Autel", Code: "AUT-305", Name: "Autel MaxiCharger Meter Calibration Timeout", Description: "Internal metrology chip failed to respond within 2s.", Remediation: "Send Soft Reset via OCPP; inspect firmware version."},
	{Category: "vendor_fault", Vendor: "Kempower", Code: "KMP-400", Name: "Kempower Satellite Liquid Cooling Flow Low", Description: "Coolant pump pressure or flow rate below threshold on HPC cable.", Remediation: "Inspect chiller coolant level and bleed air."},
	{Category: "vendor_fault", Vendor: "Kempower", Code: "KMP-512", Name: "Kempower Power Unit DC Bus Pre-Charge Timeout", Description: "Cabinet rectifier failed to reach target bus voltage within 5s.", Remediation: "Check AC phase balance and rectifier module status."},
	{Category: "vendor_fault", Vendor: "Alpitronic", Code: "ALP-1001", Name: "Alpitronic Hypercharger SiC Stack Overtemp", Description: "Power stack heatsink exceeded thermal limit.", Remediation: "Clean air intake filters and check fan PWM feedback."},
	{Category: "vendor_fault", Vendor: "Alpitronic", Code: "ALP-2040", Name: "Alpitronic CCS Isolation Monitoring Fault", Description: "IMD detected <100 Ohm/V insulation resistance during pre-charge.", Remediation: "Inspect CCS2 gun pins and DC cable."},
	{Category: "vendor_fault", Vendor: "Schneider", Code: "SCH-E02", Name: "Schneider EVlink Contactor Fault", Description: "Auxiliary contact state mismatch on EVlink Pro AC / Parking.", Remediation: "Verify MNx shunt trip and contactor coil wiring."},
	{Category: "vendor_fault", Vendor: "Schneider", Code: "SCH-E07", Name: "Schneider EVlink Load Shedding / Tic Timeout", Description: "Energy management TIC/Modbus setpoint expired.", Remediation: "Confirm EMS/CSMS SetChargingProfile refresh interval."},
}

// AllEntries returns every dictionary entry across all categories.
func AllEntries() []Entry {
	out := make([]Entry, 0, len(actions)+len(callErrors)+len(cpErrorCodes)+len(measurands)+len(stopReasons)+len(vendorFaults))
	out = append(out, actions...)
	out = append(out, callErrors...)
	out = append(out, cpErrorCodes...)
	out = append(out, measurands...)
	out = append(out, stopReasons...)
	out = append(out, vendorFaults...)
	return out
}

// AllActions returns all OCPP 1.6-J & 2.0.1 actions.
func AllActions() []Entry { return slices.Clone(actions) }

// AllCallErrorCodes returns all OCPP-J CALLERROR codes.
func AllCallErrorCodes() []Entry { return slices.Clone(callErrors) }

// AllChargePointErrorCodes returns all OCPP ChargePointErrorCodes.
func AllChargePointErrorCodes() []Entry { return slices.Clone(cpErrorCodes) }

// AllMeasurands returns all 25+ OCPP Measurand definitions.
func AllMeasurands() []Entry { return slices.Clone(measurands) }

// AllStopReasons returns all OCPP stop reasons.
func AllStopReasons() []Entry { return slices.Clone(stopReasons) }

// AllVendorFaults returns hardware vendor fault code entries.
func AllVendorFaults() []Entry { return slices.Clone(vendorFaults) }

// Explain searches OCPP actions, CALLERROR codes, ChargePointErrorCodes,
// measurands, stop reasons, and vendor fault tables case-insensitively.
func Explain(query string) []Entry {
	q := strings.ToLower(strings.TrimSpace(query))
	if q == "" {
		return nil
	}
	var exact []Entry
	var partial []Entry
	for _, e := range AllEntries() {
		codeL := strings.ToLower(e.Code)
		nameL := strings.ToLower(e.Name)
		vendorL := strings.ToLower(e.Vendor)
		descL := strings.ToLower(e.Description)
		if codeL == q || nameL == q {
			exact = append(exact, e)
			continue
		}
		if strings.Contains(codeL, q) || strings.Contains(nameL, q) ||
			(vendorL != "" && strings.Contains(vendorL, q)) ||
			strings.Contains(descL, q) {
			partial = append(partial, e)
		}
	}
	if len(exact) > 0 {
		return append(exact, partial...)
	}
	return partial
}
