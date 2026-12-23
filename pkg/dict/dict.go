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
	// Core & session lifecycle (1.6-J & 2.0.1)
	{Category: "action", Code: "BootNotification", Name: "BootNotification", Version: "1.6 / 2.0.1", Description: "Sent by the charger after power-up or reconnect with vendor, model, serial, and firmware version. CSMS replies Accepted/Pending/Rejected + heartbeat interval."},
	{Category: "action", Code: "Heartbeat", Name: "Heartbeat", Version: "1.6 / 2.0.1", Description: "Periodic keep-alive sent by the charger so CSMS returns authoritative UTC currentTime. Absorbed in edge memory by ocpphook."},
	{Category: "action", Code: "Authorize", Name: "Authorize", Version: "1.6 / 2.0.1", Description: "Validates a driver RFID idTag (1.6) or idToken (2.0.1) before energy transfer begins."},
	{Category: "action", Code: "StatusNotification", Name: "StatusNotification", Version: "1.6 / 2.0.1", Description: "Reports connector/EVSE operational state (1.6: Available/Preparing/Charging/SuspendedEV/SuspendedEVSE/Finishing/Reserved/Unavailable/Faulted; 2.0.1: Available/Occupied/Reserved/Unavailable/Faulted)."},
	{Category: "action", Code: "StartTransaction", Name: "StartTransaction", Version: "1.6", Description: "OCPP 1.6-J call starting a charging session with connectorId, idTag, meterStart (Wh), and timestamp; returns numeric transactionId."},
	{Category: "action", Code: "StopTransaction", Name: "StopTransaction", Version: "1.6", Description: "OCPP 1.6-J call ending a charging session with transactionId, meterStop (Wh), timestamp, reason, and optional transactionData."},
	{Category: "action", Code: "MeterValues", Name: "MeterValues", Version: "1.6 / 2.0.1", Description: "Streams sampled electrical measurements (Energy.Active.Import.Register, Power.Active.Import, Current.Import, Voltage, SoC, Temperature) during a session."},
	{Category: "action", Code: "TransactionEvent", Name: "TransactionEvent", Version: "2.0.1", Description: "Unified OCPP 2.0.1 transaction lifecycle message (eventType: Started | Updated | Ended, seqNo, offline flag, evse, transactionInfo, meterValue)."},
	{Category: "action", Code: "DataTransfer", Name: "DataTransfer", Version: "1.6 / 2.0.1", Description: "Bidirectional vendor-specific extension message carrying vendorId, messageId, and custom data."},
	{Category: "action", Code: "RemoteStartTransaction", Name: "RemoteStartTransaction", Version: "1.6", Description: "CSMS-to-charger command to start charging on connectorId for idTag with optional chargingProfile."},
	{Category: "action", Code: "RequestStartTransaction", Name: "RequestStartTransaction", Version: "2.0.1", Description: "OCPP 2.0.1 CSMS-to-charger command to start charging on evseId for idToken with remoteStartId."},
	{Category: "action", Code: "RemoteStopTransaction", Name: "RemoteStopTransaction", Version: "1.6", Description: "CSMS-to-charger command to stop an active transactionId."},
	{Category: "action", Code: "RequestStopTransaction", Name: "RequestStopTransaction", Version: "2.0.1", Description: "OCPP 2.0.1 CSMS-to-charger command to stop an active transactionId."},
	{Category: "action", Code: "GetTransactionStatus", Name: "GetTransactionStatus", Version: "2.0.1", Description: "CSMS-to-charger query asking whether a transactionId is still ongoing and has queued messages."},

	// Smart charging (1.6-J & 2.0.1)
	{Category: "action", Code: "SetChargingProfile", Name: "SetChargingProfile", Version: "1.6 / 2.0.1", Description: "Pushes smart-charging power (W) or current (A) limits using stackLevel and ChargePointMaxProfile / TxDefaultProfile / TxProfile."},
	{Category: "action", Code: "ClearChargingProfile", Name: "ClearChargingProfile", Version: "1.6 / 2.0.1", Description: "Removes active smart-charging profiles matching id, connectorId/evseId, purpose, or stackLevel."},
	{Category: "action", Code: "GetCompositeSchedule", Name: "GetCompositeSchedule", Version: "1.6 / 2.0.1", Description: "CSMS-to-charger request for the effective composite charging schedule over a duration."},
	{Category: "action", Code: "GetChargingProfiles", Name: "GetChargingProfiles", Version: "2.0.1", Description: "CSMS-to-charger request to report installed charging profiles matching criteria."},
	{Category: "action", Code: "ReportChargingProfiles", Name: "ReportChargingProfiles", Version: "2.0.1", Description: "Charger-to-CSMS report delivering requested charging profiles."},
	{Category: "action", Code: "ClearedChargingLimit", Name: "ClearedChargingLimit", Version: "2.0.1", Description: "Charger notification that an external charging limit was cleared."},
	{Category: "action", Code: "NotifyChargingLimit", Name: "NotifyChargingLimit", Version: "2.0.1", Description: "Charger notification of an external charging limit applied to an EVSE."},
	{Category: "action", Code: "NotifyEVChargingNeeds", Name: "NotifyEVChargingNeeds", Version: "2.0.1", Description: "Charger notification of ISO 15118 EV charging needs (energy/departure time)."},
	{Category: "action", Code: "NotifyEVChargingSchedule", Name: "NotifyEVChargingSchedule", Version: "2.0.1", Description: "Charger notification of the negotiated ISO 15118 charging schedule."},

	// Remote control, reservations & local auth list (1.6-J & 2.0.1)
	{Category: "action", Code: "ChangeAvailability", Name: "ChangeAvailability", Version: "1.6 / 2.0.1", Description: "Transitions a charger or EVSE/connector between Operative and Inoperative states."},
	{Category: "action", Code: "Reset", Name: "Reset", Version: "1.6 / 2.0.1", Description: "Reboots the charger (1.6: Soft/Hard; 2.0.1: Immediate/OnIdle)."},
	{Category: "action", Code: "UnlockConnector", Name: "UnlockConnector", Version: "1.6 / 2.0.1", Description: "Releases a stuck Type 2 cable lock on connectorId / evseId."},
	{Category: "action", Code: "TriggerMessage", Name: "TriggerMessage", Version: "1.6 / 2.0.1", Description: "Requests the charger to emit BootNotification, StatusNotification, MeterValues, or Heartbeat immediately."},
	{Category: "action", Code: "ExtendedTriggerMessage", Name: "ExtendedTriggerMessage", Version: "1.6", Description: "OCPP 1.6 Security Edition CSMS-to-charger trigger for SignCertificate, LogStatusNotification, or SignedFirmwareStatusNotification."},
	{Category: "action", Code: "ReserveNow", Name: "ReserveNow", Version: "1.6 / 2.0.1", Description: "CSMS-to-charger command reserving a connector/EVSE until expiryDateTime."},
	{Category: "action", Code: "CancelReservation", Name: "CancelReservation", Version: "1.6 / 2.0.1", Description: "CSMS-to-charger command canceling an active reservationId."},
	{Category: "action", Code: "ReservationStatusUpdate", Name: "ReservationStatusUpdate", Version: "2.0.1", Description: "Charger notification that a reservation expired or was removed."},
	{Category: "action", Code: "ClearCache", Name: "ClearCache", Version: "1.6 / 2.0.1", Description: "CSMS-to-charger command clearing the charger's local authorization cache."},
	{Category: "action", Code: "GetLocalListVersion", Name: "GetLocalListVersion", Version: "1.6 / 2.0.1", Description: "CSMS-to-charger query returning the current Local Authorization List version number."},
	{Category: "action", Code: "SendLocalList", Name: "SendLocalList", Version: "1.6 / 2.0.1", Description: "CSMS-to-charger command updating the Local Authorization List (Full or Differential)."},

	// Configuration, diagnostics, firmware & Device Model (1.6-J, SP2 & 2.0.1)
	{Category: "action", Code: "GetConfiguration", Name: "GetConfiguration", Version: "1.6", Description: "Reads OCPP 1.6-J charger configuration keys (e.g., HeartbeatInterval, MeterValueSampleInterval)."},
	{Category: "action", Code: "ChangeConfiguration", Name: "ChangeConfiguration", Version: "1.6", Description: "Updates an OCPP 1.6-J configuration key/value."},
	{Category: "action", Code: "GetDiagnostics", Name: "GetDiagnostics", Version: "1.6", Description: "CSMS-to-charger request to upload diagnostics archive to a URI."},
	{Category: "action", Code: "DiagnosticsStatusNotification", Name: "DiagnosticsStatusNotification", Version: "1.6", Description: "Charger status notification during diagnostics file upload."},
	{Category: "action", Code: "UpdateFirmware", Name: "UpdateFirmware", Version: "1.6 / 2.0.1", Description: "CSMS-to-charger command instructing the charger to download and install firmware."},
	{Category: "action", Code: "FirmwareStatusNotification", Name: "FirmwareStatusNotification", Version: "1.6 / 2.0.1", Description: "Charger progress notification during firmware download and installation."},
	{Category: "action", Code: "SignedUpdateFirmware", Name: "SignedUpdateFirmware", Version: "1.6", Description: "OCPP 1.6 Security Edition CSMS-to-charger signed firmware update command."},
	{Category: "action", Code: "SignedFirmwareStatusNotification", Name: "SignedFirmwareStatusNotification", Version: "1.6", Description: "OCPP 1.6 Security Edition charger status notification for signed firmware update."},
	{Category: "action", Code: "GetVariables", Name: "GetVariables", Version: "2.0.1", Description: "Reads Device Model Component/Variable attributes in OCPP 2.0.1."},
	{Category: "action", Code: "SetVariables", Name: "SetVariables", Version: "2.0.1", Description: "Sets Device Model Component/Variable attributes in OCPP 2.0.1."},
	{Category: "action", Code: "GetBaseReport", Name: "GetBaseReport", Version: "2.0.1", Description: "CSMS-to-charger request for ConfigurationInventory, FullInventory, or SummaryInventory Device Model report."},
	{Category: "action", Code: "GetReport", Name: "GetReport", Version: "2.0.1", Description: "CSMS-to-charger filtered request for Device Model Component/Variable reports."},
	{Category: "action", Code: "NotifyReport", Name: "NotifyReport", Version: "2.0.1", Description: "Charger-to-CSMS response chunks carrying Device Model inventory data."},
	{Category: "action", Code: "GetMonitoringReport", Name: "GetMonitoringReport", Version: "2.0.1", Description: "CSMS-to-charger request for configured variable monitors."},
	{Category: "action", Code: "NotifyMonitoringReport", Name: "NotifyMonitoringReport", Version: "2.0.1", Description: "Charger-to-CSMS report of active variable monitoring settings."},
	{Category: "action", Code: "SetMonitoringBase", Name: "SetMonitoringBase", Version: "2.0.1", Description: "CSMS-to-charger command selecting baseline monitoring level (All, FactoryDefault, HardWiredOnly)."},
	{Category: "action", Code: "SetMonitoringLevel", Name: "SetMonitoringLevel", Version: "2.0.1", Description: "CSMS-to-charger command setting severity threshold for NotifyEvent reporting."},
	{Category: "action", Code: "SetVariableMonitoring", Name: "SetVariableMonitoring", Version: "2.0.1", Description: "CSMS-to-charger command configuring threshold/delta/periodic variable monitors."},
	{Category: "action", Code: "ClearVariableMonitoring", Name: "ClearVariableMonitoring", Version: "2.0.1", Description: "CSMS-to-charger command removing configured variable monitors by id."},
	{Category: "action", Code: "NotifyEvent", Name: "NotifyEvent", Version: "2.0.1", Description: "Reports Device Model monitoring events and alerts in OCPP 2.0.1."},
	{Category: "action", Code: "SetNetworkProfile", Name: "SetNetworkProfile", Version: "2.0.1", Description: "CSMS-to-charger command configuring NetworkConnectionProfile slots."},
	{Category: "action", Code: "PublishFirmware", Name: "PublishFirmware", Version: "2.0.1", Description: "CSMS-to-local-controller command to publish firmware for local distribution."},
	{Category: "action", Code: "PublishFirmwareStatusNotification", Name: "PublishFirmwareStatusNotification", Version: "2.0.1", Description: "Local controller status notification for firmware publishing."},
	{Category: "action", Code: "UnpublishFirmware", Name: "UnpublishFirmware", Version: "2.0.1", Description: "CSMS command to stop publishing a local firmware image."},

	// Security, certificates, logs, display & tariff (1.6 SP2 & 2.0.1)
	{Category: "action", Code: "SecurityEventNotification", Name: "SecurityEventNotification", Version: "1.6 / 2.0.1", Description: "Reports security events such as invalid Basic Auth attempts or firmware verification alerts."},
	{Category: "action", Code: "SignCertificate", Name: "SignCertificate", Version: "1.6 / 2.0.1", Description: "Charger-to-CSMS CSR submission requesting a signed client or V2G certificate."},
	{Category: "action", Code: "CertificateSigned", Name: "CertificateSigned", Version: "1.6 / 2.0.1", Description: "CSMS-to-charger delivery of a signed certificate chain."},
	{Category: "action", Code: "InstallCertificate", Name: "InstallCertificate", Version: "1.6 / 2.0.1", Description: "CSMS-to-charger command installing a root/CA certificate."},
	{Category: "action", Code: "DeleteCertificate", Name: "DeleteCertificate", Version: "1.6 / 2.0.1", Description: "CSMS-to-charger command removing an installed certificate."},
	{Category: "action", Code: "GetInstalledCertificateIds", Name: "GetInstalledCertificateIds", Version: "1.6 / 2.0.1", Description: "CSMS-to-charger query listing hashes of installed certificates."},
	{Category: "action", Code: "Get15118EVCertificate", Name: "Get15118EVCertificate", Version: "2.0.1", Description: "Charger-to-CSMS ISO 15118 Plug & Charge EXI certificate request."},
	{Category: "action", Code: "GetCertificateStatus", Name: "GetCertificateStatus", Version: "2.0.1", Description: "Charger-to-CSMS OCSP certificate revocation check request."},
	{Category: "action", Code: "GetLog", Name: "GetLog", Version: "1.6 / 2.0.1", Description: "CSMS-to-charger request to upload diagnostics or security logs."},
	{Category: "action", Code: "LogStatusNotification", Name: "LogStatusNotification", Version: "1.6 / 2.0.1", Description: "Charger status notification during GetLog upload."},
	{Category: "action", Code: "GetDisplayMessages", Name: "GetDisplayMessages", Version: "2.0.1", Description: "CSMS-to-charger request to list configured charger display messages."},
	{Category: "action", Code: "SetDisplayMessage", Name: "SetDisplayMessage", Version: "2.0.1", Description: "CSMS-to-charger command configuring text/tariff display messages."},
	{Category: "action", Code: "ClearDisplayMessage", Name: "ClearDisplayMessage", Version: "2.0.1", Description: "CSMS-to-charger command removing a display message by id."},
	{Category: "action", Code: "NotifyDisplayMessages", Name: "NotifyDisplayMessages", Version: "2.0.1", Description: "Charger-to-CSMS report delivering requested display messages."},
	{Category: "action", Code: "CostUpdated", Name: "CostUpdated", Version: "2.0.1", Description: "CSMS-to-charger push updating the running session cost displayed to the driver."},
	{Category: "action", Code: "CustomerInformation", Name: "CustomerInformation", Version: "2.0.1", Description: "CSMS-to-charger GDPR request to report or clear customer data."},
	{Category: "action", Code: "NotifyCustomerInformation", Name: "NotifyCustomerInformation", Version: "2.0.1", Description: "Charger-to-CSMS report delivering requested customer information."},
}

var callErrors = []Entry{
	{Category: "callerror", Code: "NotImplemented", Name: "Action Not Implemented", Version: "1.6 / 2.0.1", Description: "Requested Action is unknown or not implemented by the receiver.", Remediation: "Verify OCPP subprotocol version (1.6 vs 2.0.1) and charger firmware feature flags."},
	{Category: "callerror", Code: "NotSupported", Name: "Action Not Supported", Version: "1.6 / 2.0.1", Description: "Requested Action is recognized but unsupported in the current firmware configuration.", Remediation: "Check charger capability keys (e.g., SmartChargingSupported or LocalAuthListEnabled)."},
	{Category: "callerror", Code: "InternalError", Name: "Internal Error", Version: "1.6 / 2.0.1", Description: "An internal error occurred in the receiver preventing execution.", Remediation: "Retry after backoff; inspect charger syslog if persistent."},
	{Category: "callerror", Code: "ProtocolError", Name: "Protocol Error", Version: "1.6 / 2.0.1", Description: "Payload for Action is incomplete or violates OCPP-J framing rules (e.g., concurrent in-flight CALL).", Remediation: "Enforce 1-in-flight CALL mutex per direction before sending the next CALL."},
	{Category: "callerror", Code: "SecurityError", Name: "Security Error", Version: "1.6 / 2.0.1", Description: "Security issue prevented processing the message.", Remediation: "Check Basic Auth credentials, TLS profile, or signed firmware state."},
	{Category: "callerror", Code: "FormationViolation", Name: "Formation Violation", Version: "1.6", Description: "OCPP 1.6-J CALLERROR: Payload for Action is syntactically incorrect or fails JSON schema validation (2.0.1 uses FormatViolation).", Remediation: "Validate required JSON keys and array tuple structure."},
	{Category: "callerror", Code: "FormatViolation", Name: "Format Violation (2.0.1)", Version: "2.0.1", Description: "OCPP 2.0.1 equivalent of FormationViolation: payload is syntactically invalid or fails JSON schema validation.", Remediation: "Ensure payload conforms strictly to OCPP 2.0.1 JSON schema."},
	{Category: "callerror", Code: "PropertyConstraintViolation", Name: "Property Constraint Violation", Version: "1.6 / 2.0.1", Description: "Payload is syntactically valid but a field violates a constraint (e.g., string too long, invalid enum).", Remediation: "Clamp idTag <= 20 chars (1.6) and verify valid enum values."},
	{Category: "callerror", Code: "OccurenceConstraintViolation", Name: "Occurrence Constraint Violation (1.6 spelling)", Version: "1.6", Description: "OCPP 1.6-J CALLERROR (official 1.6 spec spelling with single 'r'): payload violates field cardinality or conditionally required fields.", Remediation: "Use OccurenceConstraintViolation on 1.6-J and OccurrenceConstraintViolation on 2.0.1."},
	{Category: "callerror", Code: "OccurrenceConstraintViolation", Name: "Occurrence Constraint Violation", Version: "2.0.1", Description: "OCPP 2.0.1 CALLERROR: payload is syntactically valid but violates cardinality (minItems/maxItems or missing conditionally required field).", Remediation: "Check required arrays like chargingSchedulePeriod or sampledValue."},
	{Category: "callerror", Code: "TypeConstraintViolation", Name: "Type Constraint Violation", Version: "1.6 / 2.0.1", Description: "Payload field has the wrong JSON type (e.g., string passed where integer expected).", Remediation: "Check numeric vs string types; note ocpplint/ocpphook leniently repair incoming charger quirks."},
	{Category: "callerror", Code: "RpcFrameworkError", Name: "RPC Framework Error (2.0.1)", Version: "2.0.1", Description: "OCPP 2.0.1 CALLERROR indicating an OCPP-J RPC framing or transport protocol error.", Remediation: "Verify JSON-RPC array structure, UniqueId <= 36 chars, and 1-in-flight CALL rules."},
	{Category: "callerror", Code: "MessageTypeNotSupported", Name: "Message Type Not Supported (2.0.1)", Version: "2.0.1", Description: "OCPP 2.0.1 CALLERROR returned when an unsupported MessageTypeId (other than 2, 3, or 4) is received.", Remediation: "Send only valid OCPP-J message type IDs: 2 (CALL), 3 (CALLRESULT), 4 (CALLERROR)."},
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
	{Category: "measurand", Code: "Temperature", Name: "Internal / Connector Temperature", Version: "1.6", Unit: "Celsius", Description: "Temperature reading inside charger or DC plug (normalized to temp_c_x100)."},
	{Category: "measurand", Code: "Voltage", Name: "Line / Bus Voltage", Version: "1.6 / 2.0.1", Unit: "V", Description: "Instantaneous AC RMS or DC bus voltage (normalized to voltage_mv)."},
}

var stopReasons = []Entry{
	{Category: "stop_reason", Code: "EmergencyStop", Name: "Emergency Stop", Version: "1.6 / 2.0.1", Description: "Emergency stop button pressed."},
	{Category: "stop_reason", Code: "EVDisconnected", Name: "EV Disconnected", Version: "1.6 / 2.0.1", Description: "Vehicle unplugged or Control Pilot state transitioned away from charging."},
	{Category: "stop_reason", Code: "HardReset", Name: "Hard Reset", Version: "1.6", Description: "Session ended due to hard reset command."},
	{Category: "stop_reason", Code: "Local", Name: "Local Stop", Version: "1.6 / 2.0.1", Description: "Driver tapped RFID card or pressed stop locally."},
	{Category: "stop_reason", Code: "Other", Name: "Other Reason", Version: "1.6 / 2.0.1", Description: "Any other reason not listed."},
	{Category: "stop_reason", Code: "PowerLoss", Name: "Power Loss", Version: "1.6 / 2.0.1", Description: "Complete loss of input power during session."},
	{Category: "stop_reason", Code: "Reboot", Name: "Reboot", Version: "1.6 / 2.0.1", Description: "Charger rebooted (firmware update or watchdog)."},
	{Category: "stop_reason", Code: "Remote", Name: "Remote Stop", Version: "1.6 / 2.0.1", Description: "CSMS sent RemoteStopTransaction / RequestStopTransaction."},
	{Category: "stop_reason", Code: "SoftReset", Name: "Soft Reset", Version: "1.6", Description: "Session ended due to soft reset command."},
	{Category: "stop_reason", Code: "UnlockCommand", Name: "Unlock Command", Version: "1.6", Description: "CSMS sent UnlockConnector."},
	{Category: "stop_reason", Code: "DeAuthorized", Name: "De-Authorized", Version: "1.6 / 2.0.1", Description: "Authorization revoked or parentIdTag mismatch."},
	{Category: "stop_reason", Code: "EnergyLimitReached", Name: "Energy Limit Reached", Version: "2.0.1", Description: "Pre-authorized energy limit reached."},
	{Category: "stop_reason", Code: "GroundFault", Name: "Ground Fault", Version: "2.0.1", Description: "Ground fault detected during session."},
	{Category: "stop_reason", Code: "ImmediateReset", Name: "Immediate Reset", Version: "2.0.1", Description: "Session stopped due to an immediate reset request."},
	{Category: "stop_reason", Code: "LocalOutOfCredit", Name: "Local Out Of Credit", Version: "2.0.1", Description: "Driver ran out of credit locally."},
	{Category: "stop_reason", Code: "MasterPass", Name: "Master Pass", Version: "2.0.1", Description: "Stopped using a master pass token."},
	{Category: "stop_reason", Code: "OvercurrentFault", Name: "Overcurrent Fault", Version: "2.0.1", Description: "Session stopped due to an overcurrent protection trip."},
	{Category: "stop_reason", Code: "PowerQuality", Name: "Power Quality", Version: "2.0.1", Description: "Grid power quality issue caused session termination."},
	{Category: "stop_reason", Code: "SOCLimitReached", Name: "SoC Limit Reached", Version: "2.0.1", Description: "Target battery state of charge reached."},
	{Category: "stop_reason", Code: "StoppedByEV", Name: "Stopped By EV", Version: "2.0.1", Description: "Vehicle BMS terminated charging cleanly."},
	{Category: "stop_reason", Code: "TimeLimitReached", Name: "Time Limit Reached", Version: "2.0.1", Description: "Configured session time limit was reached."},
	{Category: "stop_reason", Code: "Timeout", Name: "Timeout", Version: "2.0.1", Description: "Session timed out waiting for vehicle or authorization."},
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
