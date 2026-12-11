package redact

import (
	"strings"
	"testing"
)

func TestRedactPreservesUniqueIDAndWhCurve(t *testing.T) {
	in := `[2,"msg_991","BootNotification",{"chargePointVendor":"Wallbox","chargePointSerialNumber":"WB-SN-123456","iccid":"8901234567890123456","imsi":"310410123456789"}]
[2,"msg_992","Authorize",{"idTag":"RFID-ALICE-001"}]
[2,"msg_993","TransactionEvent",{"eventType":"Updated","idToken":{"idToken":"DE*ABC*E123456*7","type":"eMAID"},"meterValue":[{"sampledValue":[{"value":4821540,"measurand":"Energy.Active.Import.Register","unit":"Wh"}]}]}]
Authorization: Basic Q1AtMDE6c3VwZXJzZWNyZXQ=
`
	out := string(RedactTrace([]byte(in)))

	for _, forbidden := range []string{"WB-SN-123456", "8901234567890123456", "310410123456789", "RFID-ALICE-001", "DE*ABC*E123456*7", "Q1AtMDE6c3VwZXJzZWNyZXQ="} {
		if strings.Contains(out, forbidden) {
			t.Fatalf("redacted output leaked %q:\n%s", forbidden, out)
		}
	}
	for _, preserved := range []string{"msg_991", "msg_992", "msg_993", "4821540", "Energy.Active.Import.Register"} {
		if !strings.Contains(out, preserved) {
			t.Fatalf("redacted output dropped %q:\n%s", preserved, out)
		}
	}
}

func TestRedactAuthKeyBasicAuthAdditionalTokenVINAndSalt(t *testing.T) {
	in := `[2,"1","ChangeConfiguration",{"key":"AuthorizationKey","value":"supersecret-key-1"}]
[2,"2","GetConfiguration",{"configurationKey":[{"key":"AuthorizationKey","readonly":false,"value":"supersecret-key-2"}]}]
[2,"3","SetVariables",{"setVariableData":[{"attributeValue":"pw-201-secret","component":{"name":"SecurityCtrlr"},"variable":{"name":"BasicAuthPassword"}}]}]
[2,"4","Authorize",{"idToken":{"idToken":"DRIVER-1","type":"ISO14443","additionalInfo":[{"additionalIdToken":"ALT-SECRET-99","type":"Central"}]}}]
[2,"5","MeterValues",{"connectorId":1,"meterValue":[{"sampledValue":[{"value":"10000000000000000","measurand":"Energy.Active.Import.Register"},{"value":"1HGCM82633A004352","measurand":"VIN"}]}]}]
`
	out1 := string(RedactTrace([]byte(in)))
	out2 := string(RedactTrace([]byte(in)))

	for _, secret := range []string{"supersecret-key-1", "supersecret-key-2", "pw-201-secret", "DRIVER-1", "ALT-SECRET-99", "1HGCM82633A004352"} {
		if strings.Contains(out1, secret) {
			t.Fatalf("redacted output leaked %q:\n%s", secret, out1)
		}
	}
	if !strings.Contains(out1, `"10000000000000000"`) {
		t.Fatalf("17-digit Wh numeric string was erroneously redacted as VIN:\n%s", out1)
	}
	if out1 == out2 {
		t.Fatalf("expected different per-call random salts across RedactTrace calls, got identical output:\n%s", out1)
	}

	det1 := string(RedactTraceWithSalt([]byte(in), "fixed-salt"))
	det2 := string(RedactTraceWithSalt([]byte(in), "fixed-salt"))
	if det1 != det2 {
		t.Fatalf("expected deterministic output for RedactTraceWithSalt")
	}
}

func TestRedactNotifyReportAPNPasswordAndURLCredentials(t *testing.T) {
	in := `[2,"nr1","NotifyReport",{"requestId":1,"generatedAt":"2026-12-10T10:00:00Z","seqNo":0,"reportData":[{"component":{"name":"SecurityCtrlr"},"variable":{"name":"BasicAuthPassword"},"variableAttribute":[{"type":"Actual","value":"ultra-secret-basic-pw"}]}]}]
[2,"np1","SetNetworkProfile",{"configurationSlot":1,"connectionData":{"ocppCsmsUrl":"wss://cp01:ws-pass@csms.example.com/ocpp","apn":{"apn":"ev.apn","apnPassword":"apn-secret-pw"}}}]
[2,"fw1","UpdateFirmware",{"location":"ftp://fwuser:ftp-secret-pw@fw.example.com/image.bin","retrieveDate":"2026-12-10T10:00:00Z"}]
`
	out := string(RedactTrace([]byte(in)))
	for _, forbidden := range []string{"ultra-secret-basic-pw", "ws-pass", "apn-secret-pw", "ftp-secret-pw"} {
		if strings.Contains(out, forbidden) {
			t.Fatalf("redacted output leaked %q:\n%s", forbidden, out)
		}
	}
	for _, preserved := range []string{"nr1", "np1", "fw1", "wss://cp01:[REDACTED]@csms.example.com/ocpp", "ftp://fwuser:[REDACTED]@fw.example.com/image.bin"} {
		if !strings.Contains(out, preserved) {
			t.Fatalf("expected %q in redacted output:\n%s", preserved, out)
		}
	}
}
