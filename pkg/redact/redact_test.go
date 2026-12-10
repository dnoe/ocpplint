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
