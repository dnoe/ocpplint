package redact

import (
	"strings"
	"testing"
)

func TestNIT_CRG_PrefixedLogsNotifyEventAndPresignedURLs(t *testing.T) {
	trace := strings.Join([]string{
		`2026-12-10T10:00:00Z cp->csms [2,"1","Authorize",{"idTag":"RFID-SECRET-99"}]`,
		`[2,"2","NotifyEvent",{"generatedAt":"2026-12-10T10:00:01Z","seqNo":0,"eventData":[{"actualValue":"super-basic-pass","component":{"name":"SecurityCtrlr"},"variable":{"name":"BasicAuthPassword"}}]}]`,
		`[2,"3","NotifyCustomerInformation",{"data":"Jane Doe 123 Main St"}]`,
		`[2,"4","DataTransfer",{"vendorId":"V","data":"{\"idTag\":\"NESTED-TAG\",\"vin\":\"1HGCM82633A004352\"}"}]`,
		`[2,"5","GetLog",{"log":{"remoteLocation":"https://bucket.s3.amazonaws.com/log.zip?X-Amz-Signature=deadbeef1234&X-Amz-Credential=AKIASECRET"}}]`,
		`[2,"6","SetNetworkProfile",{"connectionData":{"vpn":{"key":"vpn-preshared-secret"}}}]`,
	}, "\n")

	out := string(RedactTraceWithSalt([]byte(trace), "testsalt"))
	for _, secret := range []string{
		"RFID-SECRET-99",
		"super-basic-pass",
		"Jane Doe",
		"NESTED-TAG",
		"1HGCM82633A004352",
		"deadbeef1234",
		"AKIASECRET",
		"vpn-preshared-secret",
	} {
		if strings.Contains(out, secret) {
			t.Fatalf("redacted output leaked %q:\n%s", secret, out)
		}
	}
	if !strings.Contains(out, "cp->csms") {
		t.Fatalf("expected cp->csms preserved without HTML escaping:\n%s", out)
	}
}
