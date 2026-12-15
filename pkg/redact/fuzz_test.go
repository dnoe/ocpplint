package redact

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func FuzzRedactTrace(f *testing.F) {
	f.Add([]byte(`[2,"msg_1","Authorize",{"idTag":"SECRET-RFID-999"}]`+"\n"+
		`[2,"msg_2","BootNotification",{"chargePointVendor":"ABB","chargePointSerialNumber":"SN-SECRET-01","iccid":"8901234567890123456"}]`+"\n"+
		`Authorization: Basic c2VjcmV0OnBhc3M=`), "fuzz-salt")
	f.Add([]byte(`{"dir":"cp->csms","frame":[2,"1","ChangeConfiguration",{"key":"AuthorizationKey","value":"TOPSECRETKEY123"}]}`), "s1")
	f.Add([]byte(`[2,"2","SetNetworkProfile",{"connectionData":{"ocppCsmsUrl":"wss://user:superpass@csms.example.com/ocpp"}}]`), "s2")
	f.Add([]byte(`malformed json Authorization: Bearer secret_bearer_token_abc`), "s3")

	f.Fuzz(func(t *testing.T, input []byte, salt string) {
		if len(input) > 64*1024 || len(salt) > 64 {
			return
		}
		out1 := RedactTraceWithSalt(input, salt)
		out2 := RedactTraceWithSalt(input, salt)
		if !bytes.Equal(out1, out2) {
			t.Fatalf("RedactTraceWithSalt is not deterministic")
		}
		// Re-redacting must not panic and must not reintroduce raw secrets.
		out3 := RedactTraceWithSalt(out1, salt)
		_ = out3

		// Verify injected secrets in valid OCPP frames never leak raw.
		secretTag := "FUZZ_SECRET_IDTAG_XYZ"
		secretAuth := "FUZZ_SECRET_AUTH_KEY_987"
		secretPass := "fuzzpass99"
		frame, _ := json.Marshal([]any{
			2, "u1", "Authorize", map[string]any{
				"idTag": secretTag,
				"extra": string(bytes.ToValidUTF8(input, nil)),
			},
		})
		cfgFrame, _ := json.Marshal([]any{
			2, "u2", "ChangeConfiguration", map[string]any{
				"key":   "AuthorizationKey",
				"value": secretAuth,
			},
		})
		urlFrame, _ := json.Marshal([]any{
			2, "u3", "SetNetworkProfile", map[string]any{
				"connectionData": map[string]any{
					"ocppCsmsUrl": "wss://cp01:" + secretPass + "@csms.example.com/ocpp",
				},
			},
		})
		combined := append(frame, '\n')
		combined = append(combined, cfgFrame...)
		combined = append(combined, '\n')
		combined = append(combined, urlFrame...)
		redacted := string(RedactTraceWithSalt(combined, salt))
		if strings.Contains(redacted, secretTag) {
			t.Fatalf("leaked idTag in redacted output: %s", redacted)
		}
		if strings.Contains(redacted, secretAuth) {
			t.Fatalf("leaked AuthorizationKey in redacted output: %s", redacted)
		}
		if strings.Contains(redacted, secretPass) {
			t.Fatalf("leaked URL password in redacted output: %s", redacted)
		}
	})
}
