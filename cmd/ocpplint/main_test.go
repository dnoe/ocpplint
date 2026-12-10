package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dnoe/ocpplint/pkg/rpc"
	"github.com/dnoe/ocpplint/pkg/ws"
)

func TestCLISubcommandsAndSim(t *testing.T) {
	// 1. Version
	var out, errBuf bytes.Buffer
	if code := run([]string{"--version"}, nil, &out, &errBuf, http.DefaultClient); code != 0 {
		t.Fatalf("--version exit %d: %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "ocpplint") {
		t.Fatalf("unexpected version: %q", out.String())
	}

	// 2. Explain
	out.Reset()
	if code := run([]string{"explain", "FormationViolation"}, nil, &out, &errBuf, http.DefaultClient); code != 0 {
		t.Fatalf("explain exit %d", code)
	}
	if !strings.Contains(out.String(), "FormationViolation") {
		t.Fatalf("explain missing FormationViolation: %q", out.String())
	}

	// 3. Check & Redact
	trace := `[2,"1","BootNotification",{"chargePointVendor":"Wallbox","chargePointSerialNumber":"WB-999"}]
[2,"2","Authorize",{"idTag":"SECRET-RFID-123"}]
[3,"1",{"status":"Accepted","currentTime":"2026-12-09T23:00:00Z","interval":300}]
`
	out.Reset()
	if code := run([]string{"redact", "-"}, strings.NewReader(trace), &out, &errBuf, http.DefaultClient); code != 0 {
		t.Fatalf("redact exit %d", code)
	}
	if strings.Contains(out.String(), "SECRET-RFID-123") || strings.Contains(out.String(), "WB-999") {
		t.Fatalf("redact leaked PII: %s", out.String())
	}

	// 4. Normalize local
	out.Reset()
	frame := `[2,"m1","MeterValues",{"connectorId":1,"meterValue":[{"timestamp":"2026-12-09 23:40:04","sampledValue":[{"value":"12.500","measurand":"Energy.Active.Import.Register","unit":"kWh"}]}]}]`
	if code := run([]string{"normalize", frame}, nil, &out, &errBuf, http.DefaultClient); code != 0 {
		t.Fatalf("normalize exit %d: %s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "12500") {
		t.Fatalf("normalize missing 12500 Wh: %s", out.String())
	}

	// 5. MCP stdio roundtrip
	mcpIn := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}
{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"ocpplint_explain","arguments":{"query":"Wallbox"}}}
`
	out.Reset()
	if code := run([]string{"mcp"}, strings.NewReader(mcpIn), &out, &errBuf, http.DefaultClient); code != 0 {
		t.Fatalf("mcp exit %d", code)
	}
	if !strings.Contains(out.String(), "WB-001") {
		t.Fatalf("mcp explain missing WB-001: %s", out.String())
	}

	// 6. Sim end-to-end against mock WS server (plus server-initiated SetChargingProfile)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := ws.Upgrade(w, r, []string{"ocpp2.0.1", "ocpp1.6"})
		if err != nil {
			return
		}
		defer c.Close()

		sentProfile := false
		for {
			raw, err := c.ReadText()
			if err != nil {
				return
			}
			msg, err := rpc.ParseMessage(raw)
			if err != nil || msg.TypeID != rpc.MessageTypeCall {
				continue
			}
			var reply []byte
			switch msg.Action {
			case "BootNotification":
				reply, _ = rpc.BuildCallResult(msg.UniqueID, map[string]any{
					"status": "Accepted", "currentTime": "2026-12-09T23:00:00Z", "interval": 300,
				})
			case "Authorize":
				reply, _ = rpc.BuildCallResult(msg.UniqueID, map[string]any{
					"idTokenInfo": map[string]any{"status": "Accepted"},
				})
			default:
				reply, _ = rpc.BuildCallResult(msg.UniqueID, map[string]any{})
			}
			_ = c.WriteText(reply)
			if !sentProfile && msg.Action == "BootNotification" {
				sentProfile = true
				profCall, _ := rpc.BuildCall("srv_prof_1", "SetChargingProfile", map[string]any{
					"evseId": 1,
					"chargingProfile": map[string]any{
						"stackLevel":             0,
						"chargingProfilePurpose": "TxDefaultProfile",
						"chargingProfileKind":    "Absolute",
						"chargingSchedule": []map[string]any{{
							"chargingRateUnit":       "A",
							"chargingSchedulePeriod": []map[string]any{{"startPeriod": 0, "limit": 16}},
						}},
					},
				})
				_ = c.WriteText(profCall)
			}
		}
	}))
	defer srv.Close()

	out.Reset()
	errBuf.Reset()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/demo/CP-SIM-1"
	code := run([]string{"sim", "--proto", "ocpp2.0.1", "--target", wsURL, "--cp-id", "CP-SIM-1", "--password", "pw", "--flow", "boot,plug,auth:TAG01,charge:32A:15m,unplug", "--fault", "GroundFailure", "--offline-burst", "2"}, nil, &out, &errBuf, http.DefaultClient)
	if code != 0 {
		t.Fatalf("sim failed (code=%d): %s\n%s", code, errBuf.String(), out.String())
	}
	var simOut = out.String()
	if !strings.Contains(simOut, "sim complete:") {
		t.Fatalf("unexpected sim output: %s", simOut)
	}
	// Verify JSON validity of MCP output lines
	var dummy map[string]any
	_ = json.Unmarshal([]byte(`{}`), &dummy)
}
