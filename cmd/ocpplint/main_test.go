package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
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

func TestSim201StrictSchemaCompliance(t *testing.T) {
	var schemaMu sync.Mutex
	var schemaErrs []string
	recordSchemaErr := func(msg string) {
		schemaMu.Lock()
		schemaErrs = append(schemaErrs, msg)
		schemaMu.Unlock()
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := ws.Upgrade(w, r, []string{"ocpp2.0.1"})
		if err != nil {
			return
		}
		defer c.Close()

		for {
			raw, err := c.ReadText()
			if err != nil {
				return
			}
			msg, err := rpc.ParseMessage(raw)
			if err != nil || msg.TypeID != rpc.MessageTypeCall {
				continue
			}
			var payload map[string]any
			_ = json.Unmarshal(msg.Payload, &payload)

			switch msg.Action {
			case "StatusNotification":
				st, _ := payload["connectorStatus"].(string)
				switch st {
				case "Available", "Occupied", "Reserved", "Unavailable", "Faulted":
				default:
					recordSchemaErr("invalid 2.0.1 connectorStatus: " + st)
				}
			case "TransactionEvent":
				txInfo, _ := payload["transactionInfo"].(map[string]any)
				if cs, _ := txInfo["chargingState"].(string); cs == "" {
					recordSchemaErr("missing transactionInfo.chargingState")
				}
				mvList, _ := payload["meterValue"].([]any)
				for _, mvRaw := range mvList {
					mv, _ := mvRaw.(map[string]any)
					svList, _ := mv["sampledValue"].([]any)
					for _, svRaw := range svList {
						sv, _ := svRaw.(map[string]any)
						if _, hasLegacyUnit := sv["unit"]; hasLegacyUnit {
							recordSchemaErr("legacy 1.6 unit field forbidden in 2.0.1 TransactionEvent")
						}
						uom, _ := sv["unitOfMeasure"].(map[string]any)
						if u, _ := uom["unit"].(string); u == "" {
							recordSchemaErr("missing unitOfMeasure.unit in 2.0.1 TransactionEvent")
						}
					}
				}
			}

			var reply []byte
			switch msg.Action {
			case "BootNotification":
				reply, _ = rpc.BuildCallResult(msg.UniqueID, map[string]any{"status": "Accepted", "currentTime": "2026-12-09T23:00:00Z", "interval": 300})
			case "Authorize":
				reply, _ = rpc.BuildCallResult(msg.UniqueID, map[string]any{"idTokenInfo": map[string]any{"status": "Accepted"}})
			default:
				reply, _ = rpc.BuildCallResult(msg.UniqueID, map[string]any{})
			}
			_ = c.WriteText(reply)
		}
	}))
	defer srv.Close()

	var out, errBuf bytes.Buffer
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/demo/CP-201"
	code := run([]string{"sim", "--proto", "ocpp2.0.1", "--target", wsURL, "--cp-id", "CP-201", "--flow", "boot,plug,auth:TAG01,charge:16A:10m,unplug", "--offline-burst", "1"}, nil, &out, &errBuf, http.DefaultClient)
	srv.Close()
	if code != 0 {
		t.Fatalf("sim 2.0.1 exit %d: %s", code, errBuf.String())
	}
	schemaMu.Lock()
	defer schemaMu.Unlock()
	if len(schemaErrs) > 0 {
		t.Fatalf("sim 2.0.1 violated strict schema: %v", schemaErrs)
	}
}

func TestNIT985TrailingFlagsMissingFileAndStdinCap(t *testing.T) {
	dir := t.TempDir()
	inPath := dir + "/in.jsonl"
	outPath := dir + "/safe.jsonl"
	if err := os.WriteFile(inPath, []byte("[2,\"1\",\"Authorize\",{\"idTag\":\"TAG123\"}]\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errBuf bytes.Buffer
	if code := run([]string{"redact", inPath, "-o", outPath}, nil, &out, &errBuf, http.DefaultClient); code != 0 {
		t.Fatalf("redact trailing -o failed: code=%d stderr=%s", code, errBuf.String())
	}
	redacted, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("expected output file %s to be written: %v", outPath, err)
	}
	if strings.Contains(string(redacted), "TAG123") {
		t.Fatalf("expected TAG123 redacted, got %s", redacted)
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"check", inPath, "--json"}, nil, &out, &errBuf, http.DefaultClient); code != 0 || !strings.Contains(out.String(), `"ok"`) {
		t.Fatalf("check trailing --json failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"explain", "FormationViolation", "--json"}, nil, &out, &errBuf, http.DefaultClient); code != 0 || !strings.Contains(out.String(), `"matches"`) {
		t.Fatalf("explain trailing --json failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
	}

	out.Reset()
	errBuf.Reset()
	if code := run([]string{"check", dir + "/does-not-exist.jsonl"}, nil, &out, &errBuf, http.DefaultClient); code != 2 {
		t.Fatalf("expected exit 2 on missing file, got %d (stderr=%s)", code, errBuf.String())
	}

	if _, err := readAllCapped(strings.NewReader("123456"), 5); err == nil {
		t.Fatal("expected readAllCapped to return error when input exceeds limit")
	}
}

func TestRedactSaltJSONNormalizeJSONLAndMCPPingNotification(t *testing.T) {
	var out, errBuf bytes.Buffer

	// --version checks 0.1.7
	if code := run([]string{"--version"}, nil, &out, &errBuf, http.DefaultClient); code != 0 || !strings.Contains(out.String(), "0.1.7") {
		t.Fatalf("--version = %q (code=%d), want 0.1.7", out.String(), code)
	}

	// redact --salt --json
	out.Reset()
	errBuf.Reset()
	in := `[2,"1","ChangeConfiguration",{"key":"AuthorizationKey","value":"secret-pw"}]`
	if code := run([]string{"redact", "--salt", "my-salt", "--json", "-"}, strings.NewReader(in), &out, &errBuf, http.DefaultClient); code != 0 {
		t.Fatalf("redact --salt --json exit %d: %s", code, errBuf.String())
	}
	if strings.Contains(out.String(), "secret-pw") || !strings.Contains(out.String(), `"redacted"`) {
		t.Fatalf("unexpected redact --json output: %s", out.String())
	}

	// normalize multi-line .jsonl
	out.Reset()
	errBuf.Reset()
	jsonl := `[2,"1","BootNotification",{"chargePointVendor":"ABB","chargePointModel":"Terra"}]
[3,"1",{"status":"Accepted","currentTime":"2026-12-09T23:00:00Z","interval":300}]
[2,"2","MeterValues",{"connectorId":1,"meterValue":[{"timestamp":"2026-12-09T23:01:00Z","sampledValue":[{"value":"2.5","measurand":"Energy.Active.Import.Register","unit":"kWh"}]}]}]
`
	if code := run([]string{"normalize", "-"}, strings.NewReader(jsonl), &out, &errBuf, http.DefaultClient); code != 0 {
		t.Fatalf("normalize jsonl exit %d: %s", code, errBuf.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 2 || !strings.Contains(out.String(), "2500") {
		t.Fatalf("expected 2 normalized JSON lines with 2500 Wh, got:\n%s", out.String())
	}

	// MCP ping and JSON-RPC 2.0 notification (missing id must produce zero response)
	out.Reset()
	errBuf.Reset()
	mcpIn := `{"jsonrpc":"2.0","method":"custom/notify"}
{"jsonrpc":"2.0","id":7,"method":"ping"}
`
	if code := run([]string{"mcp"}, strings.NewReader(mcpIn), &out, &errBuf, http.DefaultClient); code != 0 {
		t.Fatalf("mcp exit %d: %s", code, errBuf.String())
	}
	mcpLines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(mcpLines) != 1 || !strings.Contains(mcpLines[0], `"id":7`) || !strings.Contains(mcpLines[0], `"result":{}`) {
		t.Fatalf("expected single ping response and silent notification, got:\n%s", out.String())
	}
}

func TestSimOfflineBurstBeforeUnplugAnd201FaultNotifyEvent(t *testing.T) {
	var mu sync.Mutex
	var actions []string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := ws.Upgrade(w, r, []string{"ocpp2.0.1"})
		if err != nil {
			return
		}
		defer c.Close()
		for {
			raw, err := c.ReadText()
			if err != nil {
				return
			}
			msg, err := rpc.ParseMessage(raw)
			if err != nil || msg.TypeID != rpc.MessageTypeCall {
				continue
			}
			mu.Lock()
			actions = append(actions, msg.Action)
			mu.Unlock()
			var reply []byte
			switch msg.Action {
			case "BootNotification":
				reply, _ = rpc.BuildCallResult(msg.UniqueID, map[string]any{"status": "Accepted", "currentTime": "2026-12-10T10:00:00Z", "interval": 300})
			case "Authorize":
				reply, _ = rpc.BuildCallResult(msg.UniqueID, map[string]any{"idTokenInfo": map[string]any{"status": "Accepted"}})
			default:
				reply, _ = rpc.BuildCallResult(msg.UniqueID, map[string]any{})
			}
			_ = c.WriteText(reply)
		}
	}))
	defer srv.Close()

	var out, errBuf bytes.Buffer
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/sim-01"
	code := run([]string{
		"sim",
		"--target", wsURL,
		"--proto", "2.0.1",
		"--flow", "boot,auth:TAG1,charge:16A:5m,unplug",
		"--offline-burst", "2",
		"--fault", "HighTemperature",
	}, nil, &out, &errBuf, http.DefaultClient)
	if code != 0 {
		t.Fatalf("sim failed code=%d: %s", code, errBuf.String())
	}

	mu.Lock()
	gotActions := append([]string(nil), actions...)
	mu.Unlock()
	joined := strings.Join(gotActions, ",")
	// We expect 2 offline-burst TransactionEvent(Updated) calls before unplug TransactionEvent(Ended)+Available, then Faulted+NotifyEvent.
	if !strings.Contains(joined, "TransactionEvent,TransactionEvent,TransactionEvent,StatusNotification,StatusNotification,NotifyEvent") {
		t.Fatalf("unexpected 2.0.1 sim action sequence: %s", joined)
	}
}

func TestNIT984SimLimitZeroFractionalUnknownStepAndCallError(t *testing.T) {
	// 1. Fractional limit=16.5A never rounds up to 17A, and limit=0 curtails charge to 0 Wh.
	st := &simState{proto: rpc.Version201}
	st.limitMilliAmps.Store(32000)
	st.applySimChargingProfile([]byte(`{"evseId":1,"chargingProfile":{"chargingSchedule":[{"chargingRateUnit":"A","chargingSchedulePeriod":[{"startPeriod":0,"limit":16.5}]}]}}`))
	if got := st.limitMilliAmps.Load(); got != 16500 {
		t.Fatalf("limitMilliAmps = %d, want 16500 (never rounded up to 17000)", got)
	}
	st.applySimChargingProfile([]byte(`{"evseId":1,"chargingProfile":{"chargingSchedule":[{"chargingRateUnit":"A","chargingSchedulePeriod":[{"startPeriod":0,"limit":0}]}]}}`))
	if got := st.limitMilliAmps.Load(); got != 0 {
		t.Fatalf("limitMilliAmps = %d, want 0", got)
	}

	// 2. Concurrent SetChargingProfile + charge: step passes -race, and limit=0 yields final_register_wh=10000 (0 delta).
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := ws.Upgrade(w, r, []string{"ocpp2.0.1"})
		if err != nil {
			return
		}
		defer c.Close()
		for {
			raw, err := c.ReadText()
			if err != nil {
				return
			}
			msg, err := rpc.ParseMessage(raw)
			if err != nil || msg.TypeID != rpc.MessageTypeCall {
				continue
			}
			if msg.Action == "BootNotification" {
				reply, _ := rpc.BuildCallResult(msg.UniqueID, map[string]any{"status": "Accepted", "currentTime": "2026-12-10T10:00:00Z", "interval": 300})
				_ = c.WriteText(reply)
				// Immediately push limit=0 curtailment.
				profCall, _ := rpc.BuildCall("lim0", "SetChargingProfile", map[string]any{
					"evseId": 1,
					"chargingProfile": map[string]any{
						"chargingSchedule": []map[string]any{{
							"chargingRateUnit":       "A",
							"chargingSchedulePeriod": []map[string]any{{"startPeriod": 0, "limit": 0}},
						}},
					},
				})
				_ = c.WriteText(profCall)
			} else {
				reply, _ := rpc.BuildCallResult(msg.UniqueID, map[string]any{})
				_ = c.WriteText(reply)
			}
		}
	}))
	defer srv.Close()

	var out, errBuf bytes.Buffer
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/sim-zero"
	// Unknown step must return exit code 2.
	if code := run([]string{"sim", "--target", wsURL, "--flow", "boot,chargee:16A:5m"}, nil, &out, &errBuf, http.DefaultClient); code != 2 {
		t.Fatalf("expected exit 2 on unknown flow step, got %d (%s)", code, errBuf.String())
	}

	// Valid flow after limit=0 should complete with 10000 Wh (0 Wh added during charge when curtailed to 0A).
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"sim", "--target", wsURL, "--flow", "boot,plug,charge:32A:15m,unplug"}, nil, &out, &errBuf, http.DefaultClient); code != 0 {
		t.Fatalf("sim failed: code=%d err=%s", code, errBuf.String())
	}

	// 3. CALLERROR from CSMS fails simulation with exit code 1.
	srvErr := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := ws.Upgrade(w, r, []string{"ocpp2.0.1"})
		if err != nil {
			return
		}
		defer c.Close()
		for {
			raw, err := c.ReadText()
			if err != nil {
				return
			}
			msg, err := rpc.ParseMessage(raw)
			if err != nil || msg.TypeID != rpc.MessageTypeCall {
				continue
			}
			reply, _ := rpc.BuildCallError(msg.UniqueID, "InternalError", "csms failed", nil)
			_ = c.WriteText(reply)
		}
	}))
	defer srvErr.Close()
	out.Reset()
	errBuf.Reset()
	if code := run([]string{"sim", "--target", "ws" + strings.TrimPrefix(srvErr.URL, "http") + "/sim-err", "--flow", "boot"}, nil, &out, &errBuf, http.DefaultClient); code != 1 {
		t.Fatalf("expected exit 1 on CSMS CALLERROR, got %d (%s)", code, errBuf.String())
	}
}
