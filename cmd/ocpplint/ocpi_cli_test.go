package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestOCPICheckCLIAndMCP(t *testing.T) {
	validTariff := `{
		"country_code":"US","party_id":"OCP","id":"T1","currency":"USD",
		"elements":[{"price_components":[{"type":"ENERGY","price":0.35,"step_size":1}]}],
		"last_updated":"2026-12-26T12:00:00Z"
	}`
	var out, errBuf bytes.Buffer
	code := run([]string{"ocpi", "check", "--json", validTariff}, nil, &out, &errBuf, nil)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d stdout=%s stderr=%s", code, out.String(), errBuf.String())
	}
	if !strings.Contains(out.String(), `"ok": true`) || !strings.Contains(out.String(), `"module": "tariff"`) {
		t.Fatalf("unexpected output: %s", out.String())
	}

	// Invalid payload returns exit 1.
	out.Reset()
	errBuf.Reset()
	code = run([]string{"ocpi", "check", "--module", "tariff", `{"id":"T1"}`}, nil, &out, &errBuf, nil)
	if code != 1 {
		t.Fatalf("expected exit 1, got %d stdout=%s", code, out.String())
	}

	// MCP tools/list includes ocpi_check and tools/call runs it.
	mcpIn := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ocpi_check","arguments":{"module":"tariff","payload":` + mustJSONQuote(validTariff) + `}}}`,
	}, "\n") + "\n"
	out.Reset()
	errBuf.Reset()
	code = run([]string{"mcp"}, strings.NewReader(mcpIn), &out, &errBuf, nil)
	if code != 0 {
		t.Fatalf("mcp exit %d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), `"ocpi_check"`) {
		t.Fatalf("expected ocpi_check in tools/list: %s", out.String())
	}
	if !strings.Contains(out.String(), `\"ok\": true`) {
		t.Fatalf("expected valid ocpi_check result in tools/call: %s", out.String())
	}
}

func mustJSONQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
