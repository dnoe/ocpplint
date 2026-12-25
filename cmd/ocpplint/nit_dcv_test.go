package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestNIT_DCV_MCPRejectsInvalidIDTypes(t *testing.T) {
	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":true,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":{},"method":"ping"}`,
		`{"jsonrpc":"2.0","id":[],"method":"ping"}`,
		`{"jsonrpc":"2.0","id":"ok-1","method":"ping"}`,
		`{"jsonrpc":"2.0","id":42,"method":"ping"}`,
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	code := cmdMCP(strings.NewReader(input), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("cmdMCP exited %d", code)
	}
	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 5 {
		t.Fatalf("expected 5 responses, got %d: %s", len(lines), stdout.String())
	}
	for i := 0; i < 3; i++ {
		var resp map[string]any
		if err := json.Unmarshal([]byte(lines[i]), &resp); err != nil {
			t.Fatalf("unmarshal line %d: %v", i, err)
		}
		errObj, ok := resp["error"].(map[string]any)
		if !ok || errObj["code"] != float64(-32600) {
			t.Fatalf("line %d expected -32600 error, got %s", i, lines[i])
		}
	}
	for i := 3; i < 5; i++ {
		var resp map[string]any
		if err := json.Unmarshal([]byte(lines[i]), &resp); err != nil {
			t.Fatalf("unmarshal line %d: %v", i, err)
		}
		if _, ok := resp["result"]; !ok {
			t.Fatalf("line %d expected result, got %s", i, lines[i])
		}
	}
}
