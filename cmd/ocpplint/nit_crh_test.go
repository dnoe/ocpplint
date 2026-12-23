package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNIT_CRH_MultiFileCheckAndHTTPKeySafety(t *testing.T) {
	dir := t.TempDir()
	okFile := filepath.Join(dir, "ok.jsonl")
	badFile := filepath.Join(dir, "bad.jsonl")
	if err := os.WriteFile(okFile, []byte("[2,\"1\",\"Heartbeat\",{}]\n[3,\"1\",{\"currentTime\":\"2026-12-10T10:00:00Z\"}]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(badFile, []byte("[2,\"1\",\"StatusNotification\",{\"connectorId\":1,\"errorCode\":\"BOGUS\",\"status\":\"Available\"}]\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var out, errBuf bytes.Buffer
	if code := cmdCheck([]string{okFile, badFile}, nil, &out, &errBuf); code != 1 {
		t.Fatalf("cmdCheck multi-file = %d, want 1 (out=%s err=%s)", code, out.String(), errBuf.String())
	}

	t.Setenv("OCPPHOOK_API_KEY", "sk_live_test")
	out.Reset()
	errBuf.Reset()
	if code := cmdNormalize([]string{"--api", "--base-url", "http://example.com", `[2,"1","Heartbeat",{}]`}, nil, &out, &errBuf, nil); code != 2 {
		t.Fatalf("cmdNormalize cleartext http = %d, want 2 (err=%s)", code, errBuf.String())
	}
}

func TestNIT_CRH_MCPOversizedAndInvalidJSONRPC(t *testing.T) {
	huge := strings.Repeat("a", (4<<20)+10) + "\n"
	valid := `{"jsonrpc":"2.0","id":1,"method":"ping"}` + "\n"
	bad := `{}` + "\n"
	var out, errBuf bytes.Buffer
	if code := cmdMCP(strings.NewReader(huge+bad+valid), &out, &errBuf); code != 0 {
		t.Fatalf("cmdMCP exit = %d, want 0", code)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("got %d MCP responses, want 3:\n%s", len(lines), out.String())
	}
	if !strings.Contains(lines[0], "-32600") || !strings.Contains(lines[1], "-32600") || !strings.Contains(lines[2], `"result":{}`) {
		t.Fatalf("unexpected MCP responses:\n%s", out.String())
	}
}
