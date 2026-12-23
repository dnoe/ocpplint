package main

import (
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestOCPPConformCLI(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "ocppconform")
	build := exec.Command("go", "build", "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build ocppconform failed: %v\n%s", err, out)
	}

	t.Run("version flag", func(t *testing.T) {
		out, err := exec.Command(bin, "--version").CombinedOutput()
		if err != nil {
			t.Fatalf("--version failed: %v\n%s", err, out)
		}
		if !strings.HasPrefix(string(out), "ocppconform ") {
			t.Fatalf("unexpected version output: %q", string(out))
		}
	})

	t.Run("offline json", func(t *testing.T) {
		out, err := exec.Command(bin, "--profile", "offline", "--json").CombinedOutput()
		if err != nil {
			t.Fatalf("--profile offline failed: %v\n%s", err, out)
		}
		if !strings.Contains(string(out), `"profile": "offline"`) {
			t.Fatalf("expected offline profile in JSON output: %s", out)
		}
	})

	t.Run("invalid profile exits 2", func(t *testing.T) {
		cmd := exec.Command(bin, "--profile", "bogus")
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Fatalf("expected error for invalid profile, got output: %s", out)
		}
		if cmd.ProcessState.ExitCode() != 2 {
			t.Fatalf("expected exit code 2, got %d (%s)", cmd.ProcessState.ExitCode(), out)
		}
	})
}
