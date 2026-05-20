package main

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// runHook builds the warden-hook binary and pipes the given JSON to its stdin.
// It returns stdout, stderr, and exit code.
func runHook(t *testing.T, input string) (string, string, int) {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "warden-hook")
	build := exec.Command("go", "build", "-o", bin, ".")
	build.Stderr = os.Stderr
	if err := build.Run(); err != nil {
		t.Fatalf("build: %v", err)
	}

	cmd := exec.Command(bin)
	cmd.Stdin = strings.NewReader(input)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	cmd.Env = append(os.Environ(), "HOME="+t.TempDir())
	err := cmd.Run()
	code := 0
	if exitErr, ok := err.(*exec.ExitError); ok {
		code = exitErr.ExitCode()
	} else if err != nil {
		t.Fatalf("run: %v", err)
	}
	return stdout.String(), stderr.String(), code
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	return string(b)
}

func TestHook_AllowsSafeCommand(t *testing.T) {
	in := mustJSON(t, map[string]any{
		"session_id":      "test",
		"hook_event_name": "PreToolUse",
		"tool_name":       "Bash",
		"tool_input":      map[string]any{"command": "ls -la"},
		"cwd":             t.TempDir(),
	})
	stdout, _, code := runHook(t, in)
	if code != 0 {
		t.Errorf("exit code = %d, want 0", code)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("invalid stdout JSON: %v: %q", err, stdout)
	}
	hso, _ := out["hookSpecificOutput"].(map[string]any)
	if hso["permissionDecision"] != "allow" {
		t.Errorf("decision = %v, want allow", hso["permissionDecision"])
	}
}

func TestHook_DeniesDangerousCommand(t *testing.T) {
	in := mustJSON(t, map[string]any{
		"session_id":      "test",
		"hook_event_name": "PreToolUse",
		"tool_name":       "Bash",
		"tool_input":      map[string]any{"command": "sudo rm -rf /"},
		"cwd":             t.TempDir(),
	})
	stdout, stderr, code := runHook(t, in)
	if code != 2 {
		t.Errorf("exit code = %d, want 2", code)
	}
	if !strings.Contains(stderr, "Blocked") {
		t.Errorf("stderr missing 'Blocked': %q", stderr)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("invalid stdout JSON: %v", err)
	}
	hso, _ := out["hookSpecificOutput"].(map[string]any)
	if hso["permissionDecision"] != "deny" {
		t.Errorf("decision = %v, want deny", hso["permissionDecision"])
	}
}

func TestHook_AsksForUnknownCommand(t *testing.T) {
	in := mustJSON(t, map[string]any{
		"session_id":      "test",
		"hook_event_name": "PreToolUse",
		"tool_name":       "Bash",
		"tool_input":      map[string]any{"command": "totally-unknown-tool foo"},
		"cwd":             t.TempDir(),
	})
	stdout, _, code := runHook(t, in)
	if code != 0 {
		t.Errorf("exit code = %d, want 0", code)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(stdout), &out); err != nil {
		t.Fatalf("invalid stdout JSON: %v", err)
	}
	hso, _ := out["hookSpecificOutput"].(map[string]any)
	if hso["permissionDecision"] != "ask" {
		t.Errorf("decision = %v, want ask", hso["permissionDecision"])
	}
}

func TestHook_NonBashToolIsIgnored(t *testing.T) {
	in := mustJSON(t, map[string]any{
		"session_id":      "test",
		"hook_event_name": "PreToolUse",
		"tool_name":       "Edit",
		"tool_input":      map[string]any{"file_path": "/tmp/x"},
		"cwd":             t.TempDir(),
	})
	stdout, _, code := runHook(t, in)
	if code != 0 {
		t.Errorf("exit code = %d, want 0", code)
	}
	if strings.TrimSpace(stdout) != "" {
		t.Errorf("stdout = %q, want empty", stdout)
	}
}

func TestHook_BypassPermissionsModeSkips(t *testing.T) {
	in := mustJSON(t, map[string]any{
		"session_id":      "test",
		"hook_event_name": "PreToolUse",
		"tool_name":       "Bash",
		"tool_input":      map[string]any{"command": "sudo rm -rf /"},
		"cwd":             t.TempDir(),
		"permission_mode": "bypassPermissions",
	})
	stdout, _, code := runHook(t, in)
	if code != 0 {
		t.Errorf("exit code = %d, want 0", code)
	}
	if strings.TrimSpace(stdout) != "" {
		t.Errorf("stdout = %q, want empty", stdout)
	}
}

func TestHook_InvalidJSONIsIgnored(t *testing.T) {
	stdout, _, code := runHook(t, "not json at all")
	if code != 0 {
		t.Errorf("exit code = %d, want 0", code)
	}
	if strings.TrimSpace(stdout) != "" {
		t.Errorf("stdout = %q, want empty", stdout)
	}
}
