// warden-hook is the PreToolUse hook entrypoint for Claude Code.
//
// It reads a single hook event from stdin, evaluates the requested Bash
// command against the warden ruleset, and emits a permission decision
// (allow / ask / deny) on stdout. Denies additionally write a short
// reason to stderr and exit with code 2.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"

	warden "github.com/kevinburke/claude-warden-go"
)

// maxStdinSize caps how much hook payload we accept. Beyond this, we fall
// through to "ask" rather than risk OOM on malicious or buggy input.
const maxStdinSize = 1 << 20 // 1 MiB

type hookInput struct {
	SessionID      string         `json:"session_id"`
	HookEventName  string         `json:"hook_event_name"`
	ToolName       string         `json:"tool_name"`
	ToolInput      map[string]any `json:"tool_input"`
	CWD            string         `json:"cwd"`
	PermissionMode string         `json:"permission_mode"`
}

type hookOutput struct {
	HookSpecificOutput hookSpecificOutput `json:"hookSpecificOutput"`
}

type hookSpecificOutput struct {
	HookEventName            string `json:"hookEventName"`
	PermissionDecision       string `json:"permissionDecision,omitempty"`
	PermissionDecisionReason string `json:"permissionDecisionReason,omitempty"`
}

func main() {
	os.Exit(run())
}

func run() int {
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, maxStdinSize+1))
	if err != nil {
		return 0
	}
	if len(raw) > maxStdinSize {
		emit(DecisionAsk, "[warden] Input exceeds size limit")
		return 0
	}

	var input hookInput
	if err := json.Unmarshal(raw, &input); err != nil {
		// Can't parse — don't interfere.
		return 0
	}

	if input.ToolName != "Bash" {
		return 0
	}

	// bypassPermissions is the explicit "let everything through" mode.
	if input.PermissionMode == "bypassPermissions" {
		return 0
	}

	if os.Getenv("WARDEN_YOLO") == "true" || os.Getenv("WARDEN_YOLO") == "1" {
		return 0
	}

	command, _ := input.ToolInput["command"].(string)
	if command == "" {
		return 0
	}

	config := warden.LoadConfig(input.CWD)
	result := warden.EvaluateCommand(command, config)

	switch result.Decision {
	case warden.DecisionAllow:
		emit(DecisionAllow, "[warden] "+result.Reason)
		return 0
	case warden.DecisionDeny:
		emit(DecisionDeny, "[warden] "+result.Reason)
		fmt.Fprintln(os.Stderr, "[warden] Blocked: "+result.Reason)
		return 2
	default:
		emit(DecisionAsk, "[warden] "+result.Reason)
		return 0
	}
}

// Decision* constants are local string mirrors of warden.Decision so we
// don't drag the package import into the JSON output struct tags.
const (
	DecisionAllow = "allow"
	DecisionDeny  = "deny"
	DecisionAsk   = "ask"
)

func emit(decision, reason string) {
	out := hookOutput{
		HookSpecificOutput: hookSpecificOutput{
			HookEventName:            "PreToolUse",
			PermissionDecision:       decision,
			PermissionDecisionReason: reason,
		},
	}
	enc := json.NewEncoder(os.Stdout)
	_ = enc.Encode(out)
}
