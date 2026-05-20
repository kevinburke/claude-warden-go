package warden

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
)

const evalMaxRecursionDepth = 10

// Evaluate runs a parsed command against the config and returns the decision.
func Evaluate(parsed ParseResult, config *WardenConfig) EvalResult {
	return evaluate(parsed, config, 0)
}

// EvaluateCommand parses and evaluates a shell command in one step.
func EvaluateCommand(command string, config *WardenConfig) EvalResult {
	return Evaluate(ParseCommand(command), config)
}

func evaluate(parsed ParseResult, config *WardenConfig, depth int) EvalResult {
	if depth > evalMaxRecursionDepth {
		return EvalResult{Decision: DecisionAsk, Reason: "Maximum recursion depth exceeded"}
	}
	if parsed.ParseError {
		return EvalResult{Decision: DecisionAsk, Reason: "Could not parse command safely"}
	}
	if len(parsed.Commands) == 0 {
		return EvalResult{Decision: DecisionAllow, Reason: "Empty command"}
	}

	if parsed.HasSubshell && len(parsed.SubshellCommands) > 0 {
		for _, sub := range parsed.SubshellCommands {
			subResult := evaluate(ParseCommand(sub), config, depth+1)
			if subResult.Decision == DecisionDeny {
				return EvalResult{
					Decision: DecisionDeny,
					Reason:   "Subshell command: " + subResult.Reason,
					Details:  subResult.Details,
				}
			}
			if subResult.Decision == DecisionAsk {
				return EvalResult{
					Decision: DecisionAsk,
					Reason:   "Subshell command: " + subResult.Reason,
					Details:  subResult.Details,
				}
			}
		}
	} else if parsed.HasSubshell && len(parsed.SubshellCommands) == 0 && config.AskOnSubshell {
		return EvalResult{Decision: DecisionAsk, Reason: "Command contains subshell/command substitution"}
	}

	details := make([]CommandEvalDetail, 0, len(parsed.Commands))
	for _, cmd := range parsed.Commands {
		details = append(details, evaluateCommand(cmd, config))
	}

	// Combine: deny > ask > allow.
	var denied, asked []string
	for _, d := range details {
		switch d.Decision {
		case DecisionDeny:
			denied = append(denied, d.Command+": "+d.Reason)
		case DecisionAsk:
			asked = append(asked, d.Command+": "+d.Reason)
		}
	}
	if len(denied) > 0 {
		return EvalResult{Decision: DecisionDeny, Reason: strings.Join(denied, "; "), Details: details}
	}
	if len(asked) > 0 {
		return EvalResult{Decision: DecisionAsk, Reason: strings.Join(asked, "; "), Details: details}
	}
	return EvalResult{Decision: DecisionAllow, Reason: "All commands are safe", Details: details}
}

func evaluateCommand(cmd ParsedCommand, config *WardenConfig) CommandEvalDetail {
	for _, layer := range config.Layers {
		for _, name := range layer.AlwaysDeny {
			if commandMatchesName(cmd, name) {
				return CommandEvalDetail{
					Command:     cmd.Command,
					Args:        cmd.Args,
					Decision:    DecisionDeny,
					Reason:      fmt.Sprintf("%q is blocked", cmd.Command),
					MatchedRule: "alwaysDeny",
				}
			}
		}
		for _, name := range layer.AlwaysAllow {
			if commandMatchesName(cmd, name) {
				return CommandEvalDetail{
					Command:     cmd.Command,
					Args:        cmd.Args,
					Decision:    DecisionAllow,
					Reason:      fmt.Sprintf("%q is safe", cmd.Command),
					MatchedRule: "alwaysAllow",
				}
			}
		}
	}

	if merged := collectMergedRule(cmd, config); merged != nil {
		return evaluateRule(cmd, merged)
	}

	return CommandEvalDetail{
		Command:     cmd.Command,
		Args:        cmd.Args,
		Decision:    config.DefaultDecision,
		Reason:      fmt.Sprintf("No rule for %q", cmd.Command),
		MatchedRule: "default",
	}
}

func commandMatchesName(cmd ParsedCommand, name string) bool {
	switch {
	case strings.HasPrefix(name, "/"):
		return cmd.OriginalCommand == name
	case strings.HasPrefix(name, "~/"):
		home, err := os.UserHomeDir()
		if err != nil {
			return false
		}
		return cmd.OriginalCommand == filepath.Join(home, name[2:])
	default:
		return cmd.Command == name
	}
}

func collectMergedRule(cmd ParsedCommand, config *WardenConfig) *CommandRule {
	var matching []*CommandRule
	for i := range config.Layers {
		layer := &config.Layers[i]
		for j := range layer.Rules {
			rule := &layer.Rules[j]
			if commandMatchesName(cmd, rule.Command) {
				matching = append(matching, rule)
				if rule.Override {
					goto done
				}
				break
			}
		}
	}
done:
	if len(matching) == 0 {
		return nil
	}
	if len(matching) == 1 {
		return matching[0]
	}
	merged := &CommandRule{Command: matching[0].Command, Default: matching[0].Default}
	for _, rule := range matching {
		merged.ArgPatterns = append(merged.ArgPatterns, rule.ArgPatterns...)
	}
	return merged
}

func evaluateRule(cmd ParsedCommand, rule *CommandRule) CommandEvalDetail {
	argsJoined := strings.Join(cmd.Args, " ")
	for _, pattern := range rule.ArgPatterns {
		if matchPattern(cmd, argsJoined, pattern.Match) {
			reason := pattern.Reason
			if reason == "" {
				reason = pattern.Description
			}
			if reason == "" {
				reason = fmt.Sprintf("Matched pattern for %q", cmd.Command)
			}
			return CommandEvalDetail{
				Command:     cmd.Command,
				Args:        cmd.Args,
				Decision:    pattern.Decision,
				Reason:      reason,
				MatchedRule: cmd.Command + ":argPattern",
			}
		}
	}
	return CommandEvalDetail{
		Command:     cmd.Command,
		Args:        cmd.Args,
		Decision:    rule.Default,
		Reason:      fmt.Sprintf("Default for %q", cmd.Command),
		MatchedRule: cmd.Command + ":default",
	}
}

func matchPattern(cmd ParsedCommand, argsJoined string, m MatchCondition) bool {
	matched := true

	if m.NoArgs != nil {
		matched = matched && (*m.NoArgs == (len(cmd.Args) == 0))
	}
	if matched && len(m.ArgsMatch) > 0 {
		any := false
		for _, re := range m.ArgsMatch {
			if safeRegexTest(re, argsJoined) {
				any = true
				break
			}
		}
		matched = any
	}
	if matched && len(m.AnyArgMatches) > 0 {
		any := false
		for _, arg := range cmd.Args {
			for _, re := range m.AnyArgMatches {
				if safeRegexTest(re, arg) {
					any = true
					break
				}
			}
			if any {
				break
			}
		}
		matched = any
	}
	if matched && m.ArgCount != nil {
		if m.ArgCount.Min != nil && len(cmd.Args) < *m.ArgCount.Min {
			matched = false
		}
		if matched && m.ArgCount.Max != nil && len(cmd.Args) > *m.ArgCount.Max {
			matched = false
		}
	}
	if m.Not {
		matched = !matched
	}
	return matched
}

var (
	regexCache   sync.Map // pattern → *regexp.Regexp or nil for invalid
	regexWarnSet sync.Map // pattern → struct{} to dedupe warnings
)

// safeRegexTest compiles and matches a pattern, returning false on
// patterns that fail to compile (Go's RE2 doesn't accept every JS regex).
func safeRegexTest(pattern, input string) bool {
	if cached, ok := regexCache.Load(pattern); ok {
		re, _ := cached.(*regexp.Regexp)
		if re == nil {
			return false
		}
		return re.MatchString(input)
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		regexCache.Store(pattern, (*regexp.Regexp)(nil))
		if _, seen := regexWarnSet.LoadOrStore(pattern, struct{}{}); !seen {
			warn(fmt.Sprintf("[warden] Warning: invalid regex pattern: %s\n", pattern))
		}
		return false
	}
	regexCache.Store(pattern, re)
	return re.MatchString(input)
}
