// Package warden filters Bash commands for the Claude Code PreToolUse hook,
// returning allow/deny/ask decisions based on configurable rules.
package warden

// Decision is the result of evaluating a command.
type Decision string

const (
	DecisionAllow Decision = "allow"
	DecisionDeny  Decision = "deny"
	DecisionAsk   Decision = "ask"
)

// ParsedCommand is a single command extracted from a shell pipeline/chain.
type ParsedCommand struct {
	// Command is the basename (e.g. "node" for "/usr/bin/node").
	Command string
	// OriginalCommand is the unmodified command word as written.
	OriginalCommand string
	// Args is the argument list, with quotes removed.
	Args []string
	// EnvPrefixes is the list of FOO=bar assignments preceding the command.
	EnvPrefixes []string
	// Raw is the reconstructed command string (env + name + args, space-joined).
	Raw string
}

// ParseResult is the output of parsing a full shell command string.
type ParseResult struct {
	Commands         []ParsedCommand
	HasSubshell      bool
	SubshellCommands []string
	ParseError       bool
}

// MatchCondition describes how an ArgPattern matches against a ParsedCommand.
type MatchCondition struct {
	// ArgsMatch is a list of regex patterns tested against the joined args.
	ArgsMatch []string `yaml:"argsMatch,omitempty"`
	// AnyArgMatches is a list of regex patterns tested against individual args.
	AnyArgMatches []string `yaml:"anyArgMatches,omitempty"`
	// NoArgs requires the command to have zero arguments.
	NoArgs *bool `yaml:"noArgs,omitempty"`
	// ArgCount constrains the number of arguments.
	ArgCount *ArgCount `yaml:"argCount,omitempty"`
	// Not negates the entire match.
	Not bool `yaml:"not,omitempty"`
}

// ArgCount constrains the minimum and/or maximum number of arguments.
type ArgCount struct {
	Min *int `yaml:"min,omitempty"`
	Max *int `yaml:"max,omitempty"`
}

// ArgPattern is a single conditional decision within a CommandRule.
type ArgPattern struct {
	Description string         `yaml:"description,omitempty"`
	Decision    Decision       `yaml:"decision"`
	Reason      string         `yaml:"reason,omitempty"`
	Match       MatchCondition `yaml:"match"`
}

// CommandRule describes the policy for a single command.
type CommandRule struct {
	Command     string       `yaml:"command"`
	Default     Decision     `yaml:"default"`
	ArgPatterns []ArgPattern `yaml:"argPatterns,omitempty"`
	// Override, if true, stops merging with lower-priority layers for this command.
	Override bool `yaml:"override,omitempty"`
}

// ConfigLayer is one layer in the layered config (workspace > user > defaults).
type ConfigLayer struct {
	AlwaysAllow []string      `yaml:"alwaysAllow"`
	AlwaysDeny  []string      `yaml:"alwaysDeny"`
	Rules       []CommandRule `yaml:"rules"`
}

// WardenConfig is the merged configuration used to evaluate commands.
type WardenConfig struct {
	Layers          []ConfigLayer
	DefaultDecision Decision
	AskOnSubshell   bool
}

// CommandEvalDetail is the per-command outcome inside an EvalResult.
type CommandEvalDetail struct {
	Command     string
	Args        []string
	Decision    Decision
	Reason      string
	MatchedRule string
}

// EvalResult combines the per-command details into a single decision.
type EvalResult struct {
	Decision Decision
	Reason   string
	Details  []CommandEvalDetail
}
