package warden

import (
	"reflect"
	"slices"
	"testing"
)

func TestParseCommand_SimpleCommand(t *testing.T) {
	r := ParseCommand("ls -la")
	if r.ParseError {
		t.Fatalf("unexpected parseError")
	}
	if len(r.Commands) != 1 {
		t.Fatalf("want 1 command, got %d", len(r.Commands))
	}
	if r.Commands[0].Command != "ls" {
		t.Errorf("command = %q, want ls", r.Commands[0].Command)
	}
	if !reflect.DeepEqual(r.Commands[0].Args, []string{"-la"}) {
		t.Errorf("args = %v, want [-la]", r.Commands[0].Args)
	}
	if r.HasSubshell {
		t.Errorf("hasSubshell = true, want false")
	}
}

func TestParseCommand_PipedCommands(t *testing.T) {
	r := ParseCommand("cat a.txt | grep foo | wc -l")
	if len(r.Commands) != 3 {
		t.Fatalf("want 3 commands, got %d", len(r.Commands))
	}
	want := []string{"cat", "grep", "wc"}
	for i, c := range r.Commands {
		if c.Command != want[i] {
			t.Errorf("commands[%d] = %q, want %q", i, c.Command, want[i])
		}
	}
	if !reflect.DeepEqual(r.Commands[1].Args, []string{"foo"}) {
		t.Errorf("grep args = %v", r.Commands[1].Args)
	}
	if !reflect.DeepEqual(r.Commands[2].Args, []string{"-l"}) {
		t.Errorf("wc args = %v", r.Commands[2].Args)
	}
}

func TestParseCommand_AndChain(t *testing.T) {
	r := ParseCommand("mkdir -p dir && cd dir && npm init -y")
	if len(r.Commands) != 3 {
		t.Fatalf("want 3 commands, got %d", len(r.Commands))
	}
	if r.Commands[2].Command != "npm" || !reflect.DeepEqual(r.Commands[2].Args, []string{"init", "-y"}) {
		t.Errorf("npm args = %v", r.Commands[2].Args)
	}
}

func TestParseCommand_OrChain(t *testing.T) {
	r := ParseCommand("test -f file || touch file")
	if len(r.Commands) != 2 {
		t.Fatalf("want 2 commands, got %d", len(r.Commands))
	}
	if r.Commands[0].Command != "test" || r.Commands[1].Command != "touch" {
		t.Errorf("commands = %q,%q", r.Commands[0].Command, r.Commands[1].Command)
	}
}

func TestParseCommand_Semicolons(t *testing.T) {
	r := ParseCommand("echo hello; echo world")
	if len(r.Commands) != 2 {
		t.Fatalf("want 2 commands, got %d", len(r.Commands))
	}
	if !reflect.DeepEqual(r.Commands[0].Args, []string{"hello"}) {
		t.Errorf("first args = %v", r.Commands[0].Args)
	}
	if !reflect.DeepEqual(r.Commands[1].Args, []string{"world"}) {
		t.Errorf("second args = %v", r.Commands[1].Args)
	}
}

func TestParseCommand_EnvPrefix(t *testing.T) {
	r := ParseCommand("NODE_ENV=production npx next build")
	if len(r.Commands) != 1 {
		t.Fatalf("want 1 command, got %d", len(r.Commands))
	}
	c := r.Commands[0]
	if c.Command != "npx" {
		t.Errorf("command = %q", c.Command)
	}
	if !reflect.DeepEqual(c.Args, []string{"next", "build"}) {
		t.Errorf("args = %v", c.Args)
	}
	if !reflect.DeepEqual(c.EnvPrefixes, []string{"NODE_ENV=production"}) {
		t.Errorf("env = %v", c.EnvPrefixes)
	}
}

func TestParseCommand_MultipleEnvPrefixes(t *testing.T) {
	r := ParseCommand("A=1 B=2 npm run test")
	if !reflect.DeepEqual(r.Commands[0].EnvPrefixes, []string{"A=1", "B=2"}) {
		t.Errorf("env = %v", r.Commands[0].EnvPrefixes)
	}
	if r.Commands[0].Command != "npm" {
		t.Errorf("command = %q", r.Commands[0].Command)
	}
}

func TestParseCommand_QuotedArgs(t *testing.T) {
	r := ParseCommand(`echo "hello world" | wc -c`)
	if len(r.Commands) != 2 {
		t.Fatalf("want 2 commands, got %d", len(r.Commands))
	}
	if !reflect.DeepEqual(r.Commands[0].Args, []string{"hello world"}) {
		t.Errorf("args = %v, want [hello world]", r.Commands[0].Args)
	}
}

func TestParseCommand_SingleQuotedWithPipe(t *testing.T) {
	r := ParseCommand(`grep 'a|b' file.txt`)
	if len(r.Commands) != 1 {
		t.Fatalf("want 1 command, got %d", len(r.Commands))
	}
	if !reflect.DeepEqual(r.Commands[0].Args, []string{"a|b", "file.txt"}) {
		t.Errorf("args = %v", r.Commands[0].Args)
	}
}

func TestParseCommand_DollarParenSubshell(t *testing.T) {
	r := ParseCommand("echo $(whoami)")
	if !r.HasSubshell {
		t.Errorf("hasSubshell = false, want true")
	}
	if !reflect.DeepEqual(r.SubshellCommands, []string{"whoami"}) {
		t.Errorf("subshellCommands = %v", r.SubshellCommands)
	}
}

func TestParseCommand_BacktickSubshell(t *testing.T) {
	r := ParseCommand("echo `date`")
	if !r.HasSubshell {
		t.Errorf("hasSubshell = false, want true")
	}
	if !reflect.DeepEqual(r.SubshellCommands, []string{"date"}) {
		t.Errorf("subshellCommands = %v", r.SubshellCommands)
	}
}

func TestParseCommand_SubshellWithArgs(t *testing.T) {
	r := ParseCommand("echo $(curl http://example.com)")
	if !r.HasSubshell {
		t.Errorf("hasSubshell = false, want true")
	}
	if !reflect.DeepEqual(r.SubshellCommands, []string{"curl http://example.com"}) {
		t.Errorf("subshellCommands = %v", r.SubshellCommands)
	}
}

func TestParseCommand_MultipleSubshells(t *testing.T) {
	r := ParseCommand("echo $(date) $(whoami)")
	if !r.HasSubshell {
		t.Errorf("hasSubshell = false, want true")
	}
	if !slices.Contains(r.SubshellCommands, "date") || !slices.Contains(r.SubshellCommands, "whoami") {
		t.Errorf("subshellCommands = %v, want both date and whoami", r.SubshellCommands)
	}
}

func TestParseCommand_NoSubshellForPlainCommand(t *testing.T) {
	r := ParseCommand("ls -la")
	if len(r.SubshellCommands) != 0 {
		t.Errorf("subshellCommands = %v, want empty", r.SubshellCommands)
	}
}

func TestParseCommand_BasenameNormalization(t *testing.T) {
	r := ParseCommand("/usr/bin/node --version")
	if r.Commands[0].Command != "node" {
		t.Errorf("command = %q, want node", r.Commands[0].Command)
	}
	if r.Commands[0].OriginalCommand != "/usr/bin/node" {
		t.Errorf("originalCommand = %q", r.Commands[0].OriginalCommand)
	}
}

func TestParseCommand_Empty(t *testing.T) {
	r := ParseCommand("")
	if len(r.Commands) != 0 || r.ParseError {
		t.Errorf("got %+v", r)
	}
}

func TestParseCommand_Whitespace(t *testing.T) {
	r := ParseCommand("   ")
	if len(r.Commands) != 0 {
		t.Errorf("got %+v", r)
	}
}

func TestParseCommand_ShDashC(t *testing.T) {
	r := ParseCommand(`sh -c "cat file.txt | wc -l"`)
	if len(r.Commands) != 2 {
		t.Fatalf("want 2 commands, got %d: %+v", len(r.Commands), r.Commands)
	}
	if r.Commands[0].Command != "cat" || r.Commands[1].Command != "wc" {
		t.Errorf("commands = %q,%q", r.Commands[0].Command, r.Commands[1].Command)
	}
}

func TestParseCommand_BashDashC(t *testing.T) {
	r := ParseCommand(`bash -c "npm run build && npm test"`)
	if len(r.Commands) != 2 {
		t.Fatalf("want 2 commands, got %d", len(r.Commands))
	}
	if r.Commands[0].Command != "npm" || r.Commands[1].Command != "npm" {
		t.Errorf("commands = %q,%q", r.Commands[0].Command, r.Commands[1].Command)
	}
}

func TestParseCommand_Heredoc(t *testing.T) {
	r := ParseCommand("cat <<EOF\nhello\nEOF\n")
	if r.ParseError {
		t.Fatalf("parseError")
	}
	if r.HasSubshell {
		t.Errorf("hasSubshell should be false for heredoc")
	}
	if len(r.Commands) < 1 || r.Commands[0].Command != "cat" {
		t.Errorf("commands = %+v", r.Commands)
	}
}

func TestParseCommand_ComplexRealWorld(t *testing.T) {
	r := ParseCommand(`NODE_OPTIONS="--max-old-space-size=4096" npx jest --coverage && echo done`)
	if len(r.Commands) != 2 {
		t.Fatalf("want 2 commands, got %d", len(r.Commands))
	}
	if r.Commands[0].Command != "npx" {
		t.Errorf("first command = %q", r.Commands[0].Command)
	}
	if !slices.Contains(r.Commands[0].Args, "jest") {
		t.Errorf("npx args missing jest: %v", r.Commands[0].Args)
	}
	if r.Commands[1].Command != "echo" {
		t.Errorf("second command = %q", r.Commands[1].Command)
	}
}

func TestParseCommand_NestedSubshell(t *testing.T) {
	// Explicit (...) subshells get their bodies walked; hasSubshell stays false.
	r := ParseCommand("(echo hello; (echo nested))")
	if r.HasSubshell {
		t.Errorf("hasSubshell = true, want false for explicit (...) subshells")
	}
	got := make([]string, 0, len(r.Commands))
	for _, c := range r.Commands {
		got = append(got, c.Command)
	}
	if !reflect.DeepEqual(got, []string{"echo", "echo"}) {
		t.Errorf("commands = %v", got)
	}
}

func TestParseCommand_ForLoop(t *testing.T) {
	r := ParseCommand("for f in a b c; do echo $f; done")
	if r.ParseError || r.HasSubshell {
		t.Errorf("got %+v", r)
	}
	got := commandNames(r.Commands)
	if !reflect.DeepEqual(got, []string{"echo"}) {
		t.Errorf("commands = %v", got)
	}
}

func TestParseCommand_WhileLoop(t *testing.T) {
	r := ParseCommand("while true; do echo hi; done")
	if r.ParseError {
		t.Fatalf("parseError")
	}
	got := commandNames(r.Commands)
	if !reflect.DeepEqual(got, []string{"true", "echo"}) {
		t.Errorf("commands = %v", got)
	}
}

func TestParseCommand_IfElse(t *testing.T) {
	r := ParseCommand("if true; then echo yes; else echo no; fi")
	if r.ParseError {
		t.Fatalf("parseError")
	}
	got := commandNames(r.Commands)
	if !reflect.DeepEqual(got, []string{"true", "echo", "echo"}) {
		t.Errorf("commands = %v", got)
	}
}

func TestParseCommand_IfElifElse(t *testing.T) {
	r := ParseCommand("if [ -f x ]; then echo a; elif [ -f y ]; then echo b; else echo c; fi")
	if r.ParseError {
		t.Fatalf("parseError")
	}
	got := commandNames(r.Commands)
	if !reflect.DeepEqual(got, []string{"[", "echo", "[", "echo", "echo"}) {
		t.Errorf("commands = %v", got)
	}
}

func TestParseCommand_Case(t *testing.T) {
	r := ParseCommand("case $x in a) echo a;; b|c) echo bc;; *) echo other;; esac")
	if r.ParseError {
		t.Fatalf("parseError")
	}
	got := commandNames(r.Commands)
	if !reflect.DeepEqual(got, []string{"echo", "echo", "echo"}) {
		t.Errorf("commands = %v", got)
	}
}

func TestParseCommand_FunctionDecl(t *testing.T) {
	r := ParseCommand("foo() { echo hi; ls; }")
	if r.ParseError {
		t.Fatalf("parseError")
	}
	got := commandNames(r.Commands)
	if !reflect.DeepEqual(got, []string{"echo", "ls"}) {
		t.Errorf("commands = %v", got)
	}
}

func TestParseCommand_ForLoopWithSubshellWordlist(t *testing.T) {
	r := ParseCommand("for f in $(rg --files .); do echo \"$f\"; done")
	if !r.HasSubshell {
		t.Errorf("hasSubshell = false, want true")
	}
	if !reflect.DeepEqual(r.SubshellCommands, []string{"rg --files ."}) {
		t.Errorf("subshellCommands = %v", r.SubshellCommands)
	}
	got := commandNames(r.Commands)
	if !reflect.DeepEqual(got, []string{"echo"}) {
		t.Errorf("commands = %v", got)
	}
}

func TestParseCommand_CaseWithSubshellDiscriminant(t *testing.T) {
	r := ParseCommand("case $(uname) in Linux) echo lin;; *) echo other;; esac")
	if !r.HasSubshell {
		t.Errorf("hasSubshell = false")
	}
	if !reflect.DeepEqual(r.SubshellCommands, []string{"uname"}) {
		t.Errorf("subshellCommands = %v", r.SubshellCommands)
	}
}

func TestParseCommand_SubshellInsideDoubleQuotes(t *testing.T) {
	r := ParseCommand(`echo "today is $(date)"`)
	if !r.HasSubshell {
		t.Errorf("hasSubshell = false")
	}
	if r.Commands[0].Command != "echo" {
		t.Errorf("command = %q", r.Commands[0].Command)
	}
}

func TestParseCommand_PipesAndLogicalMixed(t *testing.T) {
	r := ParseCommand("cat file | sort && echo done || echo fail")
	if len(r.Commands) != 4 {
		t.Fatalf("want 4 commands, got %d", len(r.Commands))
	}
	got := commandNames(r.Commands)
	if !reflect.DeepEqual(got, []string{"cat", "sort", "echo", "echo"}) {
		t.Errorf("commands = %v", got)
	}
}

func TestParseCommand_GrepRegexInQuotedPipeline(t *testing.T) {
	// Regression test from upstream #46.
	r := ParseCommand(`ls -la /tmp/ | grep -E "\.sql$"`)
	if r.ParseError {
		t.Fatalf("parseError")
	}
	if len(r.Commands) != 2 {
		t.Fatalf("want 2 commands, got %d", len(r.Commands))
	}
	if r.Commands[1].Command != "grep" {
		t.Errorf("command = %q", r.Commands[1].Command)
	}
	if !reflect.DeepEqual(r.Commands[1].Args, []string{"-E", `\.sql$`}) {
		t.Errorf("args = %v", r.Commands[1].Args)
	}
}

func TestParseCommand_QuotedPathWithParens(t *testing.T) {
	// Quoted paths with parens work; bare ones don't (and shell wouldn't accept them either).
	r := ParseCommand(`git diff -- "src/(auth)/page.tsx"`)
	if r.ParseError {
		t.Fatalf("parseError")
	}
	if len(r.Commands) != 1 || r.Commands[0].Command != "git" {
		t.Errorf("commands = %+v", r.Commands)
	}
}

func commandNames(cmds []ParsedCommand) []string {
	out := make([]string, 0, len(cmds))
	for _, c := range cmds {
		out = append(out, c.Command)
	}
	return out
}
