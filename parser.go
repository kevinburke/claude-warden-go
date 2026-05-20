package warden

import (
	"path/filepath"
	"strings"

	"mvdan.cc/sh/v3/syntax"
)

// maxRecursionDepth caps how deep ParseCommand will recurse into sh -c
// arguments to prevent unbounded growth from pathological inputs.
const maxRecursionDepth = 10

// ParseCommand parses a shell command string into individual commands.
// Pipelines, &&/||/; chains, and explicit subshells are flattened into a
// list of [ParsedCommand]; command substitutions ($(...) and backticks)
// are surfaced via HasSubshell and SubshellCommands.
func ParseCommand(input string) ParseResult {
	return parseCommandDepth(input, 0)
}

func parseCommandDepth(input string, depth int) ParseResult {
	if depth > maxRecursionDepth {
		return ParseResult{ParseError: true}
	}
	if strings.TrimSpace(input) == "" {
		return ParseResult{}
	}

	parser := syntax.NewParser(syntax.Variant(syntax.LangBash))
	file, err := parser.Parse(strings.NewReader(input), "")
	if err != nil {
		return ParseResult{ParseError: true}
	}

	var w walker
	w.depth = depth
	for _, stmt := range file.Stmts {
		w.walkStmt(stmt)
	}
	return ParseResult{
		Commands:         w.commands,
		HasSubshell:      w.hasSubshell,
		SubshellCommands: w.subshellCommands,
	}
}

type walker struct {
	depth            int
	commands         []ParsedCommand
	hasSubshell      bool
	subshellCommands []string
}

func (w *walker) walkStmt(stmt *syntax.Stmt) {
	if stmt == nil {
		return
	}
	w.walkCmd(stmt.Cmd)
}

func (w *walker) walkCmd(cmd syntax.Command) {
	switch c := cmd.(type) {
	case *syntax.CallExpr:
		w.walkCallExpr(c)
	case *syntax.BinaryCmd:
		w.walkStmt(c.X)
		w.walkStmt(c.Y)
	case *syntax.Subshell:
		// Explicit (...) subshells: side effects are scoped, so we walk
		// inner commands without flagging hasSubshell.
		for _, s := range c.Stmts {
			w.walkStmt(s)
		}
	case *syntax.Block:
		for _, s := range c.Stmts {
			w.walkStmt(s)
		}
	case *syntax.IfClause:
		w.walkIfClause(c)
	case *syntax.WhileClause:
		w.walkStmts(c.Cond)
		w.walkStmts(c.Do)
	case *syntax.ForClause:
		w.walkLoop(c.Loop)
		w.walkStmts(c.Do)
	case *syntax.CaseClause:
		w.scanWord(c.Word)
		for _, item := range c.Items {
			for _, pat := range item.Patterns {
				w.scanWord(pat)
			}
			w.walkStmts(item.Stmts)
		}
	case *syntax.FuncDecl:
		if c.Body != nil {
			w.walkStmt(c.Body)
		}
	case *syntax.TimeClause:
		if c.Stmt != nil {
			w.walkStmt(c.Stmt)
		}
	case *syntax.CoprocClause:
		if c.Stmt != nil {
			w.walkStmt(c.Stmt)
		}
	}
}

func (w *walker) walkIfClause(c *syntax.IfClause) {
	w.walkStmts(c.Cond)
	w.walkStmts(c.Then)
	if c.Else != nil {
		w.walkIfClause(c.Else)
	}
}

func (w *walker) walkStmts(stmts []*syntax.Stmt) {
	for _, s := range stmts {
		w.walkStmt(s)
	}
}

func (w *walker) walkLoop(loop syntax.Loop) {
	wi, ok := loop.(*syntax.WordIter)
	if !ok {
		return
	}
	for _, word := range wi.Items {
		w.scanWord(word)
	}
}

func (w *walker) walkCallExpr(c *syntax.CallExpr) {
	if len(c.Args) == 0 {
		// Bare assignments (FOO=bar with no command) — ignored.
		return
	}

	envPrefixes := make([]string, 0, len(c.Assigns))
	for _, a := range c.Assigns {
		envPrefixes = append(envPrefixes, assignString(a))
	}

	// Surface command substitutions from anywhere in the call (name + args).
	for _, arg := range c.Args {
		w.scanWord(arg)
	}

	nameWord := c.Args[0]
	original := wordToString(nameWord)
	cmdName := original
	if strings.Contains(original, "/") {
		cmdName = filepath.Base(original)
	}

	args := make([]string, 0, len(c.Args)-1)
	for _, arg := range c.Args[1:] {
		args = append(args, wordToString(arg))
	}

	parsed := ParsedCommand{
		Command:         cmdName,
		OriginalCommand: original,
		Args:            args,
		EnvPrefixes:     envPrefixes,
	}
	parts := make([]string, 0, len(envPrefixes)+1+len(args))
	parts = append(parts, envPrefixes...)
	parts = append(parts, original)
	parts = append(parts, args...)
	parsed.Raw = strings.Join(parts, " ")

	// sh/bash/zsh -c "..." → recursively parse the inner script.
	if isShellInterpreter(cmdName) && len(args) >= 2 && args[0] == "-c" {
		inner := parseCommandDepth(args[1], w.depth+1)
		if !inner.ParseError {
			w.commands = append(w.commands, inner.Commands...)
			if inner.HasSubshell {
				w.hasSubshell = true
			}
			w.subshellCommands = append(w.subshellCommands, inner.SubshellCommands...)
			return
		}
	}

	w.commands = append(w.commands, parsed)
}

func isShellInterpreter(name string) bool {
	switch name {
	case "sh", "bash", "zsh":
		return true
	}
	return false
}

// scanWord walks a [*syntax.Word] looking for command substitutions and records them.
func (w *walker) scanWord(word *syntax.Word) {
	if word == nil {
		return
	}
	for _, p := range word.Parts {
		w.scanPart(p)
	}
}

func (w *walker) scanPart(p syntax.WordPart) {
	switch part := p.(type) {
	case *syntax.CmdSubst:
		w.hasSubshell = true
		w.subshellCommands = append(w.subshellCommands, printStmts(part.Stmts))
	case *syntax.DblQuoted:
		for _, inner := range part.Parts {
			w.scanPart(inner)
		}
	case *syntax.ParamExp:
		// $(...)-style command substitutions can be nested via ${...}; skip the rare cases.
	}
}

// wordToString flattens a Word into its argv-equivalent string, dropping
// surrounding quotes. Command substitutions inside the word are replaced
// with an empty string (their commands are evaluated separately).
func wordToString(word *syntax.Word) string {
	if word == nil {
		return ""
	}
	var b strings.Builder
	for _, p := range word.Parts {
		b.WriteString(wordPartToString(p))
	}
	return b.String()
}

func wordPartToString(p syntax.WordPart) string {
	switch part := p.(type) {
	case *syntax.Lit:
		return part.Value
	case *syntax.SglQuoted:
		return part.Value
	case *syntax.DblQuoted:
		var b strings.Builder
		for _, inner := range part.Parts {
			b.WriteString(wordPartToString(inner))
		}
		return b.String()
	case *syntax.ParamExp:
		// Best-effort reconstruction. For "$NAME" / "${NAME}" we emit the
		// literal "$NAME" so rule regexes still see something distinctive.
		if part.Param != nil && !part.Excl && !part.Length && !part.Width && part.Slice == nil && part.Repl == nil && part.Exp == nil {
			if part.Short {
				return "$" + part.Param.Value
			}
			return "${" + part.Param.Value + "}"
		}
		return printNode(part)
	case *syntax.CmdSubst:
		// Replaced with empty string; the inner commands are tracked separately.
		return ""
	case *syntax.ArithmExp:
		return printNode(part)
	default:
		return ""
	}
}

func assignString(a *syntax.Assign) string {
	if a == nil {
		return ""
	}
	var b strings.Builder
	if a.Name != nil {
		b.WriteString(a.Name.Value)
	}
	if a.Append {
		b.WriteString("+=")
	} else if !a.Naked {
		b.WriteString("=")
	}
	if a.Value != nil {
		b.WriteString(wordToString(a.Value))
	}
	return b.String()
}

// printStmts renders a list of statements back to a single-line string.
func printStmts(stmts []*syntax.Stmt) string {
	if len(stmts) == 0 {
		return ""
	}
	printer := syntax.NewPrinter(syntax.SingleLine(true))
	parts := make([]string, 0, len(stmts))
	for _, s := range stmts {
		var b strings.Builder
		if err := printer.Print(&b, s); err != nil {
			continue
		}
		parts = append(parts, strings.TrimSpace(b.String()))
	}
	return strings.Join(parts, "; ")
}

// printNode renders a single syntax.Node back to its source-form string.
func printNode(node syntax.Node) string {
	var b strings.Builder
	if err := syntax.NewPrinter(syntax.SingleLine(true)).Print(&b, node); err != nil {
		return ""
	}
	return strings.TrimSpace(b.String())
}
