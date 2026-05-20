# claude-warden-go

A Go port of [Claude Warden][upstream]'s core PreToolUse hook for
[Claude Code][cc]. It auto-approves safe shell commands, blocks dangerous
ones, and asks for everything else — eliminating unnecessary permission
prompts without giving up the safety net.

This is an MVP that mirrors the upstream evaluator and rule set. The shell
parser is built on [`mvdan.cc/sh/v3`][mvdan-sh], which handles a wider
range of shell constructs than the upstream `bash-parser` does, so a few
TS-side regex/preprocessing workarounds have been dropped.

[upstream]: https://github.com/banyudu/claude-warden
[cc]: https://claude.ai/code
[mvdan-sh]: https://github.com/mvdan/sh

## What's included

- `warden-hook` — the PreToolUse hook entrypoint (`cmd/warden-hook`).
- Shell parser that flattens pipes / chains / `sh -c` / explicit subshells
  into a list of commands and surfaces command substitutions.
- Rule evaluator with layered configs (workspace > user > defaults),
  always-allow / always-deny lists, command rules with argument-pattern
  matching, and pipeline combining.
- Built-in default rules covering ~100 common dev commands.
- YAML config loader for `~/.claude/warden.yaml` and
  `.claude/warden.yaml`.

## Not yet ported

The MVP intentionally skips the more elaborate parts of the upstream
project. If you need any of these, file an issue (or open a PR):

- `trustedRemotes` (ssh / docker / kubectl / sprite / fly host whitelisting)
- `targetPolicies` (path / database / endpoint policies)
- `find -exec` and `xargs <cmd>` subcommand evaluation
- Skill tool (`tool_name: "Skill"`) filtering
- `WARDEN_YOLO` session state, `SessionStart` guidance injection
- Notifications, Codex / Copilot exporters
- CLI subcommands (`warden allow`, etc.)

## Install

```sh
go install github.com/kevinburke/claude-warden-go/cmd/warden-hook@latest
```

## Wiring it into Claude Code

Add a PreToolUse hook to your Claude Code settings (typically
`~/.claude/settings.json` or a project-level `.claude/settings.json`):

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash",
        "hooks": [
          { "type": "command", "command": "warden-hook" }
        ]
      }
    ]
  }
}
```

## Configuring rules

Drop a `warden.yaml` into `~/.claude/` (user-wide) or `.claude/` (per
workspace). Workspace settings win over user settings, which win over the
built-in defaults.

```yaml
defaultDecision: ask
askOnSubshell: true

alwaysAllow:
  - my-internal-tool

alwaysDeny:
  - rm-rf-the-fleet

rules:
  - command: deploy
    default: ask
    argPatterns:
      - match: { anyArgMatches: ["^--dry-run$"] }
        decision: allow
        description: Dry-run deploys are safe
```

Full-path entries (e.g. `/opt/foo/bin/tool`) match the exact original
command path; bare names (e.g. `tool`) match the basename.

## Development

```sh
go build ./...
go test ./...
```

## License

MIT. See `LICENSE`. Original Claude Warden Copyright (c) 2026 Yudu;
this port Copyright (c) 2026 Kevin Burke.
