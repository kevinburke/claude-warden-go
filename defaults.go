package warden

import "strings"

// --- Shared patterns for the Node.js ecosystem ---

var safeDevTools = []string{
	"jest", "vitest", "tsc", "tsgo", "eslint", "prettier", "mkdirp", "concurrently",
	"turbo", "next", "nuxt", "vite", "astro", "playwright", "cypress",
	"mocha", "nyc", "c8", "ts-jest", "tsup", "esbuild", "rollup", "webpack",
	"prisma", "drizzle-kit", "typeorm", "knex", "sequelize-cli",
	"tailwindcss", "postcss", "autoprefixer", "lint-staged", "husky",
	"changeset", "semantic-release", "lerna", "nx",
	"create-react-app", "create-next-app", "create-vite", "degit",
	"storybook", "wrangler", "netlify", "vercel", "json", "biome",
}

var scriptRunners = []string{"tsx", "ts-node", "nodemon"}

var registryOps = []string{
	"publish", "unpublish", "deprecate", "owner", "access", "token",
	"adduser", "login", "logout",
}

var safePkgManagerCmds = []string{
	"install", "add", "remove", "uninstall", "update", "upgrade", "outdated",
	"ls", "list", "run", "test", "start", "build", "init", "create",
	"info", "view", "show", "why", "pack", "cache", "config", "get", "set",
	"version", "help", "exec", "dedupe", "prune", "audit", "completion", "whoami",
	// Common script aliases.
	"typecheck", "type-check", "lint", "format", "check", "check-types",
	"test:unit", "test:e2e", "test:watch", "lint:fix",
}

func anyArgMatchesPattern(items []string) string {
	return "^(" + strings.Join(items, "|") + ")$"
}

var versionHelpFlags = ArgPattern{
	Match:       MatchCondition{AnyArgMatches: []string{`^--(version|help)$`, `^-[vh]$`}},
	Decision:    DecisionAllow,
	Description: "Version/help flags",
}

func safeDevToolsPattern() ArgPattern {
	return ArgPattern{
		Match:       MatchCondition{AnyArgMatches: []string{anyArgMatchesPattern(safeDevTools)}},
		Decision:    DecisionAllow,
		Description: "Well-known dev tools",
	}
}

func scriptRunnersPattern() ArgPattern {
	return ArgPattern{
		Match:    MatchCondition{AnyArgMatches: []string{anyArgMatchesPattern(scriptRunners)}},
		Decision: DecisionAsk,
		Reason:   "Script runners can execute arbitrary code",
	}
}

func registryOpsPattern() ArgPattern {
	return ArgPattern{
		Match:    MatchCondition{AnyArgMatches: []string{anyArgMatchesPattern(registryOps)}},
		Decision: DecisionAsk,
		Reason:   "Registry modification",
	}
}

// inlineLangConfig drives the per-language read-only heuristics for
// inline interpreter scripts (node -e, python -c, ruby -e, etc.).
// Each `patterns` entry is a regex fragment for an identifier that
// indicates the snippet is *not* read-only (shell-out, file-write, network).
type inlineLangConfig struct {
	Ext      string
	Patterns []string
}

var inlineLangs = map[string]inlineLangConfig{
	"Python": {
		Ext: "py",
		Patterns: []string{
			`os\.system`,
			`subprocess`,
			`commands\.`,
			`pty\.`,
			`__import__\s*\(\s*['"](?:os|subprocess|socket)`,
			`\bexec\s*\(`,
			`\beval\s*\(`,
			`open\s*\([^)]*['"][wax+]`,
			`\bsocket\b`,
			`urllib`,
			`requests\.`,
			`http\.client`,
		},
	},
	"JavaScript": {
		Ext: "js",
		Patterns: []string{
			`child[_]process`,
			`require\s*\(\s*['"]child[_]process`,
			`\.(?:writeFile|appendFile|createWriteStream|writeFileSync|appendFileSync)\s*\(`,
			`http\.request`,
			`https\.request`,
			`net\.(?:connect|createConnection)`,
			`fetch\s*\(`,
		},
	},
	"Ruby": {
		Ext: "rb",
		Patterns: []string{
			"`",
			`%x[\(\{\[]`,
			`\bsystem\s*\(`,
			`\bexec\s*\(`,
			`IO\.popen`,
			`Kernel\.`,
			`\bspawn\s*\(`,
			`File\.open\s*\([^)]*['"][wax+]`,
			`File\.write`,
			`open-uri`,
			`Net::HTTP`,
		},
	},
	"Perl": {
		Ext: "pl",
		Patterns: []string{
			"`",
			`qx[\(\{\[/]`,
			`\bsystem\s*\(`,
			`\bexec\s*\(`,
			`open\s*\([^)]*['"][>|+]`,
		},
	},
	"PHP": {
		Ext: "php",
		Patterns: []string{
			"`",
			`shell_exec`,
			`\b(?:system|passthru|popen|proc_open)\s*\(`,
			`\bexec\s*\(`,
			`file_put_contents`,
			`fwrite`,
			`fopen\s*\([^)]*['"][wax+]`,
			`curl_exec`,
			`fsockopen`,
		},
	},
}

func inlineExecPatterns(lang string, flags []string) []ArgPattern {
	cfg := inlineLangs[lang]
	reason := "Inline " + lang + " is hard to audit. For JSON, prefer `jq`. For reuse, save to scripts/*." + cfg.Ext + " and run it."
	// Strip ^/$ from each flag regex so it composes inside an alternation.
	// `[\s=]` after the flag also catches `--eval=script` (no space).
	stripped := make([]string, len(flags))
	for i, f := range flags {
		f = strings.TrimPrefix(f, "^")
		f = strings.TrimSuffix(f, "$")
		stripped[i] = f
	}
	flagAlt := strings.Join(stripped, "|")
	// Go's RE2 doesn't backtrack, so we drop the bounded quantifier the TS
	// version needs (its JS regex would otherwise blow up on pathological input).
	compound := `(?:^|\s)(?:` + flagAlt + `)[\s=][^\n]*?(?:` + strings.Join(cfg.Patterns, "|") + `)`

	return []ArgPattern{
		{Match: MatchCondition{ArgsMatch: []string{compound}}, Decision: DecisionAsk, Reason: reason},
		{
			Match:       MatchCondition{AnyArgMatches: flags},
			Decision:    DecisionAllow,
			Description: "Plausibly read-only inline " + lang + " script",
		},
	}
}

func pkgManagerRule(name string, extraSafeCmds ...string) CommandRule {
	safe := append([]string{}, safePkgManagerCmds...)
	safe = append(safe, extraSafeCmds...)
	return CommandRule{
		Command: name,
		Default: DecisionAsk,
		ArgPatterns: []ArgPattern{
			registryOpsPattern(),
			{
				Match:       MatchCondition{AnyArgMatches: []string{anyArgMatchesPattern(safe)}},
				Decision:    DecisionAllow,
				Description: "Standard " + name + " commands",
			},
			safeDevToolsPattern(),
			versionHelpFlags,
		},
	}
}

func pkgRunnerRule(name string) CommandRule {
	return CommandRule{
		Command: name,
		Default: DecisionAsk,
		ArgPatterns: []ArgPattern{
			safeDevToolsPattern(),
			scriptRunnersPattern(),
			versionHelpFlags,
		},
	}
}

// DefaultConfig builds the built-in WardenConfig used when no user/workspace
// config overrides apply. The returned value is freshly allocated and safe
// to mutate.
func DefaultConfig() *WardenConfig {
	return &WardenConfig{
		DefaultDecision: DecisionAsk,
		AskOnSubshell:   true,
		Layers:          []ConfigLayer{defaultLayer()},
	}
}

func defaultLayer() ConfigLayer {
	mapRule := func(names []string, fn func(string) CommandRule) []CommandRule {
		out := make([]CommandRule, 0, len(names))
		for _, n := range names {
			out = append(out, fn(n))
		}
		return out
	}

	rules := []CommandRule{
		// --- CLI tools ---
		{
			Command: "claude",
			Default: DecisionAsk,
			ArgPatterns: []ArgPattern{
				{Match: MatchCondition{AnyArgMatches: []string{`^--(version|help)$`, `^-[vh]$`}}, Decision: DecisionAllow, Description: "Version/help flags"},
				{Match: MatchCondition{ArgsMatch: []string{`^plugin(s)?\s+(list|help|validate|marketplace\s+(list|help))\b`}}, Decision: DecisionAllow, Description: "Read-only plugin commands"},
			},
		},
	}

	// Shell sourcing
	rules = append(rules, mapRule([]string{"source", "."}, func(cmd string) CommandRule {
		return CommandRule{
			Command: cmd,
			Default: DecisionAsk,
			ArgPatterns: []ArgPattern{
				{
					Match: MatchCondition{AnyArgMatches: []string{
						`(\.bashrc|\.zshrc|\.profile|\.bash_profile|\.zprofile|\.shrc)$`,
						`nvm\.sh$`,
						`\.envrc$`,
						`\.env$`,
					}},
					Decision:    DecisionAllow,
					Description: "Common shell config and env files",
				},
				{
					Match:    MatchCondition{NoArgs: boolPtr(true)},
					Decision: DecisionDeny,
					Reason:   "source/. requires a file argument",
				},
			},
		}
	})...)

	// Shell interpreters
	rules = append(rules, mapRule([]string{"bash", "sh", "zsh"}, func(cmd string) CommandRule {
		return CommandRule{
			Command: cmd,
			Default: DecisionAsk,
			ArgPatterns: []ArgPattern{
				{Match: MatchCondition{AnyArgMatches: []string{`^--(version|help)$`}}, Decision: DecisionAllow, Description: "Version/help flags"},
			},
		}
	})...)

	// node
	nodePatterns := append([]ArgPattern{}, inlineExecPatterns("JavaScript", []string{`^-e$`, `^--eval`, `^-p$`, `^--print`})...)
	nodePatterns = append(nodePatterns,
		ArgPattern{Match: MatchCondition{AnyArgMatches: []string{`^--(version|help)$`, `^-[vh]$`}}, Decision: DecisionAllow, Description: "Version/help flags"},
		ArgPattern{Match: MatchCondition{NoArgs: boolPtr(true)}, Decision: DecisionAsk, Reason: "Interactive REPL"},
	)
	rules = append(rules,
		CommandRule{Command: "node", Default: DecisionAsk, ArgPatterns: nodePatterns},
		pkgRunnerRule("npx"),
		pkgRunnerRule("bunx"),
		pkgRunnerRule("pnpx"),
		pkgManagerRule("npm", "ci", "search", "explain", "prefix", "root", "fund", "doctor", "diff", "pkg", "query", "shrinkwrap"),
		pkgManagerRule("pnpm", "store", "fetch", "doctor", "patch", "--filter", "-F", "--recursive", "-r", "--workspace-root", "-w"),
		pkgManagerRule("yarn", "up", "dlx", "workspaces"),
		CommandRule{
			Command: "bun",
			Default: DecisionAsk,
			ArgPatterns: []ArgPattern{
				{
					Match:       MatchCondition{AnyArgMatches: []string{anyArgMatchesPattern(append(append([]string{}, safePkgManagerCmds...), "ci", "pm", "x", "link", "unlink"))}},
					Decision:    DecisionAllow,
					Description: "Standard bun commands",
				},
				safeDevToolsPattern(),
				scriptRunnersPattern(),
				versionHelpFlags,
			},
		},
	)

	// Python
	rules = append(rules, mapRule([]string{"python", "python3"}, func(cmd string) CommandRule {
		patterns := append([]ArgPattern{}, inlineExecPatterns("Python", []string{`^-c$`})...)
		patterns = append(patterns, ArgPattern{Match: MatchCondition{AnyArgMatches: []string{`^--(version|help)$`, `^-V$`}}, Decision: DecisionAllow})
		return CommandRule{Command: cmd, Default: DecisionAsk, ArgPatterns: patterns}
	})...)
	rules = append(rules,
		CommandRule{Command: "pip", Default: DecisionAllow},
		CommandRule{Command: "pip3", Default: DecisionAllow},
		CommandRule{Command: "uv", Default: DecisionAllow, ArgPatterns: []ArgPattern{
			{Match: MatchCondition{AnyArgMatches: []string{`^publish$`}}, Decision: DecisionAsk, Reason: "Publishing to PyPI"},
		}},
		CommandRule{Command: "pipx", Default: DecisionAsk},

		// Git
		CommandRule{Command: "git", Default: DecisionAllow, ArgPatterns: []ArgPattern{
			{Match: MatchCondition{ArgsMatch: []string{`push\s+--force`, `push\s+-f\b`}}, Decision: DecisionAsk, Reason: "Force push can overwrite remote history"},
			{Match: MatchCondition{ArgsMatch: []string{`reset\s+--hard`}}, Decision: DecisionAsk, Reason: "Hard reset discards changes"},
			{Match: MatchCondition{AnyArgMatches: []string{`^clean$`}}, Decision: DecisionAsk, Reason: "git clean removes untracked files"},
		}},
		CommandRule{Command: "gh", Default: DecisionAllow, ArgPatterns: []ArgPattern{
			{Match: MatchCondition{ArgsMatch: []string{`repo\s+delete`, `repo\s+archive`}}, Decision: DecisionAsk, Reason: "Destructive repo operation"},
		}},

		// Build tools
		CommandRule{Command: "make", Default: DecisionAllow},
		CommandRule{Command: "cmake", Default: DecisionAllow},
		CommandRule{Command: "cargo", Default: DecisionAllow, ArgPatterns: []ArgPattern{
			{Match: MatchCondition{AnyArgMatches: []string{`^(publish|login|logout|owner|yank)$`}}, Decision: DecisionAsk, Reason: "Registry modification"},
		}},
		CommandRule{Command: "go", Default: DecisionAllow, ArgPatterns: []ArgPattern{
			{Match: MatchCondition{AnyArgMatches: []string{`^generate$`}}, Decision: DecisionAsk, Reason: "go generate runs arbitrary commands"},
		}},
		CommandRule{Command: "rustup", Default: DecisionAllow},
		CommandRule{Command: "tsc", Default: DecisionAllow},
		CommandRule{Command: "tsgo", Default: DecisionAllow},
		CommandRule{Command: "turbo", Default: DecisionAllow},
		CommandRule{Command: "nx", Default: DecisionAllow},
		CommandRule{Command: "lerna", Default: DecisionAllow},

		// Docker / Kubernetes
		CommandRule{Command: "docker", Default: DecisionAsk, ArgPatterns: []ArgPattern{
			{Match: MatchCondition{AnyArgMatches: []string{`^(ps|images|logs|inspect|stats|top|version|info)$`}}, Decision: DecisionAllow, Description: "Read-only docker commands"},
			{Match: MatchCondition{AnyArgMatches: []string{`^(build|run|compose|exec|pull|stop|start|restart|create)$`}}, Decision: DecisionAsk, Reason: "Docker state-changing operation"},
			{Match: MatchCondition{AnyArgMatches: []string{`^(system\s+prune|container\s+prune|image\s+prune)$`}}, Decision: DecisionAsk, Reason: "Docker prune operations"},
		}},
		CommandRule{Command: "docker-compose", Default: DecisionAsk},
		CommandRule{Command: "kubectl", Default: DecisionAsk, ArgPatterns: []ArgPattern{
			{Match: MatchCondition{AnyArgMatches: []string{`^(get|describe|logs|top|explain|api-resources|api-versions|version|config|cluster-info)$`}}, Decision: DecisionAllow, Description: "Read-only kubectl commands"},
			{Match: MatchCondition{AnyArgMatches: []string{`^(delete|drain|cordon|taint)$`}}, Decision: DecisionAsk, Reason: "Destructive kubectl operation"},
			versionHelpFlags,
		}},

		// Text/file tools
		CommandRule{Command: "sed", Default: DecisionAllow, ArgPatterns: []ArgPattern{
			{Match: MatchCondition{AnyArgMatches: []string{`^-i$`, `^-i\b`, `^--in-place`}}, Decision: DecisionAsk, Reason: "In-place file modification"},
		}},
		CommandRule{Command: "awk", Default: DecisionAllow, ArgPatterns: []ArgPattern{
			{Match: MatchCondition{ArgsMatch: []string{`system\s*\(`, `\|\s*getline`, `print\s*>`}}, Decision: DecisionAsk, Reason: "awk can execute commands or write files"},
		}},
		CommandRule{Command: "xargs", Default: DecisionAsk, ArgPatterns: []ArgPattern{
			{Match: MatchCondition{NoArgs: boolPtr(true)}, Decision: DecisionAllow, Description: "xargs with no args runs echo (safe)"},
		}},
		CommandRule{Command: "tee", Default: DecisionAllow, ArgPatterns: []ArgPattern{
			{Match: MatchCondition{AnyArgMatches: []string{`^/(etc|usr|var|sys|proc|boot|root|lib)`}}, Decision: DecisionAsk, Reason: "Writing to system directory"},
		}},
		CommandRule{Command: "openssl", Default: DecisionAllow, ArgPatterns: []ArgPattern{
			{Match: MatchCondition{AnyArgMatches: []string{`^(enc|rsautl|pkeyutl|smime|cms)$`}}, Decision: DecisionAsk, Reason: "Encryption/signing operations"},
		}},

		// File operations
		CommandRule{Command: "rm", Default: DecisionAsk, ArgPatterns: []ArgPattern{
			{Match: MatchCondition{AnyArgMatches: []string{`^-[^\s]*r[^\s]*f$|^-[^\s]*f[^\s]*r$`}}, Decision: DecisionAsk, Reason: "Recursive force delete (rm -rf)"},
			{Match: MatchCondition{AnyArgMatches: []string{`^-[^\s]*r`}}, Decision: DecisionAsk, Reason: "Recursive delete"},
			{Match: MatchCondition{ArgCount: &ArgCount{Max: intPtr(3)}}, Decision: DecisionAllow, Description: "Deleting a small number of non-recursive files"},
		}},
		CommandRule{Command: "mkdir", Default: DecisionAllow},
		CommandRule{Command: "touch", Default: DecisionAllow},
		CommandRule{Command: "cp", Default: DecisionAllow},
		CommandRule{Command: "mv", Default: DecisionAllow},
		CommandRule{Command: "ln", Default: DecisionAllow},
		CommandRule{Command: "chmod", Default: DecisionAsk, ArgPatterns: []ArgPattern{
			{Match: MatchCondition{ArgsMatch: []string{`-R\s+777`}}, Decision: DecisionDeny, Reason: "Recursively setting world-writable permissions"},
		}},
		CommandRule{Command: "chown", Default: DecisionAsk},

		// Network
		CommandRule{Command: "curl", Default: DecisionAllow},
		CommandRule{Command: "wget", Default: DecisionAllow},
		CommandRule{Command: "ssh", Default: DecisionAsk},
		CommandRule{Command: "scp", Default: DecisionAsk},
		CommandRule{Command: "rsync", Default: DecisionAsk},

		// Package managers
		CommandRule{Command: "brew", Default: DecisionAllow},
		CommandRule{Command: "apt", Default: DecisionAsk},
		CommandRule{Command: "apt-get", Default: DecisionAsk},
		CommandRule{Command: "yum", Default: DecisionAsk},
		CommandRule{Command: "dnf", Default: DecisionAsk},
		CommandRule{Command: "pacman", Default: DecisionAsk},

		// Terraform
		CommandRule{Command: "terraform", Default: DecisionAsk, ArgPatterns: []ArgPattern{
			{Match: MatchCondition{AnyArgMatches: []string{`^(plan|validate|fmt|show|state|output|providers|version|graph|console)$`}}, Decision: DecisionAllow, Description: "Read-only terraform commands"},
		}},

		// macOS open
		CommandRule{Command: "open", Default: DecisionAsk},
	)

	// Text editors
	rules = append(rules, mapRule([]string{"vi", "vim", "nvim", "nano", "emacs"}, func(cmd string) CommandRule {
		return CommandRule{Command: cmd, Default: DecisionAsk, ArgPatterns: []ArgPattern{versionHelpFlags}}
	})...)

	// Scripting languages
	rubyPatterns := append([]ArgPattern{}, inlineExecPatterns("Ruby", []string{`^-e$`, `^--eval`})...)
	rubyPatterns = append(rubyPatterns, versionHelpFlags)
	perlPatterns := []ArgPattern{
		{Match: MatchCondition{AnyArgMatches: []string{`^-[a-z]*i`}}, Decision: DecisionAsk, Reason: "Perl `-i` does in-place file edits. Save the script to scripts/*.pl and run it."},
	}
	perlPatterns = append(perlPatterns, inlineExecPatterns("Perl", []string{`^-[npa]*[eE]$`})...)
	perlPatterns = append(perlPatterns, versionHelpFlags)
	phpPatterns := append([]ArgPattern{}, inlineExecPatterns("PHP", []string{`^-r$`})...)
	phpPatterns = append(phpPatterns, versionHelpFlags)
	rules = append(rules,
		CommandRule{Command: "ruby", Default: DecisionAsk, ArgPatterns: rubyPatterns},
		CommandRule{Command: "perl", Default: DecisionAsk, ArgPatterns: perlPatterns},
		CommandRule{Command: "php", Default: DecisionAsk, ArgPatterns: phpPatterns},

		// Java ecosystem
		CommandRule{Command: "java", Default: DecisionAsk, ArgPatterns: []ArgPattern{versionHelpFlags}},
		CommandRule{Command: "javac", Default: DecisionAllow},

		// Swift / Zig / Dotnet
		CommandRule{Command: "swift", Default: DecisionAllow, ArgPatterns: []ArgPattern{
			{Match: MatchCondition{AnyArgMatches: []string{`^(build|test|run|package)$`}}, Decision: DecisionAllow},
		}},
		CommandRule{Command: "swiftc", Default: DecisionAllow},
		CommandRule{Command: "zig", Default: DecisionAllow},
		CommandRule{Command: "dotnet", Default: DecisionAllow, ArgPatterns: []ArgPattern{
			{Match: MatchCondition{AnyArgMatches: []string{`^(publish|nuget)$`}}, Decision: DecisionAsk, Reason: "Publishing"},
		}},
	)

	// Database CLIs
	rules = append(rules, mapRule([]string{"psql", "mysql", "mariadb", "sqlite3", "redis-cli", "mongosh"}, func(cmd string) CommandRule {
		return CommandRule{Command: cmd, Default: DecisionAsk, ArgPatterns: []ArgPattern{versionHelpFlags}}
	})...)

	// Cloud CLIs
	rules = append(rules,
		CommandRule{Command: "gcloud", Default: DecisionAsk, ArgPatterns: []ArgPattern{
			{Match: MatchCondition{AnyArgMatches: []string{`^(info|version|help|topic|components|feedback|survey)$`}}, Decision: DecisionAllow, Description: "Info/meta commands"},
			{Match: MatchCondition{AnyArgMatches: []string{`^config$`}}, Decision: DecisionAllow, Description: "Config subcommands"},
			{Match: MatchCondition{AnyArgMatches: []string{`^(list|describe|get|get-iam-policy|browse|tail|read|show|search|lookup|check)$`}}, Decision: DecisionAllow, Description: "Read-only verbs"},
			{Match: MatchCondition{AnyArgMatches: []string{`^(list|get|describe|show|print|read|search|lookup|check)-[a-z][a-z0-9-]*$`}}, Decision: DecisionAllow, Description: "Read-only verb-noun"},
			versionHelpFlags,
		}},
		CommandRule{Command: "az", Default: DecisionAsk, ArgPatterns: []ArgPattern{
			{Match: MatchCondition{AnyArgMatches: []string{`^(list|show|get|search|check)$`}}, Decision: DecisionAllow, Description: "Read-only verbs"},
			{Match: MatchCondition{AnyArgMatches: []string{`^(list|show|get|search|check)-[a-z][a-z0-9-]*$`}}, Decision: DecisionAllow, Description: "Read-only verb-noun"},
			{Match: MatchCondition{AnyArgMatches: []string{`^(version|help|account|feedback)$`}}, Decision: DecisionAllow, Description: "Info/meta commands"},
			versionHelpFlags,
		}},
		CommandRule{Command: "aws", Default: DecisionAsk, ArgPatterns: []ArgPattern{
			{Match: MatchCondition{AnyArgMatches: []string{`^(describe|list|get|sts|help|search|lookup|check)$`}}, Decision: DecisionAllow, Description: "Read-only verbs"},
			{Match: MatchCondition{AnyArgMatches: []string{`^(describe|list|get|search|lookup|check)-[a-z][a-z0-9-]*$`}}, Decision: DecisionAllow, Description: "Read-only verb-noun"},
			versionHelpFlags,
		}},

		// Helm
		CommandRule{Command: "helm", Default: DecisionAsk, ArgPatterns: []ArgPattern{
			{Match: MatchCondition{AnyArgMatches: []string{`^(list|search|show|status|get|template|version|env|history)$`}}, Decision: DecisionAllow, Description: "Read-only helm commands"},
			versionHelpFlags,
		}},
	)

	// Fly.io
	rules = append(rules, mapRule([]string{"fly", "flyctl"}, func(cmd string) CommandRule {
		return CommandRule{Command: cmd, Default: DecisionAsk, ArgPatterns: []ArgPattern{
			{Match: MatchCondition{AnyArgMatches: []string{`^(status|logs|info|version|platform|doctor|dig)$`}}, Decision: DecisionAllow, Description: "Read-only fly commands"},
			{Match: MatchCondition{ArgsMatch: []string{`^apps\s+list`}}, Decision: DecisionAllow, Description: "List fly apps"},
			{Match: MatchCondition{AnyArgMatches: []string{`^(deploy|destroy|scale|secrets)$`}}, Decision: DecisionAsk, Reason: "Destructive fly operation"},
			versionHelpFlags,
		}}
	})...)

	// Screen / tmux
	rules = append(rules, mapRule([]string{"screen", "tmux"}, func(cmd string) CommandRule {
		return CommandRule{Command: cmd, Default: DecisionAsk, ArgPatterns: []ArgPattern{
			{Match: MatchCondition{AnyArgMatches: []string{`^(list-sessions|ls|list)$`}}, Decision: DecisionAllow, Description: "List sessions"},
			versionHelpFlags,
		}}
	})...)

	rules = append(rules,
		// GPG
		CommandRule{Command: "gpg", Default: DecisionAsk, ArgPatterns: []ArgPattern{
			{Match: MatchCondition{AnyArgMatches: []string{`^(--verify|--list-keys|--list-secret-keys|--fingerprint)$`}}, Decision: DecisionAllow, Description: "Read-only gpg"},
			versionHelpFlags,
		}},

		// macOS-specific
		CommandRule{Command: "defaults", Default: DecisionAsk, ArgPatterns: []ArgPattern{
			{Match: MatchCondition{AnyArgMatches: []string{`^(read|read-type|find|domains)$`}}, Decision: DecisionAllow, Description: "Read-only defaults operations"},
		}},
		CommandRule{Command: "diskutil", Default: DecisionAsk, ArgPatterns: []ArgPattern{
			{Match: MatchCondition{AnyArgMatches: []string{`^(list|info|apfs|cs|appleRAID)$`}}, Decision: DecisionAllow, Description: "Read-only diskutil"},
		}},
		CommandRule{Command: "codesign", Default: DecisionAsk, ArgPatterns: []ArgPattern{
			{Match: MatchCondition{AnyArgMatches: []string{`^(-vv|--verify|--display|-d)$`}}, Decision: DecisionAllow, Description: "Verify codesign"},
		}},
		CommandRule{Command: "networksetup", Default: DecisionAsk, ArgPatterns: []ArgPattern{
			{Match: MatchCondition{AnyArgMatches: []string{`^-(get|list|show)`}}, Decision: DecisionAllow, Description: "Read-only network configuration queries"},
		}},
		CommandRule{Command: "scutil", Default: DecisionAsk, ArgPatterns: []ArgPattern{
			{Match: MatchCondition{AnyArgMatches: []string{`^--get$`, `^--dns$`, `^--proxy$`, `^--nwi$`}}, Decision: DecisionAllow, Description: "Read-only system configuration queries"},
		}},
		CommandRule{Command: "osascript", Default: DecisionAsk},
		CommandRule{Command: "say", Default: DecisionAsk},

		// Process management
		CommandRule{Command: "kill", Default: DecisionAsk},
		CommandRule{Command: "killall", Default: DecisionAsk},
		CommandRule{Command: "pkill", Default: DecisionAsk},
		CommandRule{Command: "renice", Default: DecisionAsk},
	)

	return ConfigLayer{
		AlwaysAllow: defaultAlwaysAllow,
		AlwaysDeny:  defaultAlwaysDeny,
		Rules:       rules,
	}
}

var defaultAlwaysAllow = []string{
	// Read-only file operations
	"cat", "head", "tail", "less", "more", "wc", "sort", "uniq",
	"diff", "comm", "cut", "paste", "tr", "fold", "expand", "unexpand",
	"column", "rev", "tac", "nl", "od", "xxd", "file", "stat",
	// Search/find
	"grep", "egrep", "fgrep", "rg", "ag", "ack", "fd", "fzf",
	"locate", "which", "whereis", "type", "command",
	// Directory listing
	"ls", "dir", "tree", "exa", "eza", "lsd",
	// Path/string utilities
	"basename", "dirname", "realpath", "readlink",
	"echo", "printf", "true", "false", "test", "[",
	// Date/time
	"date", "cal",
	// Environment info
	"env", "printenv", "uname", "hostname", "whoami", "id", "pwd",
	// Process viewing (read-only)
	"ps", "top", "htop", "uptime", "free", "df", "du", "lsof",
	// Text processing
	"jq", "yq", "seq",
	// Network diagnostics (read-only)
	"nslookup", "dig", "host", "ping", "traceroute", "mtr",
	"netstat", "ss", "ifconfig", "ip", "nmap", "arp",
	// Pagers and formatters
	"bat", "pygmentize", "highlight",
	// Version managers (read-only)
	"nvm", "fnm", "rbenv", "pyenv",
	// Terminal
	"stty", "tput", "reset", "clear",
	// System/hardware info
	"lscpu", "lsblk", "lsusb", "lspci", "lsmod", "dmesg",
	"sysctl", "sw_vers", "system_profiler", "hostinfo",
	"lsb_release", "hostnamectl", "arch", "getconf",
	// User/group info
	"groups", "getent", "w", "last", "lastlog", "finger", "users",
	// Process info
	"pgrep", "pidof", "jobs",
	// Compression/archive
	"tar", "gzip", "gunzip", "bzip2", "bunzip2", "xz", "unxz",
	"zip", "unzip", "7z", "zcat", "bzcat", "xzcat",
	"zless", "zmore", "zgrep",
	// Clipboard
	"pbcopy", "pbpaste", "xclip", "xsel", "wl-copy", "wl-paste",
	// Binary analysis
	"strings", "nm", "objdump", "readelf", "ldd", "otool", "size",
	// ImageMagick
	"magick", "convert", "identify", "mogrify", "composite",
	"montage", "compare", "conjure", "stream",
	// macOS utilities (read-only)
	"mdfind", "mdls", "mdutil", "plutil", "sips",
	"xcode-select", "xcrun", "xcodebuild",
	"networkQuality",
	// Misc safe
	"cd", "pushd", "popd", "dirs", "hash", "alias", "set",
	"sleep", "wait", "time",
	"md5", "md5sum", "sha256sum", "shasum", "cksum",
	"base64",
	"watch", "timeout", "nohup", "nice",
	"iconv", "locale", "localedef",
	"numfmt", "factor", "bc", "dc",
}

var defaultAlwaysDeny = []string{
	"sudo", "su", "doas",
	"eval",
	"mkfs", "fdisk", "dd",
	"shutdown", "reboot", "halt", "poweroff",
	"iptables", "ip6tables", "nft",
	"useradd", "userdel", "usermod", "groupadd", "groupdel",
	"crontab",
	"systemctl", "service", "launchctl",
	"wipefs", "shred",
}

func boolPtr(b bool) *bool { return &b }
func intPtr(i int) *int    { return &i }
