package warden

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sync"

	"gopkg.in/yaml.v3"
)

// quiet controls whether warn() writes to stderr. The hook entrypoint runs
// silent by default because Claude Code surfaces hook stderr as errors even
// on exit 0; CLI front-ends can flip this to true via SetQuiet(false).
var (
	quietMu sync.RWMutex
	quiet   = true
)

// SetQuiet toggles stderr warnings. The hook entrypoint runs quiet by default.
func SetQuiet(q bool) {
	quietMu.Lock()
	quiet = q
	quietMu.Unlock()
}

func warn(msg string) {
	quietMu.RLock()
	q := quiet
	quietMu.RUnlock()
	if q {
		return
	}
	_, _ = os.Stderr.WriteString(msg)
}

func userConfigPaths() []string {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	return []string{
		filepath.Join(home, ".claude", "warden.yaml"),
		filepath.Join(home, ".claude", "warden.json"),
	}
}

var projectConfigNames = []string{
	".claude/warden.yaml",
	".claude/warden.json",
}

// LoadConfig builds a WardenConfig by merging the default rules with any
// user (~/.claude/warden.yaml) or workspace (.claude/warden.yaml) overrides.
// Workspace overrides take priority over user overrides, which take
// priority over the defaults.
func LoadConfig(cwd string) *WardenConfig {
	config := DefaultConfig()
	defaultLayer := config.Layers[0]

	userLayer, userRaw := loadFromPaths(userConfigPaths())
	var workspaceLayer *ConfigLayer
	var workspaceRaw map[string]any
	if cwd != "" {
		projectPaths := make([]string, 0, len(projectConfigNames))
		for _, name := range projectConfigNames {
			projectPaths = append(projectPaths, filepath.Join(cwd, name))
		}
		workspaceLayer, workspaceRaw = loadFromPaths(projectPaths)
	}

	layers := make([]ConfigLayer, 0, 3)
	if workspaceLayer != nil {
		layers = append(layers, *workspaceLayer)
	}
	if userLayer != nil {
		layers = append(layers, *userLayer)
	}
	layers = append(layers, defaultLayer)
	config.Layers = layers

	if userRaw != nil {
		mergeNonLayerFields(config, userRaw)
	}
	if workspaceRaw != nil {
		mergeNonLayerFields(config, workspaceRaw)
	}
	return config
}

func loadFromPaths(paths []string) (*ConfigLayer, map[string]any) {
	for _, p := range paths {
		raw, err := readConfigFile(p)
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				warn(fmt.Sprintf("[warden] Warning: failed to parse config %s: %v\n", p, err))
			}
			continue
		}
		if raw == nil {
			continue
		}
		layer := extractLayer(raw)
		return &layer, raw
	}
	return nil, nil
}

func readConfigFile(path string) (map[string]any, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	out := make(map[string]any)
	if err := yaml.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

func extractLayer(raw map[string]any) ConfigLayer {
	layer := ConfigLayer{}
	layer.AlwaysAllow = asStringSlice(raw["alwaysAllow"])
	layer.AlwaysDeny = asStringSlice(raw["alwaysDeny"])

	rulesRaw, ok := raw["rules"].([]any)
	if !ok {
		return layer
	}
	for _, r := range rulesRaw {
		m, ok := r.(map[string]any)
		if !ok {
			continue
		}
		rule := parseCommandRule(m)
		if rule.Command == "" {
			continue
		}
		layer.Rules = append(layer.Rules, rule)
	}
	return layer
}

func parseCommandRule(m map[string]any) CommandRule {
	rule := CommandRule{
		Command: asString(m["command"]),
	}
	rule.Default = parseDecision(asString(m["default"]), DecisionAsk, "rule default for "+rule.Command)
	if b, ok := m["override"].(bool); ok {
		rule.Override = b
	}
	patternsRaw, ok := m["argPatterns"].([]any)
	if !ok {
		return rule
	}
	for _, p := range patternsRaw {
		pm, ok := p.(map[string]any)
		if !ok {
			continue
		}
		ap := ArgPattern{
			Description: asString(pm["description"]),
			Reason:      asString(pm["reason"]),
			Decision:    parseDecision(asString(pm["decision"]), DecisionAsk, "pattern decision for "+rule.Command),
		}
		if matchRaw, ok := pm["match"].(map[string]any); ok {
			ap.Match = parseMatchCondition(matchRaw)
		}
		rule.ArgPatterns = append(rule.ArgPatterns, ap)
	}
	return rule
}

func parseMatchCondition(m map[string]any) MatchCondition {
	mc := MatchCondition{
		ArgsMatch:     asStringSlice(m["argsMatch"]),
		AnyArgMatches: asStringSlice(m["anyArgMatches"]),
	}
	if b, ok := m["noArgs"].(bool); ok {
		mc.NoArgs = &b
	}
	if b, ok := m["not"].(bool); ok {
		mc.Not = b
	}
	if ac, ok := m["argCount"].(map[string]any); ok {
		count := &ArgCount{}
		if min, ok := asInt(ac["min"]); ok {
			count.Min = &min
		}
		if max, ok := asInt(ac["max"]); ok {
			count.Max = &max
		}
		if count.Min != nil || count.Max != nil {
			mc.ArgCount = count
		}
	}
	return mc
}

func parseDecision(s string, fallback Decision, context string) Decision {
	switch Decision(s) {
	case DecisionAllow, DecisionDeny, DecisionAsk:
		return Decision(s)
	}
	if s != "" {
		warn(fmt.Sprintf("[warden] Warning: invalid %s %q, using %q\n", context, s, fallback))
	}
	return fallback
}

func mergeNonLayerFields(config *WardenConfig, raw map[string]any) {
	if v, ok := raw["defaultDecision"].(string); ok {
		config.DefaultDecision = parseDecision(v, config.DefaultDecision, "defaultDecision")
	}
	if v, ok := raw["askOnSubshell"].(bool); ok {
		config.AskOnSubshell = v
	}
}

func asString(v any) string {
	s, _ := v.(string)
	return s
}

func asStringSlice(v any) []string {
	raw, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, item := range raw {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func asInt(v any) (int, bool) {
	switch n := v.(type) {
	case int:
		return n, true
	case int64:
		return int(n), true
	case float64:
		return int(n), true
	}
	return 0, false
}
