package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Config defines user-customizable Torii policy rules loaded from ~/.config/torii/policy.json.
type Config struct {
	Mode                string   `json:"mode,omitempty"` // "enforce" (default) or "learn"
	AllowHosts          []string `json:"allow_hosts"`
	DenyHosts           []string `json:"deny_hosts"`
	AllowTools          []string `json:"allow_tools"`
	DenyTools           []string `json:"deny_tools"`
	ExtraExternalSinks  []string `json:"extra_external_sinks"`
	ExtraSensitivePaths []string `json:"extra_sensitive_paths"`
	DisabledRules       []string `json:"disabled_rules"`
	DefaultPrompt       string   `json:"default_prompt,omitempty"`
	AuditLog            string   `json:"audit_log,omitempty"`

	ProjectAllowHosts map[string][]string `json:"project_allow_hosts,omitempty"`
}

// DefaultConfigPath returns ~/.config/torii/policy.json unless TORII_POLICY overrides it.
// Setting TORII_POLICY=none|off disables auto-loading.
func DefaultConfigPath() string {
	if env := strings.TrimSpace(os.Getenv("TORII_POLICY")); env != "" {
		l := strings.ToLower(env)
		if l == "none" || l == "off" || l == "false" {
			return ""
		}
		return expandHome(env)
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, ".config", "torii", "policy.json")
}

// ResolveConfigPath resolves an explicit CLI flag or falls back to DefaultConfigPath.
// explicit is true when the user passed a non-empty CLI flag.
func ResolveConfigPath(cliFlag string) (path string, explicit bool) {
	c := strings.TrimSpace(cliFlag)
	if c != "" {
		l := strings.ToLower(c)
		if l == "none" || l == "off" || l == "false" {
			return "", false
		}
		return expandHome(c), true
	}
	return DefaultConfigPath(), false
}

func expandHome(p string) string {
	if strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

// LoadConfig loads and validates a JSON policy file.
// When required is false, a missing file returns an empty Config with loaded=false and nil error.
func LoadConfig(path string, required bool) (Config, bool, error) {
	path = strings.TrimSpace(path)
	if path == "" {
		return Config{}, false, nil
	}
	raw, err := os.ReadFile(expandHome(path))
	if err != nil {
		if !required && errors.Is(err, os.ErrNotExist) {
			return Config{}, false, nil
		}
		return Config{}, false, fmt.Errorf("read policy %s: %w", path, err)
	}
	cfg, err := ParseConfig(raw)
	if err != nil {
		return Config{}, false, fmt.Errorf("parse policy %s: %w", path, err)
	}
	return cfg, true, nil
}

// ParseConfig strictly decodes JSON policy bytes and validates values.
func ParseConfig(raw []byte) (Config, error) {
	var cfg Config
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' || !json.Valid(trimmed) {
		return cfg, fmt.Errorf("expected one JSON policy object")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return Config{}, err
	}
	for project := range cfg.ProjectAllowHosts {
		if !filepath.IsAbs(project) || filepath.Clean(project) != project {
			return Config{}, fmt.Errorf("project_allow_hosts requires clean absolute paths: %q", project)
		}
	}
	if m := strings.ToLower(strings.TrimSpace(cfg.Mode)); m != "" {
		switch m {
		case "enforce":
			cfg.Mode = "enforce"
		case "learn", "observe", "audit":
			cfg.Mode = "learn"
		default:
			return Config{}, fmt.Errorf("invalid mode %q (want enforce or learn)", cfg.Mode)
		}
	}
	if p := strings.ToLower(strings.TrimSpace(cfg.DefaultPrompt)); p != "" {
		switch p {
		case "auto", "dialog", "tty", "deny":
			cfg.DefaultPrompt = p
		default:
			return Config{}, fmt.Errorf("invalid default_prompt %q (want auto, dialog, tty, or deny)", cfg.DefaultPrompt)
		}
	}
	return cfg, nil
}

// StarterConfig returns a clean starter configuration for `torii policy init`.
func StarterConfig() Config {
	return Config{
		AllowHosts:          []string{"api.github.com", "registry.npmjs.org", "pypi.org"},
		DenyHosts:           []string{},
		AllowTools:          []string{},
		DenyTools:           []string{},
		ExtraExternalSinks:  []string{},
		ExtraSensitivePaths: []string{},
		DisabledRules:       []string{},
		DefaultPrompt:       "auto",
	}
}

// WriteStarterConfig writes a formatted starter policy.json file.
func WriteStarterConfig(path string, force bool) error {
	p := expandHome(strings.TrimSpace(path))
	if p == "" {
		return fmt.Errorf("empty policy config path")
	}
	if !force {
		if _, err := os.Stat(p); err == nil {
			return fmt.Errorf("policy file already exists at %s (pass --force to overwrite)", p)
		}
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return fmt.Errorf("create policy dir: %w", err)
	}
	data, err := json.MarshalIndent(StarterConfig(), "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return os.WriteFile(p, data, 0o600)
}

// AddAllowHostToFile adds host (or wildcard pattern like *.example.com) to allow_hosts
// in the given policy.json file, creating the file if it does not yet exist.
// Returns added=false if the exact pattern is already present.
func AddAllowHostToFile(path, host string) (added bool, err error) {
	return AddScopedHost(path, host, "")
}

// AddScopedHost scopes a host to the launch directory, or globally for an empty project.
func AddScopedHost(path, host, project string) (added bool, err error) {
	p := expandHome(strings.TrimSpace(path))
	h := strings.ToLower(strings.TrimSpace(host))
	if p == "" {
		return false, fmt.Errorf("empty policy config path")
	}
	if h == "" {
		return false, fmt.Errorf("empty host")
	}

	cfg, _, err := LoadConfig(p, false)
	if err != nil {
		return false, err
	}
	allowed := cfg.AllowHosts
	if project != "" {
		if !filepath.IsAbs(project) || filepath.Clean(project) != project {
			return false, fmt.Errorf("invalid project path %q", project)
		}
		allowed = cfg.ProjectAllowHosts[project]
	}
	for _, existing := range allowed {
		if strings.ToLower(strings.TrimSpace(existing)) == h {
			return false, nil
		}
	}
	if project == "" {
		cfg.AllowHosts = append(allowed, h)
	} else {
		if cfg.ProjectAllowHosts == nil {
			cfg.ProjectAllowHosts = make(map[string][]string)
		}
		cfg.ProjectAllowHosts[project] = append(allowed, h)
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return false, fmt.Errorf("create policy dir: %w", err)
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return false, err
	}
	data = append(data, '\n')
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return false, err
	}
	if err := os.Rename(tmp, p); err != nil {
		_ = os.Remove(tmp)
		return false, err
	}
	return true, nil
}

// SetModeInFile updates the "mode" field ("enforce" or "learn") in policy.json, creating the file if needed.
func SetModeInFile(path, mode string) error {
	p := expandHome(strings.TrimSpace(path))
	m := strings.ToLower(strings.TrimSpace(mode))
	if m == "observe" || m == "audit" {
		m = "learn"
	}
	if m != "enforce" && m != "learn" {
		return fmt.Errorf("invalid mode %q (want enforce or learn)", mode)
	}
	if p == "" {
		return fmt.Errorf("empty policy config path")
	}
	cfg, _, err := LoadConfig(p, false)
	if err != nil {
		return err
	}
	cfg.Mode = m
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		return fmt.Errorf("create policy dir: %w", err)
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, p); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// matchHostPattern matches an exact host ("api.github.com") or wildcard subdomain ("*.internal.corp").
func matchHostPattern(pattern, host string) bool {
	p := strings.ToLower(strings.TrimSpace(pattern))
	h := strings.ToLower(strings.TrimSpace(host))
	if p == "" || h == "" {
		return false
	}
	if strings.HasPrefix(p, "*.") {
		suffix := p[1:] // ".internal.corp"
		return len(h) > len(suffix) && strings.HasSuffix(h, suffix)
	}
	return p == h
}
