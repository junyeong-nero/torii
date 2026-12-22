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
	AllowHosts          []string `json:"allow_hosts"`
	DenyHosts           []string `json:"deny_hosts"`
	AllowTools          []string `json:"allow_tools"`
	DenyTools           []string `json:"deny_tools"`
	ExtraExternalSinks  []string `json:"extra_external_sinks"`
	ExtraSensitivePaths []string `json:"extra_sensitive_paths"`
	DisabledRules       []string `json:"disabled_rules"`
	DefaultPrompt       string   `json:"default_prompt,omitempty"`
	AuditLog            string   `json:"audit_log,omitempty"`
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
	if len(trimmed) == 0 {
		return cfg, nil
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return Config{}, err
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
