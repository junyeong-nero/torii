package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/junyeong-nero/torii/internal/taint"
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
	for project, hosts := range cfg.ProjectAllowHosts {
		if !filepath.IsAbs(project) || filepath.Clean(project) != project {
			return Config{}, fmt.Errorf("project_allow_hosts requires clean absolute paths: %q", project)
		}
		for _, h := range hosts {
			if err := validateHostPattern(h); err != nil {
				return Config{}, fmt.Errorf("project_allow_hosts[%q]: %w", project, err)
			}
		}
	}
	for _, h := range cfg.AllowHosts {
		if err := validateHostPattern(h); err != nil {
			return Config{}, fmt.Errorf("allow_hosts: %w", err)
		}
	}
	for _, h := range cfg.DenyHosts {
		if err := validateHostPattern(h); err != nil {
			return Config{}, fmt.Errorf("deny_hosts: %w", err)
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
// Only read-only package registries are pre-allowed by default; write-capable
// multi-tenant APIs (such as api.github.com) require explicit user trust.
func StarterConfig() Config {
	return Config{
		AllowHosts:          []string{"registry.npmjs.org", "pypi.org", "proxy.golang.org"},
		DenyHosts:           []string{},
		AllowTools:          []string{},
		DenyTools:           []string{},
		ExtraExternalSinks:  []string{},
		ExtraSensitivePaths: []string{},
		DisabledRules:       []string{},
		DefaultPrompt:       "auto",
	}
}

func withPolicyFileLock(path string, fn func() error) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create policy dir: %w", err)
	}
	lockFile, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return fmt.Errorf("open policy lock: %w", err)
	}
	defer lockFile.Close()

	for {
		err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX)
		if err == nil {
			break
		}
		if !errors.Is(err, syscall.EINTR) {
			return fmt.Errorf("lock policy file: %w", err)
		}
	}
	defer func() { _ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN) }()
	return fn()
}

func atomicWriteFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create policy dir: %w", err)
	}
	f, err := os.CreateTemp(dir, ".torii-*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	cleanup := func() { _ = os.Remove(tmp) }
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		cleanup()
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		cleanup()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		cleanup()
		return err
	}
	if err := f.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		cleanup()
		return err
	}
	return nil
}

// WriteStarterConfig writes a formatted starter policy.json file atomically.
func WriteStarterConfig(path string, force bool) error {
	p := expandHome(strings.TrimSpace(path))
	if p == "" {
		return fmt.Errorf("empty policy config path")
	}
	return withPolicyFileLock(p, func() error {
		if !force {
			if _, err := os.Stat(p); err == nil {
				return fmt.Errorf("policy file already exists at %s (pass --force to overwrite)", p)
			}
		}
		data, err := json.MarshalIndent(StarterConfig(), "", "  ")
		if err != nil {
			return err
		}
		data = append(data, '\n')
		return atomicWriteFile(p, data)
	})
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
	if err := validateHostPattern(h); err != nil {
		return false, err
	}
	if project != "" && (!filepath.IsAbs(project) || filepath.Clean(project) != project) {
		return false, fmt.Errorf("invalid project path %q", project)
	}

	err = withPolicyFileLock(p, func() error {
		cfg, _, err := LoadConfig(p, false)
		if err != nil {
			return err
		}
		allowed := cfg.AllowHosts
		if project != "" {
			allowed = cfg.ProjectAllowHosts[project]
		}
		for _, existing := range allowed {
			if strings.ToLower(strings.TrimSpace(existing)) == h {
				return nil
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
		data, err := json.MarshalIndent(cfg, "", "  ")
		if err != nil {
			return err
		}
		data = append(data, '\n')
		if err := atomicWriteFile(p, data); err != nil {
			return err
		}
		added = true
		return nil
	})
	return added, err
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
	return withPolicyFileLock(p, func() error {
		cfg, _, err := LoadConfig(p, false)
		if err != nil {
			return err
		}
		cfg.Mode = m
		data, err := json.MarshalIndent(cfg, "", "  ")
		if err != nil {
			return err
		}
		data = append(data, '\n')
		return atomicWriteFile(p, data)
	})
}

func isValidHostLabel(label string) bool {
	if len(label) == 0 || len(label) > 63 {
		return false
	}
	if label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for i := 0; i < len(label); i++ {
		c := label[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
			return false
		}
	}
	return true
}

// validateHostPattern rejects schemes, ports, spaces/slashes, malformed hostnames,
// and overly broad wildcards (e.g. "*", "*.", "*.com"); wildcard patterns require
// at least two dot-separated labels after "*." (e.g. "*.example.com").
func validateHostPattern(pattern string) error {
	p := strings.ToLower(strings.TrimSpace(pattern))
	if p == "" {
		return fmt.Errorf("invalid host pattern %q: empty", pattern)
	}
	if strings.Contains(p, "://") {
		return fmt.Errorf("invalid host pattern %q: must not include URL scheme", pattern)
	}
	if strings.ContainsAny(p, " \t\r\n/\\?#[]") {
		return fmt.Errorf("invalid host pattern %q: must not contain whitespace, slashes, or brackets", pattern)
	}
	if _, err := netip.ParseAddr(p); err == nil {
		return nil
	}
	if strings.Contains(p, ":") {
		return fmt.Errorf("invalid host pattern %q: must not include port", pattern)
	}
	trimmed := strings.TrimRight(p, ".")
	if trimmed == "" {
		return fmt.Errorf("invalid host pattern %q", pattern)
	}
	if strings.Contains(trimmed, "*") {
		if !strings.HasPrefix(trimmed, "*.") {
			return fmt.Errorf("invalid host pattern %q: wildcard must be a leading '*.domain.tld' prefix", pattern)
		}
		rest := strings.TrimPrefix(trimmed, "*.")
		if rest == "" || strings.Contains(rest, "*") {
			return fmt.Errorf("invalid host pattern %q: overly broad or malformed wildcard", pattern)
		}
		parts := strings.Split(rest, ".")
		if len(parts) < 2 {
			return fmt.Errorf("invalid host pattern %q: wildcard requires at least two labels (e.g. '*.example.com')", pattern)
		}
		for _, part := range parts {
			if !isValidHostLabel(part) {
				return fmt.Errorf("invalid host pattern %q: invalid label %q", pattern, part)
			}
		}
		return nil
	}
	for _, part := range strings.Split(trimmed, ".") {
		if !isValidHostLabel(part) {
			return fmt.Errorf("invalid host pattern %q: invalid label %q", pattern, part)
		}
	}
	return nil
}

// matchHostPattern matches an exact host ("api.github.com") or wildcard subdomain ("*.internal.corp"),
// normalizing trailing dots and canonicalizing IP literals on both sides.
func matchHostPattern(pattern, host string) bool {
	p := strings.TrimRight(strings.ToLower(strings.TrimSpace(pattern)), ".")
	h := taint.NormalizeHost(host)
	if p == "" || h == "" {
		return false
	}
	if addr, err := netip.ParseAddr(p); err == nil {
		p = addr.Unmap().String()
	}
	if strings.HasPrefix(p, "*.") {
		if isOverlyBroadHostPattern(p) {
			return false
		}
		suffix := p[1:] // ".internal.corp"
		return len(h) > len(suffix) && strings.HasSuffix(h, suffix)
	}
	return p == h
}
