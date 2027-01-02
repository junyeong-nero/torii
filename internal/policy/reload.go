package policy

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"
)

// ProjectDir is the physical launch directory. Repository files never grant trust.
func ProjectDir() (string, error) {
	cwd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(cwd)
}

func (e *Engine) Project() string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.runtime.project
}

type runtimePolicy struct {
	project, override string
	prompt, auditLog  string
	last              Config
	loaded            bool
	state             string
}

// ConfigureRuntime pins CLI/environment overrides and the project for this process.
func (e *Engine) ConfigureRuntime(path, project, override string, cfg Config, loaded bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.policyPath = path
	e.addProtectedPathLocked(path)
	e.runtime = runtimePolicy{project: project, override: override, prompt: cfg.DefaultPrompt, auditLog: cfg.AuditLog}
	e.applyRuntimeLocked(cfg, loaded, true)
}

// isOverlyBroadHostPattern reports whether a host allowlist pattern is a wildcard-all
// or single-label TLD wildcard (e.g. "*", "*.*", "*.com") that must not hot-reload onto
// an enforcing process.
func isOverlyBroadHostPattern(pattern string) bool {
	p := strings.TrimRight(strings.ToLower(strings.TrimSpace(pattern)), ".")
	if !strings.Contains(p, "*") {
		return false
	}
	if !strings.HasPrefix(p, "*.") {
		return true
	}
	rest := strings.TrimRight(strings.TrimPrefix(p, "*."), ".")
	if rest == "" || strings.Contains(rest, "*") {
		return true
	}
	parts := strings.Split(rest, ".")
	if len(parts) < 2 {
		return true
	}
	for _, part := range parts {
		if part == "" {
			return true
		}
	}
	return false
}

func (e *Engine) applyRuntimeLocked(cfg Config, loaded, startup bool) {
	r := &e.runtime
	r.last, r.loaded, r.state = cfg, loaded, "current"

	// Work on an effective copy so we never mutate slices/maps stored in r.last.
	eff := cfg
	if r.override != "" {
		eff.Mode = r.override
	}

	// An existing enforcing process must not silently become permissive on live reload.
	// Refuse permissive weakenings (enforce->learn, new disabled_rules, new allow_tools,
	// removed deny_hosts/deny_tools, and overly broad wildcard allow_hosts) and mark
	// restart_required while still applying independent tightening or specific allow edits.
	if !startup && !e.LearnMode {
		if eff.Mode == "learn" {
			eff.Mode = "enforce"
			r.state = "restart_required"
		}

		// Block adding new disabled_rules.
		if len(eff.DisabledRules) > 0 {
			filtered := make([]string, 0, len(eff.DisabledRules))
			for _, rule := range eff.DisabledRules {
				norm := strings.ToUpper(strings.TrimSpace(rule))
				if norm == "" {
					continue
				}
				if _, existed := e.disabledRules[norm]; existed {
					filtered = append(filtered, rule)
				} else {
					r.state = "restart_required"
				}
			}
			eff.DisabledRules = filtered
		}

		// Block adding new allow_tools.
		if len(eff.AllowTools) > 0 {
			filtered := make([]string, 0, len(eff.AllowTools))
			for _, tool := range eff.AllowTools {
				norm := strings.ToLower(strings.TrimSpace(tool))
				if norm == "" {
					continue
				}
				if _, existed := e.allowTools[norm]; existed {
					filtered = append(filtered, tool)
				} else {
					r.state = "restart_required"
				}
			}
			eff.AllowTools = filtered
		}

		// Block removing existing deny_hosts.
		if len(e.denyHosts) > 0 {
			newDeny := make(map[string]struct{}, len(eff.DenyHosts))
			merged := make([]string, 0, len(eff.DenyHosts)+len(e.denyHosts))
			for _, h := range eff.DenyHosts {
				norm := strings.ToLower(strings.TrimSpace(h))
				if norm == "" {
					continue
				}
				if _, dup := newDeny[norm]; !dup {
					newDeny[norm] = struct{}{}
					merged = append(merged, norm)
				}
			}
			for _, existing := range e.denyHosts {
				if _, kept := newDeny[existing]; !kept {
					merged = append(merged, existing)
					r.state = "restart_required"
				}
			}
			eff.DenyHosts = merged
		}

		// Block removing existing deny_tools.
		if len(e.denyTools) > 0 {
			newDeny := make(map[string]struct{}, len(eff.DenyTools))
			merged := make([]string, 0, len(eff.DenyTools)+len(e.denyTools))
			for _, t := range eff.DenyTools {
				norm := strings.ToLower(strings.TrimSpace(t))
				if norm == "" {
					continue
				}
				if _, dup := newDeny[norm]; !dup {
					newDeny[norm] = struct{}{}
					merged = append(merged, norm)
				}
			}
			for existing := range e.denyTools {
				if _, kept := newDeny[existing]; !kept {
					merged = append(merged, existing)
					r.state = "restart_required"
				}
			}
			eff.DenyTools = merged
		}

		// Block adding overly broad wildcard allow_hosts (global or project-scoped).
		existingAllow := make(map[string]struct{}, len(e.allowHosts))
		for _, h := range e.allowHosts {
			existingAllow[h] = struct{}{}
		}
		if len(eff.AllowHosts) > 0 {
			filtered := make([]string, 0, len(eff.AllowHosts))
			for _, h := range eff.AllowHosts {
				norm := strings.ToLower(strings.TrimSpace(h))
				if norm == "" {
					continue
				}
				if _, existed := existingAllow[norm]; !existed && isOverlyBroadHostPattern(norm) {
					r.state = "restart_required"
					continue
				}
				filtered = append(filtered, h)
			}
			eff.AllowHosts = filtered
		}
		if projHosts := eff.ProjectAllowHosts[r.project]; len(projHosts) > 0 {
			filtered := make([]string, 0, len(projHosts))
			changed := false
			for _, h := range projHosts {
				norm := strings.ToLower(strings.TrimSpace(h))
				if norm == "" {
					continue
				}
				if _, existed := existingAllow[norm]; !existed && isOverlyBroadHostPattern(norm) {
					r.state = "restart_required"
					changed = true
					continue
				}
				filtered = append(filtered, h)
			}
			if changed {
				clonedMap := make(map[string][]string, len(eff.ProjectAllowHosts))
				for k, v := range eff.ProjectAllowHosts {
					clonedMap[k] = v
				}
				clonedMap[r.project] = filtered
				eff.ProjectAllowHosts = clonedMap
			}
		}
	}

	if eff.DefaultPrompt != r.prompt || eff.AuditLog != r.auditLog {
		r.state = "restart_required"
	}
	e.applyConfigLocked(eff)
}

// PolicyStatus returns a consistent view for live status, not the startup registration.
func (e *Engine) PolicyStatus() (active, saved, state string) {
	e.mu.RLock()
	defer e.mu.RUnlock()
	active, saved, state = e.modeLocked(), e.runtime.last.Mode, e.runtime.state
	if e.policyPath == "" {
		return active, "", "disabled"
	}
	if saved == "" {
		saved = "enforce"
	}
	if state == "current" && active != saved {
		state = "override"
	}
	return
}

func (e *Engine) reload() {
	e.mu.RLock()
	path := e.policyPath
	e.mu.RUnlock()
	cfg, loaded, err := LoadConfig(path, false)
	e.mu.Lock()
	defer e.mu.Unlock()
	r := &e.runtime
	if err != nil || (!loaded && r.loaded) {
		r.state = "invalid"
		return
	}
	if r.state != "invalid" && r.loaded == loaded && reflect.DeepEqual(r.last, cfg) {
		return
	}
	e.applyRuntimeLocked(cfg, loaded, false)
}

// Watch reloads away from the request path. The returned function stops polling.
func (e *Engine) Watch() func() {
	if e.policyPath == "" {
		return func() {}
	}
	stop := make(chan struct{})
	go func() {
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				e.reload()
			case <-stop:
				return
			}
		}
	}()
	return func() { close(stop) }
}
