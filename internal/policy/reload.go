package policy

import (
	"os"
	"path/filepath"
	"reflect"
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
	e.runtime = runtimePolicy{project: project, override: override, prompt: cfg.DefaultPrompt, auditLog: cfg.AuditLog}
	e.applyRuntimeLocked(cfg, loaded, true)
}

func (e *Engine) applyRuntimeLocked(cfg Config, loaded, startup bool) {
	r := &e.runtime
	r.last, r.loaded, r.state = cfg, loaded, "current"
	if r.override != "" {
		cfg.Mode = r.override
	}
	// An existing enforcing process must not silently become permissive. Restart
	// explicitly to opt in. Keep applying independent edits such as new denies.
	if !startup && !e.LearnMode && cfg.Mode == "learn" {
		cfg.Mode = "enforce"
		r.state = "restart_required"
	}
	if cfg.DefaultPrompt != r.prompt || cfg.AuditLog != r.auditLog {
		r.state = "restart_required"
	}
	e.applyConfigLocked(cfg)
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
