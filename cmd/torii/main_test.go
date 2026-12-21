package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestBuildPiOverlayDirPreservesExistingConfigAndSymlinks(t *testing.T) {
	srcDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(srcDir, "auth.json"), []byte(`{"openai":{"type":"oauth"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	origModels := `{
		"providers": {
			"openai": {
				"modelOverrides": {
					"gpt-6.2-sol": {"contextWindow": 1050000}
				}
			},
			"custom": {
				"baseUrl": "https://custom.example/v1"
			}
		}
	}`
	if err := os.WriteFile(filepath.Join(srcDir, "models.json"), []byte(origModels), 0o600); err != nil {
		t.Fatal(err)
	}

	overlay, err := buildPiOverlayDir(srcDir, "http://127.0.0.1:9999")
	if err != nil {
		t.Fatalf("buildPiOverlayDir: %v", err)
	}
	defer os.RemoveAll(overlay)

	// auth.json should be symlinked.
	info, err := os.Lstat(filepath.Join(overlay, "auth.json"))
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("expected auth.json symlink in overlay, err=%v", err)
	}

	// Merged models.json should preserve existing modelOverrides & custom providers while adding baseUrl.
	raw, err := os.ReadFile(filepath.Join(overlay, "models.json"))
	if err != nil {
		t.Fatalf("read merged models.json: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("unmarshal merged models.json: %v", err)
	}
	providers := parsed["providers"].(map[string]any)
	openai := providers["openai"].(map[string]any)
	if openai["baseUrl"] != "http://127.0.0.1:9999/openai/v1" {
		t.Fatalf("unexpected openai baseUrl: %v", openai["baseUrl"])
	}
	if _, ok := openai["modelOverrides"]; !ok {
		t.Fatalf("expected openai modelOverrides to be preserved")
	}
	compat := openai["compat"].(map[string]any)
	if compat["supportsMidConvoEffort"] != false {
		t.Fatalf("expected supportsMidConvoEffort=false for proxied openai compat")
	}
	if providers["openrouter"].(map[string]any)["baseUrl"] != "http://127.0.0.1:9999/openrouter/api/v1" {
		t.Fatalf("unexpected openrouter baseUrl: %v", providers["openrouter"])
	}
	if providers["custom"].(map[string]any)["baseUrl"] != "https://custom.example/v1" {
		t.Fatalf("expected custom provider preserved, got: %v", providers["custom"])
	}

	// Original models.json must remain untouched.
	origAfter, _ := os.ReadFile(filepath.Join(srcDir, "models.json"))
	if string(origAfter) != origModels {
		t.Fatalf("source models.json was mutated")
	}
}

func TestSelectBrokerModes(t *testing.T) {
	if _, mode := selectBroker(true, "dialog", true); mode != "deny" {
		t.Fatalf("headless must always force deny, got %q", mode)
	}
	if _, mode := selectBroker(false, "deny", false); mode != "deny" {
		t.Fatalf("explicit deny must select deny, got %q", mode)
	}
}
