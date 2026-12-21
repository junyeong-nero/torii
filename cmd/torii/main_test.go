package main

import (
	"os"
	"strings"
	"testing"
)

func TestWritePiProxyExtension(t *testing.T) {
	path, err := writePiProxyExtension("http://127.0.0.1:9999")
	if err != nil {
		t.Fatalf("writePiProxyExtension: %v", err)
	}
	defer os.Remove(path)

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read extension: %v", err)
	}
	script := string(raw)
	for _, want := range []string{
		`"http://127.0.0.1:9999"`,
		`registerProvider("anthropic"`,
		`registerProvider("openai"`,
		`registerProvider("openrouter"`,
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("expected %q in generated extension:\n%s", want, script)
		}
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
