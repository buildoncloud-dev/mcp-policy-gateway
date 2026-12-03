package redact

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestApplyRedactsKeysAndPatterns(t *testing.T) {
	r := New(
		[]string{"password", "api_key", "client_secret"},
		[]string{`\bsk-[A-Za-z0-9]{8,}\b`},
	)

	input := map[string]any{
		"user":     "svc-reports",
		"password": "hunter2",
		"nested":   map[string]any{"api_key": "abc123", "keep": "visible"},
		"content": []any{
			map[string]any{"type": "text", "text": "token sk-abcdefgh12345678 leaked"},
		},
	}

	out, count := r.Apply(input)
	if count < 3 {
		t.Fatalf("expected at least 3 redactions, got %d", count)
	}

	blob, err := json.Marshal(out)
	if err != nil {
		t.Fatalf("marshal redacted value: %v", err)
	}
	for _, secret := range []string{"hunter2", "abc123", "sk-abcdefgh12345678"} {
		if strings.Contains(string(blob), secret) {
			t.Fatalf("%q leaked into the redacted result: %s", secret, blob)
		}
	}
	if !strings.Contains(string(blob), "visible") {
		t.Fatalf("non-secret value was removed: %s", blob)
	}

	// Apply must not mutate the upstream result; the caller may still need it.
	if input["password"] != "hunter2" {
		t.Fatal("Apply mutated its input")
	}
}

func TestApplyLeavesCleanResultsAlone(t *testing.T) {
	r := New([]string{"password"}, []string{`\bsk-[A-Za-z0-9]{8,}\b`})
	out, count := r.Apply(map[string]any{"namespace": "default", "pods": []any{"web-1", "api-2"}})
	if count != 0 {
		t.Fatalf("expected no redactions, got %d", count)
	}
	blob, _ := json.Marshal(out)
	if !strings.Contains(string(blob), "web-1") {
		t.Fatalf("clean result was altered: %s", blob)
	}
}

func TestNewSkipsInvalidPatterns(t *testing.T) {
	r := New(nil, []string{`(unclosed`, `\bok\b`})
	out, count := r.Apply("ok then (unclosed")
	if count != 1 {
		t.Fatalf("expected the valid pattern to apply, got %d redactions", count)
	}
	if out.(string) != Mask+" then (unclosed" {
		t.Fatalf("unexpected redaction: %q", out)
	}
}
