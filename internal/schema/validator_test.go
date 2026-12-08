package schema

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseYAMLPreservesISODatesAsStrings(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sample.yaml")
	content := "first_added: 2026-05-07\nenabled: true\ncount: 42\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}

	val, err := parseYAMLForJSONSchema(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	m, ok := val.(map[string]any)
	if !ok {
		t.Fatalf("expected map[string]any, got %T", val)
	}
	if s, ok := m["first_added"].(string); !ok || s != "2026-05-07" {
		t.Fatalf("expected unquoted date to remain string '2026-05-07', got %#v (%T)", m["first_added"], m["first_added"])
	}
	if b, ok := m["enabled"].(bool); !ok || !b {
		t.Fatalf("expected bool true, got %#v", m["enabled"])
	}
}

func TestParseYAMLRejectsDuplicateKeys(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "dup.yaml")
	if err := os.WriteFile(path, []byte("id: a\nid: b\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := parseYAMLForJSONSchema(path); err == nil {
		t.Fatal("expected duplicate key error, got nil")
	}
}
