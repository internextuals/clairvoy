package validate

import (
	"testing"

	"github.com/internextuals/clairvoy/internal/catalog"
)

func TestValidatePathTokens(t *testing.T) {
	valid := []struct {
		path string
		os   string
		kind string
	}{
		{"~/.claude/settings.json", "unix", "config"},
		{"/Library/Application Support/ClaudeCode/managed-settings.json", "macos", "managed_policy"},
		{"keychain:Claude Code-credentials", "macos", "credentials"},
		{`%LOCALAPPDATA%\Programs\Antigravity\Antigravity.exe`, "windows", "installation"},
		{`%PROGRAMFILES(X86)%\Sample\Sample.exe`, "windows", "installation"},
		{`%USERPROFILE%\.codex\config.toml`, "windows", "config"},
		{"<workspace>/.mcp.json", "all", "mcp_config"},
	}
	for _, tc := range valid {
		if err := ValidatePath(tc.path, tc.os, tc.kind); err != nil {
			t.Errorf("expected valid path (%s, %s): %v", tc.os, tc.path, err)
		}
	}

	invalid := []struct {
		path string
		os   string
		kind string
	}{
		{"$HOME/.claude/settings.json", "unix", "config"},
		{"/Users/darius/.claude", "macos", "config"},
		{"/home/alice/.config/kilo", "linux", "config"},
		{`C:\Users\bob\.codex`, "windows", "config"},
		{"~/.claude\\settings.json", "unix", "config"},
		{"%APPDATA%/Claude/config.json", "windows", "config"},
		{"AGENTS.md", "all", "rules_instructions"},
	}
	for _, tc := range invalid {
		if err := ValidatePath(tc.path, tc.os, tc.kind); err == nil {
			t.Errorf("expected error for invalid path (%s, %s), got nil", tc.os, tc.path)
		}
	}
}

func TestValidateArtifactRejectsInvalidCombinations(t *testing.T) {
	errs := validateArtifact("harnesses/test.yaml", "artifacts[0]", catalog.Artifact{
		Type:  "config",
		Scope: "user",
		Paths: catalog.PathMap{
			Unix:  []string{"~/.test"},
			MacOS: []string{"~/Library/Test"},
			All:   []string{"<workspace>/.test"},
		},
	})
	if len(errs) < 3 {
		t.Fatalf("expected >= 3 errors for unix+macos, scope!=workspace with all, and all+OS keys; got %v", errs)
	}
}
