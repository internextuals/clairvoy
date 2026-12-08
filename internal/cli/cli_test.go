package cli

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func executeCLI(invokedAs string, args ...string) (string, string, error) {
	cmd := NewRootCmd(invokedAs)
	var stdout, stderr bytes.Buffer
	cmd.SetOut(&stdout)
	cmd.SetErr(&stderr)
	cmd.SetArgs(args)
	err := cmd.Execute()
	return stdout.String(), stderr.String(), err
}

func TestResolveBinaryName(t *testing.T) {
	cases := []struct {
		arg0 string
		want string
	}{
		{"clairvoy", "clairvoy"},
		{"/usr/local/bin/clv", "clv"},
		{`C:\tools\CLV.EXE`, "clv"},
		{"/tmp/go-build/exe/main", "clairvoy"},
		{"", "clairvoy"},
	}
	for _, tc := range cases {
		if got := ResolveBinaryName(tc.arg0); got != tc.want {
			t.Errorf("ResolveBinaryName(%q) = %q, want %q", tc.arg0, got, tc.want)
		}
	}
}

func TestVersionAndFlag(t *testing.T) {
	for _, bin := range []string{DefaultBinaryName, AliasBinaryName} {
		out, _, err := executeCLI(bin, "version")
		if err != nil {
			t.Fatalf("%s version failed: %v", bin, err)
		}
		if !strings.Contains(out, "clairvoy "+Version) {
			t.Fatalf("%s unexpected version output: %q", bin, out)
		}

		outFlag, _, err := executeCLI(bin, "--version")
		if err != nil {
			t.Fatalf("%s --version failed: %v", bin, err)
		}
		if !strings.Contains(outFlag, "clairvoy "+Version) {
			t.Fatalf("%s unexpected --version output: %q", bin, outFlag)
		}
	}
}

func TestHelpReflectsInvokedName(t *testing.T) {
	outMain, _, err := executeCLI(DefaultBinaryName, "--help")
	if err != nil {
		t.Fatalf("clairvoy --help failed: %v", err)
	}
	if !strings.Contains(outMain, "clairvoy [command]") {
		t.Fatalf("expected 'clairvoy [command]' in help output, got:\n%s", outMain)
	}

	outAlias, _, err := executeCLI(AliasBinaryName, "--help")
	if err != nil {
		t.Fatalf("clv --help failed: %v", err)
	}
	if !strings.Contains(outAlias, "clv [command]") {
		t.Fatalf("expected 'clv [command]' in help output, got:\n%s", outAlias)
	}
}

func TestValidateAndBuildCheck(t *testing.T) {
	for _, bin := range []string{DefaultBinaryName, AliasBinaryName} {
		out, _, err := executeCLI(bin, "validate", "--root", "../..")
		if err != nil {
			t.Fatalf("%s validate failed: %v", bin, err)
		}
		if !strings.HasPrefix(out, "OK: providers ") || !strings.Contains(out, "files validated.") {
			t.Fatalf("%s unexpected validate output: %q", bin, out)
		}

		buildOut, _, err := executeCLI(bin, "build", "-c", "-r", "../..")
		if err != nil {
			t.Fatalf("%s build -c failed: %v", bin, err)
		}
		if !strings.Contains(buildOut, "OK: dist/ is up to date.") {
			t.Fatalf("%s unexpected build -c output: %q", bin, buildOut)
		}
	}
}

func TestResolveModeValidation(t *testing.T) {
	if _, _, err := executeCLI(DefaultBinaryName, "resolve"); err == nil {
		t.Fatal("expected error when resolve is called without mode flags")
	}
	if _, _, err := executeCLI(AliasBinaryName, "resolve", "--all", "--pr-diff"); err == nil {
		t.Fatal("expected error when mutually exclusive resolve flags are combined")
	}
}

func TestCompletionZsh(t *testing.T) {
	outMain, _, err := executeCLI(DefaultBinaryName, "completion", "zsh")
	if err != nil {
		t.Fatalf("clairvoy completion zsh failed: %v", err)
	}
	if !strings.Contains(outMain, "#compdef clairvoy") {
		t.Fatalf("expected '#compdef clairvoy' header, got %q", outMain[:min(len(outMain), 80)])
	}

	outAlias, _, err := executeCLI(AliasBinaryName, "completion", "zsh")
	if err != nil {
		t.Fatalf("clv completion zsh failed: %v", err)
	}
	if !strings.Contains(outAlias, "#compdef clv") {
		t.Fatalf("expected '#compdef clv' header, got %q", outAlias[:min(len(outAlias), 80)])
	}
}

func TestGitHubYAMLFilesSyntax(t *testing.T) {
	patterns := []string{
		filepath.Join("..", "..", ".github", "ISSUE_TEMPLATE", "*.yml"),
		filepath.Join("..", "..", ".github", "workflows", "*.yml"),
	}

	var files []string
	for _, pattern := range patterns {
		matches, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatalf("glob %q failed: %v", pattern, err)
		}
		files = append(files, matches...)
	}
	if len(files) < 5 {
		t.Fatalf("expected at least 5 .github YAML files, found %d: %v", len(files), files)
	}

	for _, file := range files {
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatalf("reading %s: %v", file, err)
		}
		var doc map[string]any
		if err := yaml.Unmarshal(data, &doc); err != nil {
			t.Fatalf("invalid YAML in %s: %v", file, err)
		}
		if len(doc) == 0 {
			t.Fatalf("expected non-empty YAML mapping in %s", file)
		}
	}
}
