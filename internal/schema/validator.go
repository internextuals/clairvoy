// Package schema compiles Clairvoy's Draft 2020-12 JSON Schemas and validates
// YAML source files against them.
package schema

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"gopkg.in/yaml.v3"
)

type sourceSpec struct {
	dir       string
	schemaURL string
}

var sourceSpecs = []sourceSpec{
	{dir: "providers", schemaURL: "https://clairvoy.dev/schemas/provider.schema.json"},
	{dir: "endpoints", schemaURL: "https://clairvoy.dev/schemas/endpoint.schema.json"},
	{dir: "conventions", schemaURL: "https://clairvoy.dev/schemas/convention.schema.json"},
	{dir: "harnesses", schemaURL: "https://clairvoy.dev/schemas/harness.schema.json"},
}

// ValidationCounts summarizes how many YAML files were schema-checked per directory.
type ValidationCounts map[string]int

// ValidateAll compiles all schemas/*.schema.json and validates every YAML file
// under providers/, endpoints/, conventions/, and harnesses/.
func ValidateAll(root string) (ValidationCounts, []string, error) {
	compiler, err := compileSchemas(filepath.Join(root, "schemas"))
	if err != nil {
		return nil, nil, err
	}

	compiled := make(map[string]*jsonschema.Schema, len(sourceSpecs))
	for _, spec := range sourceSpecs {
		sch, err := compiler.Compile(spec.schemaURL)
		if err != nil {
			return nil, nil, fmt.Errorf("compiling schema %s: %w", spec.schemaURL, err)
		}
		compiled[spec.dir] = sch
	}

	counts := make(ValidationCounts, len(sourceSpecs))
	var errs []string

	for _, spec := range sourceSpecs {
		dirPath := filepath.Join(root, spec.dir)
		entries, err := os.ReadDir(dirPath)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				counts[spec.dir] = 0
				continue
			}
			return nil, nil, fmt.Errorf("reading %s: %w", spec.dir, err)
		}

		var files []string
		for _, e := range entries {
			if !e.IsDir() && filepath.Ext(e.Name()) == ".yaml" {
				files = append(files, filepath.Join(dirPath, e.Name()))
			}
		}
		sort.Strings(files)
		counts[spec.dir] = len(files)

		sch := compiled[spec.dir]
		for _, file := range files {
			rel, _ := filepath.Rel(root, file)
			rel = filepath.ToSlash(rel)

			val, err := parseYAMLForJSONSchema(file)
			if err != nil {
				errs = append(errs, fmt.Sprintf("%s: %v", rel, err))
				continue
			}
			if err := sch.Validate(val); err != nil {
				errs = append(errs, fmt.Sprintf("%s: %v", rel, err))
			}
		}
	}

	return counts, errs, nil
}

func compileSchemas(schemasDir string) (*jsonschema.Compiler, error) {
	entries, err := os.ReadDir(schemasDir)
	if err != nil {
		return nil, fmt.Errorf("reading schemas directory %s: %w", schemasDir, err)
	}

	compiler := jsonschema.NewCompiler()
	// AssertFormat ensures format: "uri" and format: "date" are actively enforced.
	compiler.AssertFormat()

	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".json" {
			continue
		}
		path := filepath.Join(schemasDir, e.Name())
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("reading schema %s: %w", path, err)
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		if err != nil {
			return nil, fmt.Errorf("parsing JSON schema %s: %w", path, err)
		}
		obj, ok := doc.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("schema %s root must be a JSON object", path)
		}
		id, ok := obj["$id"].(string)
		if !ok || id == "" {
			return nil, fmt.Errorf("schema %s missing string $id", path)
		}
		if err := compiler.AddResource(id, doc); err != nil {
			return nil, fmt.Errorf("registering schema %s (%s): %w", path, id, err)
		}
	}

	return compiler, nil
}

// parseYAMLForJSONSchema parses YAML via yaml.Node instead of direct `any`
// unmarshaling. Direct `yaml.Unmarshal(data, &anyVal)` converts unquoted ISO
// dates (e.g., 2026-05-07) into Go time.Time values, which jsonschema/v6
// rejects as non-strings.
func parseYAMLForJSONSchema(path string) (any, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading file: %w", err)
	}
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return nil, fmt.Errorf("YAML parse error: %w", err)
	}
	if root.Kind == 0 || len(root.Content) == 0 {
		return nil, errors.New("YAML file is empty")
	}
	return yamlNodeToJSONValue(&root)
}

func yamlNodeToJSONValue(n *yaml.Node) (any, error) {
	switch n.Kind {
	case yaml.DocumentNode:
		if len(n.Content) == 0 {
			return nil, nil
		}
		return yamlNodeToJSONValue(n.Content[0])
	case yaml.AliasNode:
		if n.Alias == nil {
			return nil, nil
		}
		return yamlNodeToJSONValue(n.Alias)
	case yaml.MappingNode:
		out := make(map[string]any, len(n.Content)/2)
		for i := 0; i+1 < len(n.Content); i += 2 {
			kNode := n.Content[i]
			vNode := n.Content[i+1]
			if _, exists := out[kNode.Value]; exists {
				return nil, fmt.Errorf("duplicate YAML key %q on line %d", kNode.Value, kNode.Line)
			}
			val, err := yamlNodeToJSONValue(vNode)
			if err != nil {
				return nil, err
			}
			out[kNode.Value] = val
		}
		return out, nil
	case yaml.SequenceNode:
		out := make([]any, 0, len(n.Content))
		for _, item := range n.Content {
			val, err := yamlNodeToJSONValue(item)
			if err != nil {
				return nil, err
			}
			out = append(out, val)
		}
		return out, nil
	case yaml.ScalarNode:
		switch n.Tag {
		case "!!null":
			return nil, nil
		case "!!bool":
			b, err := strconv.ParseBool(n.Value)
			if err != nil {
				return nil, fmt.Errorf("invalid bool %q on line %d: %w", n.Value, n.Line, err)
			}
			return b, nil
		case "!!int", "!!float":
			return json.Number(n.Value), nil
		default:
			// Includes !!str and !!timestamp: preserve ISO dates as strings.
			return n.Value, nil
		}
	default:
		return nil, fmt.Errorf("unsupported YAML node kind %d on line %d", n.Kind, n.Line)
	}
}
