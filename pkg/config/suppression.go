package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/lenny-ts/caddy-analyzer/pkg/analysis"
)

// LoadSuppressionFile reads a standalone YAML or JSON suppression document.
func LoadSuppressionFile(path string) ([]analysis.SuppressionRule, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()

	var data struct {
		Suppress *[]analysis.SuppressionRule `json:"suppress" yaml:"suppress"`
	}
	switch strings.ToLower(filepath.Ext(path)) {
	case ".json":
		decoder := json.NewDecoder(file)
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&data); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		err = decoder.Decode(new(any))
	case ".yaml", ".yml":
		decoder := yaml.NewDecoder(file)
		decoder.KnownFields(true)
		if err := decoder.Decode(&data); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		err = decoder.Decode(new(any))
	default:
		return nil, fmt.Errorf("%s: expected a .json, .yaml or .yml file", path)
	}
	if !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("%s: unexpected trailing data", path)
	}
	if data.Suppress == nil {
		return nil, fmt.Errorf("%s: suppress must be a list", path)
	}
	return *data.Suppress, nil
}
