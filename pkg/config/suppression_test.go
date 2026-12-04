package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadSuppressionFile(t *testing.T) {
	for _, tt := range []struct{ file, body, want string }{
		{"valid.yaml", "suppress:\n  - category: scanner\n    ip: 192.0.2.0/24\n", ""},
		{"valid.json", `{"suppress":[{"category":"scanner","ip":"192.0.2.0/24"}]}`, ""},
		{"typo.yml", "suppress:\n  - category: scanner\n    source_ip: 192.0.2.0/24\n", "source_ip"},
		{"typo.json", `{"suppress":[{"category":"scanner","source_ip":"192.0.2.0/24"}]}`, "source_ip"},
		{"trailing.yaml", "suppress: []\n---\nsuppress: []\n", "trailing"},
		{"trailing.json", `{"suppress":[]} {}`, "trailing"},
		{"missing.yaml", "category: scanner", "category"},
		{"null.json", `{"suppress":null}`, "must be a list"},
		{"policy.txt", "suppress: []", "expected a .json"},
	} {
		t.Run(tt.file, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), tt.file)
			if err := os.WriteFile(file, []byte(tt.body), 0o600); err != nil {
				t.Fatal(err)
			}
			got, err := LoadSuppressionFile(file)
			if tt.want != "" {
				if err == nil || !strings.Contains(err.Error(), tt.want) {
					t.Fatalf("got %v, want %q", err, tt.want)
				}
			} else if err != nil || len(got) != 1 || got[0].IP != "192.0.2.0/24" || got[0].Category != "scanner" {
				t.Fatalf("unexpected rules %+v, %v", got, err)
			}
		})
	}
}

func TestLoadDoesNotFallBackFromInvalidSuppressionConfig(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv("XDG_CONFIG_HOME", dir)
	global, err := DefaultConfigPath()
	if err != nil {
		t.Fatal(err)
	}
	if err := CreateDefault(global); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(LocalConfigPath(), []byte(`{"suppress":[{"category":"scanner","host_typo":"example.test"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if cfg, file, err := Load(); err == nil || cfg != nil || file != LocalConfigPath() || !strings.Contains(err.Error(), "host_typo") {
		t.Fatalf("invalid local config was ignored: %+v, %s, %v", cfg, file, err)
	}
}
