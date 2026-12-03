//go:build unix

package reader

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/lenny-ts/caddy-analyzer/pkg/types"
)

func TestCommandReadersStreamBothOutputChannels(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	const fixture = "#!/bin/sh\nprintf '%s\\n' \"$*\"\nprintf 'second line\\n' >&2\n"
	for _, name := range []string{"docker", "kubectl", "journalctl"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(fixture), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	tests := []struct {
		source string
		ns     string
		follow bool
		args   string
	}{
		{"docker://caddy", "", false, "logs --tail=all caddy"},
		{"k8s://caddy", "edge", true, "logs --tail=-1 --follow -n edge caddy"},
		{"journalctl://caddy.service", "", true, "-u caddy.service --output=cat --follow"},
	}
	for _, tt := range tests {
		t.Run(tt.source, func(t *testing.T) {
			source := ParseSource(tt.source)
			source.Namespace = tt.ns
			r := fromSource(source, tt.follow)
			lines, err := r.Read(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for line := range lines {
				got = append(got, line)
			}
			if r.Err() != nil || !slices.Equal(got, []string{tt.args, "second line"}) {
				t.Fatalf("%s read %v, err %v", r.Name(), got, r.Err())
			}
		})
	}
	t.Run("missing executable", func(t *testing.T) {
		t.Setenv("PATH", t.TempDir())
		r := FromSource(types.LogSource{Type: types.SourceDocker, Path: "caddy"})
		if _, err := r.Read(t.Context()); err == nil {
			t.Fatal("expected an error when the Docker CLI is unavailable")
		}
	})
}
