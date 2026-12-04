package cmd

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSuppressionCLIAndReports(t *testing.T) {
	isolateCommandConfig(t)
	const line = `{"ts":1700000000,"msg":"handled request","request":{"uri":"/internal/preview?private=not-for-audit","host":"api.example.test","remote_ip":"192.0.2.1","method":"GET"},"status":200}`
	dir := t.TempDir()
	patterns := filepath.Join(dir, "patterns.json")
	policy := filepath.Join(dir, "policy.yaml")
	log := filepath.Join(dir, "access.log")
	for path, content := range map[string]string{
		patterns: `[{"type":"preview","pattern":"preview","description":"preview detection","confidence":9,"source":"uri"}]`,
		policy:   "suppress:\n  - category: preview\n    host: api.example.test\n    path: /internal/*\n    ip: 192.0.2.0/24\n    reason: known preview\n",
		log:      line + "\n",
	} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	flags := []string{"--custom-patterns", patterns, "--suppression-file", policy}
	for _, tt := range []struct {
		name string
		args []string
		want string
	}{
		{"validate", []string{"suppress", "validate", policy}, "Validated 1 suppression rule"},
		{"list", []string{"suppress", "list"}, `"category": "preview"`},
		{"test entry", []string{"suppress", "test", line}, `"status": "suppressed"`},
		{"test stdin", []string{"suppress", "test", "-"}, `"reason": "known preview"`},
		{"test actionable entry", []string{"suppress", "test", strings.Replace(line, "/internal/", "/public/", 1)}, `"status": "actionable"`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			args := append(append([]string{}, flags...), tt.args...)
			command, _, err := rootCmd.Find(args)
			if err != nil {
				t.Fatal(err)
			}
			preserveCommandFlags(t, command)
			var out bytes.Buffer
			rootCmd.SetOut(&out)
			rootCmd.SetIn(strings.NewReader(line + "\n"))
			rootCmd.SetArgs(args)
			t.Cleanup(func() {
				rootCmd.SetOut(nil)
				rootCmd.SetIn(nil)
				rootCmd.SetArgs(nil)
			})
			if err := rootCmd.Execute(); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(out.String(), tt.want) {
				t.Fatalf("output %s did not contain %q", out.String(), tt.want)
			}
		})
	}
	for _, tt := range []struct {
		format string
		audit  bool
		want   string
	}{
		{"json", false, `"total_requests": 1`},
		{"json", true, `"suppressed_count": 1`},
		{"table", true, "Suppressed detections: 1"},
		{"csv", true, "suppressed_count,1"},
		{"html", true, "Suppressed detections: 1"},
	} {
		t.Run(tt.format+"/"+tt.want, func(t *testing.T) {
			target := filepath.Join(t.TempDir(), "report")
			args := append(append([]string{}, flags...), log, "--detect", "--format", tt.format, "--output", target, "--defang")
			if tt.audit {
				args = append(args, "--show-suppressed")
			}
			if err := executeReportCommand(t, args...); err != nil {
				t.Fatal(err)
			}
			out := mustReadReport(t, target)
			if !strings.Contains(out, tt.want) || strings.Contains(out, "suspicious_ips") ||
				strings.Contains(out, "not-for-audit") || strings.Contains(out, "192.0.2.1") {
				t.Fatalf("unexpected report: %s", out)
			}
			if tt.audit != strings.Contains(out, "known preview") {
				t.Fatal("only opt-in reports should include suppression details")
			}
		})
	}
	t.Run("remote export rejects audit option", func(t *testing.T) {
		err := executeReportCommand(t, log, "--detect", "--show-suppressed", "--format", "loki", "--remote-url", "http://127.0.0.1:1")
		if err == nil || !strings.Contains(err.Error(), "only available for local reports") {
			t.Fatalf("got %v, want local-report error", err)
		}
	})
	t.Run("remote report excludes suppressed detections", func(t *testing.T) {
		bodies := make(chan string, 1)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, err := io.ReadAll(r.Body)
			if err != nil {
				http.Error(w, "unreadable report", http.StatusBadRequest)
				return
			}
			bodies <- string(body)
			_, _ = io.WriteString(w, `{"errors": false}`)
		}))
		defer server.Close()
		if err := executeReportCommand(t, append(append([]string{}, flags...), log,
			"--detect", "--format", "elasticsearch", "--remote-url", server.URL, "--remote-retries", "0")...); err != nil {
			t.Fatal(err)
		}
		select {
		case body := <-bodies:
			if !strings.Contains(body, `"total_requests":1`) || strings.Contains(body, "suspicious") ||
				strings.Contains(body, "suppressed") || strings.Contains(body, "known preview") {
				t.Fatalf("unexpected exported body: %s", body)
			}
		default:
			t.Fatal("no remote report was sent")
		}
	})
}

func TestConfigSetKeepsInlineSuppressions(t *testing.T) {
	isolateCommandConfig(t)
	const initial = `{"suppress":[{"category":"scanner","global":true,"reason":"example"}]}`
	if err := os.WriteFile("caddy-analyzer.json", []byte(initial), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := executeReportCommand(t, "config", "set", "access.log"); err != nil {
		t.Fatal(err)
	}
	var persisted struct {
		Source   string            `json:"source"`
		Suppress []json.RawMessage `json:"suppress"`
	}
	err := json.Unmarshal([]byte(mustReadReport(t, "caddy-analyzer.json")), &persisted)
	if err != nil || persisted.Source != "access.log" || len(persisted.Suppress) != 1 {
		t.Fatalf("config set removed the suppression: %+v (%v)", persisted, err)
	}
}
