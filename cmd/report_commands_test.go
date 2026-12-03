package cmd

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/spf13/pflag"

	"github.com/lenny-ts/caddy-analyzer/pkg/types"
)

func isolateCommandConfig(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	t.Chdir(dir)
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("AppData", dir)
	t.Setenv("HOME", dir)
}

func executeReportCommand(t *testing.T, args ...string) error {
	t.Helper()
	args = append([]string{"--no-auto-download", "--geoip-db", filepath.Join(t.TempDir(), "missing.mmdb")}, args...)
	command, _, err := rootCmd.Find(args)
	if err != nil {
		t.Fatal(err)
	}
	silent := rootCmd.SilenceErrors
	rootCmd.SilenceErrors = true
	rootCmd.SetOut(io.Discard)
	rootCmd.SetErr(io.Discard)
	t.Cleanup(func() {
		rootCmd.SilenceErrors = silent
		rootCmd.SetOut(nil)
		rootCmd.SetErr(nil)
		rootCmd.SetArgs(nil)
	})
	preserveCommandFlags(t, command)
	rootCmd.SetArgs(args)
	return rootCmd.Execute()
}

// Cobra binds flags to package variables. Restore the values after each
// invocation so in-process CLI tests are independent.
func preserveCommandFlags(t *testing.T, command *cobra.Command) {
	t.Helper()
	seen := make(map[*pflag.Flag]bool)
	for _, flags := range []*pflag.FlagSet{command.LocalNonPersistentFlags(), command.InheritedFlags(), rootCmd.PersistentFlags()} {
		flags.VisitAll(func(flag *pflag.Flag) {
			if seen[flag] {
				return
			}
			seen[flag] = true
			changed, value := flag.Changed, flag.Value.String()
			if slice, ok := flag.Value.(pflag.SliceValue); ok {
				values := slices.Clone(slice.GetSlice())
				t.Cleanup(func() {
					if flag.Changed != changed || flag.Value.String() != value {
						if err := slice.Replace(values); err != nil {
							t.Error(err)
						}
						flag.Changed = changed
					}
				})
				return
			}
			t.Cleanup(func() {
				if flag.Value.String() != value {
					if err := flag.Value.Set(value); err != nil {
						t.Error(err)
					}
				}
				flag.Changed = changed
			})
		})
	}
}

func writeReportFixture(t *testing.T, name string, status int, duration float64, path string) string {
	t.Helper()
	const access = `{"level":"info","ts":1700000000,"logger":"http.log.access","msg":"handled request","request":{"remote_ip":"192.0.2.10","method":"GET","uri":%q,"host":"example.test","proto":"HTTP/2.0","headers":{"User-Agent":["HTTP test client"]}},"status":%d,"size":512,"duration":%f}`
	const op = `{"level":"error","ts":1700000060,"logger":"http.handlers.reverse_proxy","msg":"upstream unavailable","upstream":"192.0.2.20:8080"}`
	pathname := filepath.Join(t.TempDir(), name)
	content := fmt.Sprintf(access, path, status, duration) + "\ninvalid JSON\n" + op + "\n"
	if err := os.WriteFile(pathname, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return pathname
}

func mustReadReport(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func captureReportOutput(t *testing.T, stream **os.File, run func()) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "output.txt")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	old := *stream
	func() {
		*stream = f
		defer func() {
			*stream = old
			_ = f.Close()
		}()
		run()
	}()
	return mustReadReport(t, path)
}

func TestTopCommandOutput(t *testing.T) {
	isolateCommandConfig(t)
	log := writeReportFixture(t, "access.log", 503, 0.25, "/health")
	tests := []struct {
		format string
		dim    string
		want   string
	}{
		{"table", "", "/health"},
		{"table", "bandwidth", "512 B"},
		{"table", "ip", "192[.]0[.]2[.]10"},
		{"table", "ua", "HTTP test client"},
		{"table", "method", "GET"},
		{"table", "host", "example.test"},
		{"table", "country", "Top Countries:"},
		{"table", "city", "Top Cities:"},
		{"table", "asn", "Top Autonomous Systems:"},
		{"csv", "path", "1,/health,1"},
		{"json", "status", "503"},
	}
	for _, tt := range tests {
		t.Run(tt.format+"/"+tt.dim, func(t *testing.T) {
			dest := filepath.Join(t.TempDir(), "top.txt")
			args := []string{"top"}
			if tt.dim != "" {
				args = append(args, tt.dim)
			}
			args = append(args, log, "--format", tt.format, "--output", dest, "--defang")
			if err := executeReportCommand(t, args...); err != nil {
				t.Fatal(err)
			}
			got := mustReadReport(t, dest)
			if tt.format == "json" {
				var rows []types.CountItem
				if err := json.Unmarshal([]byte(got), &rows); err != nil || len(rows) != 1 || rows[0].Key != tt.want || rows[0].Count != 1 {
					t.Fatalf("unexpected top rows: %s (%v)", got, err)
				}
			} else if !strings.Contains(got, tt.want) {
				t.Errorf("output %q does not contain %q", got, tt.want)
			}
		})
	}
	t.Run("unknown dimension", func(t *testing.T) {
		err := executeReportCommand(t, "top", log, "--by", "unknown")
		if err == nil || !strings.Contains(err.Error(), "unknown dimension") {
			t.Fatalf("expected unknown dimension error, got %v", err)
		}
	})
}

func TestDiffCommandReportsRegressions(t *testing.T) {
	isolateCommandConfig(t)
	base := writeReportFixture(t, "base.log", 200, 0.02, "/health")
	target := writeReportFixture(t, "target.log", 503, 0.25, "/upstream")
	tests := []struct{ format, want string }{
		{"table", "New Error Paths Detected in Target"},
		{"csv", "5xx_errors,0,1,1"},
		{"json", "/upstream"},
	}
	for _, tt := range tests {
		t.Run(tt.format, func(t *testing.T) {
			dest := filepath.Join(t.TempDir(), "diff.txt")
			if err := executeReportCommand(t, "diff", base, target, "--format", tt.format, "--output", dest); err != nil {
				t.Fatal(err)
			}
			got := mustReadReport(t, dest)
			if !strings.Contains(got, tt.want) {
				t.Errorf("output %q does not contain %q", got, tt.want)
			}
		})
	}
	t.Run("missing input", func(t *testing.T) {
		err := executeReportCommand(t, "diff", base, filepath.Join(t.TempDir(), "missing.log"))
		if err == nil || !strings.Contains(err.Error(), "target file") {
			t.Fatalf("expected target file error, got %v", err)
		}
	})
}

func TestBaselineCommandRoundTrip(t *testing.T) {
	isolateCommandConfig(t)
	base := writeReportFixture(t, "base.log", 200, 0.02, "/health")
	target := writeReportFixture(t, "target.log", 503, 0.25, "/upstream")
	baseline := filepath.Join(t.TempDir(), "baseline.json")
	t.Run("save", func(t *testing.T) {
		if err := executeReportCommand(t, "baseline", "save", base, "--detect", "--output", baseline); err != nil {
			t.Fatal(err)
		}
		saved, err := loadBaseline(baseline)
		if err != nil {
			t.Fatal(err)
		}
		if !saved.Detection || saved.Stats.TotalRequests != 1 || saved.OperationalStats.TotalEvents != 1 {
			t.Fatalf("unexpected saved baseline: %+v", saved)
		}
	})
	t.Run("compare", func(t *testing.T) {
		dest := filepath.Join(t.TempDir(), "comparison.csv")
		err := executeReportCommand(t, target, "--against", baseline, "--format", "csv", "--output", dest)
		if !errors.Is(err, errBaselineRegression) {
			t.Fatalf("expected baseline regression, got %v", err)
		}
		rows, err := csv.NewReader(strings.NewReader(mustReadReport(t, dest))).ReadAll()
		if err != nil {
			t.Fatal(err)
		}
		if !slices.ContainsFunc(rows, func(row []string) bool {
			return slices.Equal(row, []string{"5xx_errors", "0", "1", "1"})
		}) {
			t.Errorf("missing regression in comparison: %v", rows)
		}
	})
}

func TestAnalysisReportsAccessAndOperationalEvents(t *testing.T) {
	isolateCommandConfig(t)
	log := writeReportFixture(t, "access.log", 503, 0.25, "/health")
	t.Run("one shot", func(t *testing.T) {
		dest := filepath.Join(t.TempDir(), "report.json")
		if err := executeReportCommand(t, log, "--format", "json", "--defang", "--output", dest); err != nil {
			t.Fatal(err)
		}
		var report struct {
			TotalRequests int `json:"total_requests"`
			ParseErrors   int `json:"parse_errors"`
			Operational   struct {
				Errors int `json:"errors"`
			} `json:"operational"`
		}
		if err := json.Unmarshal([]byte(mustReadReport(t, dest)), &report); err != nil {
			t.Fatal(err)
		}
		if report.TotalRequests != 1 || report.ParseErrors != 1 || report.Operational.Errors != 1 {
			t.Errorf("unexpected report: %+v", report)
		}
	})
	t.Run("interval report", func(t *testing.T) {
		dest := filepath.Join(t.TempDir(), "interval.txt")
		if err := executeReportCommand(t, log, "--interval", "1m", "--output", dest); err != nil {
			t.Fatal(err)
		}
		got := mustReadReport(t, dest)
		if strings.Count(got, "CADDY LOG ANALYSIS REPORT") != 2 || !strings.Contains(got, "upstream unavailable") {
			t.Errorf("expected separate reports for access and operational events, got %q", got)
		}
	})
	t.Run("filtered listing", func(t *testing.T) {
		got := captureReportOutput(t, &os.Stdout, func() {
			if err := executeReportCommand(t, log, "--status", "503", "--level", "ERROR", "--defang"); err != nil {
				t.Fatal(err)
			}
		})
		for _, want := range []string{"503 ERR", "192[.]0[.]2[.]10", "upstream unavailable", "192[.]0[.]2[.]20:8080"} {
			if !strings.Contains(got, want) {
				t.Errorf("listing does not contain %q: %s", want, got)
			}
		}
	})
	t.Run("ops only", func(t *testing.T) {
		dest := filepath.Join(t.TempDir(), "ops.csv")
		if err := executeReportCommand(t, log, "--ops-only", "--format", "csv", "--output", dest); err != nil {
			t.Fatal(err)
		}
		if got := mustReadReport(t, dest); !strings.Contains(got, "total_requests,0") || !strings.Contains(got, "op_total_events,1") {
			t.Errorf("unexpected ops-only report: %s", got)
		}
	})
}

func TestAnalysisExportsReportToLocalEndpoint(t *testing.T) {
	isolateCommandConfig(t)
	log := writeReportFixture(t, "access.log", 200, 0.02, "/health")
	for _, tt := range []struct {
		format   string
		endpoint string
	}{
		{"loki", "/loki/api/v1/push"},
		{"elasticsearch", "/_bulk"},
	} {
		t.Run(tt.format, func(t *testing.T) {
			type request struct{ path, body string }
			got := make(chan request, 1)
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				body, err := io.ReadAll(r.Body)
				if err != nil {
					http.Error(w, "unreadable request body", http.StatusBadRequest)
					return
				}
				got <- request{r.URL.Path, string(body)}
				fmt.Fprintln(w, `{"errors": false}`)
			}))
			defer server.Close()
			if err := executeReportCommand(t, log, "--format", tt.format, "--remote-url", server.URL, "--remote-retries", "0"); err != nil {
				t.Fatal(err)
			}
			select {
			case req := <-got:
				if req.path != tt.endpoint || !strings.Contains(req.body, "total_requests") || !strings.Contains(req.body, "/health") {
					t.Errorf("unexpected remote report: %+v", req)
				}
			default:
				t.Fatal("no report was sent")
			}
		})
	}
}

func TestAnalysisRejectsIncompatibleOptions(t *testing.T) {
	isolateCommandConfig(t)
	log := writeReportFixture(t, "access.log", 200, 0.02, "/health")
	for _, tt := range []struct {
		flags []string
		want  string
	}{
		{[]string{"--watch", "--follow"}, "mutually exclusive"},
		{[]string{"--watch", "--interval", "1m"}, "mutually exclusive"},
		{[]string{"--follow", "--interval", "1m"}, "mutually exclusive"},
		{[]string{"--format", "loki"}, "--remote-url is required"},
		{[]string{"--format", "sql"}, "unsupported --format"},
		{[]string{"--remote-retries", "-1"}, "remote batching"},
		{[]string{"--interval", "invalid"}, "invalid --interval duration"},
		{[]string{"--country", "IT", "--exclude-country", "US"}, "mutually exclusive"},
		{[]string{"--asn", "64500", "--exclude-asn", "64501"}, "mutually exclusive"},
		{[]string{"--asn", "0"}, "must be a positive AS number"},
		{[]string{"--status", "abc"}, "invalid status"},
	} {
		t.Run(strings.Join(tt.flags, "_"), func(t *testing.T) {
			err := executeReportCommand(t, append([]string{log}, tt.flags...)...)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestAnalysisReportsSourceAndDestinationErrors(t *testing.T) {
	isolateCommandConfig(t)
	log := writeReportFixture(t, "access.log", 200, 0.02, "/health")
	missing := filepath.Join(t.TempDir(), "missing.log")
	outputDir := filepath.Join(log, "report.json")
	tests := []struct {
		name string
		args []string
		want string
	}{
		{"missing input", []string{missing}, "missing.log"},
		{"missing interval input", []string{missing, "--interval", "1m"}, "missing.log"},
		{"unwritable report path", []string{log, "--output", outputDir}, "create output directory"},
		{"unwritable interval report", []string{log, "--interval", "1m", "--output", outputDir}, "create output directory"},
		{"unwritable top report", []string{"top", log, "--output", outputDir}, "create output directory"},
		{"unwritable diff report", []string{"diff", log, log, "--output", outputDir}, "create output directory"},
		{"invalid remote report endpoint", []string{log, "--format", "loki", "--remote-url", "/relative/path"}, "URL"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := executeReportCommand(t, tt.args...)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("error = %v, want %q", err, tt.want)
			}
		})
	}
}

func TestSigmaCommandExportsRules(t *testing.T) {
	isolateCommandConfig(t)
	dest := filepath.Join(t.TempDir(), "sigma.yml")
	if err := executeReportCommand(t, "export-sigma", dest); err != nil {
		t.Fatal(err)
	}
	for i, doc := range strings.Split(mustReadReport(t, dest), "\n---\n") {
		for _, field := range []string{"title: ", "id: ", "product: caddy", "condition: ", "level: "} {
			if !strings.Contains(doc, field) {
				t.Errorf("rule %d missing %q", i+1, field)
			}
		}
	}
}

func TestTailCommandStreamsStdin(t *testing.T) {
	isolateCommandConfig(t)
	log := writeReportFixture(t, "tail.log", 503, 0.25, "/health")
	useCommandStdin(t, log)
	got := captureReportOutput(t, &os.Stdout, func() {
		if err := executeReportCommand(t, "tail", "-", "--detect", "--defang"); err != nil {
			t.Fatal(err)
		}
	})
	for _, want := range []string{"503 ERR", "/health", "192[.]0[.]2[.]10", "upstream unavailable", "upstream=192[.]0[.]2[.]20:8080"} {
		if !strings.Contains(got, want) {
			t.Errorf("tail output %q missing %q", got, want)
		}
	}
}

func TestFollowCommandEndsAtStdinEOF(t *testing.T) {
	isolateCommandConfig(t)
	log := writeReportFixture(t, "follow.log", 200, 0.02, "/health")
	useCommandStdin(t, log)
	dest := filepath.Join(t.TempDir(), "output", "follow.json")
	if err := executeReportCommand(t, "-", "--follow", "--detect", "--format", "json", "--output", dest); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(dest); err != nil {
		t.Fatalf("follow failed to open the report destination: %v", err)
	}
}

func useCommandStdin(t *testing.T, log string) {
	t.Helper()
	f, err := os.Open(log)
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stdin
	os.Stdin = f
	t.Cleanup(func() {
		os.Stdin = old
		_ = f.Close()
	})
}

func TestGuardDryRunReportsBlocklistMatch(t *testing.T) {
	isolateCommandConfig(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintln(w, "192.0.2.0/24")
	}))
	defer server.Close()
	config := fmt.Sprintf(`{"blocklist":{"no_defaults":true,"custom_sources":[{"name":"test-feed","url":%q,"format":"plain"}]}}`, server.URL)
	if err := os.WriteFile("caddy-analyzer.json", []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	useCommandStdin(t, writeReportFixture(t, "guard.log", 200, 0.02, "/health"))
	state := filepath.Join(t.TempDir(), "state.json")
	got := captureReportOutput(t, &os.Stderr, func() {
		err := executeReportCommand(t, "guard", "-", "--dry-run", "--protect-self=false",
			"--firewall-backend", "iptables", "--cache-dir", t.TempDir(), "--state-file", state,
			"--audit-log", "", "--detect-confidence", "0", "--blocklist-refresh", "0")
		if err != nil {
			t.Fatal(err)
		}
	})
	for _, want := range []string{"Guard dry-run", "1 entries", "IPs that would be blocked this session: 1", "IPs that would be blocked via blocklist/country-block: 1"} {
		if !strings.Contains(got, want) {
			t.Errorf("guard output %q missing %q", got, want)
		}
	}
	if _, err := os.Stat(state); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("dry run wrote state: %v", err)
	}
}

func TestConfigCommandSetShowReset(t *testing.T) {
	isolateCommandConfig(t)
	for _, tt := range []struct {
		name string
		args []string
		want string
	}{
		{"set", []string{"config", "set", "k8s://caddy", "--namespace", "production", "--global"}, "Config saved:"},
		{"show", []string{"config", "show"}, "Kubernetes Namespace: production"},
		{"reset", []string{"config", "reset", "--global"}, "Removed config file:"},
		{"show after reset", []string{"config", "show"}, "No active config file found."},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := captureReportOutput(t, &os.Stdout, func() {
				if err := executeReportCommand(t, tt.args...); err != nil {
					t.Fatal(err)
				}
			})
			if !strings.Contains(got, tt.want) {
				t.Errorf("output %q does not contain %q", got, tt.want)
			}
		})
	}
}

func TestBlocklistCommandsPersistAndRefreshLocalFeed(t *testing.T) {
	isolateCommandConfig(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintln(w, "192.0.2.0/24")
	}))
	defer server.Close()
	feed := filepath.Join(t.TempDir(), "feeds.json")
	if err := os.WriteFile(feed, []byte(fmt.Sprintf(`[{"name":"test-feed","url":%q,"format":"plain"}]`, server.URL)), 0o600); err != nil {
		t.Fatal(err)
	}
	cache := t.TempDir()
	for _, tt := range []struct {
		action string
		flags  []string
		want   string
	}{
		{"init", []string{"--no-default-blocklists", "--blocklist-config", feed}, ""},
		{"refresh", nil, ""},
		{"config", []string{"--format", "json"}, server.URL},
		{"list", nil, "test-feed"},
	} {
		t.Run(tt.action, func(t *testing.T) {
			args := append([]string{"blocklist", tt.action, "--cache-dir", cache}, tt.flags...)
			out := captureReportOutput(t, &os.Stdout, func() {
				if err := executeReportCommand(t, args...); err != nil {
					t.Fatal(err)
				}
			})
			if !strings.Contains(out, tt.want) {
				t.Errorf("output %q does not contain %q", out, tt.want)
			}
		})
	}
}
