package output

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/lenny-ts/caddy-analyzer/pkg/analysis"
	"github.com/lenny-ts/caddy-analyzer/pkg/types"
)

func TestParseFormat(t *testing.T) {
	tests := []struct {
		in   string
		want Format
	}{
		{"json", FormatJSON},
		{"JSON", FormatJSON},
		{"csv", FormatCSV},
		{"html", FormatHTML},
		{"table", FormatTable},
		{"unknown", FormatTable},
		{"", FormatTable},
	}
	for _, tt := range tests {
		if got := ParseFormat(tt.in); got != tt.want {
			t.Errorf("ParseFormat(%q) = %v, want %v", tt.in, got, tt.want)
		}
	}
}

func TestNewReportWithSections(t *testing.T) {
	engine := analysis.New(types.Filters{})
	sections := types.TopSections{Path: true, IP: true}
	r := NewReportWithSections(engine, FormatJSON, 5, sections)
	if r.format != FormatJSON || r.top != 5 || !r.sections.Path {
		t.Errorf("NewReportWithSections fields wrong: %+v", r)
	}
}

func TestReportSetters(t *testing.T) {
	engine := analysis.New(types.Filters{})
	r := NewReport(engine, FormatTable, 5)
	r.SetDetect(true)
	if !r.detect {
		t.Error("SetDetect(true) failed")
	}
	r.SetDefang(true)
	if !r.defang {
		t.Error("SetDefang(true) failed")
	}
	f := types.Filters{Method: "POST"}
	r.SetFilters(f)
	if r.filters.Method != "POST" {
		t.Error("SetFilters failed")
	}
}

func TestReportOutputs(t *testing.T) {
	engine := analysis.New(types.Filters{})
	engine.Process(&types.LogEntry{
		Method:     "GET",
		URI:        "/test",
		Host:       "localhost",
		RemoteIP:   "127.0.0.1",
		Status:     200,
		Size:       500,
		Duration:   0.002,
		Proto:      "HTTP/2.0",
		TLSVersion: "TLS 1.3",
	})
	engine.Finalize()

	tests := []struct {
		format   Format
		contains string
	}{
		{FormatTable, "CADDY LOG ANALYSIS REPORT"},
		{FormatJSON, `"total_requests": 1`},
		{FormatCSV, "total_requests,1"},
		{FormatHTML, "<!DOCTYPE html>"},
	}

	for _, tt := range tests {
		t.Run(string(tt.format), func(t *testing.T) {
			var buf bytes.Buffer
			report := NewReport(engine, tt.format, 5)
			report.SetWriter(&buf)
			if err := report.Print(); err != nil {
				t.Fatalf("Print failed: %v", err)
			}

			out := buf.String()
			if !strings.Contains(out, tt.contains) {
				t.Errorf("expected output to contain %q, got:\n%s", tt.contains, out)
			}
		})
	}
}

func TestHTMLReportRendersGeographicHeatmap(t *testing.T) {
	engine := analysis.New(types.Filters{})
	engine.Process(&types.LogEntry{URI: "/", Status: 200, Size: 1, Geo: types.GeoInfo{City: "Rome", Latitude: 41.9, Longitude: 12.5}})
	engine.Finalize()

	var buf bytes.Buffer
	report := NewReport(engine, FormatHTML, 5)
	report.SetWriter(&buf)
	if err := report.Print(); err != nil {
		t.Fatalf("Print failed: %v", err)
	}
	if !strings.Contains(buf.String(), "Geographic Attack Heatmap") {
		t.Fatal("expected HTML report to contain geographic heatmap")
	}
}

func TestReportsShowGeoAndOperationalData(t *testing.T) {
	engine := analysis.New(types.Filters{})
	engine.Process(&types.LogEntry{
		URI: "/status", RemoteIP: "192.0.2.8", Status: 503,
		Timestamp: time.Unix(1700000000, 0),
		Geo: types.GeoInfo{
			CountryCode: "IT", CountryName: "Italy", City: "Rome",
			Latitude: 41.9, Longitude: 12.5, ASN: 64500, ASNOrg: "Example Network",
		},
	})
	engine.Finalize()
	ops := analysis.NewOperationalEngine(types.Filters{})
	ops.Process(&types.OperationalEntry{Level: "error", Logger: "tls", Msg: "certificate unavailable"})
	tests := []struct {
		format Format
		want   []string
	}{
		{FormatTable, []string{"Filters:", "Italy", "Rome", "64500", "Operational Events", "certificate unavailable"}},
		{FormatJSON, []string{`"top_countries":`, `"top_cities":`, `"top_asns":`, `"operational":`, "certificate unavailable"}},
		{FormatCSV, []string{"top_countries:country", "top_cities:city", "top_asns:asn", "op_errors,1", "certificate unavailable"}},
		{FormatHTML, []string{"Geographic Attack Heatmap", "Rome", "certificate unavailable"}},
	}
	for _, tt := range tests {
		t.Run(string(tt.format), func(t *testing.T) {
			var buf bytes.Buffer
			report := NewReport(engine, tt.format, 5)
			report.SetWriter(&buf)
			report.SetFilters(types.Filters{Host: "example.test"})
			report.SetOperationalStats(ops.Stats())
			if err := report.Print(); err != nil {
				t.Fatal(err)
			}
			for _, want := range tt.want {
				if !strings.Contains(buf.String(), want) {
					t.Errorf("output is missing %q", want)
				}
			}
		})
	}
}

func TestSecurityReportDefangsWithoutMutatingStats(t *testing.T) {
	engine := analysis.New(types.Filters{})
	const ip = "192.0.2.8"
	engine.Stats().SuspiciousIPs[ip] = 2
	engine.Stats().SuspiciousDetails[ip] = []string{"unusual request from " + ip}
	for _, format := range []Format{FormatTable, FormatCSV, FormatJSON, FormatHTML} {
		t.Run(string(format), func(t *testing.T) {
			var buf bytes.Buffer
			report := NewReport(engine, format, 5)
			report.SetDetect(true)
			report.SetDefang(true)
			report.SetWriter(&buf)
			if err := report.Print(); err != nil {
				t.Fatal(err)
			}
			if got := buf.String(); strings.Contains(got, ip) || !strings.Contains(got, "192[.]0[.]2[.]8") {
				t.Errorf("expected defanged offender in output")
			}
			if got := engine.Stats().SuspiciousIPs[ip]; got != 2 {
				t.Errorf("offender count changed to %d", got)
			}
		})
	}
}

type failingReportWriter struct{ err error }

func (w failingReportWriter) Write([]byte) (int, error) { return 0, w.err }

func TestReportPropagatesWriteErrors(t *testing.T) {
	want := errors.New("write failed")
	engine := analysis.New(types.Filters{})
	engine.Finalize()
	for _, format := range []Format{FormatTable, FormatCSV, FormatJSON, FormatHTML} {
		t.Run(string(format), func(t *testing.T) {
			report := NewReport(engine, format, 5)
			report.SetWriter(failingReportWriter{want})
			if err := report.Print(); !errors.Is(err, want) {
				t.Fatalf("Print returned %v, want %v", err, want)
			}
		})
	}
}

func TestTopFieldAnalysisUsesTheRequestedDimension(t *testing.T) {
	engine := analysis.New(types.Filters{})
	engine.Process(&types.LogEntry{
		Method: "GET", URI: "/catalog", Host: "example.test", Status: 201,
		RemoteIP: "192.0.2.8", RemoteAddr: "192.0.2.8:8080", UserAgent: "test browser",
		Geo: types.GeoInfo{CountryCode: "IT", CountryName: "Italy", ASN: 64500},
	})
	engine.Finalize()
	for _, tt := range []struct {
		field types.TopField
		want  string
	}{
		{types.TopPath, "/catalog"},
		{types.TopMethod, "GET"},
		{types.TopStatus, "201"},
		{types.TopHost, "example.test"},
		{types.TopRemoteAddr, "192.0.2.8:8080"},
		{types.TopRemoteIP, "192.0.2.8"},
		{types.TopUserAgent, "test browser"},
		{types.TopCountry, "Italy"},
		{types.TopASN, "64500"},
	} {
		t.Run(string(tt.field), func(t *testing.T) {
			var buf bytes.Buffer
			TopFieldAnalysis(engine, tt.field, 5, &buf)
			if !strings.Contains(buf.String(), tt.want) {
				t.Errorf("output for %s does not contain %q: %s", tt.field, tt.want, buf.String())
			}
		})
	}
}

func TestSafeCell(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{in: "=SUM(A1:A2)", want: "'=SUM(A1:A2)"},
		{in: "+cmd", want: "'+cmd"},
		{in: "-2+3", want: "'-2+3"},
		{in: "@VALUE", want: "'@VALUE"},
		{in: "\tcmd", want: "'\tcmd"},
		{in: "\r\ncmd", want: "'\r\ncmd"},
		{in: "normal-path", want: "normal-path"},
		{in: "123", want: "123"},
		{in: "", want: ""},
		{in: "=UNION SELECT", want: "'=UNION SELECT"},
	}

	for _, tt := range tests {
		if got := SafeCell(tt.in); got != tt.want {
			t.Errorf("SafeCell(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}

func TestSafeCellStripsANSIControls(t *testing.T) {
	in := "\x1b[31m=1+1\x1b[0m"
	got := SafeCell(in)
	want := "'=1+1"
	if got != want {
		t.Errorf("SafeCell(%q) = %q, want %q", in, got, want)
	}

	in = "/path\x1b]0;title\x07/seg"
	want = "/path/seg"
	if got := SafeCell(in); got != want {
		t.Errorf("SafeCell(%q) = %q, want %q", in, got, want)
	}
}

func TestCSVFormulaInjectionNeutralized(t *testing.T) {
	engine := analysis.New(types.Filters{})
	engine.Process(&types.LogEntry{
		Method:   "GET",
		URI:      "=HYPERLINK(http://evil.example)",
		RemoteIP: "1.2.3.4",
		Status:   200,
		Size:     1,
	})
	engine.Finalize()

	var buf bytes.Buffer
	report := NewReport(engine, FormatCSV, 5)
	report.SetWriter(&buf)
	if err := report.Print(); err != nil {
		t.Fatalf("Print failed: %v", err)
	}

	out := buf.String()
	if !strings.Contains(out, "'=HYPERLINK") {
		t.Errorf("CSV output missing sanitized formula cell, got:\n%s", out)
	}
	if strings.Contains(out, "\n=HYPERLINK") || strings.Contains(out, ",=HYPERLINK") {
		t.Errorf("CSV output still contains raw formula injection, got:\n%s", out)
	}
}

func TestCSVANSIStripped(t *testing.T) {
	engine := analysis.New(types.Filters{})
	engine.Process(&types.LogEntry{
		Method:   "GET",
		URI:      "/x\x1b[31mred\x1b[0m",
		RemoteIP: "1.2.3.4",
		Status:   200,
		Size:     1,
	})
	engine.Finalize()

	var buf bytes.Buffer
	report := NewReport(engine, FormatCSV, 5)
	report.SetWriter(&buf)
	if err := report.Print(); err != nil {
		t.Fatalf("Print failed: %v", err)
	}

	out := buf.String()
	if strings.Contains(out, "\x1b") {
		t.Errorf("CSV output contains ANSI escape sequences, got:\n%s", out)
	}
	if !strings.Contains(out, "/xred") {
		t.Errorf("expected stripped path /xred in CSV, got:\n%s", out)
	}
}

func TestFmtOperationalEntryStripsANSIAndSortsExtras(t *testing.T) {
	e := &types.OperationalEntry{
		Timestamp: time.Date(2026, 8, 21, 12, 35, 4, 0, time.UTC),
		Level:     "error",
		Logger:    "http.log.error",
		Msg:       "dialing \x1b[31mupstream\x1b[0m",
		Extra: map[string]json.RawMessage{
			"zebra":    json.RawMessage(`"last"`),
			"upstream": json.RawMessage(`"10.0.0.6:8080"`),
			"alpha":    json.RawMessage(`"first"`),
		},
	}

	got := FmtOperationalEntry(e, false)
	for _, want := range []string{"ERROR", "[http.log.error]", "dialing upstream", "alpha=first upstream=10.0.0.6:8080 zebra=last"} {
		if !strings.Contains(got, want) {
			t.Errorf("FmtOperationalEntry output missing %q, got:\n%s", want, got)
		}
	}
	if strings.Contains(got, "\x1b") {
		t.Errorf("FmtOperationalEntry output contains ANSI escapes from log data, got:\n%s", got)
	}

	defanged := FmtOperationalEntry(e, true)
	if !strings.Contains(defanged, "10[.]0[.]0[.]6") {
		t.Errorf("FmtOperationalEntry defang did not apply to extra values, got:\n%s", defanged)
	}
}

func TestCSVOperationalFormulaInjectionNeutralized(t *testing.T) {
	engine := analysis.New(types.Filters{})
	engine.Finalize()

	op := types.NewOperationalStats()
	op.TotalEvents = 2
	op.Errors = 1
	op.LevelCounts["error"] = 1
	op.LoggerCounts["=cmd|'/c calc'!A0"] = 1
	op.MsgCounts["\t=1+1"] = 1

	var buf bytes.Buffer
	report := NewReport(engine, FormatCSV, 5)
	report.SetOperationalStats(op)
	report.SetWriter(&buf)
	if err := report.Print(); err != nil {
		t.Fatalf("Print failed: %v", err)
	}

	out := buf.String()
	for _, raw := range []string{"\n=cmd", ",=cmd", "\n\t=", ",\t="} {
		if strings.Contains(out, raw) {
			t.Errorf("CSV operational section contains unsanitized formula payload %q, got:\n%s", raw, out)
		}
	}
	if !strings.Contains(out, "'=cmd") {
		t.Errorf("CSV output missing sanitized operational logger cell, got:\n%s", out)
	}
}

func TestFmtLogEntryStripsANSISignal(t *testing.T) {
	e := &types.LogEntry{
		Method:    "GET",
		URI:       "/good/\x1b[31mred\x1b[0m",
		RemoteIP:  "1.2.3.4",
		UserAgent: "UA",
		Status:    200,
		Size:      10,
		Duration:  0.001,
	}
	out := FmtLogEntry(e, false)
	if strings.Contains(out, "\x1b[31m") {
		t.Errorf("FmtLogEntry leaked ANSI escape from log data: %q", out)
	}
	if !strings.Contains(out, "/good/red") {
		t.Errorf("expected stripped path in FmtLogEntry, got %q", out)
	}
}

func TestDefangMap(t *testing.T) {
	if defangMap(nil) != nil {
		t.Error("nil map should return nil")
	}
	m := map[string]int64{"1.2.3.4": 5}
	out := defangMap(m)
	if _, ok := out["1[.]2[.]3[.]4"]; !ok {
		t.Errorf("expected defanged key, got %v", out)
	}
}

func TestDefangStringSliceMap(t *testing.T) {
	if defangStringSliceMap(nil) != nil {
		t.Error("nil map should return nil")
	}
	m := map[string][]string{"1.2.3.4": {"4.5.6.7"}}
	out := defangStringSliceMap(m)
	dk := "1[.]2[.]3[.]4"
	v, ok := out[dk]
	if !ok {
		t.Fatalf("expected defanged key %q, got %v", dk, out)
	}
	if len(v) != 1 || v[0] != "4[.]5[.]6[.]7" {
		t.Errorf("expected defanged value, got %v", v)
	}
}

func TestDefangDetectionMap(t *testing.T) {
	if defangDetectionMap(nil) != nil {
		t.Error("nil map should return nil")
	}
	m := map[string][]types.DetectionRecord{
		"1.2.3.4": {{Type: "scan", Desc: "hit 9.9.9.9", URI: "/p"}},
	}
	out := defangDetectionMap(m)
	dk := "1[.]2[.]3[.]4"
	v, ok := out[dk]
	if !ok || len(v) != 1 {
		t.Fatalf("expected 1 defanged entry, got %v", out)
	}
	if v[0].Desc != "hit 9[.]9[.]9[.]9" || v[0].URI != "/p" {
		t.Errorf("unexpected defanged record: %+v", v[0])
	}
}

// TestActiveFiltersRendersEveryFilter pins that each filter field reaches the
// "Filters:" header line. Five of them (--max-latency, --min-size, --max-size,
// --level, --ops-only) used to be silently dropped, so a report produced with
// them looked identical to one produced without.
func TestActiveFiltersRendersEveryFilter(t *testing.T) {
	tests := []struct {
		name    string
		filters types.Filters
		want    string
	}{
		{"max-latency", types.Filters{MaxLatency: 1.5}, "--max-latency 1500ms"},
		{"min-size", types.Filters{MinSize: 1024}, "--min-size 1.00 KB"},
		{"max-size", types.Filters{MaxSize: 1048576}, "--max-size 1.00 MB"},
		{"level single", types.Filters{Level: []string{"error"}}, "--level error"},
		{"level repeated", types.Filters{Level: []string{"error", "warn"}}, "--level error,warn"},
		{"ops-only", types.Filters{OpsOnly: true}, "--ops-only"},
		// Regressions on the blocks that already worked.
		{"slow", types.Filters{MinLatency: 0.5}, "--slow 500ms"},
		{"grep", types.Filters{GrepPattern: "wp-admin"}, "--grep wp-admin"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := NewReport(analysis.New(types.Filters{}), FormatTable, 5)
			r.SetFilters(tt.filters)
			got := r.activeFilters()
			for _, s := range got {
				if s == tt.want {
					return
				}
			}
			t.Errorf("activeFilters() = %v, missing %q", got, tt.want)
		})
	}
}

// TestActiveFiltersZeroValuesAreOmitted guards the other direction: an unset
// filter must not appear. --ops-only is a bool and the rest are compared
// against zero, so a `>= 0` typo would print every flag on every report.
func TestActiveFiltersZeroValuesAreOmitted(t *testing.T) {
	r := NewReport(analysis.New(types.Filters{}), FormatTable, 5)
	r.SetFilters(types.Filters{})
	if got := r.activeFilters(); len(got) != 0 {
		t.Errorf("activeFilters() on empty Filters = %v, want none", got)
	}
}

// TestActiveFiltersCombined checks the five new blocks coexist with the old
// ones in one report, which is how they are actually used.
func TestActiveFiltersCombined(t *testing.T) {
	r := NewReport(analysis.New(types.Filters{}), FormatTable, 5)
	r.SetFilters(types.Filters{
		MinLatency: 0.1,
		MaxLatency: 1,
		MinSize:    1024,
		MaxSize:    1024 * 1024,
		Level:      []string{"error", "warn"},
		OpsOnly:    true,
		Method:     "POST",
	})
	got := strings.Join(r.activeFilters(), ", ")
	for _, want := range []string{
		"--method POST", "--slow 100ms", "--max-latency 1000ms",
		"--min-size 1.00 KB", "--max-size 1.00 MB", "--level error,warn", "--ops-only",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("activeFilters() = %q, missing %q", got, want)
		}
	}
}
