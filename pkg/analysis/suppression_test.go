package analysis

import (
	"strings"
	"testing"
	"time"

	"github.com/lenny-ts/caddy-analyzer/pkg/types"
)

func TestRuleSuppressionPreservesOtherMatchesInCategory(t *testing.T) {
	patterns := []DetectionPattern{
		{Type: "review", Pattern: "catalog", Description: "broad match", Confidence: 5, Source: "uri"},
		{Type: "review", Pattern: "catalog preview", Description: "overlap", Confidence: 9, Source: "uri"},
	}
	entry := &types.LogEntry{URI: "/catalog/item?q=catalog%20preview", Host: "API.example.test:443", RemoteIP: "::ffff:192.0.2.9", Method: "GET", Status: 200, UserAgent: "Preview service"}
	var winner Explanation
	probe := NewDetectorWithPatterns(patterns)
	probe.SetExplain(func(x Explanation) { winner = x })
	probe.DetectAll(entry)
	if winner.RuleID == "" || winner.Detection.Confidence != 9 {
		t.Fatalf("unexpected winning signature: %+v", winner)
	}
	rule := SuppressionRule{Rule: winner.RuleID, Category: "review", Host: "api.example.test.", Path: "/catalog/*", IP: "192.0.2.0/24", Method: "GET", UserAgent: "Preview service", Status: 200, Reason: "known preview"}
	policy, err := CompileSuppressions([]SuppressionRule{rule}, patterns)
	if err != nil {
		t.Fatal(err)
	}
	detector := NewDetectorWithPatterns(patterns)
	for _, tt := range []struct {
		name   string
		change func(*types.LogEntry)
		want   int
	}{
		{"all filters match", func(*types.LogEntry) {}, 5},
		{"wrong host", func(e *types.LogEntry) { e.Host = "other.example.test" }, 9},
		{"different path", func(e *types.LogEntry) { e.URI = "/other?q=catalog%20preview" }, 9},
		{"deeper path", func(e *types.LogEntry) { e.URI = "/catalog/sub/path?q=catalog%20preview" }, 9},
		{"outside CIDR", func(e *types.LogEntry) { e.RemoteIP = "192.0.3.9" }, 9},
		{"invalid IP", func(e *types.LogEntry) { e.RemoteIP = "unknown" }, 9},
		{"different method", func(e *types.LogEntry) { e.Method = "POST" }, 9},
		{"different status", func(e *types.LogEntry) { e.Status = 503 }, 9},
		{"different agent", func(e *types.LogEntry) { e.UserAgent += " v2" }, 9},
	} {
		t.Run(tt.name, func(t *testing.T) {
			changed := *entry
			tt.change(&changed)
			var audited []string
			detector.SetSuppressions(policy, func(_ *types.LogEntry, _ Detection, id string, rule SuppressionRule) {
				audited = append(audited, id+": "+rule.Reason)
			})
			if got := detector.DetectAll(&changed); len(got) != 1 || got[0].Confidence != tt.want {
				t.Fatalf("expected one match with confidence %d, got %+v", tt.want, got)
			}
			if tt.want == 5 {
				if len(audited) != 1 || audited[0] != winner.RuleID+": known preview" {
					t.Fatalf("unexpected audit: %v", audited)
				}
			} else if len(audited) != 0 {
				t.Fatalf("unmatched suppression was audited: %v", audited)
			}
		})
	}
}

func TestSuppressionValidationRejectsInvalidOrBroadSelectors(t *testing.T) {
	for _, tt := range []struct {
		rule SuppressionRule
		want string
	}{
		{SuppressionRule{Host: "example.test"}, "rule or category"},
		{SuppressionRule{Rule: "WRONG", Global: true}, "unknown rule"},
		{SuppressionRule{Category: "not_a_category", Global: true}, "invalid category"},
		{SuppressionRule{Category: "*", Global: true}, "invalid category"},
		{SuppressionRule{Category: "scanner"}, "global: true"},
		{SuppressionRule{Category: "scanner", Global: true, Host: "example.test"}, "global: true"},
		{SuppressionRule{Category: "scanner", Host: "*.example.test"}, "exact hostname"},
		{SuppressionRule{Category: "scanner", Host: "example.test:443"}, "exact hostname"},
		{SuppressionRule{Category: "scanner", Path: "/*"}, "absolute glob"},
		{SuppressionRule{Category: "scanner", Path: "/docs/["}, "absolute glob"},
		{SuppressionRule{Category: "scanner", IP: "0.0.0.0/0"}, "IP/CIDR"},
		{SuppressionRule{Category: "scanner", IP: "not-an-address"}, "IP/CIDR"},
		{SuppressionRule{Category: "scanner", Method: "*"}, "HTTP method"},
		{SuppressionRule{Category: "scanner", Status: 999}, "status"},
	} {
		if _, err := CompileSuppressions([]SuppressionRule{tt.rule}, nil); err == nil || !strings.Contains(err.Error(), tt.want) {
			t.Errorf("%+v: got %v, want %q", tt.rule, err, tt.want)
		}
	}
}

func TestSuppressedAuthEvidenceCannotCreateActionableDetection(t *testing.T) {
	auth, err := NewAuthAbuseDetector(AuthAbuseConfig{Enabled: true, Block: true, BruteForce: AuthThreshold{Failures: 3, Window: "1m"}})
	if err != nil {
		t.Fatal(err)
	}
	policy, err := CompileSuppressions([]SuppressionRule{{Category: string(DetBruteForce), Path: "/login", Status: 401}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	det := NewDetectorWithPatterns(nil, auth)
	det.SetSuppressions(policy, nil)
	engine := New(types.Filters{})
	engine.SetDetector(det)
	engine.EnableSuppressionAudit()
	entry := &types.LogEntry{Timestamp: time.Now(), RemoteIP: "192.0.2.4", URI: "/login", Method: "POST", Status: 401}
	for range 3 {
		engine.Process(entry)
	}
	if engine.Stats().SuppressedCount != 1 || len(engine.Stats().SuspiciousIPs) != 0 || len(auth.Current(entry.Timestamp)) != 0 {
		t.Fatalf("expected one audit-only event with no actionable evidence, got %d audit events", engine.Stats().SuppressedCount)
	}
	entry.Status = 403
	for range 2 {
		engine.Process(entry)
	}
	if len(auth.Current(entry.Timestamp)) != 0 {
		t.Fatal("suppressed evidence leaked into a later detection")
	}
	engine.Process(entry)
	if len(auth.Current(entry.Timestamp)) != 1 || engine.Stats().SuspiciousIPs[entry.RemoteIP] != 1 {
		t.Fatal("unsuppressed authentication failures did not trigger a detection")
	}
}
