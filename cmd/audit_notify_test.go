package cmd

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lenny-ts/caddy-analyzer/pkg/audit"
)

func TestAuditFlagsDeliverToConfiguredSinks(t *testing.T) {
	listener, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	posted := make(chan audit.Entry, 1)
	webhook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var event audit.Entry
		if err := json.NewDecoder(r.Body).Decode(&event); err != nil {
			http.Error(w, "invalid audit event", http.StatusBadRequest)
			return
		}
		posted <- event
		w.WriteHeader(http.StatusNoContent)
	}))
	defer webhook.Close()
	file := filepath.Join(t.TempDir(), "audit.jsonl")
	flags := auditNotifyFlags{
		auditLog: file, syslogAddress: listener.LocalAddr().String(),
		webhookURL: webhook.URL, webhookProvider: " Generic ", auditTimeout: 2 * time.Second,
	}
	d, err := flags.dispatcher()
	if err != nil {
		t.Fatal(err)
	}
	const ip = "192.0.2.9"
	d.Log("unblock", ip, "expired", "")
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case e := <-posted:
		if e.IP != ip || e.Action != "unblock" {
			t.Errorf("unexpected webhook event: %+v", e)
		}
	default:
		t.Error("webhook did not receive an event")
	}
	if err := listener.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
		t.Fatal(err)
	}
	var packet [1024]byte
	n, _, err := listener.ReadFrom(packet[:])
	if err != nil || !strings.Contains(string(packet[:n]), ip) {
		t.Errorf("unexpected syslog event: %q, err=%v", packet[:n], err)
	}
	if body, err := os.ReadFile(file); err != nil || !strings.Contains(string(body), ip) {
		t.Errorf("unexpected local audit event: %q, err=%v", body, err)
	}
}

func TestAuditFlagsRejectInvalidConfiguration(t *testing.T) {
	tests := []struct {
		name  string
		flags auditNotifyFlags
		want  string
	}{
		{"retries", auditNotifyFlags{auditRetries: 6}, "--audit-retries"},
		{"timeout", auditNotifyFlags{}, "--audit-timeout"},
		{"rate limit", auditNotifyFlags{auditTimeout: time.Second, auditRateLimit: -time.Second}, "--audit-rate-limit"},
		{"provider", auditNotifyFlags{auditTimeout: time.Second, webhookURL: "https://example.test", webhookProvider: "other"}, "--webhook-provider"},
		{"routing key", auditNotifyFlags{auditTimeout: time.Second, webhookURL: "https://example.test", webhookProvider: "pagerduty"}, "--pagerduty-routing-key"},
		{"audit path", auditNotifyFlags{auditTimeout: time.Second, auditLog: t.TempDir()}, "audit log:"},
		{"syslog address", auditNotifyFlags{auditTimeout: time.Second, syslogAddress: "missing-port", auditLog: filepath.Join(t.TempDir(), "audit.log")}, "syslog"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d, err := tt.flags.dispatcher()
			if d != nil {
				_ = d.Close()
			}
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("dispatcher returned %v, want %q", err, tt.want)
			}
		})
	}
}
