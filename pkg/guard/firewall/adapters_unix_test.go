//go:build unix

package firewall

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func installFirewallFixture(t *testing.T, name, script string) string {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Setenv("FIREWALL_STATE", filepath.Join(dir, "rule"))
	return path
}

func TestIptablesAdaptersManageOnlyOwnedRules(t *testing.T) {
	const fake = `
case "$1 $2" in
    '-N CADDY_ANALYZER') echo 'Chain already exists' >&2; exit 1 ;;
    '-C CADDY_ANALYZER') test -f "$FIREWALL_STATE" ;;
    '-I CADDY_ANALYZER') shift 2; printf '%s\n' "$*" > "$FIREWALL_STATE" ;;
    '-D CADDY_ANALYZER')
        if [ ! -f "$FIREWALL_STATE" ]; then
            echo 'Bad rule' >&2; exit 1
        fi
        : > "$FIREWALL_STATE"
        ;;
    '-S CADDY_ANALYZER')
        printf '%s\n' '-A CADDY_ANALYZER -s 203.0.113.1/32 -j DROP'
        if [ -s "$FIREWALL_STATE" ]; then
            read -r rule < "$FIREWALL_STATE"
            printf '%s\n' "-A CADDY_ANALYZER $rule"
        fi
        ;;
    '-C INPUT'|'-C DOCKER-USER'|'-I INPUT'|'-I DOCKER-USER'|'-L CADDY_ANALYZER'|'-L DOCKER-USER') ;;
    '-S INPUT'|'-S DOCKER-USER') printf '%s\n' "-A $2 -j CADDY_ANALYZER" ;;
    *) printf 'unexpected command: %s\n' "$*" >&2; exit 2 ;;
esac`
	for _, name := range []string{"iptables", "docker"} {
		t.Run(name, func(t *testing.T) {
			bin := installFirewallFixture(t, "iptables", fake)
			var b Backend = NewIptablesBackend(bin, "")
			if name == "docker" {
				b = NewDockerBackend(bin)
			}
			assertFirewallLifecycle(t, b)
		})
	}
}

func TestNftablesAdapterManagesNamedSet(t *testing.T) {
	const fake = `
case "$1 $2" in
    'add table'|'add set'|'add chain') echo 'already exists' >&2; exit 1 ;;
    'add rule'|'insert rule'|'list table') ;;
    'list chain')
        if [ "$5" = input ]; then printf '%s\n' 'jump caddy_analyzer'; fi
        ;;
    'add element')
        [ "$5" = caddy_analyzer ] || exit 2
        printf '%s\n' "$7" > "$FIREWALL_STATE"
        ;;
    'get element') test -s "$FIREWALL_STATE" ;;
    'list set')
        if [ -s "$FIREWALL_STATE" ]; then
            read -r ip < "$FIREWALL_STATE"
            printf 'ip saddr %s,\n' "$ip"
        fi
        ;;
    'delete element') : > "$FIREWALL_STATE" ;;
    *) printf 'unexpected command: %s\n' "$*" >&2; exit 2 ;;
esac`
	installFirewallFixture(t, "nft", fake)
	assertFirewallLifecycle(t, NewNftablesBackend("ip"))
}

func assertFirewallLifecycle(t *testing.T, b Backend) {
	t.Helper()
	const ip = "192.0.2.9"
	if err := b.Block(ip); err != nil {
		t.Fatal(err)
	}
	if err := b.Block(ip); err != nil {
		t.Fatalf("repeated block: %v", err)
	}
	if err := b.Validate(); err != nil {
		t.Fatal(err)
	}
	if got, err := b.ListBlocked(); err != nil || !slices.Equal(got, []string{ip}) {
		t.Fatalf("blocked = %v, err = %v; want only %s", got, err, ip)
	}
	if err := b.Unblock(ip); err != nil {
		t.Fatal(err)
	}
	if got, err := b.ListBlocked(); err != nil || len(got) != 0 {
		t.Fatalf("blocked after unban = %v, err = %v", got, err)
	}
}

func TestHybridFirewallKeepsWorkingWithOneMissingBackend(t *testing.T) {
	good := installFirewallFixture(t, "iptables", `
case "$1 $2" in
    '-S CADDY_ANALYZER') printf '%s\n' '-A CADDY_ANALYZER -s 192.0.2.9/32 -m comment --comment caddy-analyzer -j DROP' ;;
    '-S INPUT') printf '%s\n' '-A INPUT -j CADDY_ANALYZER' ;;
esac`)
	missing := NewIptablesBackend(filepath.Join(t.TempDir(), "missing"), "")
	backend := NewHybridBackend(NewIptablesBackend(good, ""), missing)
	if err := backend.EnsureChain(); err != nil {
		t.Fatal(err)
	}
	if err := backend.Block("192.0.2.9"); err != nil {
		t.Fatal(err)
	}
	if ips, err := backend.ListBlocked(); err != nil || !slices.Equal(ips, []string{"192.0.2.9"}) {
		t.Fatalf("expected the working backend's result, got %v (%v)", ips, err)
	}
	if err := backend.Validate(); err == nil || !strings.Contains(err.Error(), "validation issues") {
		t.Fatalf("expected partial validation error, got %v", err)
	}
	if err := backend.Unblock("192.0.2.9"); err == nil || !strings.Contains(err.Error(), "partial unblock failures") {
		t.Fatalf("expected partial unblock error, got %v", err)
	}
	if err := NewHybridBackend(missing).Block("192.0.2.9"); err == nil {
		t.Fatal("expected failure when no backend can block")
	}
}
