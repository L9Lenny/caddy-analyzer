package enrich

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/lenny-ts/caddy-analyzer/pkg/types"
)

// TestUserHomeDirResolvesNonEmpty asserts the cross-platform home lookup
// returns a usable directory on the host running the tests (it must not
// silently degrade to "" the way os.Getenv("HOME") does on Windows).
func TestUserHomeDirResolvesNonEmpty(t *testing.T) {
	home := userHomeDir()
	if home == "" {
		t.Fatalf("userHomeDir() returned empty; expected a resolved home directory on %s", runtime.GOOS)
	}
	if info, err := os.Stat(home); err != nil || !info.IsDir() {
		t.Fatalf("userHomeDir()=%q is not an accessible directory: %v", home, err)
	}
}

// TestGeoIPSearchPathsPrependUserHome asserts the home-based search paths are
// built from userHomeDir() rather than the raw HOME env var, so they resolve
// on Windows where HOME is typically unset.
func TestGeoIPSearchPathsPrependUserHome(t *testing.T) {
	home := userHomeDir()
	wantCountry := []string{
		filepath.Join(home, ".config", "caddy-analyzer", "GeoIP.mmdb"),
		filepath.Join(home, ".config", "caddy-analyzer", "GeoLite2-Country.mmdb"),
		filepath.Join(home, ".config", "caddy-analyzer", "dbip-country-lite.mmdb"),
	}
	for _, want := range wantCountry {
		if !containsPath(geoIPSearchPaths, want) {
			t.Errorf("geoIPSearchPaths missing %q; got %v", want, geoIPSearchPaths)
		}
	}

	wantASN := []string{
		filepath.Join(home, ".config", "caddy-analyzer", "GeoLite2-ASN.mmdb"),
		filepath.Join(home, ".config", "caddy-analyzer", "dbip-asn-lite.mmdb"),
	}
	for _, want := range wantASN {
		if !containsPath(geoIPASNSearchPaths, want) {
			t.Errorf("geoIPASNSearchPaths missing %q; got %v", want, geoIPASNSearchPaths)
		}
	}
}

func containsPath(paths []string, want string) bool {
	for _, p := range paths {
		if p == want {
			return true
		}
	}
	return false
}

func TestGeoIPCacheExpiresAndEvictsOldest(t *testing.T) {
	oldTTL, oldSize := GeoCacheTTL(), GeoCacheMaxSize()
	t.Cleanup(func() {
		SetGeoCacheTTL(oldTTL)
		SetGeoCacheMaxSize(oldSize)
	})
	SetGeoCacheTTL(time.Hour)
	SetGeoCacheMaxSize(2)
	const first = "192.0.2.1"
	const second = "192.0.2.2"
	const third = "192.0.2.3"
	info := types.GeoInfo{CountryCode: "IT"}
	g := &GeoIP{cache: map[string]geoCacheEntry{
		first:  {info: info, time: time.Now().Add(-30 * time.Minute)},
		second: {info: info, time: time.Now()},
	}}
	if got, err := g.Lookup(first); err != nil || got != info {
		t.Fatalf("cached lookup = %+v (%v), want %+v", got, err, info)
	}
	g.cachePut(third, info)
	if _, ok := g.cache[first]; ok || len(g.cache) != 2 {
		t.Fatalf("inserting into a full cache should evict the oldest entry: %+v", g.cache)
	}
	g.cache[second] = geoCacheEntry{info: info, time: time.Now().Add(-2 * time.Hour)}
	if _, ok := g.cacheGet(second); ok {
		t.Fatal("expired cache entry was returned")
	}
	g.cache[first] = geoCacheEntry{info: info, time: time.Now().Add(-2 * time.Hour)}
	g.cachePut(second, info)
	if _, ok := g.cache[third]; !ok || len(g.cache) != 2 {
		t.Fatalf("expected expired entry to be evicted instead of a fresh one: %+v", g.cache)
	}
}
