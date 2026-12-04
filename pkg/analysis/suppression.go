package analysis

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"path"
	"regexp"
	"strings"

	"github.com/lenny-ts/caddy-analyzer/pkg/types"
)

// SuppressionRule selects a rule or category and limits it to matching
// requests. All configured fields must match.
type SuppressionRule struct {
	Rule      string `json:"rule,omitempty" yaml:"rule,omitempty"`
	Category  string `json:"category,omitempty" yaml:"category,omitempty"`
	Host      string `json:"host,omitempty" yaml:"host,omitempty"`
	Path      string `json:"path,omitempty" yaml:"path,omitempty"`
	Method    string `json:"method,omitempty" yaml:"method,omitempty"`
	IP        string `json:"ip,omitempty" yaml:"ip,omitempty"`
	UserAgent string `json:"user_agent,omitempty" yaml:"user_agent,omitempty"`
	Status    int    `json:"status,omitempty" yaml:"status,omitempty"`
	Global    bool   `json:"global,omitempty" yaml:"global,omitempty"`
	Reason    string `json:"reason,omitempty" yaml:"reason,omitempty"`
}

// UnmarshalJSON rejects misspelled filters instead of silently widening a rule.
func (r *SuppressionRule) UnmarshalJSON(data []byte) error {
	type fields SuppressionRule
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	return decoder.Decode((*fields)(r))
}

type compiledSuppression struct {
	SuppressionRule
	prefix netip.Prefix
}

// Suppressions is a validated, immutable set of detection exceptions.
type Suppressions struct {
	rules []compiledSuppression
}

var (
	suppressionMethod = regexp.MustCompile("^[A-Za-z0-9!#$%&'+.^_`|~-]+$")
	suppressionDNS    = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9_-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9_-]*[a-z0-9])?)*$`)
)

// CompileSuppressions validates request filters and resolves selectors against
// built-in and custom detection rules.
func CompileSuppressions(rules []SuppressionRule, custom []DetectionPattern) (*Suppressions, error) {
	if len(rules) == 0 {
		return nil, nil
	}
	detector := NewDetectorWithPatterns(custom)
	knownRules := make(map[string]DetectionType)
	knownCategories := make(map[DetectionType]bool)
	for category := range detectionTechniques {
		knownCategories[category] = true
	}
	for _, patterns := range [][]compiledPattern{detector.patterns, rawPatterns, detector.customPatterns} {
		for _, p := range patterns {
			knownRules[p.ruleID] = p.dtype
			knownCategories[p.dtype] = true
		}
	}
	out := &Suppressions{}
	for i, r := range rules {
		r.Rule = strings.ToUpper(strings.TrimSpace(r.Rule))
		r.Category = strings.TrimSpace(r.Category)
		category, ruleKnown := knownRules[r.Rule]
		if r.Rule == "" && r.Category == "" {
			return nil, fmt.Errorf("suppress[%d]: rule or category is required", i+1)
		}
		if r.Rule != "" && !ruleKnown {
			return nil, fmt.Errorf("suppress[%d]: unknown rule %q; use rules test to find its ID", i+1, r.Rule)
		}
		if r.Category != "" && (!knownCategories[DetectionType(r.Category)] || (ruleKnown && category != DetectionType(r.Category))) {
			return nil, fmt.Errorf("suppress[%d]: invalid category %q for this selector", i+1, r.Category)
		}
		compiled, err := compileSuppression(r)
		if err != nil {
			return nil, fmt.Errorf("suppress[%d]: %w", i+1, err)
		}
		out.rules = append(out.rules, compiled)
	}
	return out, nil
}

func compileSuppression(r SuppressionRule) (compiledSuppression, error) {
	var prefix netip.Prefix
	if r.IP != "" {
		var err error
		if strings.Contains(r.IP, "/") {
			prefix, err = netip.ParsePrefix(r.IP)
		} else {
			var addr netip.Addr
			addr, err = netip.ParseAddr(r.IP)
			if err == nil && addr.Zone() == "" {
				addr = addr.Unmap()
				prefix = netip.PrefixFrom(addr, addr.BitLen())
			}
		}
		if err != nil || !prefix.IsValid() || prefix.Bits() == 0 || prefix.Addr().Is4In6() {
			return compiledSuppression{}, fmt.Errorf("invalid or unscoped IP/CIDR %q", r.IP)
		}
	}
	if r.Host != "" {
		r.Host = strings.ToLower(strings.TrimSuffix(r.Host, "."))
		if !suppressionDNS.MatchString(r.Host) && net.ParseIP(r.Host) == nil {
			return compiledSuppression{}, fmt.Errorf("host must be an exact hostname or IP without a port")
		}
	}
	if r.Path != "" {
		first, _, _ := strings.Cut(strings.TrimPrefix(r.Path, "/"), "/")
		if _, err := path.Match(r.Path, ""); err != nil || !strings.HasPrefix(r.Path, "/") ||
			(r.Path != "/" && (first == "" || strings.ContainsAny(first, "*?[") || strings.Contains(r.Path, "\\"))) {
			return compiledSuppression{}, fmt.Errorf("path must be an absolute glob starting with a literal path segment")
		}
	}
	if r.Method != "" && !suppressionMethod.MatchString(r.Method) {
		return compiledSuppression{}, fmt.Errorf("method must be an exact HTTP method token")
	}
	if r.Status != 0 && (r.Status < 100 || r.Status > 599) {
		return compiledSuppression{}, fmt.Errorf("status must be between 100 and 599")
	}
	scoped := r.Host != "" || r.Path != "" || r.Method != "" || prefix.IsValid() || r.UserAgent != "" || r.Status != 0
	if scoped == r.Global {
		return compiledSuppression{}, fmt.Errorf("use request filters or explicitly set global: true")
	}
	return compiledSuppression{SuppressionRule: r, prefix: prefix.Masked()}, nil
}

func suppressionHost(host string) string {
	if name, _, err := net.SplitHostPort(host); err == nil {
		host = name
	}
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

// Match returns the first applicable exception, if any.
func (s *Suppressions) Match(entry *types.LogEntry, category DetectionType, rule string) (SuppressionRule, bool) {
	if s == nil {
		return SuppressionRule{}, false
	}
	for _, r := range s.rules {
		if (r.Rule != "" && r.Rule != rule) || (r.Category != "" && r.Category != string(category)) ||
			(r.Host != "" && r.Host != suppressionHost(entry.Host)) || (r.Method != "" && r.Method != entry.Method) ||
			(r.Status != 0 && r.Status != entry.Status) || (r.UserAgent != "" && r.UserAgent != entry.UserAgent) {
			continue
		}
		if r.Path != "" {
			if ok, _ := path.Match(r.Path, entry.Path()); !ok {
				continue
			}
		}
		if r.prefix.IsValid() {
			addr, err := netip.ParseAddr(entry.RemoteIP)
			if err != nil || !r.prefix.Contains(addr.Unmap()) {
				continue
			}
		}
		return r.SuppressionRule, true
	}
	return SuppressionRule{}, false
}
