package cmd

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/lenny-ts/caddy-analyzer/pkg/analysis"
	"github.com/lenny-ts/caddy-analyzer/pkg/config"
	"github.com/lenny-ts/caddy-analyzer/pkg/parser"
	"github.com/lenny-ts/caddy-analyzer/pkg/reader"
	"github.com/lenny-ts/caddy-analyzer/pkg/types"
)

func init() {
	group := &cobra.Command{Use: "suppress", Short: "Inspect and validate detection exceptions"}
	group.AddCommand(
		&cobra.Command{
			Use: "list", Short: "List active suppression rules", Args: cobra.NoArgs,
			RunE: listSuppressions,
		},
		&cobra.Command{
			Use: "test <caddy-json|->", Short: "Show actionable and suppressed detections for one access log entry", Args: cobra.ExactArgs(1),
			RunE: testSuppression,
		},
		&cobra.Command{
			Use: "validate <config.yaml|config.json>", Short: "Validate a suppression configuration file", Args: cobra.ExactArgs(1),
			RunE: validateSuppressions,
		},
	)
	rootCmd.AddCommand(group)
}

func listSuppressions(cmd *cobra.Command, _ []string) error {
	rules := suppressionRules
	if rules == nil {
		rules = []analysis.SuppressionRule{}
	}
	enc := json.NewEncoder(cmd.OutOrStdout())
	enc.SetIndent("", "  ")
	return enc.Encode(rules)
}

func validateSuppressions(cmd *cobra.Command, args []string) error {
	var rules []analysis.SuppressionRule
	var err error
	if strings.HasSuffix(strings.ToLower(args[0]), ".json") {
		var cfg *config.Config
		cfg, err = config.LoadFile(args[0])
		if err == nil {
			rules = cfg.Suppress
			if rules == nil {
				err = fmt.Errorf("%s: suppress must be a list", args[0])
			}
		}
	} else {
		rules, err = config.LoadSuppressionFile(args[0])
	}
	if err != nil {
		return err
	}
	if _, err := analysis.CompileSuppressions(rules, customPatterns); err != nil {
		return err
	}
	_, err = fmt.Fprintf(cmd.OutOrStdout(), "Validated %d suppression rule(s).\n", len(rules))
	return err
}

func testSuppression(cmd *cobra.Command, args []string) error {
	line := args[0]
	if line == "-" {
		input := cmd.InOrStdin()
		if input == os.Stdin {
			if info, err := os.Stdin.Stat(); err == nil && info.Mode()&os.ModeCharDevice != 0 {
				return fmt.Errorf("pipe one Caddy JSON access log entry into suppress test -")
			}
		}
		raw, err := io.ReadAll(io.LimitReader(input, reader.MaxLineSize+1))
		if err != nil {
			return err
		}
		line = string(raw)
	}
	if len(line) > reader.MaxLineSize {
		return fmt.Errorf("access log entry exceeds %d bytes", reader.MaxLineSize)
	}
	parsed, err := parser.Parse(line)
	if err != nil {
		return err
	}
	entry, ok := parsed.(*types.LogEntry)
	if !ok {
		return fmt.Errorf("expected a Caddy JSON access log entry")
	}
	if flagTrustXFF {
		applyForwarded(entry, types.Filters{TrustForwarded: true})
	}
	type result struct {
		Category analysis.DetectionType `json:"category"`
		Rule     string                 `json:"rule,omitempty"`
		Status   string                 `json:"status"`
		Reason   string                 `json:"reason,omitempty"`
	}
	rows := []result{}
	det := newDetector()
	det.SetExplain(func(explanation analysis.Explanation) {
		rows = append(rows, result{Category: explanation.Detection.Type, Rule: explanation.RuleID, Status: "actionable"})
	})
	det.SetSuppressions(suppressions, func(_ *types.LogEntry, detection analysis.Detection, id string, rule analysis.SuppressionRule) {
		rows = append(rows, result{Category: detection.Type, Rule: id, Status: "suppressed", Reason: rule.Reason})
	})
	det.DetectAll(entry)
	enc := json.NewEncoder(cmd.OutOrStdout())
	enc.SetIndent("", "  ")
	return enc.Encode(rows)
}
