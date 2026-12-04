package output

import (
	"fmt"
	"slices"
	"strings"

	"github.com/lenny-ts/caddy-analyzer/pkg/types"
)

func (r *Report) suppressionAudit() (int64, []types.SuppressedDetection) {
	stats := r.engine.Stats()
	records := stats.SuppressedDetections
	if r.defang && len(records) > 0 {
		records = slices.Clone(records)
		for i := range records {
			records[i].IP = DefangIP(records[i].IP)
			records[i].Path = Defang(records[i].Path)
			records[i].Reason = Defang(records[i].Reason)
		}
	}
	return stats.SuppressedCount, records
}

func (r *Report) printSuppressionAuditTable() error {
	count, records := r.suppressionAudit()
	if count == 0 {
		return nil
	}
	var out strings.Builder
	fmt.Fprintf(&out, "\nSuppressed detections: %d (showing %d)\n", count, len(records))
	for _, record := range records {
		fmt.Fprintf(&out, "  %q %q %q %q %q\n", record.Category, record.Rule, record.IP, record.Path, record.Reason)
	}
	_, err := fmt.Fprint(r.writer, out.String())
	return err
}
