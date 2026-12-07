package runner

import (
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

const maxSummaryBytes = 64 * 1024 // 64 KiB cap for ORCH_SUMMARY_FILE

// BuildExecutionSummary reads ORCH_SUMMARY_FILE if the script wrote custom Markdown.
// If empty or absent, it builds an automatic fallback summary with status, duration,
// peak RAM, and the last 5 redacted output lines.
func BuildExecutionSummary(
	summaryPath string,
	status string,
	exitCode int,
	duration time.Duration,
	peakRAMMB float64,
	lastLines []string,
	secretValues []string,
) string {
	if summaryPath != "" {
		if custom := readSummaryFile(summaryPath); custom != "" {
			return RedactString(custom, secretValues)
		}
	}

	var sb strings.Builder
	fmt.Fprintf(&sb, "### Execution Summary\n\n")
	fmt.Fprintf(&sb, "- **Status:** `%s` (exit code `%d`)\n", status, exitCode)
	fmt.Fprintf(&sb, "- **Duration:** `%s`\n", duration.Round(time.Millisecond))
	fmt.Fprintf(&sb, "- **Peak RAM:** `%.1f MB`\n", peakRAMMB)

	if len(lastLines) > 0 {
		fmt.Fprintf(&sb, "\n#### Last Output Lines\n```text\n")
		for _, line := range lastLines {
			sb.WriteString(line)
			sb.WriteByte('\n')
		}
		sb.WriteString("```\n")
	}
	return sb.String()
}

func readSummaryFile(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxSummaryBytes))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}
