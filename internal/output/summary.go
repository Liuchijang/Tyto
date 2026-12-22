package output

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Liuchijang/Tyto/internal/module"
	"github.com/Liuchijang/Tyto/internal/platform"
	"github.com/Liuchijang/Tyto/internal/resource"
	"github.com/charmbracelet/lipgloss"
	"github.com/muesli/reflow/wordwrap"
)

type SummaryReport struct {
	Hostname            string
	OS                  string
	Architecture        string
	Version             string
	OutputDir           string
	StartedAt           time.Time
	FinishedAt          time.Time
	Timezone            *platform.TimezoneInfo
	TotalDuration       time.Duration
	TimeoutPerCollector time.Duration
	Workers             string
	CollectorsTotal     int
	SuccessCount        int
	FailureCount        int
	SkippedCount        int
	Results             []module.Result
}

func NewSummaryReport(outputDir string, startedAt time.Time, totalDuration time.Duration, timeout time.Duration, workers string, results []module.Result) SummaryReport {
	host := platform.DetectHost()
	timezone := platform.DetectTimezone()

	successCount := 0
	failureCount := 0
	skippedCount := 0
	for _, result := range results {
		switch {
		case result.Skipped:
			skippedCount++
		case result.Success:
			successCount++
		default:
			failureCount++
		}
	}

	return SummaryReport{
		Hostname:            host.Hostname,
		OS:                  host.OS,
		Architecture:        host.Architecture,
		Version:             Version,
		OutputDir:           outputDir,
		StartedAt:           startedAt,
		FinishedAt:          startedAt.Add(totalDuration),
		Timezone:            &timezone,
		TotalDuration:       totalDuration,
		TimeoutPerCollector: timeout,
		Workers:             workers,
		CollectorsTotal:     len(results),
		SuccessCount:        successCount,
		FailureCount:        failureCount,
		SkippedCount:        skippedCount,
		Results:             results,
	}
}

// InfoRows are the facts about the run itself, for summary.txt and the TUI alike.
func (r SummaryReport) InfoRows() [][]string {
	return [][]string{
		{"Host", r.Hostname},
		{"Collector version", r.Version},
		{"Platform", fmt.Sprintf("%s/%s", r.OS, r.Architecture)},
		{"Started", r.StartedAt.Format(time.RFC3339)},
		{"Finished", r.FinishedAt.Format(time.RFC3339)},
		{"Host timezone", r.Timezone.String()},
		{"Output", r.OutputDir},
		{"Modules", fmt.Sprintf("%d", r.CollectorsTotal)},
		{"Succeeded", fmt.Sprintf("%d", r.SuccessCount)},
		{"Failed", fmt.Sprintf("%d", r.FailureCount)},
		{"Skipped", fmt.Sprintf("%d", r.SkippedCount)},
		{"Workers", r.Workers},
		{"Timeout per module", formatTimeout(r.TimeoutPerCollector)},
		{"Total duration", FormatDuration(r.TotalDuration)},
	}
}

// Render is summary.txt: plain text, no ANSI. The TUI draws its own from the same report.
func (r SummaryReport) Render() string {
	tableRows := make([][]string, 0, len(r.Results))
	for _, result := range r.Results {
		tableRows = append(tableRows, []string{
			result.Category,
			result.CollectorName,
			resultStatus(result),
			fmt.Sprintf("%d", len(result.FilesCollected)),
			resource.FormatBytes(module.TotalSize(result.FilesCollected)),
			FormatDuration(result.Duration),
			resultErrorBrief(result, 48),
		})
	}

	var b strings.Builder
	b.WriteString("Collection Summary\n")
	b.WriteString(strings.Repeat("=", 18))
	b.WriteString("\n\n")
	b.WriteString(renderFixedWidthTable(
		[]string{"Field", "Value"},
		[]int{23, 33},
		r.InfoRows(),
	))
	b.WriteString("\n\n")
	b.WriteString(renderFixedWidthTable(
		[]string{"Category", "Module", "Status", "Files", "Size", "Duration", "Error"},
		[]int{10, 16, 8, 5, 10, 8, 48},
		tableRows,
	))
	failed := r.FailedResults()
	if len(failed) > 0 {
		b.WriteString("\n\nFailure Details\n")
		b.WriteString(strings.Repeat("-", len("Failure Details")))
		b.WriteString("\n")
		for _, result := range failed {
			b.WriteString(fmt.Sprintf("! [%s] %s duration=%s\n", result.Category, result.CollectorName, FormatDuration(result.Duration)))
			b.WriteString(WrapText("error: "+sanitizeCell(result.Error), 118, "  "))
			b.WriteString("\n")
		}
	}
	skipped := r.SkippedResults()
	if len(skipped) > 0 {
		b.WriteString("\n\nSkipped\n")
		b.WriteString(strings.Repeat("-", len("Skipped")))
		b.WriteString("\n")
		for _, result := range skipped {
			b.WriteString(fmt.Sprintf("- [%s] %s\n", result.Category, result.CollectorName))
			b.WriteString(WrapText("reason: "+sanitizeCell(result.Error), 118, "  "))
			b.WriteString("\n")
		}
	}
	warnings := r.WarningResults()
	if len(warnings) > 0 {
		b.WriteString("\n\nWarnings (succeeded with partial errors)\n")
		b.WriteString(strings.Repeat("-", len("Warnings (succeeded with partial errors)")))
		b.WriteString("\n")
		for _, result := range warnings {
			b.WriteString(fmt.Sprintf("* [%s] %s duration=%s\n", result.Category, result.CollectorName, FormatDuration(result.Duration)))
			b.WriteString(WrapText("warning: "+sanitizeCell(result.Error), 118, "  "))
			b.WriteString("\n")
		}
	}
	b.WriteString("\n")

	return b.String()
}

func (r SummaryReport) FailedResults() []module.Result {
	var failed []module.Result
	for _, result := range r.Results {
		if !result.Success && !result.Skipped {
			failed = append(failed, result)
		}
	}
	return failed
}

// SkippedResults holds the modules that had nothing to do, which is not a failure:
// the summary's own counters already keep the two apart.
func (r SummaryReport) SkippedResults() []module.Result {
	var skipped []module.Result
	for _, result := range r.Results {
		if result.Skipped {
			skipped = append(skipped, result)
		}
	}
	return skipped
}

func (r SummaryReport) WarningResults() []module.Result {
	var warnings []module.Result
	for _, result := range r.Results {
		if result.Success && result.Error != "" {
			warnings = append(warnings, result)
		}
	}
	return warnings
}

func WriteSummary(outputDir string, report SummaryReport) error {
	summaryPath := filepath.Join(outputDir, "summary.txt")
	if err := os.WriteFile(summaryPath, []byte(report.Render()), 0o644); err != nil {
		return fmt.Errorf("write summary.txt: %w", err)
	}
	return nil
}

func resultStatus(result module.Result) string {
	if result.Status != "" {
		return strings.ToUpper(result.Status)
	}
	if result.Skipped {
		return "SKIPPED"
	}
	if result.Success {
		return "SUCCESS"
	}
	return "FAILED"
}

func resultErrorBrief(result module.Result, width int) string {
	if result.Error == "" {
		return "-"
	}
	return trimToWidth(sanitizeCell(result.Error), width)
}

func renderFixedWidthTable(headers []string, widths []int, rows [][]string) string {
	var b strings.Builder
	border := tableBorder(widths)
	b.WriteString(border)
	b.WriteString("\n")
	b.WriteString(tableRowFixed(headers, widths))
	b.WriteString("\n")
	b.WriteString(border)
	b.WriteString("\n")
	for _, row := range rows {
		b.WriteString(tableRowFixed(row, widths))
		b.WriteString("\n")
	}
	b.WriteString(border)
	return b.String()
}

func tableBorder(widths []int) string {
	var b strings.Builder
	b.WriteString("+")
	for _, width := range widths {
		b.WriteString(strings.Repeat("-", width+2))
		b.WriteString("+")
	}
	return b.String()
}

func tableRowFixed(values []string, widths []int) string {
	var b strings.Builder
	b.WriteString("|")
	for idx, width := range widths {
		value := ""
		if idx < len(values) {
			value = trimToWidth(sanitizeCell(values[idx]), width)
		}
		padding := width - lipgloss.Width(value)
		if padding < 0 {
			padding = 0
		}
		b.WriteString(" ")
		b.WriteString(value)
		b.WriteString(strings.Repeat(" ", padding))
		b.WriteString(" |")
	}
	return b.String()
}

func sanitizeCell(value string) string {
	value = strings.ReplaceAll(value, "\r", " ")
	value = strings.ReplaceAll(value, "\n", " ")
	value = strings.TrimSpace(value)
	if value == "" {
		return "-"
	}
	return value
}

// FormatDuration keeps milliseconds below a second and one decimal above it.
func FormatDuration(d time.Duration) string {
	if d <= 0 {
		return "0s"
	}
	if d < time.Second {
		return d.Round(time.Millisecond).String()
	}
	return d.Round(100 * time.Millisecond).String()
}

func formatTimeout(d time.Duration) string {
	if d <= 0 {
		return "disabled"
	}
	return d.String()
}

// WrapText folds value to width, every line starting with indent.
func WrapText(value string, width int, indent string) string {
	value = sanitizeCell(value)
	if width <= len(indent)+8 {
		return indent + value
	}

	contentWidth := width - len(indent)
	words := strings.Fields(wordwrap.String(value, contentWidth))
	if len(words) == 0 {
		return indent
	}

	var lines []string
	current := ""
	for _, word := range words {
		for lipgloss.Width(word) > contentWidth {
			chunk := trimToWidth(word, contentWidth)
			chunk = strings.TrimSuffix(chunk, "...")
			if chunk == "" {
				break
			}
			if current != "" {
				lines = append(lines, indent+current)
				current = ""
			}
			lines = append(lines, indent+chunk)
			runes := []rune(word)
			word = string(runes[len([]rune(chunk)):])
		}

		candidate := word
		if current != "" {
			candidate = current + " " + word
		}
		if lipgloss.Width(candidate) <= contentWidth {
			current = candidate
			continue
		}
		if current != "" {
			lines = append(lines, indent+current)
		}
		current = word
	}

	if current != "" {
		lines = append(lines, indent+current)
	}

	return strings.Join(lines, "\n")
}

func trimToWidth(value string, width int) string {
	if width <= 0 {
		return ""
	}
	if lipgloss.Width(value) <= width {
		return value
	}

	suffix := "..."
	if width <= len(suffix) {
		return strings.Repeat(".", width)
	}

	runes := []rune(value)
	for len(runes) > 0 && lipgloss.Width(string(runes)+suffix) > width {
		runes = runes[:len(runes)-1]
	}
	if len(runes) == 0 {
		return suffix
	}
	return string(runes) + suffix
}
