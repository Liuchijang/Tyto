package tui

import (
	"strconv"
	"strings"

	"github.com/charmbracelet/lipgloss"

	"github.com/Liuchijang/Tyto/internal/module"
	"github.com/Liuchijang/Tyto/internal/output"
	"github.com/Liuchijang/Tyto/internal/resource"
)

// The live list and the final summary are drawn from here, so a row does not change
// shape, colour or wording when the run ends.

var (
	statusOKStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color("182"))
	statusFailStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("175"))
	statusWarnStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("221"))
	moduleHeadStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("255"))
)

type moduleColumn struct {
	title string
	// width 0 marks the one column that takes what is left.
	width int
	right bool
	style func(progressRow) lipgloss.Style
	value func(progressRow) string
}

const moduleColumnGap = "  "

var (
	columnStatus   = moduleColumn{title: "Status", width: 12, style: rowStatusStyle}
	columnCategory = moduleColumn{title: "Category", width: 11, value: func(r progressRow) string { return "[" + r.category + "]" }}
	// Fits browser_credentials_parser, the longest name there is.
	columnModule   = moduleColumn{title: "Module", width: 26, value: func(r progressRow) string { return r.name }}
	columnFiles    = moduleColumn{title: "Files", width: 5, right: true, style: mutedCell, value: ifFinished(func(r module.Result) string { return strconv.Itoa(len(r.FilesCollected)) })}
	columnSize     = moduleColumn{title: "Size", width: 10, right: true, style: mutedCell, value: ifFinished(func(r module.Result) string { return resource.FormatBytes(module.TotalSize(r.FilesCollected)) })}
	columnDuration = moduleColumn{title: "Duration", width: 8, right: true, style: mutedCell, value: ifFinished(func(r module.Result) string { return output.FormatDuration(r.Duration) })}
	columnNote     = moduleColumn{title: "Note", style: rowStatusStyle, value: ifFinished(func(r module.Result) string { return progressSanitizeError(r.Error) })}
	columnName     = moduleColumn{title: "Module", value: columnModule.value}
)

// moduleLayouts are ordered widest first; the first one that fits wins. Category goes
// before the note does, because the module's name already implies it.
var moduleLayouts = []struct {
	minWidth int
	columns  []moduleColumn
}{
	{94, []moduleColumn{columnStatus, columnCategory, columnModule, columnFiles, columnSize, columnDuration, columnNote}},
	{81, []moduleColumn{columnStatus, columnModule, columnFiles, columnSize, columnDuration, columnNote}},
	{69, []moduleColumn{columnStatus, columnModule, columnFiles, columnSize, columnDuration}},
	{50, []moduleColumn{columnStatus, columnModule, columnDuration}},
	{0, []moduleColumn{columnStatus, columnName}},
}

func mutedCell(progressRow) lipgloss.Style { return subtleStyle }

func ifFinished(value func(module.Result) string) func(progressRow) string {
	return func(r progressRow) string {
		if r.result == nil {
			return ""
		}
		return value(*r.result)
	}
}

func rowHasWarning(r progressRow) bool {
	return r.status == statusSuccess && r.result != nil && r.result.Error != ""
}

func rowStatusStyle(r progressRow) lipgloss.Style {
	switch {
	case r.status == statusFailed:
		return statusFailStyle
	case r.status == statusSkipped, rowHasWarning(r):
		return statusWarnStyle
	case r.status == statusSuccess:
		return statusOKStyle
	case r.status == statusWaiting:
		return subtleStyle
	default:
		return lipgloss.NewStyle()
	}
}

func rowMarker(r progressRow) string {
	switch {
	case r.status == statusFailed:
		return "[-]"
	case r.status == statusSkipped:
		return "[~]"
	case rowHasWarning(r):
		return "[!]"
	case r.status == statusSuccess:
		return "[OK]"
	default:
		return "..."
	}
}

func statusOfResult(result module.Result) collectorStatus {
	switch {
	case result.Skipped:
		return statusSkipped
	case result.Success:
		return statusSuccess
	default:
		return statusFailed
	}
}

// renderModuleTable draws one line per module, each at most width wide. spinner is the
// current frame, already styled.
func renderModuleTable(rows []progressRow, spinner string, width int, withHeader bool) []string {
	columns := moduleLayouts[len(moduleLayouts)-1].columns
	for _, layout := range moduleLayouts {
		if width >= layout.minWidth {
			columns = layout.columns
			break
		}
	}

	widths := make([]int, len(columns))
	left := width - lipgloss.Width(moduleColumnGap)*(len(columns)-1)
	for i, column := range columns {
		widths[i] = column.width
		left -= column.width
	}
	for i, column := range columns {
		if column.width == 0 {
			widths[i] = max(1, left)
		}
	}

	lines := make([]string, 0, len(rows)+1)
	if withHeader {
		cells := make([]string, len(columns))
		for i, column := range columns {
			cells[i] = moduleCell(moduleHeadStyle, column.title, widths[i], column.right)
		}
		lines = append(lines, moduleLine(cells, width))
	}
	for _, row := range rows {
		cells := make([]string, len(columns))
		for i, column := range columns {
			style := lipgloss.NewStyle()
			if column.style != nil {
				style = column.style(row)
			}
			switch {
			case column.value != nil:
				cells[i] = moduleCell(style, column.value(row), widths[i], column.right)
			case row.status == statusRunning:
				cells[i] = progressPadVisibleWidth(spinner+" "+string(row.status), widths[i])
			default:
				cells[i] = moduleCell(style, rowMarker(row)+" "+string(row.status), widths[i], false)
			}
		}
		lines = append(lines, moduleLine(cells, width))
	}
	return lines
}

// moduleCell styles after trimming: trimToWidth would cut an escape sequence in half.
func moduleCell(style lipgloss.Style, value string, width int, right bool) string {
	value = trimToWidth(value, width)
	padding := strings.Repeat(" ", max(0, width-lipgloss.Width(value)))
	if right {
		return padding + style.Render(value)
	}
	return style.Render(value) + padding
}

func moduleLine(cells []string, width int) string {
	return strings.TrimRight(padLineToWidth(strings.Join(cells, moduleColumnGap), width), " ")
}

// renderReport is the summary: the same module rows the run ended on, then the full
// text of every note, which the table has no room for, then the run's own facts.
func renderReport(report output.SummaryReport, width int, withHeader bool) string {
	rows := make([]progressRow, 0, len(report.Results))
	for i := range report.Results {
		result := &report.Results[i]
		rows = append(rows, progressRow{
			name:     result.CollectorName,
			category: result.Category,
			status:   statusOfResult(*result),
			result:   result,
		})
	}

	lines := renderModuleTable(rows, "", width, withHeader)
	section := func(title string) {
		if len(lines) > 0 {
			lines = append(lines, "")
		}
		lines = append(lines, titleStyle.Render(trimToWidth(title, width)))
	}
	notes := func(title string, include func(progressRow) bool) {
		first := true
		for _, row := range rows {
			if !include(row) {
				continue
			}
			if first {
				section(title)
				first = false
			}
			lines = append(lines, rowStatusStyle(row).Render(trimToWidth(rowMarker(row)+" ["+row.category+"] "+row.name, width)))
			for _, line := range strings.Split(output.WrapText(row.result.Error, width, "    "), "\n") {
				lines = append(lines, trimToWidth(line, width))
			}
		}
	}
	notes("Failed", func(r progressRow) bool { return r.status == statusFailed })
	notes("Succeeded with warnings", rowHasWarning)
	notes("Skipped", func(r progressRow) bool { return r.status == statusSkipped })

	section("Run")
	info := report.InfoRows()
	labelWidth := 0
	for _, row := range info {
		labelWidth = max(labelWidth, lipgloss.Width(row[0]))
	}
	labelWidth = min(labelWidth, max(1, width/3))
	for _, row := range info {
		lines = append(lines, moduleCell(menuItemStyle, row[0], labelWidth, false)+" "+
			bannerMutedStyle.Render(trimToWidth("-- "+row[1], max(1, width-labelWidth-1))))
	}
	return strings.Join(lines, "\n")
}
