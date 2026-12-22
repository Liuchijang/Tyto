package utils

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"

	"github.com/Liuchijang/Tyto/internal/module"
)

// RunPowerShell executes script via a non-interactive powershell.exe, returning
// combined stdout/stderr on failure so callers can surface the real cause.
func RunPowerShell(ctx context.Context, script string) error {
	_, err := RunPowerShellOutput(ctx, script)
	return err
}

// RunPowerShellOutput is RunPowerShell for the callers that need to hear back from
// the script rather than only whether it failed.
//
// eventlog_parser needs it: the script decides per file whether it could stage a copy
// to parse, and a log it had to skip has to reach the run summary. Discarding the
// output on success would make that decision invisible.
func RunPowerShellOutput(ctx context.Context, script string) (string, error) {
	output, err := powerShellCommand(ctx, script).CombinedOutput()
	if err != nil {
		return string(output), fmt.Errorf("powershell failed: %w\nOutput: %s", err, string(output))
	}
	return string(output), nil
}

// powerShellCommand gives the child a hidden console of its own.
//
// Sharing Tyto's changed the window under the TUI: on a console set to UTF-8, which
// console.Ensure does, powershell.exe switches the font to the raster "Terminal" as it
// starts, and nothing switches it back. Measured 2026-12-22: Consolas 8x16 before,
// Terminal 8x12 after.
//
// The new console starts on the OEM code page, so UTF-8 is set again in the script:
// file names in its output would otherwise lose every character outside that page.
func powerShellCommand(ctx context.Context, script string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", psUTF8Output+script)
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NO_WINDOW}
	return cmd
}

const psUTF8Output = "[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false\n"

func PSQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "''") + "'"
}

// PSTimestampFunction defines ConvertTo-TytoUtc, the PowerShell counterpart of
// the analyzers' formatTime.
//
// Every timestamp Tyto writes is RFC3339 in UTC, and a column named after a
// timestamp holds one of those or nothing at all. A PowerShell-hosted analyzer
// gets neither for free: piping a DateTime into Export-Csv renders it with the
// session's current culture, so the same column came out "7/12/2026 9:14:02 AM"
// on one host and would come out "12/07/2026 09:14:02" on another — not
// joinable against the Go-side analyzers, and rejected outright by an importer
// that types the column.
//
// Scripts prepend this and wrap every date-bearing property in it.
const PSTimestampFunction = `
function ConvertTo-TytoUtc {
    param($Value)

    if ($null -eq $Value) { return '' }
    $dt = $Value -as [datetime]
    if ($null -eq $dt) { return '' }
    # Get-NetTCPConnection reports an unset CreationTime as FILETIME zero, which
    # surfaces as a real DateTime in 1601 and would otherwise be exported as a
    # connection opened four centuries ago.
    if ($dt.Year -lt 1602 -or $dt.Year -gt 9999) { return '' }
    if ($dt.Kind -eq [System.DateTimeKind]::Unspecified) {
        $dt = [datetime]::SpecifyKind($dt, [System.DateTimeKind]::Local)
    }
    return $dt.ToUniversalTime().ToString('o', [System.Globalization.CultureInfo]::InvariantCulture)
}
`

// CollectGeneratedCSVs returns FileInfo for every .csv file directly inside
// dir, sorted by path. Used by analyzers that let a PowerShell script write
// its own CSV output via Export-Csv rather than through Go's csv package.
func CollectGeneratedCSVs(dir string) ([]module.FileInfo, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read output dir %s: %w", dir, err)
	}

	var files []module.FileInfo
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(strings.ToLower(entry.Name()), ".csv") {
			continue
		}

		fi, err := FileInfoFromPath(filepath.Join(dir, entry.Name()))
		if err != nil {
			return nil, err
		}
		files = append(files, fi)
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Path < files[j].Path })

	if len(files) == 0 {
		return nil, fmt.Errorf("no CSV files generated in %s", dir)
	}
	return files, nil
}
