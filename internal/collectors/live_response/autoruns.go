// Package live acquires the state that only exists while the machine is running.
//
// These are collectors, not analyzers, and the reason is ordering rather than
// tidiness. The runner puts a hard barrier between the two batches — every
// collector finishes before any analyzer starts — so as analyzers these ran
// *after* a full $MFT sweep of every drive and, when selected, a memory image.
// That is minutes on a real host, and process, connection and autostart state is
// the most volatile thing a triage collects: order of volatility says it goes
// first, not last.
//
// The rest follows from that. There is no artifact behind either module, so they
// never take part in an offline run — as collectors that falls out of the CLI's
// own mode filter instead of needing an offline-capability declaration to refuse.
package live

import (
	"context"
	"fmt"
	"strings"

	"github.com/Liuchijang/Tyto/internal/module"
	"github.com/Liuchijang/Tyto/internal/platform"
	"github.com/Liuchijang/Tyto/internal/utils"
)

func init() { module.RegisterArtifact("live", &autorunsCollector{}) }

type autorunsCollector struct{}

func (a *autorunsCollector) Name() string { return "autoruns" }
func (a *autorunsCollector) Description() string {
	return "Collect autostart configuration: services, run keys, scheduled tasks, startup folders"
}

func (a *autorunsCollector) Collect(ctx context.Context, req module.CollectRequest) module.CollectResult {
	outDir, err := req.EnsureOutputDir(a.Name())
	if err != nil {
		return module.CollectResult{OutputPath: outDir, Error: fmt.Errorf("create autoruns output dir: %w", err).Error()}
	}

	script := `
$ErrorActionPreference = 'SilentlyContinue'
$outDir = ` + utils.PSQuote(outDir) + `
` + utils.PSTimestampFunction + `

$servicesCsv = Join-Path $outDir 'services.csv'
$runKeysCsv = Join-Path $outDir 'run_keys.csv'
$tasksCsv = Join-Path $outDir 'scheduled_tasks.csv'
$startupCsv = Join-Path $outDir 'startup_folder.csv'

# A section that fails must reach the run summary: its CSV is missing or empty, and an
# empty list of autostarts is a finding.
function Write-TytoFailure($Section, $Reason) {
    Write-Output ("` + sectionFailureMarker + `" + $Section + ': ' + ([string]$Reason -replace '\s+', ' '))
}

try {
$services = Get-CimInstance Win32_Service -ErrorAction Stop | Sort-Object Name | Select-Object Name, DisplayName, State, StartMode, StartName, ProcessId, PathName, ServiceType
$services | Export-Csv -Path $servicesCsv -NoTypeInformation -Encoding UTF8 -ErrorAction Stop
} catch { Write-TytoFailure 'services' $_ }

$runLocations = @(
    'Registry::HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Run',
    'Registry::HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\RunOnce',
    'Registry::HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run',
    'Registry::HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run',
    'Registry::HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32',
    'Registry::HKEY_LOCAL_MACHINE\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder',
    'Registry::HKEY_LOCAL_MACHINE\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run',
    'Registry::HKEY_LOCAL_MACHINE\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce'
)

# Every loaded hive: S-1-5-21 misses Entra ID accounts (S-1-12-1), and the service
# accounts have Run keys too. .DEFAULT is another name for S-1-5-18.
$sidHives = Get-ChildItem Registry::HKEY_USERS | Where-Object { $_.PSChildName -match '^S-1-' -and $_.PSChildName -notmatch '_Classes$' }
foreach ($sid in $sidHives) {
    $base = 'Registry::HKEY_USERS\' + $sid.PSChildName
    $runLocations += @(
        ($base + '\Software\Microsoft\Windows\CurrentVersion\Run'),
        ($base + '\Software\Microsoft\Windows\CurrentVersion\RunOnce'),
        ($base + '\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'),
        ($base + '\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run'),
        ($base + '\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32'),
        ($base + '\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder'),
        ($base + '\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run'),
        ($base + '\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce')
    )
}

$runRows = foreach ($path in $runLocations | Sort-Object -Unique) {
    if (-not (Test-Path $path)) { continue }
    try {
        $key = Get-Item -Path $path -ErrorAction Stop
        foreach ($name in $key.GetValueNames()) {
            [pscustomobject]@{
                Location = $path
                EntryName = $(if ($name -eq '') { '(default)' } else { $name })
                # As stored. Expanding here would resolve another user's %APPDATA% to the
                # profile of whoever is running the collection.
                Command = [string]$key.GetValue($name, $null, 'DoNotExpandEnvironmentNames')
            }
        }
    } catch { Write-TytoFailure $path $_ | Out-Host }
}
$runRows | Export-Csv -Path $runKeysCsv -NoTypeInformation -Encoding UTF8

try {
$allTasks = Get-ScheduledTask -ErrorAction Stop
$tasks = foreach ($task in $allTasks) {
    $info = Get-ScheduledTaskInfo -TaskName $task.TaskName -TaskPath $task.TaskPath
    $actions = ($task.Actions | ForEach-Object {
        if ($_.Execute) {
            if ($_.Arguments) { $_.Execute + ' ' + $_.Arguments } else { $_.Execute }
        } elseif ($_.ClassId) {
            # A COM handler runs a DLL registered under this class and has no command line.
            ('COM ' + $_.ClassId + ' ' + $_.Data).TrimEnd()
        } else {
            $_.CimClass.CimClassName
        }
    }) -join ' | '
    [pscustomobject]@{
        TaskName      = $task.TaskName
        TaskPath      = $task.TaskPath
        State         = $task.State
        LastRunTimeUTC = $(if ($info.LastRunTime -and $info.LastRunTime.Year -gt 1999) { ConvertTo-TytoUtc $info.LastRunTime } else { '' })
        NextRunTimeUTC = ConvertTo-TytoUtc $info.NextRunTime
        LastTaskResult= $info.LastTaskResult
        Author        = $task.Author
        RunAs         = $(if ($task.Principal.UserId) { $task.Principal.UserId } else { $task.Principal.GroupId })
        RunLevel      = $task.Principal.RunLevel
        Description   = $task.Description
        Actions       = $actions
        Triggers      = (($task.Triggers | ForEach-Object { $_.CimClass.CimClassName }) -join ' | ')
    }
}
$tasks | Sort-Object TaskPath, TaskName | Export-Csv -Path $tasksCsv -NoTypeInformation -Encoding UTF8 -ErrorAction Stop
} catch { Write-TytoFailure 'scheduled tasks' $_ }

$startupLocations = @(
    [pscustomobject]@{ Scope = 'AllUsers'; Path = [Environment]::GetFolderPath('CommonStartup') },
    [pscustomobject]@{ Scope = 'CurrentUser'; Path = [Environment]::GetFolderPath('Startup') }
)

# Resolved in Go from ProfileList's own ProfilesDirectory rather than assumed to
# be $env:SystemDrive\Users, which is only the default.
$userProfileRoot = ` + utils.PSQuote(platform.ProfilesDirectory()) + `
Get-ChildItem -Path $userProfileRoot -Directory |
    Where-Object { $_.Name -notin '.', '..', 'Public', 'Default', 'Default User', 'All Users', 'DefaultAppPool' } |
    ForEach-Object {
    $startupPath = Join-Path $_.FullName 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'
    $startupLocations += [pscustomobject]@{ Scope = $_.Name; Path = $startupPath }
}
# Profiles ProfileList keeps outside that root.
Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList' -ErrorAction SilentlyContinue |
    ForEach-Object { $_.GetValue('ProfileImagePath') } | Where-Object { $_ } | Sort-Object -Unique |
    Where-Object { -not $_.StartsWith($userProfileRoot + '\', 'OrdinalIgnoreCase') -and -not $_.StartsWith($env:SystemRoot + '\', 'OrdinalIgnoreCase') } |
    ForEach-Object {
    $startupPath = Join-Path $_ 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'
    $startupLocations += [pscustomobject]@{ Scope = (Split-Path $_ -Leaf); Path = $startupPath }
}

$startupRows = foreach ($loc in $startupLocations) {
    if (-not (Test-Path $loc.Path)) { continue }
    Get-ChildItem -Path $loc.Path -Force | ForEach-Object {
        [pscustomobject]@{
            Scope        = $loc.Scope
            StartupPath  = $loc.Path
            Name         = $_.Name
            FullName     = $_.FullName
            Length       = if ($_.PSIsContainer) { '' } else { $_.Length }
            LastWriteTimeUTC = ConvertTo-TytoUtc $_.LastWriteTime
            IsDirectory  = $_.PSIsContainer
        }
    }
}
$startupRows | Sort-Object Scope, Name | Export-Csv -Path $startupCsv -NoTypeInformation -Encoding UTF8
`

	output, err := utils.RunPowerShellOutput(ctx, script)
	if err != nil {
		return module.CollectResult{OutputPath: outDir, Error: fmt.Errorf("collect live autoruns data: %w", err).Error()}
	}

	files, err := utils.CollectGeneratedCSVs(outDir)
	if err != nil {
		return module.CollectResult{OutputPath: outDir, Error: err.Error()}
	}
	return module.CollectResult{Files: files, OutputPath: outDir, Error: sectionFailures(output)}
}

const sectionFailureMarker = "TYTO-SECTION-FAILED "

// sectionFailures gathers what the script could not read into one warning.
func sectionFailures(output string) string {
	var failed []string
	for _, line := range strings.Split(output, "\n") {
		if reason, ok := strings.CutPrefix(strings.TrimSpace(line), sectionFailureMarker); ok {
			failed = append(failed, reason)
		}
	}
	if len(failed) == 0 {
		return ""
	}
	return "could not be collected: " + strings.Join(failed, "; ")
}
