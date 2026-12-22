# Commands

There are three ways to run Tyto, and they differ in **where an analyzer reads its sample
from**. That decides which machine the CSVs describe.

| How it is run | Analyzers read from | Administrator |
|---|---|---|
| `collect --artifact <category> --analyze` | the artifacts this run just collected | required |
| `analyze` with no `--input` | the live machine | required |
| `analyze --input <run>` | only the input, never the live machine | not required |

There is no fallback between them, so a CSV never describes a source other than the one
`manifest.json` names.

## Interactive

Run `.\tyto.exe` without a subcommand to select modules, review the runtime configuration,
watch live module status, and read the final collection summary.

## tyto collect

Acquires artifacts from the machine it runs on. Collector modules only by default — analyzers
(`*_parser`) are skipped even if a category or `all` would include them, and `--analyze` opts
into them. `autoruns` and `process_explorer` are collectors, so they run without it.

```powershell
.\tyto.exe collect --artifact registry,eventlog,prefetch     # by module name
.\tyto.exe collect --artifact ntfs,execution                 # by category
.\tyto.exe collect --artifact ntfs --analyze                 # collect, then parse what was collected
.\tyto.exe collect --artifact registry --output C:\triage --timeout 10m
.\tyto.exe collect --artifact all --output E:\evidence --cpu-limit 60 --disk-io 80MB
.\tyto.exe collect --artifact ntfs --no-compress
```

!!! note
    **`--analyze` follows categories, not module names.** `--artifact ntfs --analyze` adds
    `mft_parser`, `usnjrnl_parser` and `secure_sds_parser` because `ntfs` is a category;
    `--artifact mft --analyze` adds nothing, because `mft` names one collector. List the parsers
    explicitly instead: `--artifact mft,mft_parser --analyze`.

### All `collect` flags

| Flag | Description |
|---|---|
| `-a, --artifact` | Comma-separated modules or categories, or `list` to print every module with its description. Required |
| `--analyze` | Also run the analyzers for the selected categories. Off by default |
| `-o, --output` | Base directory the run directory is created in. Defaults to `.` |
| `-t, --timeout` | Timeout per module; `0` (the default) disables it |
| `--cpu-limit` | CPU cap for Tyto and every process it spawns, via a Windows Job Object. Defaults to 60, clamped to 10–80 |
| `--disk-io` | Disk bandwidth cap for Tyto and every process it spawns, e.g. `80MB`. No cap by default |
| `--compress` / `--no-compress` | Zip the run directory when finished. **On** by default |
| `-v, --verbose` | Verbose/debug output |


## tyto analyze

Runs analyzer modules. `--input` decides which machine they describe, and that is the only
difference between the two ways to call it.

```powershell
# Offline: parse a run collected earlier, on the investigator's machine.
.\tyto.exe analyze --input D:\evidence\HOST_20260812_134006.zip        # a compressed run, what collect leaves by default
.\tyto.exe analyze --input D:\evidence\HOST_20260812_134006 -o D:\cases\1234
.\tyto.exe analyze --input HOST_20260812_134006.zip --artifact ntfs,eventlog

# Live: no --input, so the analyzers read this machine. Requires Administrator.
.\tyto.exe analyze --artifact shimcache_parser,prefetch_parser
.\tyto.exe analyze --artifact wmi_parser                               # carve the live OBJECTS.DATA, plus a CIM query
```

### All `analyze` flags

| Flag | Description |
|---|---|
| `-i, --input` | The run directory or `.zip` to analyze. Omit it to analyze the live machine instead |
| `-a, --artifact` | Comma-separated analyzers or categories, or `list` to print every module with its description. Defaults to `all` |
| `--keep-extracted` | Keep the directory an input archive was extracted into, instead of removing it when the run ends |
| `-o, --output` | Base directory the analysis run directory is created in. Defaults to `.` |
| `-t, --timeout` | Timeout per analyzer; `0` (the default) disables it |
| `--cpu-limit` | CPU cap for Tyto and every process it spawns, via a Windows Job Object. Defaults to 60, clamped to 10–80 |
| `--disk-io` | Disk bandwidth cap for Tyto and every process it spawns, e.g. `80MB`. No cap by default |
| `--compress` | Zip the analysis output when finished. **Off** by default, unlike collection — the output is CSV an analyst opens straight away |
| `-v, --verbose` | Verbose/debug output |

There is no `--no-compress` here; compression is already off unless `--compress` asks for it.
