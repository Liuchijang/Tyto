# Get started

You need Windows 10, Windows 11 or Windows Server 2016 or later, and Administrator rights to
collect. Analyzing a run you already have needs no special rights.

## 1. Get the executable

Download `tyto.exe` from the [releases page](https://github.com/Liuchijang/Tyto/releases), or
build it with Go 1.26 or later:

```powershell
git clone https://github.com/Liuchijang/Tyto.git
cd Tyto
go build -trimpath -buildvcs=false -ldflags "-s -w" -o tyto.exe .
```

It is a single file with nothing to install.

## 2. Collect

Open a terminal **as Administrator** on the affected machine.

=== "Interactive"

    ```powershell
    .\tyto.exe
    ```

    Pick modules, check the settings, and watch them run.

=== "Command line"

    ```powershell
    .\tyto.exe collect --artifact all --output E:\evidence
    ```

    Collects everything and leaves a ZIP in `E:\evidence`.

Write the output to another drive if you can. A write to the disk under investigation can
overwrite deleted data.

## 3. Analyze

On your own machine, no Administrator needed:

```powershell
.\tyto.exe analyze --input E:\evidence\HOST_20260812_134006.zip --output D:\cases\1234
```

Tyto checks the artifacts against the hashes recorded at collection, then writes the CSVs to
`HOST_20260812_134006_analysis`.

## 4. Read the result

1. **Open `summary.txt` first.** It lists what each module did and every warning. Read the
   warnings before you conclude that something is absent.
2. **Open the CSVs** under `Analyzer\`, in Timeline Explorer, Excel or any other tool.
3. **Look up columns** in the [output reference](reference/index.md). It says what each one
   means and why a cell can be blank.

```
HOSTNAME_YYYYMMDD_HHMMSS/
  manifest.json      SHA-256, size and source times of every file; the machine's time zone
  summary.txt        what each module did, with warnings
  collector.log      what happened, in order
  <category>/        the collected artifacts
  Analyzer/<name>/   the CSVs
```

## Collecting memory

Tyto does not include a memory driver. To use the `ram` module, put `winpmem_mini_x64.exe`
next to `tyto.exe`, in the current directory, or on `PATH`. Without it the module fails, the
rest of the run continues, and the summary says so.
