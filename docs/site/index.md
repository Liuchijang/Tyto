---
title: Windows artifact collection and triage
hide:
  - navigation
  - toc
---

# Collect on the affected host. Analyze anywhere.

<p class="tyto-lead" markdown>
Tyto is one Windows executable for incident response. It copies forensic artifacts from a
running machine, records a SHA-256 for each, and parses them into CSV, either on the spot or
later on another machine.
</p>

[Get started](getting-started.md){ .md-button .md-button--primary }
[What each CSV column means](reference/index.md){ .md-button }

![Tyto's interactive mode partway through a collection, with a status line for each module](assets/tyto-interactive-progress.png){ .tyto-shot }

## What it answers

| Question | Where to look |
|---|---|
| Which programs ran, and when? | [Prefetch](reference/Prefetch.md), [UserAssist](reference/UserAssist.md), [SRUM](reference/SRUM.md) |
| Was this file ever here, and what is its hash? | [Amcache](reference/Amcache.md), [ShimCache](reference/ShimCache.md), [$MFT](reference/MFT.md) |
| What was created, renamed or deleted? | [$UsnJrnl](reference/USN-Journal.md), [$MFT](reference/MFT.md) |
| What did the user open? | [Jump lists](reference/Jump-Lists.md), [Recent files](reference/Recent-Files.md), [RecentDocs](reference/RecentDocs.md), [RunMRU](reference/RunMRU.md) |
| What starts by itself? | [Autoruns](reference/Autoruns.md), [WMI](reference/WMI.md) |
| Who logged on, and what was installed? | [Event log](reference/Event-Log.md) |
| What was browsed or downloaded? | [Browsers](reference/Browsers.md) |
| How much data left the machine? | [SRUM](reference/SRUM.md) |

## What you can rely on

- **Evidence is not modified.** Event logs are parsed from a copy, and registry hives from the
  file.
- **Gaps are reported.** A file that could not be copied, or a record that could not be read,
  shows up as a warning or as a row that says why.
- **A CSV describes one source.** An analyzer never switches from the collected artifact to
  the live machine.
- **Times are UTC.** Every timestamp column holds an RFC 3339 instant, or is empty.

[How Tyto handles evidence](evidence.md) has the details. Each reference page also says which
format versions were tested on real artifacts and which were not.

!!! warning "Authorized use only"
    Run Tyto only on systems where you have explicit permission to collect artifacts.
