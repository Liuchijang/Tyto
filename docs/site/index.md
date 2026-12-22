---
title: Windows artifact collection and triage
hide:
  - navigation
  - toc
---

<div class="tyto-hero" markdown>

<div class="tyto-stars" markdown="0"><svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 2400 640" preserveAspectRatio="xMidYMin slice" aria-hidden="true"><path class="pink" d="M1758 332h2v2h2v2h-2v2h-2v-2h-2v-2h2zM306 132h2v2h2v2h-2v2h-2v-2h-2v-2h2zM2042 604h2v2h2v2h-2v2h-2v-2h-2v-2h2zM568 452h2v2h2v2h-2v2h-2v-2h-2v-2h2zM728 166h2v2h2v2h-2v2h-2v-2h-2v-2h2zM2118 66h2v2h2v2h-2v2h-2v-2h-2v-2h2zM1622 118h2v2h2v2h-2v2h-2v-2h-2v-2h2zM426 244h2v2h2v2h-2v2h-2v-2h-2v-2h2zM14 502h2v2h2v2h-2v2h-2v-2h-2v-2h2zM2062 144h2v2h2v2h-2v2h-2v-2h-2v-2h2zM122 76h2v2h2v2h-2v2h-2v-2h-2v-2h2zM1966 530h2v2h2v2h-2v2h-2v-2h-2v-2h2zM304 258h2v2h2v2h-2v2h-2v-2h-2v-2h2zM1732 212h2v2h2v2h-2v2h-2v-2h-2v-2h2zM436 98h2v2h2v2h-2v2h-2v-2h-2v-2h2zM758 446h2v2h2v2h-2v2h-2v-2h-2v-2h2zM2272 438h2v2h2v2h-2v2h-2v-2h-2v-2h2zM984 124h2v2h2v2h-2v2h-2v-2h-2v-2h2zM1838 120h2v2h2v2h-2v2h-2v-2h-2v-2h2zM1952 296h2v2h2v2h-2v2h-2v-2h-2v-2h2zM28 104h2v2h2v2h-2v2h-2v-2h-2v-2h2zM72 610h2v2h2v2h-2v2h-2v-2h-2v-2h2zM1892 516h2v2h2v2h-2v2h-2v-2h-2v-2h2zM1184 58h2v2h2v2h-2v2h-2v-2h-2v-2h2zM820 90h2v2h2v2h-2v2h-2v-2h-2v-2h2zM2256 216h2v2h2v2h-2v2h-2v-2h-2v-2h2zM1480 146h2v2h2v2h-2v2h-2v-2h-2v-2h2zM218 304h2v2h2v2h-2v2h-2v-2h-2v-2h2zM338 62h2v2h2v2h-2v2h-2v-2h-2v-2h2zM670 88h2v2h2v2h-2v2h-2v-2h-2v-2h2zM2340 218h2v2h2v2h-2v2h-2v-2h-2v-2h2z"/><path class="white" d="M204 86h2v2h2v2h-2v2h-2v-2h-2v-2h2zM392 386h2v2h2v2h-2v2h-2v-2h-2v-2h2zM2324 138h2v2h2v2h-2v2h-2v-2h-2v-2h2zM552 308h2v2h2v2h-2v2h-2v-2h-2v-2h2zM2222 132h2v2h2v2h-2v2h-2v-2h-2v-2h2zM1832 302h2v2h2v2h-2v2h-2v-2h-2v-2h2zM1428 34h2v2h2v2h-2v2h-2v-2h-2v-2h2zM2030 72h2v2h2v2h-2v2h-2v-2h-2v-2h2zM1636 412h2v2h2v2h-2v2h-2v-2h-2v-2h2zM962 24h2v2h2v2h-2v2h-2v-2h-2v-2h2zM2326 338h2v2h2v2h-2v2h-2v-2h-2v-2h2zM1284 98h2v2h2v2h-2v2h-2v-2h-2v-2h2zM2232 38h2v2h2v2h-2v2h-2v-2h-2v-2h2zM692 376h2v2h2v2h-2v2h-2v-2h-2v-2h2zM2188 566h2v2h2v2h-2v2h-2v-2h-2v-2h2zM806 256h2v2h2v2h-2v2h-2v-2h-2v-2h2zM498 408h2v2h2v2h-2v2h-2v-2h-2v-2h2zM528 40h2v2h2v2h-2v2h-2v-2h-2v-2h2zM1914 160h2v2h2v2h-2v2h-2v-2h-2v-2h2zM428 550h2v2h2v2h-2v2h-2v-2h-2v-2h2zM2124 442h2v2h2v2h-2v2h-2v-2h-2v-2h2zM1810 198h2v2h2v2h-2v2h-2v-2h-2v-2h2zM2150 276h2v2h2v2h-2v2h-2v-2h-2v-2h2zM170 196h2v2h2v2h-2v2h-2v-2h-2v-2h2zM1108 28h2v2h2v2h-2v2h-2v-2h-2v-2h2zM1074 96h2v2h2v2h-2v2h-2v-2h-2v-2h2zM736 288h2v2h2v2h-2v2h-2v-2h-2v-2h2zM1602 344h2v2h2v2h-2v2h-2v-2h-2v-2h2zM294 526h2v2h2v2h-2v2h-2v-2h-2v-2h2zM616 266h2v2h2v2h-2v2h-2v-2h-2v-2h2zM1690 472h2v2h2v2h-2v2h-2v-2h-2v-2h2z"/><path class="pink far" d="M306 414h2v2h-2zM1728 96h2v2h-2zM2038 218h2v2h-2zM254 202h2v2h-2zM1950 44h2v2h-2zM380 180h2v2h-2zM1532 50h2v2h-2zM1362 96h2v2h-2zM1288 14h2v2h-2zM896 100h2v2h-2zM550 114h2v2h-2zM2070 500h2v2h-2zM2056 316h2v2h-2zM1664 18h2v2h-2zM258 26h2v2h-2zM750 50h2v2h-2zM686 512h2v2h-2zM2028 396h2v2h-2zM26 378h2v2h-2zM2306 68h2v2h-2zM142 286h2v2h-2zM1586 34h2v2h-2zM660 614h2v2h-2zM850 452h2v2h-2zM566 578h2v2h-2zM1836 34h2v2h-2zM68 344h2v2h-2zM1644 276h2v2h-2zM1334 40h2v2h-2zM500 512h2v2h-2zM28 258h2v2h-2zM1760 138h2v2h-2zM2238 294h2v2h-2zM840 350h2v2h-2zM232 576h2v2h-2zM1744 416h2v2h-2zM2270 540h2v2h-2zM1118 160h2v2h-2zM1600 228h2v2h-2zM360 488h2v2h-2zM1566 460h2v2h-2zM2366 28h2v2h-2zM1388 142h2v2h-2zM1834 396h2v2h-2zM76 292h2v2h-2zM1898 242h2v2h-2zM778 354h2v2h-2zM362 606h2v2h-2zM1828 564h2v2h-2zM1698 288h2v2h-2zM244 390h2v2h-2zM2388 90h2v2h-2zM456 340h2v2h-2zM502 574h2v2h-2zM2010 346h2v2h-2zM650 446h2v2h-2zM14 180h2v2h-2zM616 366h2v2h-2zM2388 576h2v2h-2zM1770 64h2v2h-2zM2390 290h2v2h-2zM198 514h2v2h-2zM2102 214h2v2h-2zM686 230h2v2h-2zM1540 400h2v2h-2zM2384 412h2v2h-2zM288 612h2v2h-2zM2314 14h2v2h-2z"/><path class="white far" d="M1834 456h2v2h-2zM630 548h2v2h-2zM168 14h2v2h-2zM12 24h2v2h-2zM146 360h2v2h-2zM1994 440h2v2h-2zM1914 408h2v2h-2zM426 18h2v2h-2zM512 166h2v2h-2zM554 222h2v2h-2zM2376 468h2v2h-2zM70 186h2v2h-2zM366 308h2v2h-2zM2144 172h2v2h-2zM68 24h2v2h-2zM2326 606h2v2h-2zM600 132h2v2h-2zM1548 252h2v2h-2zM2204 376h2v2h-2zM82 412h2v2h-2zM1736 24h2v2h-2zM2342 522h2v2h-2zM1762 560h2v2h-2zM204 430h2v2h-2zM830 14h2v2h-2zM306 358h2v2h-2zM2202 494h2v2h-2zM128 478h2v2h-2zM2198 436h2v2h-2zM104 240h2v2h-2zM2108 360h2v2h-2zM1688 594h2v2h-2zM1960 376h2v2h-2zM1682 354h2v2h-2zM142 538h2v2h-2zM450 476h2v2h-2zM838 170h2v2h-2zM2270 608h2v2h-2zM676 14h2v2h-2zM2108 554h2v2h-2zM1906 84h2v2h-2zM1892 612h2v2h-2zM1762 506h2v2h-2zM614 192h2v2h-2zM18 326h2v2h-2zM880 44h2v2h-2zM914 162h2v2h-2zM1554 162h2v2h-2zM1816 506h2v2h-2zM156 602h2v2h-2zM1890 28h2v2h-2zM610 26h2v2h-2zM1776 612h2v2h-2zM704 574h2v2h-2zM138 418h2v2h-2zM268 450h2v2h-2zM1974 224h2v2h-2zM1324 164h2v2h-2zM1948 610h2v2h-2zM1988 144h2v2h-2zM2074 258h2v2h-2zM1704 144h2v2h-2zM500 236h2v2h-2zM452 174h2v2h-2z"/></svg></div>

<svg class="tyto-owl" xmlns="http://www.w3.org/2000/svg" viewBox="21.5 22 213 213" aria-hidden="true"><path fill-rule="evenodd" d="M44 22h21v21h126V22h21v110h-15v36h-12v22h-29v30h41v15H59v-15h41v-30H71v-22H59v-36H44zM117 190h23v30h-23zM56 60h62v18h20V60h62v61h-62v-21h-20v21H56zM77 78h26v25H77zM153 78h26v25h-26z"/></svg>

# Windows evidence,<br>collected and parsed.

Tyto is one Windows executable for incident response. It copies forensic artifacts from a
running machine, records a SHA-256 for each, and parses them into CSV, either on the spot or
later on another machine.
{ .tyto-lead }

[Get started](getting-started.md){ .md-button .md-button--primary }
[What each CSV column means](reference/index.md){ .md-button }

</div>

![Tyto's interactive mode partway through a collection, with a status line for each module](assets/tyto-interactive-progress.png){ .tyto-shot }

## What it answers

<div class="tyto-grid" markdown>

- **Which programs ran, and when?**
  [Prefetch](reference/Prefetch.md), [UserAssist](reference/UserAssist.md), [SRUM](reference/SRUM.md)
- **Was this file ever here, and what is its hash?**
  [Amcache](reference/Amcache.md), [ShimCache](reference/ShimCache.md), [$MFT](reference/MFT.md)
- **What was created, renamed or deleted?**
  [$UsnJrnl](reference/USN-Journal.md), [$MFT](reference/MFT.md)
- **What did the user open?**
  [Jump lists](reference/Jump-Lists.md), [Recent files](reference/Recent-Files.md), [RecentDocs](reference/RecentDocs.md), [RunMRU](reference/RunMRU.md)
- **What starts by itself?**
  [Autoruns](reference/Autoruns.md), [WMI](reference/WMI.md)
- **Who logged on, and what was installed?**
  [Event log](reference/Event-Log.md)
- **What was browsed or downloaded?**
  [Browsers](reference/Browsers.md)
- **How much data left the machine?**
  [SRUM](reference/SRUM.md)

</div>

## What you can rely on

<div class="tyto-grid" markdown>

- **Evidence is not modified.** Event logs are parsed from a copy, and registry hives from the
  file.
- **Gaps are reported.** A file that could not be copied, or a record that could not be read,
  shows up as a warning or as a row that says why.
- **A CSV describes one source.** An analyzer never switches from the collected artifact to
  the live machine.
- **Times are UTC.** Every timestamp column holds an RFC 3339 instant, or is empty.

</div>

[How Tyto handles evidence](evidence.md) has the details. Each reference page also says which
format versions were tested on real artifacts and which were not.

!!! warning "Authorized use only"
    Run Tyto only on systems where you have explicit permission to collect artifacts.
