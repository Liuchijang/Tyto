# Modules

Use a category — `browser`, `eventlog`, `execution`, `live`, `memory`, `ntfs`, `registry`,
`system` — or `all` to select every module in it, collectors and analyzers alike. `live` holds
only collectors, so `collect --artifact live` runs both and `analyze --artifact live` has
nothing to run.

The same lists come from the binary, generated from the module registry: `tyto collect --help`
prints each category with its modules, and `--artifact list` prints every module with its
description.

## Collectors (15)

| Name | Category | Description |
|---|---|---|
| [`browser`](reference/Browsers.md) | `browser` | Collects browser artifacts from Chromium and Firefox profiles: history, cookies, credential stores, bookmarks, preferences, session files, the flat LevelDB stores (Local Storage, Session Storage, Platform Notifications, Service Worker, Sync Data), and extension manifests without the extension payloads. `IndexedDB` and the HTTP cache are left out — hundreds of megabytes per profile for artifacts nothing here parses yet |
| [`eventlog`](reference/Event-Log.md) | `eventlog` | Collects Windows Event Log files (`.evtx`) |
| [`amcache`](reference/Amcache.md) | `execution` | Collects `Amcache.hve` and transaction logs |
| [`prefetch`](reference/Prefetch.md) | `execution` | Collects Windows Prefetch files (`.pf`) |
| [`jumplist`](reference/Jump-Lists.md) | `execution` | Collects jump lists per user profile: both `AutomaticDestinations` and `CustomDestinations`, including the `.temp` files Windows leaves behind mid-write — on one measured host those held 155 embedded links against 120 in the finished files |
| [`recentfiles`](reference/Recent-Files.md) | `execution` | Collects the shell links a user leaves when opening a document, from **two** folders: `Windows\Recent` and `Office\Recent`. Office keeps its own MRU, and only that copy survives a user clearing the shell's list |
| `ram` | `memory` | Acquires physical memory using `winpmem` |
| [`mft`](reference/MFT.md) | `ntfs` | Collects the `$MFT` via raw disk access, from every fixed drive |
| [`secure_sds`](reference/Secure-SDS.md) | `ntfs` | Collects the `$Secure:$SDS` stream, from every fixed drive |
| [`usnjrnl`](reference/USN-Journal.md) | `ntfs` | Collects the `$UsnJrnl:$J` USN Change Journal, from every fixed drive |
| [`autoruns`](reference/Autoruns.md) | `live` | Captures autostart configuration from the running system: services, run keys per machine and per loaded user hive, scheduled tasks with their actions, account and triggers, and every startup folder. **Live state, not an artifact** |
| [`process_explorer`](reference/Process-Explorer.md) | `live` | Captures running processes with command lines and owners, every loaded module, and TCP/UDP connections joined to the owning process. Falls back to `netstat -ano` where the `Get-Net*` cmdlets are unavailable. **Live state, not an artifact** |
| `registry` | `registry` | Collects primary registry hives and transaction logs (excludes `SECURITY`, which requires `SYSTEM`, not just Administrator) |
| [`srum`](reference/SRUM.md) | `system` | Collects the SRUM database (`SRUDB.dat`) |
| [`wmi`](reference/WMI.md) | `system` | Collects WMI repository files |


## Analyzers (18)

Every analyzer reads an artifact, so each works against a collected run or the live machine
and is available to `analyze --input`.

`autoruns` and `process_explorer` are **collectors**. They acquire state that exists only
while the machine is running, and the runner finishes every collector before it starts any
analyzer — as analyzers they would capture the most volatile data in a run only after every
artifact had been copied, a memory image included. Use `collect` for them, not `analyze`.

| Name | Category | Description |
|---|---|---|
| [`amcache_parser`](reference/Amcache.md) | `execution` | Parses `Amcache.hve`: executables with their SHA-1, whether or not an installed program claims them, installed programs, drivers, devices and shortcuts. Eight CSVs |
| [`browser_history_parser`](reference/Browsers.md) | `browser` | Parses visits and downloads from Chromium `History` and Firefox `places.sqlite`. Downloads carry the redirect chain and the decoded Safe Browsing verdict |
| [`browser_cookies_parser`](reference/Browsers.md) | `browser` | Parses cookie metadata — host, path, creation, expiry, last access, `Secure`/`HttpOnly`/`SameSite` — from every cookie store a profile has |
| [`browser_credentials_parser`](reference/Browsers.md) | `browser` | Parses saved-login metadata and autofill from `Login Data`, `Web Data`, `logins.json` and `formhistory.sqlite`. Separate from the other browser analyzers so a triage can skip the most sensitive artifacts |
| [`browser_profile_parser`](reference/Browsers.md) | `browser` | Parses bookmarks with folder paths, installed extensions with their permissions and content scripts, selected profile settings, omnibox shortcuts, media history and DIPS bounce records |
| [`eventlog_parser`](reference/Event-Log.md) | `eventlog` | Parses EVTX logs |
| [`jumplist_parser`](reference/Jump-Lists.md) | `execution` | Parses jump lists: the DestList of each automatic file and the LNK bodies both kinds wrap. Reports what was opened, in what order, on which machine, from which volume, and the target's own size, timestamps and `$MFT` position. Three CSVs: a row per file (including the empty ones), a row per DestList entry, and a row per link in a custom destinations file |
| [`mft_parser`](reference/MFT.md) | `ntfs` | Parses `$MFT` into CSV, one row per file with its resolved full path. A file spread over several records is put back together, and a deleted file is not placed under a folder that has since been replaced |
| [`prefetch_parser`](reference/Prefetch.md) | `execution` | Parses Prefetch records, decompressing the Windows 10/11 container first. Reports up to **eight execution timestamps** per program with the run count, the volumes it touched with their serials and creation times, and every file and directory the traced runs loaded. Versions 17 through 31 (XP to Windows 11). Four CSVs: per-record summary, a run-time timeline, volumes, and path references |
| [`recentdocs_parser`](reference/RecentDocs.md) | `registry` | Parses RecentDocs entries |
| [`recentfiles_parser`](reference/Recent-Files.md) | `execution` | Parses Recent and Office Recent shell links. Carries the link file's own creation and modification times — the first and last time that document was opened — alongside everything the link records about the target, including the serial and label of a volume that has since been unplugged |
| [`runmru_parser`](reference/RunMRU.md) | `registry` | Parses RunMRU entries |
| [`secure_sds_parser`](reference/Secure-SDS.md) | `ntfs` | Parses `$Secure:$SDS`: the owner, group and access list sizes behind each `SecurityId` in the `$MFT` output |
| [`shimcache_parser`](reference/ShimCache.md) | `registry` | Parses ShimCache |
| [`srum_parser`](reference/SRUM.md) | `system` | Parses the SRUM database into one CSV per provider table, resolving application and user IDs through `SruDbIdMapTable`, network adapter types out of the interface LUID, and Wi-Fi profile names from the `SOFTWARE` hive |
| [`userassist_parser`](reference/UserAssist.md) | `registry` | Parses UserAssist |
| [`usnjrnl_parser`](reference/USN-Journal.md) | `ntfs` | Parses USN records, joining in `$MFT` paths, sizes and timestamps when `mft` or `mft_parser` is part of the run. The join checks sequence numbers, so a reused entry does not lend its details to a file that is gone |
| [`wmi_parser`](reference/WMI.md) | `system` | Reports WMI event-subscription persistence from two sources. It carves `__FilterToConsumerBinding`, `__EventFilter` and the consumer records out of `OBJECTS.DATA` — the run's collected copy, or the live host's file — which is what makes it work offline and what lets it recover subscriptions already deleted from the repository. When analyzing the live machine it additionally queries `root\subscription` for the authoritative current view plus the namespace tree. The two sets of CSVs keep separate names because they are separate evidence |


What every CSV column means, and when it is blank, is documented per artifact in the
[output reference](reference/index.md).
