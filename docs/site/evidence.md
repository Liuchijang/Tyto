# Evidence handling

This page is for anyone who has to explain how a result was obtained.

## Collection comes first

Every collector finishes before any analyzer starts. Running processes, connections and
autostart settings are therefore captured before time is spent parsing.

```
collect            collectors ──► analyzers ──► manifest + summary ──► zip
analyze --input    verify SHA-256 ──► analyzers ──► a separate _analysis directory
```

## Files that are in use

Windows keeps many artifacts open. Tyto tries three ways, in order:

1. an ordinary copy;
2. a copy with backup privileges;
3. a read of the file's clusters straight from the NTFS volume.

If all three fail, the run says which file is missing. `$MFT` and `$Secure:$SDS` are always
read from the volume, and the change journal through Windows' own journal interface.

The third way refuses files that NTFS compressed or encrypted, because their clusters are not
their content.

## Hashes

Each file is hashed while it is written, so the SHA-256 in `manifest.json` describes the bytes
that were saved. `analyze --input` hashes the artifacts it is about to read again. On a
mismatch it warns and continues.

A file that copied at full size but contains only zeros is flagged `zero_filled`. This happens
when a security product blocks the read. The check does not cover the NTFS metadata files.

## Parsing does not change the artifact

- **Event logs** are copied, and the copy is parsed. Windows repairs a log when it opens one
  that was copied from a running system, which changes the file.
- **Registry hives** are parsed as files and never loaded into a registry.

Changes that Windows had not yet merged into a hive stay in its `.LOG1` and `.LOG2` files. Tyto
collects those but does not replay them, and warns when a hive has some.

## Which machine a CSV describes

| Command | Analyzers read |
|---|---|
| `collect --analyze` | what this run just collected |
| `analyze --input` | the given run, and nothing else |
| `analyze` without `--input` | the live machine |

If an artifact is missing or cannot be read, the module is `SKIPPED` or `FAILED`. It does not
look for another source.

## Results

| Result | Meaning |
|---|---|
| Success | everything the module looks for was handled |
| Success with a warning | there is output, and something is missing from it |
| Skipped | the run does not contain the artifact |
| Failed | the module produced nothing |

## Times

Artifact times are UTC. Times about the run itself (`start_time`, the directory name) are the
operator's local time. The time zone of the examined machine is in `manifest.json`.

## Secrets

Tyto does not decrypt browser passwords or cookies. It exports the encrypted values and keeps
the original stores, so handle a run as sensitive data.
