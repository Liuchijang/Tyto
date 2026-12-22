package analyzers

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/Liuchijang/Tyto/internal/module"
	"github.com/Liuchijang/Tyto/internal/ntfs"
)

func init() { module.RegisterAnalyzer(&recentDocsParser{}) }

type recentDocsParser struct{ offlineCapable }

type recentDocsRow struct {
	Username              string
	HiveSource            string
	KeyPath               string
	Extension             string
	ValueName             string
	MRUPosition           string
	EntryName             string
	KeyLastWriteTimestamp string
}

func (c *recentDocsParser) Name() string     { return "recentdocs_parser" }
func (c *recentDocsParser) Category() string { return "registry" }
func (c *recentDocsParser) Description() string {
	return "Parse RecentDocs"
}

func (c *recentDocsParser) Analyze(ctx context.Context, req module.AnalyzeRequest) module.AnalyzeResult {
	outDir, err := req.EnsureOutputDir(c.Name())
	if err != nil {
		return analyzerError(outDir, fmt.Errorf("create recentdocs output dir: %w", err))
	}

	sources, err := resolveNTUserHiveSources(req)
	if err != nil {
		if errors.Is(err, errNoCollectedSource) {
			return skippedNoSource(outDir, "collected NTUSER.DAT hives")
		}
		return analyzerError(outDir, err)
	}
	if len(sources) == 0 {
		return module.AnalyzeResult{OutputPath: outDir, Error: "no NTUSER.DAT sources found in collected registry output or live registry"}
	}

	rows, warnings, err := parseUserHives(ctx, sources, parseRecentDocsFromRoot)
	if err != nil {
		return analyzerError(outDir, err)
	}
	if len(rows) == 0 {
		return noEntries(outDir, "RecentDocs", warnings)
	}

	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Username == rows[j].Username {
			if rows[i].KeyPath == rows[j].KeyPath {
				// Shorter first, so 10 follows 9 and a value outside the list leads.
				a, b := rows[i].MRUPosition, rows[j].MRUPosition
				if len(a) != len(b) {
					return len(a) < len(b)
				}
				if a != b {
					return a < b
				}
				return rows[i].ValueName < rows[j].ValueName
			}
			return rows[i].KeyPath < rows[j].KeyPath
		}
		return rows[i].Username < rows[j].Username
	})

	csvRows := make([][]string, 0, len(rows))
	for _, row := range rows {
		csvRows = append(csvRows, []string{
			row.Username,
			row.HiveSource,
			row.KeyPath,
			row.Extension,
			row.ValueName,
			row.MRUPosition,
			row.EntryName,
			row.KeyLastWriteTimestamp,
		})
	}
	return withWarnings(csvResult(outDir, "recentdocs_entries.csv", []string{
		"Username",
		"HiveSource",
		"KeyPath",
		"Extension",
		"ValueName",
		"MRUPosition",
		"EntryName",
		"KeyLastWriteTimestamp",
	}, csvRows), warnings)
}

func parseRecentDocsFromRoot(root registryKey, source userHiveSource) ([]recentDocsRow, error) {
	key, ok, err := root.OpenSubkey(`Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs`)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, nil
	}
	defer key.Close()

	rows := make([]recentDocsRow, 0, 128)
	if err := walkRecentDocsKey(key, `Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs`, source, &rows); err != nil {
		return nil, err
	}
	return rows, nil
}

func walkRecentDocsKey(key registryKey, keyPath string, source userHiveSource, rows *[]recentDocsRow) error {
	mruPositions := parseMRUListEx(key)
	valueNames, err := key.ValueNames()
	if err == nil {
		for _, valueName := range valueNames {
			if strings.EqualFold(valueName, "MRUListEx") || strings.EqualFold(valueName, "MRUList") {
				continue
			}

			entryName := readRecentDocsEntry(key, valueName)
			if entryName == "" {
				continue
			}

			*rows = append(*rows, recentDocsRow{
				Username:              source.Username,
				HiveSource:            ternary(source.Live, "LiveNTUSER", source.HiveName),
				KeyPath:               keyPath,
				Extension:             filepath.Base(keyPath),
				ValueName:             valueName,
				MRUPosition:           mruPositionString(mruPositions, valueName),
				EntryName:             entryName,
				KeyLastWriteTimestamp: key.LastWriteString(),
			})
		}
	}

	subKeys, err := key.SubkeyNames()
	if err != nil {
		return nil
	}
	for _, name := range subKeys {
		subKey, ok, err := key.OpenSubkey(name)
		if err != nil || !ok {
			continue
		}
		nextPath := keyPath + `\` + name
		if err := walkRecentDocsKey(subKey, nextPath, source, rows); err != nil {
			subKey.Close()
			return err
		}
		subKey.Close()
	}
	return nil
}

func parseMRUListEx(key registryKey) map[string]int {
	data, ok := readRegistryBinaryValue(key, "MRUListEx")
	if !ok || len(data) < 4 {
		return map[string]int{}
	}

	positions := make(map[string]int)
	order := 0
	for offset := 0; offset+4 <= len(data); offset += 4 {
		value := binary.LittleEndian.Uint32(data[offset : offset+4])
		if value == 0xFFFFFFFF {
			break
		}
		positions[strconv.FormatUint(uint64(value), 10)] = order
		order++
	}
	return positions
}

func mruPositionString(positions map[string]int, valueName string) string {
	if pos, ok := positions[valueName]; ok {
		return strconv.Itoa(pos)
	}
	return ""
}

func readRecentDocsEntry(key registryKey, valueName string) string {
	if data, ok := readRegistryBinaryValue(key, valueName); ok {
		return decodeRecentDocsBinary(data)
	}
	return readRegistryFirstString(key, valueName)
}

func decodeRecentDocsBinary(data []byte) string {
	if len(data) == 0 {
		return ""
	}
	if len(data)%2 == 1 {
		data = data[:len(data)-1]
	}
	for end := 2; end <= len(data); end += 2 {
		if end+1 < len(data) && data[end] == 0 && data[end+1] == 0 {
			return ntfs.UTF16String(data[:end])
		}
	}
	return ntfs.UTF16String(data)
}
