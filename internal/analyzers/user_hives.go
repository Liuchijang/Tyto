package analyzers

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Liuchijang/Tyto/internal/module"
	"github.com/Liuchijang/Tyto/internal/platform"
	"golang.org/x/sys/windows"
	winreg "golang.org/x/sys/windows/registry"
)

type userHiveSource struct {
	Username string
	SID      string
	HivePath string
	HiveName string
	Live     bool
}

// resolveNTUserHiveSources lists the per-user NTUSER.DAT hives to parse: the
// analyzed run's collected copies, and the live registry only when the policy
// allows it.
//
// userassist, recentdocs and runmru each carried this same chain inline. One
// copy is what keeps them agreeing about which artifact a run's output was
// derived from — and it is the one place the live fallback has to be refused for
// an offline run, instead of three.
func resolveNTUserHiveSources(req module.AnalyzeRequest) ([]userHiveSource, error) {
	dir, live, err := resolveArtifactSource(req, "registry")
	if err != nil {
		return nil, err
	}
	if live {
		return liveUserNTUserSources()
	}
	return collectedUserHiveSources(dir, "NTUSER.DAT")
}

func collectedUserHiveSources(dir, hiveName string) ([]userHiveSource, error) {
	usersDir := filepath.Join(dir, "users")
	entries, err := os.ReadDir(usersDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read collected user hive dir: %w", err)
	}

	sources := make([]userHiveSource, 0, len(entries))
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		hivePath := filepath.Join(usersDir, entry.Name(), hiveName)
		if _, err := os.Stat(hivePath); err != nil {
			continue
		}
		sources = append(sources, userHiveSource{
			Username: entry.Name(),
			HivePath: hivePath,
			HiveName: hiveName,
		})
	}
	return sources, nil
}

func liveUserNTUserSources() ([]userHiveSource, error) {
	profilesKey, ok, err := openLiveKey(winreg.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`)
	if err != nil {
		return nil, fmt.Errorf("open ProfileList: %w", err)
	}
	if !ok {
		return nil, fmt.Errorf("ProfileList is not present")
	}
	defer profilesKey.Close()

	sids, err := profilesKey.SubkeyNames()
	if err != nil {
		return nil, fmt.Errorf("enumerate ProfileList: %w", err)
	}

	sources := make([]userHiveSource, 0, len(sids))
	for _, sid := range sids {
		if strings.HasSuffix(sid, "_Classes") || sid == ".DEFAULT" {
			continue
		}

		profileKey, ok, err := profilesKey.OpenSubkey(sid)
		if err != nil || !ok {
			continue
		}
		profilePath := readRegistryFirstString(profileKey, "ProfileImagePath")
		profileKey.Close()
		if profilePath == "" {
			continue
		}
		expandedProfilePath := platform.ExpandEnv(profilePath)
		if platform.IsServiceProfile(expandedProfilePath) {
			continue
		}
		username := filepath.Base(expandedProfilePath)
		if profile, ok := platform.ProfileFor(expandedProfilePath); ok {
			username = profile.Name
		}

		userKey, ok, err := openLiveKey(winreg.USERS, sid)
		if err != nil {
			if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
				continue
			}
			return nil, fmt.Errorf("open live user hive %s: %w", sid, err)
		}
		if !ok {
			continue
		}
		userKey.Close()

		sources = append(sources, userHiveSource{
			Username: username,
			SID:      sid,
			HiveName: "NTUSER.DAT",
			Live:     true,
		})
	}

	return sources, nil
}

// parseUserHives runs parse over every user's hive. A hive that will not read costs
// that user's rows and nobody else's, and the warning names the user: without it, an
// account that could not be read looks like one that did nothing.
func parseUserHives[T any](ctx context.Context, sources []userHiveSource, parse func(registryKey, userHiveSource) ([]T, error)) ([]T, []string, error) {
	var rows []T
	var warnings []string
	for _, source := range sources {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		hive, err := openUserHiveSource(source)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("%s: %v", source.Username, err))
			continue
		}
		if pending := pendingTransactions(hive, source.Username); pending != "" {
			warnings = append(warnings, pending)
		}
		parsed, err := parse(hive, source)
		hive.Close()
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("%s: %v", source.Username, err))
		}
		rows = append(rows, parsed...)
	}
	return rows, warnings, nil
}

// noEntries is the result for a run whose hives held nothing to report.
func noEntries(outDir, what string, warnings []string) module.AnalyzeResult {
	message := "no " + what + " entries parsed"
	if len(warnings) > 0 {
		message += ": " + strings.Join(warnings, "; ")
	}
	return module.AnalyzeResult{OutputPath: outDir, Error: message}
}

// withWarnings files warnings beside a result that did produce its CSVs.
func withWarnings(result module.AnalyzeResult, warnings []string) module.AnalyzeResult {
	if result.Error == "" {
		result.Error = strings.Join(warnings, "; ")
	}
	return result
}

// openUserHiveSource opens one user hive: the live HKU subtree for a logged-on
// SID, or the collected NTUSER.DAT parsed from its file.
func openUserHiveSource(source userHiveSource) (registryKey, error) {
	if source.Live {
		key, ok, err := openLiveKey(winreg.USERS, source.SID)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, fmt.Errorf("live user hive not found: %s", source.SID)
		}
		return key, nil
	}
	return openCollectedHive(source.HivePath)
}
