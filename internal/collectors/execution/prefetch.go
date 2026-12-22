// Package execution implements collectors for Windows execution artifacts.
package execution

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Liuchijang/Tyto/internal/acquisition"
	"github.com/Liuchijang/Tyto/internal/module"
	"github.com/Liuchijang/Tyto/internal/platform"
	"github.com/Liuchijang/Tyto/internal/utils"
)

func init() { module.RegisterArtifact("execution", &prefetchCollector{}) }

type prefetchCollector struct{}

func (c *prefetchCollector) Name() string { return "prefetch" }
func (c *prefetchCollector) Description() string {
	return "Collect Prefetch files"
}

func (c *prefetchCollector) Collect(ctx context.Context, req module.CollectRequest) module.CollectResult {
	outDir, err := req.EnsureOutputDir(filepath.Join("execution", "prefetch"))
	if err != nil {
		return module.CollectResult{OutputPath: outDir, Error: fmt.Errorf("create prefetch output dir: %w", err).Error()}
	}

	prefetchDir := filepath.Join(platform.SystemRoot(), "Prefetch")
	entries, err := os.ReadDir(prefetchDir)
	if err != nil {
		return module.CollectResult{OutputPath: outDir, Error: fmt.Errorf("read Prefetch directory: %w", err).Error()}
	}

	rawPool := &acquisition.RawVolumePool{}
	defer rawPool.Close()

	var allFiles []module.FileInfo
	var failures []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		select {
		case <-ctx.Done():
			return module.CollectResult{Files: allFiles, OutputPath: outDir, Error: ctx.Err().Error()}
		default:
		}
		if !strings.HasSuffix(strings.ToLower(e.Name()), ".pf") {
			continue
		}
		src := filepath.Join(prefetchDir, e.Name())
		dst := filepath.Join(outDir, e.Name())
		fi, err := rawPool.Acquire(src, dst)
		if err != nil {
			// Windows prunes this directory while it is being read, so a file that
			// is gone is not a gap. Any other failure is a program run nobody would
			// know is missing.
			if !errors.Is(err, os.ErrNotExist) {
				failures = append(failures, fmt.Sprintf("%s: %v", e.Name(), err))
			}
			continue
		}
		allFiles = append(allFiles, fi)
	}

	if len(allFiles) == 0 && len(failures) == 0 {
		return module.CollectResult{OutputPath: outDir, Error: fmt.Sprintf("no prefetch files found in %s", prefetchDir)}
	}
	return module.CollectResult{Files: allFiles, OutputPath: outDir, Error: strings.Join(failures, "; ")}
}

func (c *prefetchCollector) EstimatedBytes() int64 {
	return utils.PathsSize(filepath.Join(platform.SystemRoot(), "Prefetch"))
}
