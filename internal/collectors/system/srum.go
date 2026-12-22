package system

import (
	"context"
	"fmt"
	"path/filepath"

	"github.com/Liuchijang/Tyto/internal/acquisition"
	"github.com/Liuchijang/Tyto/internal/module"
	"github.com/Liuchijang/Tyto/internal/platform"
	"github.com/Liuchijang/Tyto/internal/utils"
)

func init() { module.RegisterArtifact("system", &srumCollector{}) }

type srumCollector struct{}

func (c *srumCollector) Name() string { return "srum" }
func (c *srumCollector) Description() string {
	return "Collect SRUM"
}

func (c *srumCollector) Collect(ctx context.Context, req module.CollectRequest) module.CollectResult {
	outDir, err := req.EnsureOutputDir("system")
	if err != nil {
		return module.CollectResult{OutputPath: outDir, Error: fmt.Errorf("create system output dir: %w", err).Error()}
	}

	srumPath := filepath.Join(platform.SystemRoot(), "System32", "sru", "SRUDB.dat")
	dst := filepath.Join(outDir, "SRUDB.dat")
	rawPool := &acquisition.RawVolumePool{}
	defer rawPool.Close()
	fi, err := rawPool.Acquire(srumPath, dst)
	if err != nil {
		return module.CollectResult{OutputPath: outDir, Error: fmt.Errorf("collect SRUDB.dat: %w", err).Error()}
	}
	return module.CollectResult{Files: []module.FileInfo{fi}, OutputPath: outDir}
}

func (c *srumCollector) EstimatedBytes() int64 {
	return utils.PathsSize(filepath.Join(platform.SystemRoot(), "System32", "sru", "SRUDB.dat"))
}
