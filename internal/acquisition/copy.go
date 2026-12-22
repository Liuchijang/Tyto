package acquisition

import (
	"errors"
	"fmt"
	"os"

	"github.com/Liuchijang/Tyto/internal/module"
	"github.com/Liuchijang/Tyto/internal/utils"
)

// Acquire copies a file that something else may hold open: a plain copy, then
// backup semantics, then its clusters read straight off the volume.
//
// The last step is the one that gets past a share-mode lock, which
// SeBackupPrivilege does not lift. A file that does not exist is returned as
// os.ErrNotExist without being escalated, so a caller can tell absent from
// unreadable.
func (p *RawVolumePool) Acquire(src, dst string) (module.FileInfo, error) {
	fi, plainErr := utils.SafeCopyFile(src, dst)
	if plainErr == nil || errors.Is(plainErr, os.ErrNotExist) {
		return fi, plainErr
	}
	fi, backupErr := utils.SafeCopyFileBackup(src, dst)
	if backupErr == nil {
		return fi, nil
	}
	if _, rawErr := p.CopyFile(src, dst); rawErr != nil {
		return module.FileInfo{}, fmt.Errorf("copy failed: %v; backup semantics failed: %v; raw read failed: %w",
			plainErr, backupErr, rawErr)
	}
	fi, err := utils.FileInfoFromPath(dst)
	if err != nil {
		return module.FileInfo{}, err
	}
	fi.SourceCreated, fi.SourceModified = utils.SourceTimesOf(src)
	return fi, nil
}
