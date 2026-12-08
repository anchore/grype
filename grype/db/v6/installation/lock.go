package installation

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/spf13/afero"

	db "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/internal/log"
)

func (c curator) lockPath() string {
	return filepath.Join(c.config.DBRootDir, fmt.Sprintf(".db-v%d.lock", db.ModelVersion))
}

func (c curator) lock(exclusive bool) (func(), error) {
	if _, ok := c.fs.(*afero.OsFs); !ok {
		return func() {}, nil
	}

	wrapErr := func(err error) error {
		return fmt.Errorf("unable to lock vulnerability database: %w", err)
	}

	if exclusive {
		if err := os.MkdirAll(c.config.DBRootDir, 0o700); err != nil {
			return nil, wrapErr(err)
		}
	} else if _, err := os.Stat(c.config.DBRootDir); err != nil {
		if os.IsNotExist(err) {
			return func() {}, nil
		}
		return nil, wrapErr(err)
	}

	lockPath := c.lockPath()
	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		if exclusive {
			return nil, wrapErr(err)
		}
		f, err = os.Open(lockPath)
		if err != nil {
			log.WithFields("path", lockPath, "error", err).Trace("unable to open db lock file for shared lock")
			return func() {}, nil
		}
	}

	if err := lockFile(f, exclusive); err != nil {
		log.CloseAndLogError(f, lockPath)
		return nil, wrapErr(err)
	}

	return func() {
		if err := unlockFile(f); err != nil {
			log.WithFields("path", lockPath, "error", err).Trace("unable to release db lock")
		}
		log.CloseAndLogError(f, lockPath)
	}, nil
}
