//go:build !darwin && !dragonfly && !freebsd && !illumos && !linux && !netbsd && !openbsd && !windows

package installation

import "os"

func lockFile(*os.File, bool) error {
	return nil
}

func unlockFile(*os.File) error {
	return nil
}
