//go:build darwin || dragonfly || freebsd || illumos || linux || netbsd || openbsd

package installation

import (
	"errors"
	"math"
	"os"

	"golang.org/x/sys/unix"
)

func lockFile(f *os.File, exclusive bool) error {
	fd := f.Fd()
	if fd > math.MaxInt {
		return errors.New("invalid file descriptor")
	}
	how := unix.LOCK_SH
	if exclusive {
		how = unix.LOCK_EX
	}
	for {
		err := unix.Flock(int(fd), how)
		if !errors.Is(err, unix.EINTR) {
			return err
		}
	}
}

func unlockFile(f *os.File) error {
	fd := f.Fd()
	if fd > math.MaxInt {
		return errors.New("invalid file descriptor")
	}
	return unix.Flock(int(fd), unix.LOCK_UN)
}
