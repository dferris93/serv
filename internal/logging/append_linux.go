package logging

import (
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// RWF_APPEND selects EOF atomically for this write. An explicit offset of
// zero leaves the open-file description's current offset unchanged.
type appendFD struct{ file *os.File }

func appendInheritedFile(file *os.File) (io.Writer, error) {
	out := appendFD{file}
	// A zero-byte call checks syscall availability without changing the log.
	_, err := out.Write(nil)
	return out, err
}

func (out appendFD) logFile() *os.File { return out.file }

func (out appendFD) Write(p []byte) (int, error) {
	conn, err := out.file.SyscallConn()
	if err != nil {
		return 0, err
	}
	var n int
	var writeErr error
	err = conn.Control(func(fd uintptr) {
		for {
			n, writeErr = unix.Pwritev2(int(fd), [][]byte{p}, 0, unix.RWF_APPEND)
			if writeErr != unix.EINTR {
				break
			}
		}
	})
	if err != nil {
		return 0, err
	}
	if writeErr != nil {
		return 0, writeErr
	}
	if n != len(p) {
		return n, io.ErrShortWrite
	}
	return n, nil
}
