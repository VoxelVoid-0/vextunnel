//go:build linux

package cli

import (
	"errors"
	"io"
	"os"
	"strings"
	"syscall"
	"unsafe"
)

func readTTYPassword(in io.Reader, out io.Writer, prompt string) (string, bool, error) {
	f, ok := in.(*os.File)
	if !ok {
		return "", false, nil
	}
	fd := f.Fd()
	var oldState syscall.Termios
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(syscall.TCGETS), uintptr(unsafe.Pointer(&oldState))); errno != 0 {
		return "", false, nil
	}

	if prompt != "" && out != nil {
		_, _ = io.WriteString(out, prompt)
	}

	newState := oldState
	newState.Lflag &^= syscall.ECHO
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(syscall.TCSETS), uintptr(unsafe.Pointer(&newState))); errno != 0 {
		return "", false, nil
	}
	defer func() {
		_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(syscall.TCSETS), uintptr(unsafe.Pointer(&oldState)))
		if out != nil {
			_, _ = io.WriteString(out, "\n")
		}
	}()

	var buf [1]byte
	var line []byte
	for {
		n, err := f.Read(buf[:])
		if n > 0 {
			if buf[0] == '\n' {
				break
			}
			line = append(line, buf[0])
		}
		if err != nil {
			if errors.Is(err, syscall.EINTR) {
				return "", true, errors.New("password input interrupted")
			}
			if errors.Is(err, io.EOF) && len(line) > 0 {
				break
			}
			return "", true, err
		}
	}
	return strings.TrimRight(string(line), "\r\n"), true, nil
}
