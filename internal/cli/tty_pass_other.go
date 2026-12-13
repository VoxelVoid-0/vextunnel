//go:build !linux

package cli

import "io"

func readTTYPassword(_ io.Reader, _ io.Writer, _ string) (string, bool, error) {
	return "", false, nil
}
