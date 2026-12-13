package cli

import (
	"bufio"
	"io"
	"strings"
)

func readPasswordPrompt(in io.Reader, sc *bufio.Scanner, out io.Writer, prompt string) (string, error) {
	if pw, handled, err := readTTYPassword(in, out, prompt); handled {
		return pw, err
	}
	if prompt != "" && out != nil {
		_, _ = io.WriteString(out, prompt)
	}
	if sc == nil {
		sc = bufio.NewScanner(in)
	}
	if !sc.Scan() {
		if err := sc.Err(); err != nil {
			return "", err
		}
		return "", io.EOF
	}
	return strings.TrimRight(sc.Text(), "\r\n"), nil
}
