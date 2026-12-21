// Package release defines the version accepted by the build and the Worker probe.
package release

import (
	"errors"
	"strings"
	"unicode/utf8"
)

const MaxVersionBytes = 64

func CheckVersion(v string) error {
	if len(v) == 0 || len(v) > MaxVersionBytes || !utf8.ValidString(v) ||
		strings.TrimSpace(v) != v || strings.ContainsAny(v, "\x00\r\n") {
		return errors.New("invalid worker version: expected a single line of 1 to 64 UTF-8 bytes without surrounding whitespace")
	}
	return nil
}

// ParseVersion accepts the terminating newline of a VERSION file.
func ParseVersion(b []byte) (string, error) {
	v := string(b)
	if strings.HasSuffix(v, "\n") {
		v = strings.TrimSuffix(v[:len(v)-1], "\r")
	}
	return v, CheckVersion(v)
}
