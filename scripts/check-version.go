// Check the build label or VERSION file before creating release artifacts.
package main

import (
	"fmt"
	"io"
	"os"
	"strings"

	"remote-dev/internal/release"
)

func main() {
	var err error
	if len(os.Args) == 1 {
		var assignment string
		assignment, err = linkerAssignment(os.Getenv("VERSION"))
		if err == nil {
			fmt.Println(assignment)
		}
	} else {
		// Two bytes for CRLF and one to detect overflow.
		var b []byte
		b, err = io.ReadAll(io.LimitReader(os.Stdin, release.MaxVersionBytes+3))
		if err == nil {
			_, err = release.ParseVersion(b)
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// Go splits -ldflags a second time, without escape processing inside quotes.
func linkerAssignment(v string) (string, error) {
	if err := release.CheckVersion(v); err != nil {
		return "", err
	}
	arg := "main.version=" + v
	switch {
	case !strings.ContainsAny(v, " \t"):
		return arg, nil
	case !strings.Contains(v, "'"):
		return "'" + arg + "'", nil
	case !strings.Contains(v, `"`):
		return `"` + arg + `"`, nil
	default:
		return "", fmt.Errorf("cannot quote a version with whitespace and both quote types for the Go linker")
	}
}
