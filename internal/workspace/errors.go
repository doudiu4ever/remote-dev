package workspace

import (
	"context"
	"encoding/json"
	"errors"
	"os"
)

// The SDK duplicates the JSON in a text block, escaping it again. Leave space
// for the JSON-RPC envelope, handle and an extra level of string escaping.
const MaxResult = 18 << 10
const pageBudget = 14 << 10

func EncodedSize(v any) int {
	b, err := json.Marshal(v)
	if err != nil {
		return MaxResult + 1
	}
	return len(b)
}

var (
	errPath      = errors.New("invalid or escaping workspace path")
	errMissing   = errors.New("workspace path not found")
	ErrAccess    = errors.New("workspace access denied")
	errType      = errors.New("wrong file type or unsupported special file")
	errInput     = errors.New("invalid range, limit or encoding")
	errPattern   = errors.New("invalid search query, regular expression or filename glob")
	errCursor    = errors.New("invalid, expired or mismatched page cursor; restart the listing or search")
	ErrBusy      = errors.New("worker busy; retry later")
	ErrTooLarge  = errors.New("entry exceeds the response size limit")
	errTimeout   = errors.New("workspace operation timed out")
	errOperation = errors.New("workspace operation failed")
)

func SafeError(err error) error {
	for _, e := range []error{ErrConflict, ErrEdit, ErrLargeEdit, errPath, errMissing, ErrAccess, errType, errInput, errPattern, errCursor, ErrBusy, ErrTooLarge, errTimeout} {
		if err.Error() == e.Error() {
			return e
		}
	}
	switch {
	case errors.Is(err, os.ErrNotExist):
		return errMissing
	case errors.Is(err, os.ErrPermission):
		return ErrAccess
	case errors.Is(err, context.DeadlineExceeded):
		return errTimeout
	}
	return errOperation
}
