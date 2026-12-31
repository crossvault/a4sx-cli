package status

import (
	"errors"
	"strings"
)

// LogInternalError takes the raw text of an internal error into the app's log. The app sets it to its log at start;
// this package has no log of its own.
var LogInternalError = func(raw string) {}

// InternalError is what a person sees when something inside the app is wrong that they can do nothing about: always the
// same sentence. The raw text goes into the app's log only: cleaned like every shown text, on one line.
func InternalError(raw string) string {
	logInternal(raw)
	return MsgInternalError
}

func internalErr(raw string) error { return errors.New(InternalError(raw)) }

func logInternal(raw string) {
	LogInternalError(strings.Join(strings.Fields(SanitizeOutputWithLimit(raw, 256)), " "))
}
