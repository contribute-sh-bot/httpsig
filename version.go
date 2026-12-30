package httpsig

import (
	_ "embed"
	"strings"
)

//go:embed VERSION
var embeddedVersion string

// Version returns the trimmed semantic version embedded from VERSION.
func Version() string {
	v := strings.TrimSpace(embeddedVersion)
	if v == "" {
		return "0.1.0"
	}
	return v
}
