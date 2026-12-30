package httpsig

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	root "github.com/contribute-sh/httpsig"
)

// ErrInvalidInput is returned when a Commit-0 validation helper receives empty input.
var ErrInvalidInput = errors.New("httpsig: invalid input")

// ErrTypeMismatch is the sentinel error for typed RFC 9651 Structured Field Value
// parameter accessors (CVE-2026-73859 hardening: zero unchecked interface assertions).
var ErrTypeMismatch = errors.New("httpsig: structured field value type mismatch")

// Subcommands lists the CLI commands defined by the httpsig v1.0 charter.
var Subcommands = []string{"digest", "sign", "verify", "inspect"}

// Algorithms lists the six normative RFC 9421 cryptographic algorithms targeted for v1.0.
var Algorithms = []string{
	"hmac-sha256",
	"ed25519",
	"ecdsa-p256-sha256",
	"ecdsa-p384-sha384",
	"rsa-pss-sha512",
	"rsa-v1_5-sha256",
}

// Engine defines the top-level Commit-0 interface verified by compile-time stub assertions.
type Engine interface {
	Version() string
	SupportedAlgorithms() []string
}

// DefaultEngine implements Engine for Commit-0 smoke checks.
type DefaultEngine struct{}

// Version reads VERSION from the working directory or its ancestors, falling back to
// the embedded VERSION constant compiled into the binary.
func Version() string {
	dir, err := os.Getwd()
	if err == nil {
		for {
			if raw, readErr := os.ReadFile(filepath.Join(dir, "VERSION")); readErr == nil {
				if v := strings.TrimSpace(string(raw)); v != "" {
					return v
				}
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
			dir = parent
		}
	}
	return root.Version()
}

// Version returns the repository version string.
func (e *DefaultEngine) Version() string {
	return Version()
}

// SupportedAlgorithms returns a defensive copy of the normative RFC 9421 algorithm names.
func (e *DefaultEngine) SupportedAlgorithms() []string {
	out := make([]string, len(Algorithms))
	copy(out, Algorithms)
	return out
}

// IsSupportedAlgorithm reports whether alg is one of the six normative RFC 9421 algorithms.
func IsSupportedAlgorithm(alg string) (bool, error) {
	trimmed := strings.TrimSpace(alg)
	if trimmed == "" {
		return false, ErrInvalidInput
	}
	for _, a := range Algorithms {
		if a == trimmed {
			return true, nil
		}
	}
	return false, nil
}
