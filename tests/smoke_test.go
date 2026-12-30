package tests

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/contribute-sh/httpsig/pkg/httpsig"
)

// TestSmoke verifies the Commit-0 httpsig skeleton builds, matches VERSION,
// and exposes the charter algorithm registry.
func TestSmoke(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "VERSION"))
	if err != nil {
		t.Fatalf("read ../VERSION: %v", err)
	}
	wantVersion := strings.TrimSpace(string(raw))
	if got := httpsig.Version(); got != wantVersion {
		t.Fatalf("httpsig.Version(): got %q, want %q", got, wantVersion)
	}

	eng := &httpsig.DefaultEngine{}
	if got := eng.Version(); got != wantVersion {
		t.Fatalf("DefaultEngine.Version(): got %q, want %q", got, wantVersion)
	}
	if algs := eng.SupportedAlgorithms(); len(algs) != 6 {
		t.Fatalf("SupportedAlgorithms(): got %d algorithms, want 6", len(algs))
	}

	ok, err := httpsig.IsSupportedAlgorithm("ed25519")
	if err != nil || !ok {
		t.Fatalf("IsSupportedAlgorithm(\"ed25519\"): got (%v, %v), want (true, nil)", ok, err)
	}
	if _, err := httpsig.IsSupportedAlgorithm("   "); !errors.Is(err, httpsig.ErrInvalidInput) {
		t.Fatalf("IsSupportedAlgorithm(\"   \"): got err=%v, want %v", err, httpsig.ErrInvalidInput)
	}
}
