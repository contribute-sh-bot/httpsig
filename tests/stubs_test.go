package tests

import (
	"github.com/contribute-sh/httpsig/pkg/httpsig"
)

// G3 Rule: Design/Shape stub smoke tests verify exported signatures at
// compile time only and never assert runtime stub errors.
// Blank-identifier assignments keep compilation green before and after
// Build PRs implement each RFC 9421 / 9530 / 9651 clause.
var (
	_ func() string              = httpsig.Version
	_ func(string) (bool, error) = httpsig.IsSupportedAlgorithm
	_ httpsig.Engine             = (*httpsig.DefaultEngine)(nil)
	_ error                      = httpsig.ErrInvalidInput
	_ error                      = httpsig.ErrTypeMismatch
)
