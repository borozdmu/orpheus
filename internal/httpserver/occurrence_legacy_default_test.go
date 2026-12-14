//go:build integration && !occurrencemixed

package httpserver

import (
	"testing"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/internal/store"
)

func checkLegacyOccurrenceBeforeFinish(_ *testing.T, _ *store.Store, _, _ uuid.UUID) func() {
	return func() {}
}
