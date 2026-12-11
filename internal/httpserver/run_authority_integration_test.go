//go:build integration

package httpserver

import (
	"net/http"
	"testing"
)

func TestRunAuthorityNotMountedOnPublicAPI(t *testing.T) {
	server, _ := testServer(t)
	status, _, _ := requestHTTP(t, server, http.MethodPost, "/internal/v1/run-authority/resolve", `{}`, "key", "")
	if status != http.StatusNotFound {
		t.Fatalf("public API exposed authority endpoint: %d", status)
	}
}
