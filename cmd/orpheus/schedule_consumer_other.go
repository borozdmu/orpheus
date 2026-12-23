//go:build !linux

package main

import (
	"net/http"

	"github.com/orpheus-agents/orpheus/internal/store"
)

type consumerApproval struct{}

func inspectScheduleConsumers(map[string]tenantSettings, map[string]*tenantScheduleApproval, map[string]*runAuthorityApproval, string) map[string]*consumerApproval {
	return nil
}
func configureScheduleConsumer(*store.Store, string, *consumerApproval, *privateServer, http.Handler, func() bool) *privateServer {
	return nil
}
