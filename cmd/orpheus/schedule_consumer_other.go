//go:build !linux

package main

import (
	"github.com/orpheus-agents/orpheus/internal/store"
	"net/http"
)

type consumerApproval struct{}

func inspectScheduleConsumers(map[string]tenantSettings, map[string]*tenantScheduleApproval, map[string]*runAuthorityApproval, string) map[string]*consumerApproval {
	return nil
}
func configureScheduleConsumer(*store.Store, string, *consumerApproval, *privateServer, http.Handler, func() bool) *privateServer {
	return nil
}
