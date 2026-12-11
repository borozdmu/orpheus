package main

import (
	"strings"
	"testing"

	"github.com/orpheus-agents/orpheus/internal/httpserver"
)

func TestOccurrencePrivateGroupInventoryAndSharedSpace(t *testing.T) {
	settings := func(name, gid, char string) *occurrenceSettings {
		return &occurrenceSettings{
			Tenant:           httpserver.OccurrenceTenant{TenantID: name, SpaceDeploymentID: "same-space", DispatchEpoch: "same-epoch", Enrollments: []httpserver.OccurrenceEnrollment{{ScheduleID: "schedule-" + name, WorkspaceID: "workspace-" + name, InstanceID: "instance-" + name, GenerationID: "gen-" + name, OperatorBindingID: "binding-" + name, RegistrationID: "registration-" + name}}},
			OtherPrivateGIDs: []string{"6001"}, IntentKey: strings.Repeat(char+"1", 32),
			Space: occurrenceSocketSettings{SocketPath: "/run/orpheus/" + name + ".sock", SocketGID: gid, SocketFDName: "run-authority-" + name, RequestKey: strings.Repeat(char+"2", 32), ResponseKey: strings.Repeat(char+"3", 32)},
		}
	}
	a, b := settings("a", "6002", "a"), settings("b", "6003", "b")
	cases := map[string]string{"missing": "", "null": "null", "not an array": "{}", "root gid": "[\"0\"]", "not canonical": "[\"06001\"]", "duplicate": "[\"6001\",\"6001\"]"}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			t.Setenv(occurrencePrivateGIDsEnv, raw)
			approval := inspectOccurrences(nil, map[string]*occurrenceSettings{"a": a, "b": b}, "6000")
			if approval["a"] || approval["b"] {
				t.Fatal("invalid inventory enabled occurrence sockets")
			}
		})
	}
	t.Setenv(occurrencePrivateGIDsEnv, `["6001"]`)
	both := map[string]*occurrenceSettings{"a": a, "b": b}
	if good := inspectOccurrences(nil, both, "6000"); !good["a"] || !good["b"] {
		t.Fatal("legitimate common Space deployment/epoch was rejected")
	}
	b.OtherPrivateGIDs = nil
	if approval := inspectOccurrences(nil, both, "6000"); !approval["a"] || approval["b"] {
		t.Fatal("missing protected inventory must affect only its own tenant")
	}
	b.OtherPrivateGIDs = []string{"6001"}
	b.Tenant.Enrollments[0].OperatorBindingID = a.Tenant.Enrollments[0].OperatorBindingID
	if approval := inspectOccurrences(nil, both, "6000"); approval["a"] || approval["b"] {
		t.Fatal("shared operator identity crossed tenants")
	}
}
