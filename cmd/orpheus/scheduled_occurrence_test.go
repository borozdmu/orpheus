package main

import (
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"strings"
	"testing"

	"github.com/orpheus-agents/orpheus/internal/httpserver"
	"github.com/orpheus-agents/orpheus/internal/runauthoritytls"
)

func TestOccurrencePrivateGroupInventoryAndSharedSpace(t *testing.T) {
	load := func(f runauthoritytls.ServerFiles, _ int) (*tls.Config, [][32]byte, error) {
		return &tls.Config{MinVersion: tls.VersionTLS13}, [][32]byte{sha256.Sum256([]byte(f.CAPath)), sha256.Sum256([]byte(f.CertPath)), sha256.Sum256([]byte(f.ClientCertFile))}, nil
	}
	inspect := func(cfgs map[string]*occurrenceSettings) map[string]occurrenceApproval {
		return inspectOccurrencesWithTLS(nil, cfgs, "6000", "", load)
	}

	settings := func(name, gid, char string) *occurrenceSettings {
		return &occurrenceSettings{
			Tenant:           httpserver.OccurrenceTenant{TenantID: name, SpaceDeploymentID: "same-space", DispatchEpoch: "same-epoch", Enrollments: []httpserver.OccurrenceEnrollment{{ScheduleID: "schedule-" + name, WorkspaceID: "workspace-" + name, InstanceID: "instance-" + name, GenerationID: "gen-" + name, OperatorBindingID: "binding-" + name, RegistrationID: "registration-" + name}}},
			OtherPrivateGIDs: []string{"6001"}, IntentKey: strings.Repeat(char+"1", 32),
			Space: occurrenceSocketSettings{SocketPath: "/run/orpheus/" + name + ".sock", SocketGID: gid, SocketFDName: "run-authority-" + name, PeerUID: gid, RequestKey: strings.Repeat(char+"2", 32), ResponseKey: strings.Repeat(char+"3", 32),
				TLS: runauthoritytls.ServerFiles{CAPath: "/etc/orpheus/" + name + "/ca.pem", CertPath: "/etc/orpheus/" + name + "/server.pem", KeyPath: "/etc/orpheus/" + name + "/server.key", ClientCertFile: "/etc/orpheus/" + name + "/client.pem", ServerName: name + ".core.test.invalid", ClientName: name + ".space.test.invalid"}},
		}
	}
	a, b := settings("a", "6002", "a"), settings("b", "6003", "b")
	cases := map[string]string{"missing": "", "null": "null", "not an array": "{}", "root gid": "[\"0\"]", "not canonical": "[\"06001\"]", "duplicate": "[\"6001\",\"6001\"]"}
	for name, raw := range cases {
		t.Run(name, func(t *testing.T) {
			t.Setenv(occurrencePrivateGIDsEnv, raw)
			approval := inspect(map[string]*occurrenceSettings{"a": a, "b": b})
			if approval["a"].valid || approval["b"].valid {
				t.Fatal("invalid inventory enabled occurrence sockets")
			}
		})
	}
	t.Setenv(occurrencePrivateGIDsEnv, `["6001"]`)
	both := map[string]*occurrenceSettings{"a": a, "b": b}
	if good := inspect(both); !good["a"].valid || !good["b"].valid {
		t.Fatal("legitimate common Space deployment/epoch was rejected")
	}
	b.OtherPrivateGIDs = nil
	if approval := inspect(both); !approval["a"].valid || approval["b"].valid {
		t.Fatal("missing protected inventory must affect only its own tenant")
	}
	b.OtherPrivateGIDs = []string{"6001"}
	b.Tenant.Enrollments[0].OperatorBindingID = a.Tenant.Enrollments[0].OperatorBindingID
	if approval := inspect(both); approval["a"].valid || approval["b"].valid {
		t.Fatal("shared operator identity crossed tenants")
	}
	b.Tenant.Enrollments[0].OperatorBindingID = "binding-b"
	saved := b.Space.TLS
	b.Space.TLS = runauthoritytls.ServerFiles{}
	if approval := inspect(both); !approval["a"].valid || approval["b"].valid || approval["b"].space != nil {
		t.Fatal("missing TLS configuration took a plaintext fallback")
	}
	b.Space.TLS = saved
	b.Space.PeerUID = "0"
	if approval := inspect(both); !approval["a"].valid || approval["b"].valid {
		t.Fatal("unconfigured or root peer UID was accepted")
	}
	b.Space.PeerUID = "6003"
	b.Space.TLS.CAPath = a.Space.TLS.CAPath
	if approval := inspect(both); approval["a"].valid || approval["b"].valid {
		t.Fatal("shared CA path did not quarantine both peers")
	}
	b.Space.TLS = saved
	reusedSPKI := func(f runauthoritytls.ServerFiles, gid int) (*tls.Config, [][32]byte, error) {
		cfg, keys, err := load(f, gid)
		if f == saved {
			keys[2] = sha256.Sum256([]byte(a.Space.TLS.ClientCertFile))
		}
		return cfg, keys, err
	}
	if approval := inspectOccurrencesWithTLS(nil, both, "6000", "", reusedSPKI); approval["a"].valid || approval["b"].valid {
		t.Fatal("same client SPKI copied to unrelated paths did not quarantine both peers")
	}
	provider := map[string]tenantSettings{"provider": {Schedule: &tenantScheduleSettings{RunAuthority: &runAuthoritySettings{TLS: a.Space.TLS}}}}
	if approval := inspectOccurrencesWithTLS(provider, both, "6000", "6005", load); approval["a"].valid || !approval["b"].valid {
		t.Fatal("an occurrence listener reused the Provider identity")
	}
	missing := func(f runauthoritytls.ServerFiles, gid int) (*tls.Config, [][32]byte, error) {
		if f == saved {
			return nil, nil, errors.New("synthetic leaf unavailable")
		}
		return load(f, gid)
	}
	if approval := inspectOccurrencesWithTLS(nil, both, "6000", "", missing); !approval["a"].valid || approval["b"].valid {
		t.Fatal("unreadable TLS material took a plaintext fallback")
	}
	b.Box = new(b.Space)
	b.Box.SocketPath, b.Box.SocketFDName, b.Box.SocketGID = "/run/orpheus/box.sock", "run-authority-b-box", "6004"
	b.Box.RequestKey, b.Box.ResponseKey = strings.Repeat("d1", 32), strings.Repeat("d2", 32)
	if approval := inspect(both); !approval["a"].valid || approval["b"].valid {
		t.Fatal("Space TLS identity was reused for Box")
	}

}
