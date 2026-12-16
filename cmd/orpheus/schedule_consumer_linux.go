//go:build linux

package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/config"
	"github.com/orpheus-agents/orpheus/internal/httpserver"
	"github.com/orpheus-agents/orpheus/internal/operatorfile"
	"github.com/orpheus-agents/orpheus/internal/runauthoritytls"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store"
	"github.com/orpheus-agents/orpheus/internal/store/db"
	"golang.org/x/sys/unix"
)

const (
	consumerPath           = "/internal/v1/schedule-consumer/readiness"
	consumerSchema         = "schedule-consumer-installation.v2"
	consumerRequest        = "X-Schedule-Installation-Request-MAC"
	consumerResponse       = "X-Schedule-Installation-Response-MAC"
	consumerRequestDomain  = "kord.schedule.installation.request.v2\n"
	consumerResponseDomain = "kord.schedule.installation.response.v2\n"
)

var consumerFD = regexp.MustCompile(`^schedule-consumer-[a-zA-Z0-9][a-zA-Z0-9_-]{0,62}$`)
var consumerPositive = regexp.MustCompile(`^[1-9][0-9]{0,19}$`)
var errInvalidConsumer = errors.New("invalid schedule consumer installation")

type consumerBinding struct {
	Workspace  string `json:"workspaceId"`
	Instance   string `json:"instanceId"`
	Generation string `json:"generationId"`
	Binding    string `json:"bindingId"`
	AgentKey   string `json:"agentKeySha256"`
	Resource   string `json:"resourceKey"`
	Deployment string `json:"deploymentId"`
	Operator   string `json:"operatorBindingId"`
	Agent      string `json:"policyAgent"`
}

func (b consumerBinding) operator() servicecredentials.ScheduleBinding {
	return servicecredentials.ScheduleBinding{WorkspaceID: b.Workspace, InstanceID: b.Instance, GenerationID: b.Generation, DeploymentID: b.Deployment, OperatorBindingID: b.Operator, PolicyAgent: b.Agent}
}

type consumerDatabase struct {
	Lineage  string `json:"lineageId"`
	Restore  string `json:"restoreEpoch"`
	Fence    string `json:"fenceEpoch"`
	System   string `json:"systemId"`
	OID      string `json:"databaseOid"`
	Timeline uint32 `json:"timelineId"`
	Started  string `json:"postmasterStarted"`
}

type consumerRoute struct {
	Connector      string `json:"connector"`
	Source         string `json:"source"`
	PolicyInstance string `json:"policy_instance"`
	ChannelType    string `json:"policy_channel_type"`
	ChannelID      string `json:"policy_channel_id"`
	KeyID          string `json:"schedule_key_id"`
}

type interactiveClientPin struct {
	Code   string `json:"code"`
	SHA256 string `json:"sha256"`
}

type consumerPin struct {
	Tenant            string               `json:"tenant_id"`
	Installation      string               `json:"installation_id"`
	Socket            string               `json:"socket_path"`
	GID               string               `json:"socket_gid"`
	FD                string               `json:"socket_fd_name"`
	CallerUID         uint32               `json:"caller_uid"`
	CallerGID         uint32               `json:"caller_gid"`
	RequestKey        string               `json:"request_key_file"`
	ResponseKey       string               `json:"response_key_file"`
	Binding           consumerBinding      `json:"binding"`
	Database          consumerDatabase     `json:"database"`
	Route             consumerRoute        `json:"route"`
	Service           string               `json:"service"`
	Profile           string               `json:"profile"`
	InteractiveClient interactiveClientPin `json:"interactive_client"`
}

type consumerApproval struct {
	pin                     consumerPin
	path                    string
	group                   int
	seal, request, response [32]byte
	valid                   bool
}

func consumerUUID(s string) bool {
	id, err := uuid.Parse(s)
	return err == nil && id.String() == s && id.Version() == 4 && id.Variant() == uuid.RFC4122
}

func readScheduleConsumer(path string, group int, tenant string) (*consumerApproval, error) {
	raw, err := operatorfile.Read(path, group, 1, 16384)
	if err != nil {
		return nil, err
	}
	a := &consumerApproval{path: path, group: group, seal: sha256.Sum256(raw), valid: true}
	p := &a.pin
	if jsonv2.Unmarshal(raw, p, jsonv2.RejectUnknownMembers(true)) != nil {
		return nil, errInvalidConsumer
	}
	d, b := p.Database, p.Binding
	_, gidErr := operatorfile.Group(p.GID)
	if p.Tenant != tenant || !consumerUUID(p.Installation) || p.Service != "kord" || gidErr != nil ||
		p.CallerUID == 0 || p.CallerUID == ^uint32(0) || p.CallerGID == 0 || p.CallerGID == ^uint32(0) ||
		!consumerFD.MatchString(p.FD) || !filepath.IsAbs(p.Socket) || filepath.Clean(p.Socket) != p.Socket ||
		!consumerUUID(b.Binding) || !b.operator().ValidOperatorTuple() || b.Resource != "sched-"+strings.ReplaceAll(b.Binding, "-", "")+":schedules" ||
		!consumerUUID(d.Lineage) || !consumerUUID(d.Restore) || !consumerUUID(d.Fence) || d.Lineage == d.Restore || d.Lineage == d.Fence || d.Restore == d.Fence ||
		d.Timeline == 0 || d.Timeline == ^uint32(0) || !consumerPositive.MatchString(d.System) || !consumerPositive.MatchString(d.OID) || !consumerPositive.MatchString(d.Started) {
		return nil, errInvalidConsumer
	}
	if _, ok := authorityKey(p.InteractiveClient.SHA256); !ok || p.InteractiveClient.Code == "" || p.Profile == "" {
		return nil, errInvalidConsumer
	}
	if _, ok := authorityKey(b.AgentKey); !ok {
		return nil, errInvalidConsumer
	}
	for i, file := range []string{p.RequestKey, p.ResponseKey} {
		key, err := operatorfile.Read(file, group, 32, 32)
		if err != nil {
			return nil, errInvalidConsumer
		}
		if i == 0 {
			a.request = [32]byte(key)
		} else {
			a.response = [32]byte(key)
		}
		clear(key)
	}
	if a.request == [32]byte{} || a.response == [32]byte{} || a.request == a.response {
		return nil, errInvalidConsumer
	}
	return a, nil
}

func inspectScheduleConsumers(tenants map[string]tenantSettings, schedules map[string]*tenantScheduleApproval, authorities map[string]*runAuthorityApproval, gid string) map[string]*consumerApproval {
	out := make(map[string]*consumerApproval)
	root := os.Getenv("ORPHEUS_SHARED_SCHEDULE_CONSUMER_ROOT")
	group, err := operatorfile.Group(gid)
	if root == "" {
		return out
	}
	if err != nil || !filepath.IsAbs(root) || filepath.Clean(root) != root || root == "/" {
		slog.Warn("Invalid protected schedule consumer location")
		return out
	}
	used := map[string]bool{"group:" + gid: true}
	owners := map[string]*consumerApproval{}
	secret := func(value string) string {
		h := servicecredentials.ScheduleSecretFingerprint(value)
		return "key:" + string(h[:])
	}
	reserve := func(value string) {
		used[secret(value)] = true
		if raw, ok := authorityKey(value); ok {
			used[secret(string(raw[:]))] = true
		}
	}
	if groups, err := schedulePrivateGroups(gid, os.Getenv(schedulePrivateGroupsEnv)); err == nil {
		for _, g := range groups {
			used["group:"+g] = true
		}
	}
	for _, e := range os.Environ() {
		_, val, _ := strings.Cut(e, "=")
		reserve(val)
	}
	for name, t := range tenants {
		for _, k := range slices.Concat(t.APIKeys, t.ReadOnlyAPIKeys) {
			reserve(k)
		}
		reserve(t.Encryption)
		for _, k := range t.IssuerKeys {
			reserve(k)
		}
		if t.Schedule != nil {
			used["group:"+t.Schedule.AnchorGID] = true
			used["path:"+t.Schedule.AnchorFile] = true
			for _, key := range t.Schedule.Secrets {
				used["group:"+key.SignerGID] = true
				used["path:"+key.Path] = true
			}
			if a := t.Schedule.RunAuthority; a != nil {
				used["group:"+a.SocketGID] = true
				used["path:"+a.SocketPath] = true
				used["fd:"+a.SocketFDName] = true
				reserve(a.RequestKey)
				reserve(a.ResponseKey)
				for _, p := range a.TLS.Paths() {
					used["path:"+p] = true
				}
			}
		}
		if s := schedules[name]; s != nil {
			for _, h := range s.keys {
				used["key:"+string(h[:])] = true
			}
		}
		if a := authorities[name]; a != nil {
			reserve(string(a.request[:]))
			reserve(string(a.response[:]))
		}
	}
	for name := range tenants {
		a, err := readScheduleConsumer(filepath.Join(root, name, "installation.json"), group, name)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				slog.Warn("Tenant schedule consumer installation unavailable", "tenant", name)
			}
			continue
		}
		out[name] = a
		for _, id := range []string{"installation:" + a.pin.Installation, "group:" + a.pin.GID, "path:" + a.pin.Socket, "fd:" + a.pin.FD, "path:" + a.pin.RequestKey, "path:" + a.pin.ResponseKey, secret(string(a.request[:])), secret(string(a.response[:]))} {
			if used[id] {
				a.valid = false
			}
			if other := owners[id]; other != nil {
				a.valid = false
				other.valid = false
			}
			owners[id] = a
		}
	}
	return out
}

type consumerChallenge struct {
	Schema      string           `json:"schema"`
	Service     string           `json:"service"`
	RequestID   string           `json:"requestId"`
	ParentNonce string           `json:"parentNonce"`
	Nonce       string           `json:"nonce"`
	Binding     consumerBinding  `json:"binding"`
	Database    consumerDatabase `json:"database"`
	Connector   string           `json:"connector"`
}

type consumerObservation struct {
	consumerChallenge
	Installation string   `json:"installationId"`
	Build        string   `json:"buildSha256"`
	Features     []string `json:"features"`
	Observed     int64    `json:"observedAt"`
	Expires      int64    `json:"expiresAt"`
}

type consumerCaller struct{}

func serveScheduleObservation(a *consumerApproval, build string, current func() bool, live func(context.Context) bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodPost || r.RequestURI != consumerPath {
			w.WriteHeader(404)
			return
		}
		auth, ok := r.Context().Value(consumerCaller{}).(unix.Ucred)
		proof := r.Header.Values(consumerRequest)
		if !ok || auth.Pid <= 0 || auth.Uid != a.pin.CallerUID || auth.Gid != a.pin.CallerGID || len(proof) != 1 || len(r.Header.Values("Authorization")) != 0 {
			w.WriteHeader(403)
			return
		}
		if r.ContentLength <= 0 || r.ContentLength > 4096 || len(r.TransferEncoding) != 0 || len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/json" || len(r.Header.Values("Content-Encoding")) != 0 {
			w.WriteHeader(400)
			return
		}
		mac, ok := authorityKey(proof[0])
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 4096))
		if err != nil || !ok || !hmac.Equal(mac[:], consumerMAC(a.request, consumerRequestDomain, raw)) {
			w.WriteHeader(403)
			return
		}
		p := a.pin
		var q consumerChallenge
		if jsonv2.Unmarshal(raw, &q, jsonv2.RejectUnknownMembers(true)) != nil || q.Schema != consumerSchema || q.Service != "core" ||
			!consumerUUID(q.RequestID) || q.Binding != p.Binding || q.Database != p.Database || q.Connector != p.Route.Connector {
			w.WriteHeader(403)
			return
		}
		if _, ok := authorityKey(q.Nonce); !ok {
			w.WriteHeader(403)
			return
		}
		if _, ok := authorityKey(q.ParentNonce); !ok {
			w.WriteHeader(403)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), time.Second)
		defer cancel()
		if !current() || !live(ctx) || !current() || ctx.Err() != nil {
			w.WriteHeader(503)
			return
		}
		// Correlation comes from the authenticated challenge; installation
		// data comes from the independently read, current operator pin.
		q.Binding, q.Database, q.Connector = p.Binding, p.Database, p.Route.Connector
		now := time.Now()
		body, err := json.Marshal(consumerObservation{q, p.Installation, build, []string{"schedule-assignment.v2"}, now.UnixMilli(), now.Add(5 * time.Second).UnixMilli()})
		if err != nil {
			w.WriteHeader(503)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.Header().Set(consumerResponse, hex.EncodeToString(consumerMAC(a.response, consumerResponseDomain, body)))
		_, _ = w.Write(body)
	})
}

func consumerMAC(key [32]byte, domain string, raw []byte) []byte {
	h := hmac.New(sha256.New, key[:])
	_, _ = io.WriteString(h, domain)
	_, _ = h.Write(raw)
	return h.Sum(nil)
}

func protectedSocketStat(path, group string) (unix.Stat_t, bool) {
	var st unix.Stat_t
	gid, err := operatorfile.Group(group)
	if err != nil {
		return st, false
	}
	parent, name, err := operatorfile.Parent(path)
	if err != nil {
		return st, false
	}
	defer func() { _ = parent.Close() }()
	if unix.Fstatat(int(parent.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil || st.Uid != 0 || st.Gid != uint32(gid) || st.Mode != unix.S_IFSOCK|0660 || st.Nlink != 1 {
		return st, false
	}
	_, err = unix.Getxattr(path, "system.posix_acl_access", nil)
	return st, errors.Is(err, unix.ENODATA)
}

func configureScheduleConsumer(s *store.Store, tenant string, a *consumerApproval, authority *privateServer, api http.Handler, runtimeCurrent func() bool) *privateServer {
	if a == nil {
		return nil
	}
	unavailable := func(reason string) *privateServer {
		slog.Warn("Tenant schedule consumer unavailable", "tenant", tenant, "reason", reason)
		return nil
	}
	if !a.valid {
		return unavailable("pin_collision")
	}
	if authority == nil || authority.tenant != tenant || authority.authority == nil {
		return unavailable("authority_unavailable")
	}
	if !httpserver.ScheduleAdmissionRegistered(api, s) || !s.Schedule.Ready() {
		return unavailable("admission_unavailable")
	}
	p := a.pin
	active := authority.authority
	if active.store != s || active.verifier != s.Schedule {
		return unavailable("authority_binding")
	}
	stamp, ok := protectedSocketStat(p.Socket, p.GID)
	if !ok {
		return unavailable("socket_path")
	}
	executable, err := os.Open("/proc/self/exe")
	if err != nil {
		return unavailable("executable")
	}
	h := sha256.New()
	_, err = io.Copy(h, executable)
	_ = executable.Close()
	if err != nil {
		return unavailable("executable")
	}
	// Same protected activation checks, without installing or changing mTLS on either listener.
	l, err := runAuthorityListener(runAuthoritySettings{SocketPath: p.Socket, SocketGID: p.GID, SocketFDName: p.FD})
	if err != nil {
		return unavailable("activation")
	}
	enrollment := func() bool {
		r := p.Route
		profile := s.Schedule.Profile(p.Binding.Agent)
		if _, ok := s.Profiles.Profiles[profile]; !ok || profile != p.Profile || !interactiveClientCurrent(s.Profiles, p.Service, p.InteractiveClient) || !s.Schedule.InstallationRouteCurrent(p.Binding.operator(), r.KeyID, r.Connector, r.Source, r.PolicyInstance, r.ChannelType, r.ChannelID) {
			return false
		}
		selected := s.Profiles.Services[p.Service].ProviderFor(&session.AccessContext{Assignment: new(json.RawMessage)})
		if selected == nil || selected.Protocol != agentcontract.Version || selected.Validate() != nil || s.Cipher == nil || s.CredentialClient.LookupSecret == nil {
			return false
		}
		audience, ok := selected.AudienceConnectors[r.Connector+"/"+r.Source]
		if !ok || len(s.CredentialClient.LookupSecret(selected.SecretEnv)) < 32 || len(s.CredentialClient.LookupSecret(audience.SecretEnv)) < 32 {
			return false
		}
		witness, ok := selected.ScheduleWitnesses[p.Binding.Workspace]
		if !ok || witness.Source != r.Source {
			return false
		}
		gid, err := operatorfile.Group(witness.KeyGID)
		if err != nil {
			return false
		}
		key, err := operatorfile.Read(witness.KeyFile, gid, 32, 32)
		defer clear(key)
		return err == nil && [32]byte(key) != [32]byte{} && [32]byte(key) != a.request && [32]byte(key) != a.response
	}
	current := func() bool {
		if !runtimeCurrent() || !authority.serving.Load() || !enrollment() {
			return false
		}
		next, err := readScheduleConsumer(a.path, a.group, tenant)
		st, ok := protectedSocketStat(p.Socket, p.GID)
		return err == nil && *next == *a && ok && st.Dev == stamp.Dev && st.Ino == stamp.Ino && st.Ctim == stamp.Ctim && consumerAuthorityCurrent(active) && authority.serving.Load()
	}
	live := func(ctx context.Context) bool {
		if s.Pool == nil {
			return false
		}
		// Exercise the real read-only authority query on the same tenant pool,
		// with the reserved nil ID. No invocation, token or simulated run.
		_, err := db.New(s.Pool).InvocationRun(ctx, uuid.Nil)
		return errors.Is(err, pgx.ErrNoRows)
	}
	return &privateServer{tenant: tenant, kind: "schedule consumer", listener: l, server: &http.Server{
		Handler: serveScheduleObservation(a, hex.EncodeToString(h.Sum(nil)), current, live), ReadHeaderTimeout: time.Second, ReadTimeout: time.Second, WriteTimeout: 2 * time.Second, MaxHeaderBytes: 4096, IdleTimeout: time.Second,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			u, ok := c.(*net.UnixConn)
			if !ok {
				return ctx
			}
			raw, err := u.SyscallConn()
			if err != nil {
				return ctx
			}
			var cred *unix.Ucred
			if raw.Control(func(fd uintptr) { cred, _ = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) }) != nil || cred == nil {
				return ctx
			}
			return context.WithValue(ctx, consumerCaller{}, *cred)
		},
	}}
}

func interactiveClientCurrent(profiles config.Profiles, issuer string, pin interactiveClientPin) bool {
	// This is the interactive selection, not the set of services in a planned run.
	_, selected, err := config.ResolveServices(nil, nil, []string{issuer, pin.Code}, profiles)
	if err != nil {
		return false
	}
	def := profiles.Services[pin.Code]
	if def.BeforeRun == nil || def.Provider != nil || def.AssignmentProvider != nil {
		return false
	}
	for _, service := range selected {
		if service.Code != pin.Code {
			continue
		}
		h := sha256.New()
		_, _ = io.WriteString(h, "orpheus.schedule-interactive-client.v1\n")
		refs := slices.Compact(slices.Clone(service.EnvFrom))
		for _, field := range slices.Concat([]string{service.Code, *def.BeforeRun}, refs) {
			_, _ = io.WriteString(h, strconv.Itoa(len(field))+":")
			_, _ = io.WriteString(h, field)
		}
		return hex.EncodeToString(h.Sum(nil)) == pin.SHA256
	}
	return false
}

func consumerAuthorityCurrent(active *runAuthorityRuntime) bool {
	a := active.approval
	if a == nil || !a.valid || a.tls == nil || a.tlsMaterial == [32]byte{} {
		return false
	}
	// Verify the exact enrolled CA, key and both certificates with the same
	// validation that loaded the active TLS config. Never open a TLS/HTTP client.
	_, _, stamp, err := runauthoritytls.ReadServerWithMaterial(a.settings.TLS, a.tlsGroup)
	if err != nil || stamp != a.tlsMaterial {
		return false
	}
	st, ok := protectedSocketStat(a.settings.SocketPath, a.settings.SocketGID)
	return ok && listeningUnixSocket(active.socket, st)
}
