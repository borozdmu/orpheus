// Package servicecredentials implements the server-only issue/renew protocol.
// It never receives prompts, messages, model output, or source data.
package servicecredentials

import (
	"bytes"
	"context"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/operatorfile"
	"github.com/orpheus-agents/orpheus/internal/session"
)

// Config is trusted server configuration, frozen in encrypted run state.
// The response cannot select a file path, environment variable or command.
type AudienceConnector struct {
	Endpoint  string `toml:"endpoint" json:"endpoint"`
	SecretEnv string `toml:"secret_env" json:"secret_env"`
}

// ScheduleWitnessPeer pins the separate prebody credential for one workspace
// on a configured Core connector. Secret bytes are never stored in Config.
type ScheduleWitnessPeer struct {
	KeyID   string `toml:"key_id" json:"key_id"`
	Source  string `toml:"source" json:"source"`
	KeyFile string `toml:"key_file" json:"key_file"`
	KeyGID  string `toml:"key_gid" json:"key_gid"`
}

type Config struct {
	ScheduleCompletionIssuer string                         `toml:"schedule_completion_issuer" json:"schedule_completion_issuer,omitzero"`
	ScheduleWitnesses        map[string]ScheduleWitnessPeer `toml:"schedule_witnesses" json:"schedule_witnesses,omitzero"`
	ProjectServices          []string                       `toml:"project_services" json:"project_services,omitzero"`
	AudienceConnectors       map[string]AudienceConnector   `toml:"audience_connectors" json:"audience_connectors,omitzero"`
	Protocol                 string                         `toml:"protocol" json:"protocol,omitzero"`
	AudienceEndpoint         string                         `toml:"audience_endpoint" json:"audience_endpoint,omitzero"`
	AudienceSecretEnv        string                         `toml:"audience_secret_env" json:"audience_secret_env,omitzero"`
	Endpoint                 string                         `toml:"endpoint" json:"endpoint"`
	SecretEnv                string                         `toml:"secret_env" json:"secret_env"`
	ContextFields            []string                       `toml:"context_fields" json:"context_fields"`
	TokenFile                string                         `toml:"token_file" json:"token_file"`
}

var envName = regexp.MustCompile(`^[A-Z_][A-Z0-9_]*$`)
var tokenPath = regexp.MustCompile(`^~/\.[a-z][a-z0-9_-]*/run\.token$`)
var serviceCode = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)
var projection = []string{"subject", "scope_context", "context_observed_at"}

// ScheduleWitness resolves the protected workspace and the exact transport.
// The original bare workspace key is valid only on its Telegram source.
func (c Config) ScheduleWitness(workspace, connector, source string) (ScheduleWitnessPeer, bool) {
	p, ok := c.ScheduleWitnesses[workspace+"/"+connector+"/"+source]
	if !ok && connector == "telegram" {
		p, ok = c.ScheduleWitnesses[workspace]
	}
	return p, ok && p.Source == source
}

func (c Config) Validate() error {
	if c.ScheduleCompletionIssuer != "" && (c.Protocol != agentcontract.Version || len(c.ScheduleCompletionIssuer) > 128 || !validSelector(c.ScheduleCompletionIssuer)) {
		return errors.New("invalid schedule completion issuer")
	}
	u, err := url.Parse(c.Endpoint)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || !envName.MatchString(c.SecretEnv) || !tokenPath.MatchString(c.TokenFile) {
		return errors.New("invalid credentials provider configuration")
	}
	if len(c.ProjectServices) > 128 {
		return errors.New("too many service names in provider projection")
	}
	for i, code := range c.ProjectServices {
		if !serviceCode.MatchString(code) || slices.Contains(c.ProjectServices[:i], code) {
			return errors.New("invalid or duplicate service in provider projection")
		}
	}
	if c.Protocol != "" && c.Protocol != agentcontract.Version {
		return errors.New("unsupported credentials protocol")
	}
	if c.Protocol == agentcontract.Version {
		configs := []AudienceConnector{}
		if len(c.AudienceConnectors) > 0 {
			if c.AudienceEndpoint != "" || c.AudienceSecretEnv != "" || len(c.AudienceConnectors) > 64 {
				return errors.New("invalid connector routing")
			}
			for source, connector := range c.AudienceConnectors {
				if source == "" || len(source) > 256 {
					return errors.New("invalid connector identity")
				}
				configs = append(configs, connector)
			}
		} else {
			configs = append(configs, AudienceConnector{Endpoint: c.AudienceEndpoint, SecretEnv: c.AudienceSecretEnv})
		}
		for _, connector := range configs {
			audience, err := url.Parse(connector.Endpoint)
			if err != nil || audience.Scheme != "https" || audience.Hostname() == "" || audience.User != nil || audience.RawQuery != "" || audience.Fragment != "" || !envName.MatchString(connector.SecretEnv) || len(c.ContextFields) != 0 {
				return errors.New("invalid connector confirmation configuration")
			}
		}
	} else if c.AudienceEndpoint != "" || c.AudienceSecretEnv != "" || len(c.AudienceConnectors) > 0 {
		return errors.New("confirmation requires corporate assignment protocol")
	}
	if len(c.ScheduleWitnesses) > 64 || (len(c.ScheduleWitnesses) > 0 && (c.Protocol != agentcontract.Version || len(c.AudienceConnectors) == 0)) {
		return errors.New("invalid schedule witness enrollment")
	}
	ids, paths := map[string]bool{}, map[string]bool{}
	for selector, p := range c.ScheduleWitnesses {
		workspace, route, qualified := strings.Cut(selector, "/")
		if !qualified {
			route = "telegram/" + p.Source
			if _, duplicate := c.ScheduleWitnesses[workspace+"/"+route]; duplicate {
				return errors.New("overlapping schedule witness enrollment")
			}
		}
		_, gidErr := operatorfile.Group(p.KeyGID)
		_, connector := c.AudienceConnectors[route]
		if route != "telegram/"+p.Source && route != "mattermost/"+p.Source {
			return errors.New("invalid schedule witness route")
		}
		if !validID(workspace, false) || !connector || !ValidScheduleKeyID(p.KeyID) || !validSelector(p.Source) || !filepath.IsAbs(p.KeyFile) || filepath.Clean(p.KeyFile) != p.KeyFile || gidErr != nil || ids[p.KeyID] || paths[p.KeyFile] {
			return errors.New("invalid schedule witness enrollment")
		}
		ids[p.KeyID], paths[p.KeyFile] = true, true
	}
	seen := map[string]bool{}
	for _, field := range c.ContextFields {
		if !slices.Contains(projection, field) || seen[field] {
			return errors.New("provider context projection must contain unique fields from subject, scope_context and context_observed_at")
		}
		seen[field] = true
	}
	return nil
}

type Grant struct {
	ContinuousRun bool      `json:"continuous_run,omitzero"`
	CredentialID  string    `json:"credential_id"`
	AccessToken   string    `json:"access_token"`
	ExpiresAt     time.Time `json:"expires_at"`
	RunExpiresAt  time.Time `json:"run_expires_at"`
	ScopeKey      string    `json:"scope_key"`
}

// Providers and workers run on different hosts. This tolerance only bounds a
// future timestamp; it never extends an expired grant or changes its deadline.
const maxProviderClockSkew = 5 * time.Second

// Admission includes the provider's bounded, fresh audience projection.
// Leave room for its internal RPC deadline; caller cancellation still wins.
const providerRequestTimeout = 60 * time.Second

func (g Grant) validLifetime(now, deadline time.Time) bool {
	if g.ContinuousRun && !g.RunExpiresAt.Equal(g.ExpiresAt.Add((1200-300)*time.Second)) {
		return false
	}
	if deadline.IsZero() {
		deadline = now.Add(1200*time.Second + maxProviderClockSkew)
	}
	return now.Before(g.ExpiresAt) && !g.ExpiresAt.After(g.RunExpiresAt) &&
		!g.ExpiresAt.After(now.Add(300*time.Second+maxProviderClockSkew)) &&
		!g.RunExpiresAt.After(deadline)
}

type Entry struct {
	Config Config `json:"config"`
	Grant  Grant  `json:"grant"`
}

// ScheduleOriginScripts is local to the sealed run state. It reconstructs
// the first receipt after an approved replacement, never an executable hook.
type ScheduleOriginScripts struct {
	BeforeRun string `json:"before_run"`
	AfterRun  string `json:"after_run"`
}

type State struct {
	OriginScripts      *ScheduleOriginScripts  `json:"schedule_origin_scripts,omitzero"`
	ScheduleProof      *ScheduleAdmissionProof `json:"schedule_proof,omitzero"`
	RetainedAssignment bool                    `json:"retained_assignment,omitzero"`
	Context            session.AccessContext   `json:"context"`
	Entries            map[string]Entry        `json:"entries"`
}
type Client struct {
	HTTP *http.Client
	// Shared servers resolve issuer keys in the authenticated tenant's configuration.
	LookupSecret func(string) string
}

func (c Client) request(ctx context.Context, cfg Config, body any) ([]byte, error) {
	fail := func() ([]byte, error) {
		return nil, session.Problem(503, "service_credentials_unavailable", "Service credentials are unavailable.")
	}
	if cfg.Validate() != nil {
		return fail()
	}
	lookup := c.LookupSecret
	if lookup == nil {
		lookup = os.Getenv
	}
	secret := lookup(cfg.SecretEnv)
	if len(secret) < 32 || strings.ContainsAny(secret, "\r\n") {
		return fail()
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return fail()
	}
	ctx, cancel := context.WithTimeout(ctx, providerRequestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.Endpoint, bytes.NewReader(raw))
	if err != nil {
		return fail()
	}
	req.Header.Set("Authorization", "Bearer "+secret)
	req.Header.Set("Content-Type", "application/json")
	// Never forward the server key through redirects or environment proxies.
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	defer transport.CloseIdleConnections()
	client := http.Client{Transport: transport, Timeout: providerRequestTimeout}
	if c.HTTP != nil {
		client = *c.HTTP
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.Do(req)
	if err != nil {
		return fail()
	}
	defer func() { _ = resp.Body.Close() }()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusForbidden, http.StatusUnauthorized:
		return nil, session.Problem(403, "service_access_denied", "Provider denied access.")
	case http.StatusConflict:
		return nil, session.Problem(409, "service_credentials_conflict", "Invocation context conflicts with the existing grant.")
	default:
		return fail()
	}
	raw, err = io.ReadAll(io.LimitReader(resp.Body, 65537))
	if err != nil || len(raw) > 65536 {
		return fail()
	}
	return raw, nil
}
func (c Client) call(ctx context.Context, cfg Config, body any, deadline time.Time, continuous bool) (Grant, error) {
	var out Grant
	raw, err := c.request(ctx, cfg, body)
	if err != nil {
		return out, err
	}
	fail := func() (Grant, error) {
		return Grant{}, session.Problem(503, "service_credentials_unavailable", "Service credentials are unavailable.")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err = d.Decode(&out); err != nil {
		return fail()
	}
	if err = d.Decode(new(any)); !errors.Is(err, io.EOF) {
		return fail()
	}
	now := time.Now()
	if out.ContinuousRun != continuous || len(out.CredentialID) == 0 || len(out.CredentialID) > 256 || len(out.ScopeKey) == 0 || len(out.ScopeKey) > 1024 || len(out.AccessToken) == 0 || len(out.AccessToken) > 8192 || strings.ContainsAny(out.AccessToken, "\x00\r\n") || !out.validLifetime(now, deadline) {
		return fail()
	}
	return out, nil
}
func (c Client) Issue(ctx context.Context, cfg Config, service string, access session.AccessContext, services ...string) (Grant, error) {
	return c.IssueForRequest(ctx, cfg, service, access, false, services...)
}

func (c Client) IssueForRequest(ctx context.Context, cfg Config, service string, access session.AccessContext, retained bool, services ...string) (Grant, error) {
	return c.issueForRequest(ctx, cfg, service, access, retained, nil, "", services)
}

func (c Client) IssueForScheduleRequest(ctx context.Context, cfg Config, service string, access session.AccessContext, retained bool, proof *ScheduleAdmissionProof, profile string, services ...string) (Grant, error) {
	return c.issueForRequest(ctx, cfg, service, access, retained, proof, profile, services)
}

func (c Client) issueForRequest(ctx context.Context, cfg Config, service string, access session.AccessContext, retained bool, proof *ScheduleAdmissionProof, profile string, services []string) (Grant, error) {
	body := map[string]any{"operation": "issue", "request_id": uuid.New(), "service": service, "invocation_id": access.InvocationID}
	if len(cfg.ProjectServices) > 0 {
		selected := []string{}
		for _, code := range cfg.ProjectServices {
			if slices.Contains(services, code) {
				selected = append(selected, code)
			}
		}
		slices.Sort(selected)
		body["selected_services"] = selected
	}
	if cfg.Protocol == agentcontract.Version {
		a, witness, err := c.confirm(ctx, cfg, service, access, true)
		if err != nil {
			return Grant{}, err
		}
		if r := a.MattermostReply; r != nil && (r.Mode != "author_dm" || service != "kord" ||
			retained || proof != nil || !slices.Equal(services, []string{"kord"}) || c.VerifyAssignment(cfg, a) != nil) {
			return Grant{}, session.Problem(403, "assignment_request_unconfirmed", "Only a confirmed author can use personal services.")
		}
		// confirm checked the live roster. Verify the fresh signature locally
		// too. Assignment validation requires ordinary Mattermost and exact,
		// complete readers for this combination.
		if service == "kord" && a.DeliveryJournal && a.Audience.ChannelType == "G" {
			if retained || proof != nil || c.VerifyAssignment(cfg, a) != nil {
				return Grant{}, session.Problem(403, "assignment_request_unconfirmed", "A current group requires a fresh signed assignment.")
			}
			body["current_group"] = true
		}
		var deadline time.Time
		if a.ContinuousRun {
			// Active-run confirmation must never substitute for fresh admission.
			if !retained || a.Verify(c.connectorKey(cfg, a.Delivery), time.Now()) != nil {
				return Grant{}, session.Problem(403, "assignment_request_unconfirmed", "A continuous run requires a fresh signed assignment.")
			}
			body["continuous_run"] = true
		}
		if a.RunWindowSeconds != 0 {
			if !retained || a.Verify(c.connectorKey(cfg, a.Delivery), time.Now()) != nil {
				return Grant{}, session.Problem(403, "assignment_request_unconfirmed", "A run window requires a fresh signed assignment.")
			}
			body["run_window_seconds"] = a.RunWindowSeconds
			deadline = a.Confirmation.ObservedAt.Add(time.Duration(a.RunWindowSeconds) * time.Second)
		}
		if retained {
			if err := c.ConfirmStoredAssignment(cfg, access, a.Confirmation.Digest, proof); err != nil {
				return Grant{}, err
			}
			body["retain_assignment"] = true
			if !a.RetainsPermissions() {
				if service != "kord" || !validSelector(profile) || !proof.AllowsGenericRetention(cfg, a) {
					return Grant{}, session.Problem(403, "active_assignment_unconfirmed", "Schedule retention enrollment could not be confirmed.")
				}
				body["schedule_retention"] = proof.retention(profile)
			}
		}
		body["operation"] = "issue_assignment"
		audience, author, readers := a.Audience, a.Author, a.Readers
		if g := a.PrivateGroup; g != nil {
			if !retained || service != "kord" {
				return Grant{}, session.Problem(403, "private_request_unconfirmed", "Private group access requires a signed dedicated assignment.")
			}
			audience, author, readers = g.Audience, g.Author, g.Readers
		}
		body["assignment"] = map[string]any{"schema": "corporate-access.v1", "audience": audience, "invocation_id": a.InvocationID, "agent": a.Agent, "author": author, "readers": readers, "provider_context": a.ProviderContext, "confirmation": map[string]any{"observed_at": a.Confirmation.ObservedAt, "digest": a.Confirmation.Digest}}
		body["context_observed_at"] = witness.ObservedAt
		if service == "kord" && proof != nil && proof.FullText {
			occurrence, ok := proof.occurrence(a, profile)
			if !ok {
				return Grant{}, session.Problem(403, "schedule_admission_unconfirmed", "Schedule occurrence could not be confirmed.")
			}
			body["schedule_occurrence"] = occurrence
		}
		if a.ReportJob != nil && service == "kord" {
			if !c.VerifyReportAssignment(cfg, a) {
				return Grant{}, session.Problem(403, "report_job_unconfirmed", "Report assignment could not be confirmed.")
			}
			body["report_job"] = map[string]any{"job_id": a.ReportJob.JobID, "binding_sha256": a.ReportJob.BindingSHA256,
				"previous_invocation_id": a.ReportJob.PreviousInvocationID}
		}
		return c.call(ctx, cfg, body, deadline, a.ContinuousRun)
	}
	// Keep the provider's projection separate from core-only run authority.
	// In particular, allowed_input_subjects never leaves Orpheus.
	for _, field := range cfg.ContextFields {
		switch field {
		case "subject":
			body[field] = access.Subject
		case "scope_context":
			body[field] = access.ScopeContext
		case "context_observed_at":
			body[field] = access.ContextObservedAt
		}
	}
	return c.call(ctx, cfg, body, time.Time{}, false)
}
func (c Client) Renew(ctx context.Context, cfg Config, service string, invocation uuid.UUID, previous Grant) (Grant, error) {
	// Derived from the persisted lease: a lost response retries the same operation.
	requestID := uuid.NewSHA1(invocation, []byte(service+":"+previous.CredentialID+":"+previous.ExpiresAt.Format(time.RFC3339Nano)))
	deadline := previous.RunExpiresAt
	if previous.ContinuousRun {
		deadline = time.Time{} // validLifetime bounds both rolling timestamps.
	}
	next, err := c.call(ctx, cfg, struct {
		Operation    string    `json:"operation"`
		RequestID    uuid.UUID `json:"request_id"`
		Service      string    `json:"service"`
		InvocationID uuid.UUID `json:"invocation_id"`
		CredentialID string    `json:"credential_id"`
	}{"renew", requestID, service, invocation, previous.CredentialID}, deadline, previous.ContinuousRun)
	if err != nil {
		return Grant{}, err
	}
	if next.AccessToken != previous.AccessToken || next.CredentialID != previous.CredentialID || next.ScopeKey != previous.ScopeKey || !previous.ContinuousRun && !next.RunExpiresAt.Equal(previous.RunExpiresAt) || next.ExpiresAt.Before(previous.ExpiresAt) {
		return Grant{}, session.Problem(503, "service_credentials_unavailable", "Provider changed the frozen grant.")
	}
	return next, nil
}

// ContinuousRun requires a signed, persisted admission and explicit confirmation
// from every configured issuer. An empty set must never waive a run deadline.
func (s State) ContinuousRun() bool {
	if !s.RetainedAssignment || s.Context.Assignment == nil || len(s.Entries) == 0 {
		return false
	}
	for _, entry := range s.Entries {
		if !entry.Grant.ContinuousRun || entry.Config.Protocol != agentcontract.Version {
			return false
		}
	}
	a, err := agentcontract.Decode(*s.Context.Assignment)
	return err == nil && a.ContinuousRun && a.InvocationID == s.Context.InvocationID
}

func (s State) Scopes() map[string]string {
	out := map[string]string{}
	for code, e := range s.Entries {
		out[code] = e.Grant.ScopeKey
	}
	return out
}
func (s State) Expired(now time.Time) bool {
	for _, e := range s.Entries {
		if !now.Before(e.Grant.ExpiresAt) || !now.Before(e.Grant.RunExpiresAt) {
			return true
		}
	}
	return false
}

func (c Client) confirm(ctx context.Context, cfg Config, service string, access session.AccessContext, issuing bool) (agentcontract.Assignment, agentcontract.Witness, error) {
	var a agentcontract.Assignment
	if cfg.Validate() != nil {
		return a, agentcontract.Witness{}, session.Problem(503, "service_credentials_unavailable", "Invalid stored provider configuration.")
	}
	denied := session.Problem(403, "audience_unconfirmed", "Connector did not confirm the run audience.")
	if access.Assignment == nil {
		return a, agentcontract.Witness{}, denied
	}
	a, err := agentcontract.Decode(*access.Assignment)
	if err != nil || a.InvocationID != access.InvocationID || a.Author.Namespace != access.Subject.Namespace || a.Author.ID != access.Subject.ID {
		return a, agentcontract.Witness{}, denied
	}
	if a.MattermostReply != nil && (service != "kord" || c.VerifyAssignment(cfg, a) != nil) {
		return a, agentcontract.Witness{}, denied
	}
	lookup := c.LookupSecret
	if lookup == nil {
		lookup = os.Getenv
	}
	client := c.HTTP
	if client == nil {
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.Proxy = nil
		defer transport.CloseIdleConnections()
		client = &http.Client{Transport: transport, Timeout: providerRequestTimeout}
	}
	if a.Delivery.Connector == "secretary" && len(cfg.AudienceConnectors) == 0 {
		return a, agentcontract.Witness{}, denied
	}
	connector := AudienceConnector{Endpoint: cfg.AudienceEndpoint, SecretEnv: cfg.AudienceSecretEnv}
	if len(cfg.AudienceConnectors) > 0 {
		var ok bool
		connector, ok = cfg.AudienceConnectors[a.Delivery.Connector+"/"+a.Delivery.Source]
		if !ok {
			return a, agentcontract.Witness{}, denied
		}
	}
	witnessFn := agentcontract.Confirm
	if !issuing && a.RunWindowSeconds != 0 {
		witnessFn = agentcontract.ConfirmActive
	}
	if service == "kord" && a.ReportJob != nil && (!issuing || a.ReportJob.PreviousInvocationID != nil) {
		witnessFn = agentcontract.ConfirmReportStage
	}
	var witness agentcontract.Witness
	if m := a.ScheduledText; m != nil {
		p, ok := cfg.ScheduleWitness(m.WorkspaceID, a.Delivery.Connector, a.Delivery.Source)
		if !ok {
			return a, witness, denied
		}
		gid, err := operatorfile.Group(p.KeyGID)
		if err != nil {
			return a, witness, denied
		}
		raw, err := operatorfile.Read(p.KeyFile, gid, 32, 32)
		if err != nil {
			return a, witness, denied
		}
		defer clear(raw)
		witness, err = agentcontract.ConfirmOccurrence(ctx, client, connector.Endpoint, lookup(connector.SecretEnv), a, agentcontract.OccurrenceWitnessConfig{Source: p.Source, WorkspaceID: m.WorkspaceID, KeyID: p.KeyID, Key: [32]byte(raw)})
		if err != nil {
			return a, witness, denied
		}
		return a, witness, nil
	}
	witness, err = witnessFn(ctx, client, connector.Endpoint, lookup(connector.SecretEnv), a)
	if err != nil {
		return a, witness, denied
	}
	return a, witness, nil
}

// ConfirmLease uses only the signed assignment already admitted to the running
// invocation. New admissions and explicit audience/disclosure checks use Confirm.
// GenericScheduleRetention is separate from legacy retained assignment. A
// malformed opted-in assignment stays on the strict verification path.
func (s State) GenericScheduleRetention() bool {
	if !s.RetainedAssignment || s.ScheduleProof == nil {
		return false
	}
	if s.Context.Assignment == nil {
		return true
	}
	a, err := agentcontract.Decode(*s.Context.Assignment)
	return err != nil || !a.RetainsPermissions()
}

// Kord owns the new retained grant. Other services continue through their own
// existing live audience policy; they never receive a Kord-specific proof.
func (s State) RetainedForService(code string) bool {
	return s.RetainedAssignment && (code == "kord" || !s.GenericScheduleRetention())
}

func (c Client) ConfirmLease(ctx context.Context, cfg Config, service string, access session.AccessContext, retained bool, proof ...*ScheduleAdmissionProof) error {
	if retained {
		if access.Assignment == nil {
			return session.Problem(403, "active_assignment_unconfirmed", "Missing admitted assignment.")
		}
		a, err := agentcontract.Decode(*access.Assignment)
		if err != nil {
			return session.Problem(403, "active_assignment_unconfirmed", "Invalid admitted assignment.")
		}
		return c.ConfirmStoredAssignment(cfg, access, a.Confirmation.Digest, proof...)
	}
	return c.Confirm(ctx, cfg, service, access)
}

// ConfirmStoredAssignment is called only with the authority persisted by successful admission.
func (c Client) ConfirmStoredAssignment(cfg Config, access session.AccessContext, digest string, proof ...*ScheduleAdmissionProof) error {
	denied := session.Problem(403, "active_assignment_unconfirmed", "Active assignment could not be confirmed.")
	if cfg.Protocol != agentcontract.Version || cfg.Validate() != nil || access.Assignment == nil {
		return denied
	}
	a, err := agentcontract.Decode(*access.Assignment)
	if err != nil || (!a.RetainsPermissions() && (len(proof) != 1 || !proof[0].AllowsGenericRetention(cfg, a))) || a.InvocationID != access.InvocationID ||
		a.Author.Namespace != access.Subject.Namespace || a.Author.ID != access.Subject.ID ||
		a.Confirmation.Digest != digest || a.VerifyActive(c.connectorKey(cfg, a.Delivery), time.Now()) != nil {
		return denied
	}
	return nil
}

func (c Client) RenewConfirmed(ctx context.Context, cfg Config, service string, access session.AccessContext, previous Grant, retained bool, proof ...*ScheduleAdmissionProof) (Grant, error) {
	if cfg.Protocol == agentcontract.Version {
		if err := c.ConfirmLease(ctx, cfg, service, access, retained, proof...); err != nil {
			return Grant{}, err
		}
		if retained {
			a, err := agentcontract.Decode(*access.Assignment)
			if err != nil {
				return Grant{}, err
			}
			if a.RunWindowSeconds != 0 {
				if err = c.Confirm(ctx, cfg, service, access); err != nil {
					return Grant{}, err
				}
			}
		}
	}
	return c.Renew(ctx, cfg, service, access.InvocationID, previous)
}
func (c Client) Revoke(ctx context.Context, cfg Config, service string, invocation uuid.UUID, previous Grant) error {
	_, err := c.revoke(ctx, cfg, service, invocation, previous, nil, nil)
	return err
}

func (c Client) RevokeCompletedSchedule(ctx context.Context, cfg Config, invocation uuid.UUID, previous Grant, completion ScheduleCompletion) (CleanupDisposition, error) {
	return c.revoke(ctx, cfg, "kord", invocation, previous, &completion, nil)
}

// RevokePendingSchedule revokes immediately, without classifying the run as
// deliverable. RevokeCompletedSchedule uses the same durable lifecycle UUID.
func (c Client) RevokePendingSchedule(ctx context.Context, cfg Config, invocation uuid.UUID, previous Grant, pending ScheduleCleanupPending) (CleanupDisposition, error) {
	return c.revoke(ctx, cfg, "kord", invocation, previous, nil, &pending)
}

func (c Client) revoke(ctx context.Context, cfg Config, service string, invocation uuid.UUID, previous Grant, completion *ScheduleCompletion, pending *ScheduleCleanupPending) (CleanupDisposition, error) {
	typed := completion != nil || pending != nil
	if cfg.Protocol != agentcontract.Version {
		if typed {
			return "", unconfirmedRevocation()
		}
		return "", nil
	}
	requestID := uuid.NewSHA1(invocation, []byte("revoke:"+service+":"+previous.CredentialID))
	if typed {
		requestID = uuid.NewSHA1(invocation, []byte("schedule-completion-cleanup:"+previous.CredentialID))
	}
	body := map[string]any{"operation": "revoke", "request_id": requestID, "service": service, "invocation_id": invocation, "credential_id": previous.CredentialID}
	if completion != nil {
		body["completion"] = completion
	}
	if pending != nil {
		body["cleanup_pending"] = pending
	}
	raw, err := c.request(ctx, cfg, body)
	if err != nil {
		return "", err
	}
	if typed {
		var result struct {
			Revoked bool               `json:"revoked"`
			Cleanup CleanupDisposition `json:"cleanup"`
		}
		if jsonv2.Unmarshal(raw, &result, jsonv2.RejectUnknownMembers(true)) != nil || !result.Revoked || !result.Cleanup.valid() {
			return "", unconfirmedRevocation()
		}
		return result.Cleanup, nil
	}
	var result struct {
		Revoked bool `json:"revoked"`
	}
	if json.Unmarshal(raw, &result) != nil || !result.Revoked {
		return "", unconfirmedRevocation()
	}
	return "", nil
}

func unconfirmedRevocation() error {
	return session.Problem(503, "service_credentials_unavailable", "Revocation is unconfirmed.")
}

func (c Client) Confirm(ctx context.Context, cfg Config, service string, access session.AccessContext) error {
	_, _, err := c.confirm(ctx, cfg, service, access, false)
	return err
}

// VerifyAssignment verifies the signed immutable assignment against its owning connector.
func (c Client) VerifyAssignment(cfg Config, a agentcontract.Assignment) error {
	return c.verifyAssignmentAt(cfg, a, time.Now())
}

// VerifyHistoricalAssignment checks the signature at its signed observation
// time. Only an independently verified accepted/terminal read may use it;
// it does not confirm a live audience or extend an active grant.
func (c Client) VerifyHistoricalAssignment(cfg Config, a agentcontract.Assignment) error {
	return c.verifyAssignmentAt(cfg, a, a.Confirmation.ObservedAt)
}

func (c Client) verifyAssignmentAt(cfg Config, a agentcontract.Assignment, now time.Time) error {
	if a.MattermostReply != nil {
		peer, ok := cfg.AudienceConnectors[a.Delivery.Connector+"/"+a.Delivery.Source]
		if !ok || peer.SecretEnv == cfg.SecretEnv {
			return session.Problem(403, "audience_unconfirmed", "A dedicated connector is required.")
		}
	}
	if cfg.Protocol != agentcontract.Version || cfg.Validate() != nil || a.Verify(c.connectorKey(cfg, a.Delivery), now) != nil {
		return session.Problem(403, "audience_unconfirmed", "Connector did not confirm the run audience.")
	}
	return nil
}

// ConfirmRunAuthority returns the fresh witness for a previously admitted assignment.
func (c Client) ConfirmRunAuthority(ctx context.Context, cfg Config, service string, access session.AccessContext) (agentcontract.Witness, error) {
	_, witness, err := c.confirm(ctx, cfg, service, access, false)
	return witness, err
}

// Only the delivery journal may call this, after verifying the completed run.
// No account, token or authority to access a source is returned.
func (c Client) ConfirmReplyDelivery(ctx context.Context, cfg Config, a agentcontract.Assignment, b agentcontract.ReplyDelivery) (agentcontract.ReplyDeliveryWitness, error) {
	peer, ok := cfg.AudienceConnectors[a.Delivery.Connector+"/"+a.Delivery.Source]
	if !ok || a.MattermostReply == nil || c.VerifyHistoricalAssignment(cfg, a) != nil {
		return agentcontract.ReplyDeliveryWitness{}, session.Problem(403, "delivery_unconfirmed", "The delivery could not be confirmed.")
	}
	client := c.HTTP
	if client == nil {
		transport := http.DefaultTransport.(*http.Transport).Clone()
		transport.Proxy = nil
		defer transport.CloseIdleConnections()
		client = &http.Client{Transport: transport, Timeout: providerRequestTimeout}
	}
	return agentcontract.ConfirmReplyDelivery(ctx, client, peer.Endpoint, c.connectorKey(cfg, a.Delivery), a, b)
}
