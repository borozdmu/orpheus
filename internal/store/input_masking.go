package store

import (
	"context"
	"log/slog"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/inputmasker"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store/db"
)

func (a *Admission) normalize() {
	if a.Create != nil {
		a.Messages = a.Create.Messages
		a.InputFingerprint = a.Create.InputFingerprint
		a.Env = a.Create.Env
		a.EnvFrom = a.Create.EnvFrom
		a.Services = a.Create.Services
		a.AccessContext = a.Create.AccessContext
	}
}

func (a Admission) operation() (string, string) {
	if a.RunID != uuid.Nil {
		return "steer", a.RunID.String()
	}
	if a.SessionID != uuid.Nil {
		return "run", a.SessionID.String()
	}
	return "create", "sessions"
}

// Admit applies the trusted session privacy policy before the admission
// transaction, credentials issuance, or any durable write. Opaque metadata and
// authority/routing identifiers never enter the masker or model input.
func (s *Store) Admit(ctx context.Context, a Admission) (session.Acceptance, error) {
	a.normalize()
	if err := a.validate(); err != nil {
		return session.Acceptance{}, err
	}
	if a.Create == nil {
		// A concurrent script transition commits the new configuration and
		// its receipt together. Read both from the same preflight snapshot.
		load := func(q db.DBTX) error {
			record, err := GetSession(ctx, q, a.SessionID, false)
			if err != nil {
				return err
			}
			a.policySession = &record
			_, err = s.scheduleAdmissionOrigin(ctx, q, record, a)
			return err
		}
		var err error
		if a.ScheduleProof != nil {
			err = s.Snapshot(ctx, func(tx pgx.Tx) error { return load(tx) })
		} else {
			err = load(s.Pool)
		}
		if err != nil {
			return session.Acceptance{}, err
		}
	}
	if a.AccessContext != nil && a.AccessContext.Assignment != nil {
		task, err := agentcontract.Decode(*a.AccessContext.Assignment)
		if err != nil {
			return session.Acceptance{}, err
		}
		namespace := "mattermost:" + agentcontract.CounselWorkflow
		if task.MattermostReply != nil {
			namespace = agentcontract.CounselReplyNamespace(task.Audience.Instance)
		}
		if task.Agent == "counsel" && task.Delivery.Connector == "mattermost" &&
			task.Author.Namespace == namespace && task.ReportJob == nil && task.ScheduledText == nil {
			cfg := s.Profiles.Services["kord"].ProviderFor(a.AccessContext)
			a.counselInvocation = cfg != nil && s.CredentialClient.VerifyHistoricalAssignment(*cfg, task) == nil
		}
		if task.MattermostReply != nil {
			if !a.counselInvocation || !a.cleanReply(task) {
				return session.Acceptance{}, replyDenied()
			}
			a.reply = &task
		}
		if a.sessionRefusalCandidate() {
			texts := make([]string, len(a.Messages))
			for i, m := range a.Messages {
				texts[i] = m.Text
			}
			a.signedSessionInput = task.Text == strings.Join(texts, "\n\n")
		}
		if task.ScheduledText != nil && (a.ScheduleProof == nil || !a.ScheduleProof.FullText || len(a.Messages) != 1 || a.Messages[0].Text != task.Text) {
			return session.Acceptance{}, scheduleAdmissionDenied()
		}
		if task.PrivateGroup != nil && (!a.RetainAssignment || a.Create == nil || a.Create.AllowMultipleRuns ||
			len(a.Messages) != 1 || a.Messages[0].Text != task.Text || a.Create.ExternalKey == nil || *a.Create.ExternalKey != task.Delivery.Thread) {
			return session.Acceptance{}, session.Problem(403, "private_request_unconfirmed", "A private group request requires one dedicated signed session.")
		}
	}
	// The connector signs the wire input, before the trusted privacy filter transforms it.
	if a.AccessContext != nil && a.AccessContext.Assignment != nil && len(a.Messages) == 1 {
		a.reportInputDigest = agentcontract.ReportInputSHA256(a.Messages[0].Text)
	}
	if a.modelRefusalCandidate() || a.skillRefusalCandidate() || a.sessionRefusalCandidate() {
		a.modelInputHash = modelInputHash(a.Messages)
	}
	enabled := false
	if a.Create != nil {
		enabled = s.Profiles.Profiles[a.Create.Configuration.Agent.Profile].MaskInput
	} else {
		enabled = a.policySession.Configuration.InputMasked
	}
	if a.ScheduleProof != nil {
		var profile string
		if a.Create != nil {
			profile = a.Create.Configuration.Agent.Profile
		} else {
			profile = a.policySession.Configuration.Public.Agent.Profile
		}
		if profile == "" || s.Schedule.Profile(a.ScheduleProof.Agent) != profile {
			return session.Acceptance{}, scheduleAdmissionDenied()
		}
	}
	if !enabled {
		return s.accept(ctx, a)
	}
	// Hash the original canonical request, never store the original text. Replay
	// happens before masking, so a retry needs neither the masker nor its key.
	digest, err := fingerprint(a)
	if err != nil {
		return session.Acceptance{}, err
	}
	op, resource := a.operation()
	if prior, found, err := s.replay(ctx, s.Pool, a, op, resource, digest); err != nil || found {
		return prior, err
	}
	texts := make([]string, len(a.Messages))
	for i, message := range a.Messages {
		texts[i] = message.Text
	}
	clientInstructions := a.Create != nil && a.Create.Configuration.Agent.Instructions != nil
	if clientInstructions {
		texts = append(texts, *a.Create.Configuration.Agent.Instructions)
	}
	token, err := s.Profiles.InputMasker.Token()
	if err != nil {
		slog.WarnContext(ctx, "Input masking unavailable", "reason", "access_token")
		return s.maskingUnavailable(ctx, a, op, resource, digest)
	}
	masked, err := inputmasker.Mask(ctx, s.Profiles.InputMasker.URL, time.Duration(s.Profiles.InputMasker.TimeoutSeconds)*time.Second, texts, token)
	if err != nil {
		slog.WarnContext(ctx, "Input masking unavailable", "reason", "masker_request")
		return s.maskingUnavailable(ctx, a, op, resource, digest)
	}
	a.Messages = slices.Clone(a.Messages)
	for i := range a.Messages {
		a.Messages[i].Text = masked[i]
	}
	if a.Create != nil {
		create := *a.Create
		create.Messages = a.Messages
		if clientInstructions {
			create.Configuration.Agent.Instructions = new(masked[len(a.Messages)])
		}
		a.Create = &create
	}
	a.inputMasked, a.requestDigest = true, digest
	return s.accept(ctx, a)
}

func (s *Store) maskingUnavailable(ctx context.Context, a Admission, op, resource, digest string) (session.Acceptance, error) {
	// A concurrent request may have committed while we waited for the secret or
	// service. Keep the original digest: only durable acceptance can win here.
	if prior, found, err := s.replay(ctx, s.Pool, a, op, resource, digest); err != nil || found {
		return prior, err
	}
	return session.Acceptance{}, session.Problem(503, "input_masker_unavailable", "Input masking is unavailable. Nothing was accepted; retry later.")
}

// Accept also enforces intake masking for in-process callers. The HTTP entry
// points call Admit explicitly; neither route can bypass the session policy.
func (s *Store) Accept(ctx context.Context, a Admission) (session.Acceptance, error) {
	return s.Admit(ctx, a)
}
