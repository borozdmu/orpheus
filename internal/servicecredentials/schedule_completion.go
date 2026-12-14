package servicecredentials

// ScheduleCleanupPending identifies the immutable grant to revoke immediately.
// This no-token attachment alone never authorizes delivery.
type ScheduleCleanupPending struct {
	Schema            string `json:"schema"`
	Issuer            string `json:"issuer"`
	WorkspaceID       string `json:"workspace_id"`
	InstanceID        string `json:"instance_id"`
	GenerationID      string `json:"generation_id"`
	DeploymentID      string `json:"deployment_id"`
	OperatorBindingID string `json:"operator_binding_id"`
	PolicyAgent       string `json:"policy_agent"`
	Source            string `json:"source"`
	IntentSHA256      string `json:"intent_sha256"`
	ScheduleID        string `json:"schedule_id"`
	OccurrenceID      string `json:"occurrence_id"`
	SessionID         string `json:"session_id"`
	RunID             string `json:"run_id"`
	InvocationID      string `json:"invocation_id"`
	CredentialID      string `json:"credential_id"`
	AssignmentDigest  string `json:"assignment_digest"`
	ScopeDigest       string `json:"scope_digest"`
}

// ScheduleCompletion adds natural terminal result evidence to the same attachment.
type ScheduleCompletion struct {
	ScheduleCleanupPending
	ResultSHA256 string `json:"result_sha256"`
	Status       string `json:"status"`
	FinishedAt   string `json:"finished_at"`
}

// CleanupDisposition is a Provider acknowledgement, not an authorization.
type CleanupDisposition string

const (
	CleanupPending   CleanupDisposition = "pending"
	CleanupConfirmed CleanupDisposition = "confirmed"
	CleanupAdverse   CleanupDisposition = "adverse"
)

func (d CleanupDisposition) valid() bool {
	return d == CleanupPending || d == CleanupConfirmed || d == CleanupAdverse
}
