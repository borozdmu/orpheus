package servicecredentials

// ScheduleCompletion is no-token metadata. It describes the original durable
// grant attachment and its natural completed result; it is not permission to
// deliver. Its transport and the Provider independently authenticate issuer.
type ScheduleCompletion struct {
	Schema            string `json:"schema"`
	Issuer            string `json:"issuer"`
	WorkspaceID       string `json:"workspace_id"`
	InstanceID        string `json:"instance_id"`
	GenerationID      string `json:"generation_id"`
	DeploymentID      string `json:"deployment_id"`
	OperatorBindingID string `json:"operator_binding_id"`
	PolicyAgent       string `json:"policy_agent"`
	ScheduleID        string `json:"schedule_id"`
	OccurrenceID      string `json:"occurrence_id"`
	SessionID         string `json:"session_id"`
	RunID             string `json:"run_id"`
	InvocationID      string `json:"invocation_id"`
	CredentialID      string `json:"credential_id"`
	AssignmentDigest  string `json:"assignment_digest"`
	ScopeDigest       string `json:"scope_digest"`
	ResultSHA256      string `json:"result_sha256"`
	Status            string `json:"status"`
	FinishedAt        string `json:"finished_at"`
}
