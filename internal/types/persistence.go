package types

import (
	"encoding/json"
	"time"
)

type ActiveAttempt struct {
	AttemptID string    `json:"attempt_id"`
	StartedAt time.Time `json:"started_at"`
}

type AttemptRecord struct {
	AttemptID   string         `json:"attempt_id"`
	RoundNumber int            `json:"round_number,omitempty"` // 0 for failed/cancelled/interrupted
	Status      string         `json:"status"`                 // completed | failed | cancelled | interrupted
	Error       string         `json:"error,omitempty"`
	StartedAt   time.Time      `json:"started_at"`
	CompletedAt time.Time      `json:"completed_at"`
	Telemetry   RoundTelemetry `json:"telemetry"`
}

type InlineArtifactRev struct {
	Round   int    `json:"round"`
	SHA256  string `json:"sha256"`
	Changed bool   `json:"changed"`
	Diff    string `json:"diff,omitempty"`
	Text    string `json:"text"`
}

type VerifiedStage1Citation struct {
	Path          string `json:"path"`
	StartLine     int    `json:"start_line,omitempty"`
	EndLine       int    `json:"end_line,omitempty"`
	ContentSHA256 string `json:"content_sha256,omitempty"`
}

type ReviewerState struct {
	Model                   ModelConfig              `json:"model"`
	LatestVerdict           Verdict                  `json:"latest_verdict,omitempty"`
	LatestResult            *RoundResult             `json:"latest_result,omitempty"`
	Transcript              []byte                   `json:"transcript,omitempty"`
	LastFailedTranscript    json.RawMessage          `json:"last_failed_transcript,omitempty"`
	Dialect                 string                   `json:"dialect,omitempty"`
	LastError               string                   `json:"last_error,omitempty"`
	ToolCalls               []ToolCallRecord         `json:"tool_calls,omitempty"`
	RequestedHostCmds       []string                 `json:"requested_host_commands,omitempty"`
	FailedVerifyCmds        []ExecutedCommandResult  `json:"failed_verify_commands,omitempty"`
	FailedVerifyCmdsTracked bool                     `json:"failed_verify_commands_tracked,omitempty"`
	ArchivedFindings        []Finding                `json:"archived_findings,omitempty"`
	EvaluatedCandidateHash  string                   `json:"evaluated_candidate_hash,omitempty"`
	EvaluatedCodeRevHash    string                   `json:"evaluated_code_rev_hash,omitempty"`
	EvaluatedArtifactHashes map[string]string        `json:"evaluated_artifact_hashes,omitempty"`
	EvaluatedCitedHashes    map[string]string        `json:"evaluated_cited_hashes,omitempty"`
	VerifiedStage1Citations []VerifiedStage1Citation `json:"verified_stage1_citations,omitempty"`
	EvaluatedWorktreeHashes map[string]string        `json:"evaluated_worktree_hashes,omitempty"`
	EvaluatedPolicyVersion  string                   `json:"evaluated_policy_version,omitempty"`
	EvaluatedEvidenceDigest string                   `json:"evaluated_evidence_digest,omitempty"`
	PendingInspectPaths     []string                 `json:"pending_inspect_paths,omitempty"`
	LastTelemetry           *RoundTelemetry          `json:"last_telemetry,omitempty"`
	TurnsUsed               int                      `json:"turns_used"`
}

type ProgressSnapshot struct {
	AuditID    string    `json:"audit_id"`
	Status     JobStatus `json:"status"`
	Round      int       `json:"round"`
	ModelAlias string    `json:"model_alias,omitempty"`
	Turn       int       `json:"turn,omitempty"`
	MaxTurns   int       `json:"max_turns,omitempty"`
	Activity   string    `json:"activity"`
	UpdatedAt  time.Time `json:"updated_at"`
}

type RoundHistoryEntry struct {
	RoundNumber      int                `json:"round_number"`
	SubstantiveRound int                `json:"substantive_round"`
	TriageOnly       bool               `json:"triage_only,omitempty"`
	AuthorResponse   string             `json:"author_response,omitempty"`
	Verdict          Verdict            `json:"verdict"`
	Report           *SynthesizedReport `json:"report,omitempty"`
	SingleResult     *RoundResult       `json:"single_result,omitempty"`
	Telemetry        *RoundTelemetry    `json:"telemetry,omitempty"`
	CompletedAt      time.Time          `json:"completed_at"`
}

type HumanApproval struct {
	ApprovedAt      time.Time    `json:"approved_at"`
	Reason          string       `json:"reason"`
	AcknowledgedIDs []string     `json:"acknowledged_finding_ids,omitempty"`
	ApprovedByTTY   bool         `json:"approved_by_tty"`
	OriginalVerdict Verdict      `json:"original_verdict,omitempty"`
	Binding         *PassBinding `json:"binding,omitempty"`
}

type Session struct {
	SchemaVersion               int                       `json:"schema_version,omitempty"`
	AuditID                     string                    `json:"audit_id"`
	Status                      JobStatus                 `json:"status"`
	OwnerPID                    int                       `json:"owner_pid"`
	HostFamily                  string                    `json:"host_family"`
	AuditType                   AuditType                 `json:"audit_type"`
	DeliveryMode                DeliveryMode              `json:"delivery_mode,omitempty"`
	WorkspacePath               string                    `json:"workspace_path"`
	Request                     StartAuditRequest         `json:"request"`
	ExplicitTargets             bool                      `json:"explicit_targets"`
	TotalRounds                 int                       `json:"total_rounds"`
	SubstantiveRound            int                       `json:"substantive_round"`
	LastRoundTriageOnly         bool                      `json:"last_round_triage_only,omitempty"`
	MaxRounds                   int                       `json:"max_rounds"`
	LatestVerdict               Verdict                   `json:"latest_verdict,omitempty"`
	LatestReport                *SynthesizedReport        `json:"latest_report,omitempty"`
	LatestSingle                *RoundResult              `json:"latest_single,omitempty"`
	LatestTelemetry             *RoundTelemetry           `json:"latest_telemetry,omitempty"`
	CumulativeUsage             TokenUsage                `json:"cumulative_usage,omitempty"`
	ActiveAttempt               *ActiveAttempt            `json:"active_attempt,omitempty"`
	AttemptLog                  []AttemptRecord           `json:"attempt_log,omitempty"`
	VerifiedDeletedFiles        []string                  `json:"verified_deleted_files,omitempty"`
	VerifiedDeletedFilesTracked bool                      `json:"verified_deleted_files_tracked,omitempty"`
	VerifiedHeadSHA             string                    `json:"verified_head_sha,omitempty"`
	VerifiedTreeSHA             string                    `json:"verified_tree_sha,omitempty"`
	VerifiedFileHashes          map[string]string         `json:"verified_file_hashes,omitempty"`
	VerifiedStagedFileHashes    map[string]string         `json:"verified_staged_file_hashes,omitempty"`
	VerifiedFileHashesTracked   bool                      `json:"verified_file_hashes_tracked,omitempty"`
	VerifiedGitUnavailable      bool                      `json:"verified_git_unavailable,omitempty"`
	PassBinding                 *PassBinding              `json:"pass_binding,omitempty"`
	MigratedFromLegacy          bool                      `json:"-"`
	HumanApproval               *HumanApproval            `json:"human_approval,omitempty"`
	Reviewers                   map[string]*ReviewerState `json:"reviewers"`
	ReviewerOrder               []string                  `json:"reviewer_order"`
	InlineRevs                  []InlineArtifactRev       `json:"inline_revs,omitempty"`
	History                     []RoundHistoryEntry       `json:"history,omitempty"`
	Warnings                    []string                  `json:"warnings,omitempty"`
	LastError                   string                    `json:"last_error,omitempty"`
	Progress                    ProgressSnapshot          `json:"progress"`
	CreatedAt                   time.Time                 `json:"created_at"`
	UpdatedAt                   time.Time                 `json:"updated_at"`
}

const (
	CurrentOverrideSchemaVersion       = 1
	CurrentOverrideAuthSchemaVersion   = 1
	CurrentOverrideRecordSchemaVersion = 2
)

type AuthorizedRefSnapshot struct {
	Ref       string `json:"ref,omitempty"`        // canonical symbolic source ref (e.g. "refs/heads/feat", "refs/tags/v1.0")
	RemoteRef string `json:"remote_ref,omitempty"` // canonical remote destination ref (e.g. "refs/heads/feat", "refs/heads/main")
	CommitSHA string `json:"commit_sha"`
	TreeSHA   string `json:"tree_sha"`
}

type HumanOverrideAuth struct {
	SchemaVersion int       `json:"schema_version"`
	Algorithm     string    `json:"algorithm"`  // "pbkdf2-sha256"
	Iterations    int       `json:"iterations"` // 600000
	SaltHex       string    `json:"salt_hex"`
	HashHex       string    `json:"hash_hex"`
	UpdatedAt     time.Time `json:"updated_at"`
}

type HumanOverride struct {
	SchemaVersion       int                     `json:"schema_version"`
	OverrideID          string                  `json:"override_id"`
	WorkspacePath       string                  `json:"workspace_path"`
	GitDir              string                  `json:"git_dir"`
	Action              string                  `json:"action"` // strictly "commit" | "push" | "merge" (NO wildcard "all")
	Reason              string                  `json:"reason"`
	TokenSHA256         string                  `json:"token_sha256"`
	AuthFingerprint     string                  `json:"auth_fingerprint"` // sha256(SaltHex + ":" + HashHex)
	CreatedByTTY        bool                    `json:"created_by_tty"`
	HumanSecretVerified bool                    `json:"human_secret_verified"`
	CreatedAt           time.Time               `json:"created_at"`
	ExpiresAt           time.Time               `json:"expires_at"`
	RevokedAt           *time.Time              `json:"revoked_at,omitempty"`
	CommitBinding       *PassBinding            `json:"commit_binding,omitempty"`
	AuthorizedRefs      []AuthorizedRefSnapshot `json:"authorized_refs,omitempty"`
	TargetBranch        string                  `json:"target_branch,omitempty"` // canonical destination branch ("refs/heads/...") for v2 merge overrides
}
