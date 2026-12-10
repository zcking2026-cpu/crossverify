package types

import (
	"encoding/json"
	"errors"
	"time"
)

type AuditType string

const (
	AuditCodeDelivery    AuditType = "code_delivery"
	AuditDesignOrPlan    AuditType = "design_or_plan"
	AuditGeneralArtifact AuditType = "general_artifact"
	AuditOptionSelection AuditType = "option_selection"
)

type DeliveryMode string

const (
	DeliveryPreCommit DeliveryMode = "pre_commit"
	DeliveryCommitted DeliveryMode = "committed"
)

type Verdict string

const (
	VerdictPass              Verdict = "PASS"
	VerdictFail              Verdict = "FAIL"
	VerdictNeedsHostEvidence Verdict = "NEEDS_HOST_EVIDENCE"
	VerdictEscalate          Verdict = "ESCALATE"
)

type FindingStatus string

const (
	StatusOpen      FindingStatus = "OPEN"
	StatusFixed     FindingStatus = "FIXED"
	StatusWithdrawn FindingStatus = "WITHDRAWN"
	StatusDisputed  FindingStatus = "DISPUTED"
	StatusRegressed FindingStatus = "REGRESSED"
)

type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
	SeverityLow      Severity = "LOW"
)

type ReverifyScope string

const (
	ScopeFailingOnly ReverifyScope = "failing_only"
	ScopeAll         ReverifyScope = "all"
)

type JobStatus string

const (
	JobRunning     JobStatus = "running"
	JobCompleted   JobStatus = "completed"
	JobFailed      JobStatus = "failed"
	JobCancelled   JobStatus = "cancelled"
	JobInterrupted JobStatus = "interrupted"
)

type ModelConfig struct {
	Alias           string        `yaml:"alias" json:"alias"`
	Family          string        `yaml:"family" json:"family"`
	Engine          string        `yaml:"engine" json:"engine"`
	Provider        string        `yaml:"provider,omitempty" json:"provider,omitempty"`
	Model           string        `yaml:"model" json:"model"`
	ReasoningEffort string        `yaml:"reasoning_effort,omitempty" json:"reasoning_effort,omitempty"`
	APIFormat       string        `yaml:"api_format,omitempty" json:"api_format,omitempty"`
	Pricing         *ModelPricing `yaml:"pricing,omitempty" json:"pricing,omitempty"`
}

type VerifyCommand struct {
	Cmd            []string `yaml:"cmd" json:"cmd"`
	TimeoutSeconds int      `yaml:"timeout_seconds,omitempty" json:"timeout_seconds,omitempty"`
	ExecutionSafe  bool     `yaml:"execution_safe,omitempty" json:"execution_safe,omitempty"`
}

type HostCommandOutput struct {
	Command  string   `json:"command"`
	Argv     []string `json:"argv,omitempty"`
	ExitCode int      `json:"exit_code"`
	Output   string   `json:"output"`
}

// UnmarshalJSON enforces that JSON callers explicitly provide "exit_code"
// instead of silently decoding an omitted field as 0 (passing).
func (h *HostCommandOutput) UnmarshalJSON(data []byte) error {
	type alias struct {
		Command  string   `json:"command"`
		Argv     []string `json:"argv,omitempty"`
		ExitCode *int     `json:"exit_code"`
		Output   string   `json:"output"`
	}
	var a alias
	if err := json.Unmarshal(data, &a); err != nil {
		return err
	}
	if a.ExitCode == nil {
		return errors.New("host_command_outputs entry missing required integer field \"exit_code\"")
	}
	h.Command = a.Command
	h.Argv = a.Argv
	h.ExitCode = *a.ExitCode
	h.Output = a.Output
	return nil
}

type LineRange struct {
	StartLine int `json:"start_line"`
	EndLine   int `json:"end_line"`
}

type FileEvidence struct {
	Path                string      `json:"path"`
	StartLine           int         `json:"start_line,omitempty"`
	EndLine             int         `json:"end_line,omitempty"`
	IsDeletion          bool        `json:"is_deletion,omitempty"`
	Source              string      `json:"source"`                          // "read_file" | "git_diff"
	ContentSHA256       string      `json:"content_sha256,omitempty"`        // tool-time raw source SHA-256 (Plane 1)
	ContentLFSHA256     string      `json:"content_lf_sha256,omitempty"`     // tool-time LF-normalized raw source SHA-256 (Plane 1)
	SourceContentSHA256 string      `json:"source_content_sha256,omitempty"` // explicit alias for server-only Plane 1 raw source SHA-256
	SourceLFSHA256      string      `json:"source_lf_sha256,omitempty"`      // explicit alias for server-only Plane 1 raw LF SHA-256
	VisibleLineRanges   []LineRange `json:"visible_line_ranges,omitempty"`   // post-redaction visible line ranges (Plane 2)
	RedactedLineRanges  []LineRange `json:"redacted_line_ranges,omitempty"`  // lines masked by secret redaction; denied zero-tolerance in Gate Rule 1
}

type StagedEvidenceDigest struct {
	Path       string `json:"path"`
	DiffSHA256 string `json:"diff_sha256"`
}

type CandidateOption struct {
	ID      string `json:"id"`
	Title   string `json:"title"`
	Summary string `json:"summary"`
}

type OptionAssessment struct {
	OptionID         string   `json:"option_id"`
	Title            string   `json:"title,omitempty"`
	Feasibility      string   `json:"feasibility"` // VIABLE | RISKY | INFEASIBLE
	Pros             []string `json:"pros"`
	Cons             []string `json:"cons"`
	Dealbreakers     []string `json:"dealbreakers,omitempty"`
	CodebaseEvidence []string `json:"codebase_evidence"`
}

type OptionEvaluation struct {
	RecommendedOption    string             `json:"recommended_option,omitempty"`
	Rationale            string             `json:"rationale"`
	Options              []OptionAssessment `json:"options"`
	SuggestedAlternative string             `json:"suggested_alternative,omitempty"`
}

type TokenUsage struct {
	PromptTokens     int  `json:"prompt_tokens"`
	CompletionTokens int  `json:"completion_tokens"`
	ReasoningTokens  int  `json:"reasoning_tokens,omitempty"`
	CacheReadTokens  int  `json:"cache_read_tokens,omitempty"`
	CacheWriteTokens int  `json:"cache_write_tokens,omitempty"`
	TotalTokens      int  `json:"total_tokens"`
	Calls            int  `json:"calls"`
	ReportedCalls    int  `json:"reported_calls"`
	UsageComplete    bool `json:"usage_complete"`
}

func (u *TokenUsage) Add(other TokenUsage) {
	u.PromptTokens += other.PromptTokens
	u.CompletionTokens += other.CompletionTokens
	u.ReasoningTokens += other.ReasoningTokens
	u.CacheReadTokens += other.CacheReadTokens
	u.CacheWriteTokens += other.CacheWriteTokens
	u.TotalTokens += other.TotalTokens
	u.Calls += other.Calls
	u.ReportedCalls += other.ReportedCalls
	u.UsageComplete = u.Calls > 0 && u.ReportedCalls == u.Calls
}

type AttemptTelemetry struct {
	ModelAlias string     `json:"model_alias"`
	Model      string     `json:"model"`
	Succeeded  bool       `json:"succeeded"`
	Error      string     `json:"error,omitempty"`
	DurationMs int64      `json:"duration_ms"`
	Usage      TokenUsage `json:"usage"`
}

type RoundTelemetry struct {
	DurationMs int64                 `json:"duration_ms"`
	TotalUsage TokenUsage            `json:"total_usage"`
	ByModel    map[string]TokenUsage `json:"by_model,omitempty"`
	Attempts   []AttemptTelemetry    `json:"attempts,omitempty"`
}

type ToolCallRecord struct {
	Turn           int      `json:"turn"`
	Tool           string   `json:"tool"`
	Args           string   `json:"args"`
	PathsInspected []string `json:"paths_inspected,omitempty"`
	Error          string   `json:"error,omitempty"`
}

type DerivedInvariant struct {
	ID          string `json:"id"`
	Description string `json:"description"`
	SourceRef   string `json:"source_ref"`
}

type Stage1Check struct {
	Requirement string `json:"requirement"`
	Status      string `json:"status"` // IMPLEMENTED | PARTIAL | MISSING | DIVERGED
	Evidence    string `json:"evidence"`
}

type ExecutedCommandResult struct {
	CommandID string   `json:"command_id"`
	Command   []string `json:"command"`
	Status    string   `json:"status"` // executed | unavailable | timeout
	ExitCode  int      `json:"exit_code"`
	Output    string   `json:"output"`
	Reason    string   `json:"reason,omitempty"`
}

type Finding struct {
	ID                     string        `json:"id"`
	Stage                  int           `json:"stage"`
	Severity               Severity      `json:"severity"`
	Status                 FindingStatus `json:"status"`
	OptionID               string        `json:"option_id,omitempty"`
	Location               string        `json:"location"`
	Summary                string        `json:"summary,omitempty"`
	Evidence               string        `json:"evidence"`
	CounterexampleOrImpact string        `json:"counterexample_or_impact"`
	WhyTestsMissedIt       string        `json:"why_tests_missed_it,omitempty"`
	MinimalFix             string        `json:"minimal_fix,omitempty"`
}

type Stage2Result struct {
	TestIntegrityStatus   string                  `json:"test_integrity_status,omitempty"` // SOLID | SUSPECT | CHEATING | N/A
	CommandsRun           []ExecutedCommandResult `json:"commands_run"`
	RequestedHostCommands []string                `json:"requested_host_commands"`
	Findings              []Finding               `json:"findings"`
}

type Stage3Result struct {
	Findings []Finding `json:"findings"`
}

type RoundResult struct {
	Verdict                  Verdict                           `json:"verdict"`
	Summary                  string                            `json:"summary,omitempty"`
	DerivedInvariants        []DerivedInvariant                `json:"derived_invariants"`
	Stage1PlanChecks         []Stage1Check                     `json:"stage1_plan_checks"`
	Stage2CodeAndTests       Stage2Result                      `json:"stage2_code_and_tests"`
	Stage3SecurityInvariants Stage3Result                      `json:"stage3_security_invariants"`
	OptionEvaluation         *OptionEvaluation                 `json:"option_evaluation,omitempty"`
	Findings                 []Finding                         `json:"findings"`
	FindingChecks            map[string]FindingValidationCheck `json:"finding_checks,omitempty"`
	GateNotes                []string                          `json:"gate_notes,omitempty"`
}

type CorrelationGroup struct {
	ID         string   `json:"id"`
	Location   string   `json:"location"`
	Stage      int      `json:"stage"`
	Severity   Severity `json:"severity"`
	FindingIDs []string `json:"finding_ids"`
	Models     []string `json:"models"`
}

type SingleModelCatch struct {
	ModelAlias string  `json:"model_alias"`
	Finding    Finding `json:"finding"`
}

type Disagreement struct {
	Area          string             `json:"area"`
	ModelVerdicts map[string]Verdict `json:"model_verdicts"`
	Note          string             `json:"note"`
}

// FindingRelationKind classifies an advisory semantic relation between findings across reviewers or rounds.
type FindingRelationKind string

const (
	RelationDuplicate  FindingRelationKind = "duplicate"
	RelationRefinement FindingRelationKind = "refinement"
	RelationConflict   FindingRelationKind = "conflict"
)

// IsValid reports whether k is a recognized FindingRelationKind.
func (k FindingRelationKind) IsValid() bool {
	switch k {
	case RelationDuplicate, RelationRefinement, RelationConflict:
		return true
	default:
		return false
	}
}

// AdvisoryFindingRelation links related or conflicting findings without altering core Gate semantics.
type AdvisoryFindingRelation struct {
	ClusterID    string              `json:"cluster_id"`
	RelationKind FindingRelationKind `json:"relation_kind"`
	Location     string              `json:"location,omitempty"`
	Stage        int                 `json:"stage,omitempty"`
	FindingIDs   []string            `json:"finding_ids"`
	Models       []string            `json:"models,omitempty"`
	Note         string              `json:"note,omitempty"`
}

type SynthesizedReport struct {
	AggregateVerdict     Verdict                   `json:"aggregate_verdict"`
	PerModelVerdicts     map[string]Verdict        `json:"per_model_verdicts"`
	PerModelResults      map[string]*RoundResult   `json:"per_model_results"`
	UsedModels           map[string]string         `json:"used_models,omitempty"`
	FailedModels         map[string]string         `json:"failed_models,omitempty"`
	ConsensusIssues      []CorrelationGroup        `json:"consensus_issues"`
	SingleModelCatches   []SingleModelCatch        `json:"single_model_catches"`
	DirectDisagreements  []Disagreement            `json:"direct_disagreements"`
	AllRequestedHostCmds []string                  `json:"all_requested_host_commands,omitempty"`
	AdvisoryLinks        []AdvisoryFindingRelation `json:"advisory_links,omitempty"`
}

// TrustedGitContext holds server-collected, read-only workspace Git state injected as
// authoritative harness context (never derived from author prose) and used by the gate.
type TrustedGitContext struct {
	Available                  bool              `json:"available"`
	InventoryComplete          bool              `json:"inventory_complete"` // false if diff_base lookup failed, index flags hide changes, or committed range != HEAD
	DocsOnlyEligible           bool              `json:"docs_only_eligible"` // true only when every changed path is a regular non-executable doc file (mode 100644)
	Branch                     string            `json:"branch,omitempty"`
	HeadSHA                    string            `json:"head_sha,omitempty"`
	HeadFullSHA                string            `json:"head_full_sha,omitempty"`
	HeadTreeSHA                string            `json:"head_tree_sha,omitempty"`
	ChangedFiles               []string          `json:"changed_files,omitempty"`                 // full workspace-relative paths for gate checks
	DisplayChangedFiles        []string          `json:"display_changed_files,omitempty"`         // sensitive-masked paths for prompt display
	DeletedFiles               []string          `json:"deleted_files,omitempty"`                 // tracked deleted paths (staged, unstaged, or rename sources)
	DirtyFiles                 []string          `json:"dirty_files,omitempty"`                   // uncommitted working-tree or staged dirty paths
	DisplayDirtyFiles          []string          `json:"display_dirty_files,omitempty"`           // sensitive-masked dirty paths for prompts/gate notes
	NonDocModePaths            []string          `json:"non_doc_mode_paths,omitempty"`            // tracked paths with non-100644 Git mode (100755/120000/160000)
	FileHashes                 map[string]string `json:"file_hashes,omitempty"`                   // "<gitMode>:<blobOID>" of reviewed working-tree bytes for changed files
	StagedFileHashes           map[string]string `json:"staged_file_hashes,omitempty"`            // "<idxMode>:<idxOID>" for staged non-LFS clean-filtered files differing from working-tree OID (F-004)
	FilteredStagedFiles        []string          `json:"filtered_staged_files,omitempty"`         // sorted workspace-relative staged non-LFS clean-filtered paths requiring staged-diff inspection
	DisplayFilteredStagedFiles []string          `json:"display_filtered_staged_files,omitempty"` // sensitive-masked list for Trusted Harness Context
	FileContentSHAs            map[string]string `json:"file_content_shas,omitempty"`             // pre-round raw SHA-256 of changed working-tree files (for pre_commit PASS binding)
	IgnoredFileSHAs            map[string]string `json:"ignored_file_shas,omitempty"`             // pre-round raw SHA-256 of existing non-sensitive ignored regular files (for pre_commit evidence binding)
	IgnoredSkippedDirs         []string          `json:"ignored_skipped_dirs,omitempty"`          // skipped heavy ignored dirs (e.g. node_modules) where pre-round presence could not be enumerated
	IgnoredCapExceeded         bool              `json:"ignored_cap_exceeded,omitempty"`          // true if ignored-file snapshot hit file/byte cap
	IgnoredStatusFailed        bool              `json:"ignored_status_failed,omitempty"`         // true if pre-round git status --ignored failed
}

type PassBinding struct {
	PolicyVersion       string            `json:"policy_version,omitempty"`
	EvidenceDigest      string            `json:"evidence_digest,omitempty"`
	HeadSHA             string            `json:"head_sha,omitempty"`
	TreeSHA             string            `json:"tree_sha,omitempty"`
	FileHashes          map[string]string `json:"file_hashes,omitempty"`
	StagedFileHashes    map[string]string `json:"staged_file_hashes,omitempty"`
	DeletedFiles        []string          `json:"deleted_files,omitempty"`
	DeletedFilesTracked bool              `json:"deleted_files_tracked,omitempty"`
	FileHashesTracked   bool              `json:"file_hashes_tracked,omitempty"`
	GitUnavailable      bool              `json:"git_unavailable,omitempty"`
	BoundAt             time.Time         `json:"bound_at,omitempty"`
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
