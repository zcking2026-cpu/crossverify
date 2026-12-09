package transport

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"

	"crossverify/internal/types"
)

// ProjectAction constants identify the 9 actions supported by both MCP `verify_project`
// and CLI `crossverify project`.
const (
	ProjectActionSync           = "sync"
	ProjectActionInvalidate     = "invalidate"
	ProjectActionQuery          = "query"
	ProjectActionUnderstand     = "understand"
	ProjectActionDiscover       = "discover"
	ProjectActionImpact         = "impact"
	ProjectActionImprove        = "improve"
	ProjectActionReview         = "review"
	ProjectActionWorkflowStatus = "workflow_status"
)

// IsStaticOnlyProjectAction reports whether action is strictly static ($0) and
// does not support model reasoning options.
func IsStaticOnlyProjectAction(action string) bool {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case ProjectActionSync, ProjectActionInvalidate, ProjectActionQuery, ProjectActionReview, ProjectActionWorkflowStatus:
		return true
	default:
		return false
	}
}

const (
	DefaultProjectMaxFiles         = 2000
	MaxProjectMaxFiles             = 20000
	DefaultProjectMaxOpportunities = 20
	MaxProjectMaxOpportunities     = 100
	DefaultProjectMaxDepth         = 3
	MaxProjectMaxDepth             = 10
	MaxProjectModelCalls           = 16
)

// ProjectRequest is the unified wire DTO shared by MCP `verify_project` and CLI `crossverify project`.
type ProjectRequest struct {
	Action                string               `json:"action"`
	WorkspacePath         string               `json:"workspace_path"`
	VerifyContent         *bool                `json:"verify_content,omitempty"`
	ForceFull             bool                 `json:"force_full,omitempty"`
	MaxFiles              int                  `json:"max_files,omitempty"`
	Paths                 []string             `json:"paths,omitempty"`
	QueryKind             types.GraphQueryKind `json:"query_kind,omitempty"`
	Target                string               `json:"target,omitempty"`
	TargetPaths           []string             `json:"target_paths,omitempty"`
	FocusPaths            []string             `json:"focus_paths,omitempty"`
	ProposedChange        string               `json:"proposed_change,omitempty"`
	Perspectives          []string             `json:"perspectives,omitempty"`
	IncludeEvolutionRisks *bool                `json:"include_evolution_risks,omitempty"`
	MaxOpportunities      int                  `json:"max_opportunities,omitempty"`
	MaxDepth              int                  `json:"max_depth,omitempty"`
	AutoSync              *bool                `json:"auto_sync,omitempty"`
	TaskType              types.TaskType       `json:"task_type,omitempty"`
	Objective             string               `json:"objective,omitempty"`
	UseModel              bool                 `json:"use_model,omitempty"`
	DeepMode              bool                 `json:"deep_mode,omitempty"`
	DisableModel          bool                 `json:"disable_model,omitempty"`
	AdaptiveReasoning     *bool                `json:"adaptive_reasoning,omitempty"`
	MaxModelCalls         int                  `json:"max_model_calls,omitempty"`
	Models                []string             `json:"models,omitempty"`
	CallerFamily          string               `json:"caller_family,omitempty"`
	ReasoningDepth        types.WorkflowDepth  `json:"reasoning_depth,omitempty"`
	CostBudgetUSD         float64              `json:"cost_budget_usd,omitempty"`
	Detail                string               `json:"detail,omitempty"`

	// DeepModeSet records whether deep_mode was explicitly provided (true or false)
	// in JSON or CLI flags so explicit opt-out can override operator deep_improve_default.
	DeepModeSet bool `json:"-"`
	// FocusSpecified records whether focus_paths was explicitly provided (not omitted and
	// not JSON null), distinct from omitted focus_paths.
	FocusSpecified bool `json:"-"`
	// ExplicitEmptyFocus records whether an explicitly supplied focus_paths became empty
	// after trimming/filtering (e.g. [], [""], ["  "]).
	ExplicitEmptyFocus bool `json:"-"`

	// useModelExplicitFalse tracks whether JSON decoding or CLI parsing explicitly
	// supplied `use_model: false` (distinguished from omitted while keeping Go
	// struct JSON round-trips reflect.DeepEqual-compatible).
	useModelExplicitFalse bool
}

// UnmarshalJSON preserves exact compatibility with ProjectRequest JSON fields while
// recording explicit presence for use_model=false, deep_mode, and focus_paths.
func (r *ProjectRequest) UnmarshalJSON(data []byte) error {
	type projectRequestAlias ProjectRequest
	var alias projectRequestAlias
	if err := json.Unmarshal(data, &alias); err != nil {
		return err
	}
	var probe struct {
		UseModel   *bool           `json:"use_model"`
		DeepMode   *bool           `json:"deep_mode"`
		FocusPaths json.RawMessage `json:"focus_paths"`
	}
	if err := json.Unmarshal(data, &probe); err == nil {
		if !alias.UseModel && probe.UseModel != nil && !*probe.UseModel {
			alias.useModelExplicitFalse = true
		}
		if probe.DeepMode != nil {
			alias.DeepModeSet = true
		}
		rawFocus := bytes.TrimSpace(probe.FocusPaths)
		if len(rawFocus) > 0 && !bytes.Equal(rawFocus, []byte("null")) {
			alias.FocusSpecified = true
			if len(cleanStringList(alias.FocusPaths)) == 0 {
				alias.ExplicitEmptyFocus = true
				alias.FocusPaths = []string{}
			}
		}
	}
	*r = ProjectRequest(alias)
	return nil
}

// MarshalJSON preserves explicit use_model=false, deep_mode=false, and explicit empty
// focus_paths=[] across JSON serialization while omitting unset optional fields.
func (r ProjectRequest) MarshalJSON() ([]byte, error) {
	type projectRequestAlias ProjectRequest
	explicitUseModelFalse := r.IsUseModelExplicitFalse()
	explicitDeepModeFalse := r.IsDeepModeExplicitFalse()
	explicitEmptyFocus := r.hasFocusSpecified() && len(r.FocusPaths) == 0
	if !explicitUseModelFalse && !explicitDeepModeFalse && !explicitEmptyFocus {
		return json.Marshal(projectRequestAlias(r))
	}
	var useModelPtr *bool
	if r.UseModel || explicitUseModelFalse {
		v := r.UseModel
		useModelPtr = &v
	}
	var deepModePtr *bool
	if r.DeepMode || explicitDeepModeFalse {
		v := r.DeepMode
		deepModePtr = &v
	}
	var focusPathsPtr *[]string
	if len(r.FocusPaths) > 0 {
		s := r.FocusPaths
		focusPathsPtr = &s
	} else if explicitEmptyFocus {
		s := []string{}
		focusPathsPtr = &s
	}
	return json.Marshal(struct {
		projectRequestAlias
		UseModel   *bool     `json:"use_model,omitempty"`
		DeepMode   *bool     `json:"deep_mode,omitempty"`
		FocusPaths *[]string `json:"focus_paths,omitempty"`
	}{
		projectRequestAlias: projectRequestAlias(r),
		UseModel:            useModelPtr,
		DeepMode:            deepModePtr,
		FocusPaths:          focusPathsPtr,
	})
}

// SetUseModelExplicitFalse records that the caller explicitly passed use_model=false
// (for example via CLI `--use-model=false`), overriding adaptive escalation.
func (r *ProjectRequest) SetUseModelExplicitFalse() {
	if r == nil {
		return
	}
	r.UseModel = false
	r.useModelExplicitFalse = true
}

// IsUseModelExplicitFalse reports whether the caller explicitly specified use_model=false.
func (r ProjectRequest) IsUseModelExplicitFalse() bool {
	return r.useModelExplicitFalse && !r.UseModel
}

// SetDeepMode explicitly sets DeepMode and marks DeepModeSet=true so callers
// (such as CLI flag parsing) can distinguish explicit `--deep=false` from omitted.
func (r *ProjectRequest) SetDeepMode(v bool) {
	if r == nil {
		return
	}
	r.DeepMode = v
	r.DeepModeSet = true
}

// IsDeepModeExplicitFalse reports whether the caller explicitly specified deep_mode=false.
func (r ProjectRequest) IsDeepModeExplicitFalse() bool {
	return r.DeepModeSet && !r.DeepMode
}

// hasFocusSpecified reports whether focus_paths was explicitly supplied via JSON/CLI flags
// or a non-nil Go slice, using the same presence rule in MarshalJSON and normalization.
func (r ProjectRequest) hasFocusSpecified() bool {
	return r.FocusSpecified || r.ExplicitEmptyFocus || r.FocusPaths != nil
}

// ProjectResponse is returned by both MCP `verify_project` and CLI `crossverify project`.
type ProjectResponse struct {
	Action                     string                           `json:"action"`
	WorkspaceHash              string                           `json:"workspace_hash,omitempty"`
	WorkflowPlan               *types.EffectiveWorkflowPlan     `json:"workflow_plan,omitempty"`
	GraphSummary               *types.KnowledgeGraphSummary     `json:"graph_summary,omitempty"`
	QueryResult                *types.GraphQueryResult          `json:"query_result,omitempty"`
	Understanding              *types.ProjectUnderstanding      `json:"understanding,omitempty"`
	Opportunities              []types.DiscoveryOpportunity     `json:"opportunities,omitempty"`
	EvolutionRisks             []types.DiscoveryOpportunity     `json:"evolution_risks,omitempty"`
	DiscoverySummary           *types.DiscoveryRankingSummary   `json:"discovery_summary,omitempty"`
	SuppressedRecommendations  []types.SuppressedRecommendation `json:"suppressed_recommendations,omitempty"`
	Impact                     *types.SystemImpactReport        `json:"impact,omitempty"`
	Improvement                *types.ImprovementReport         `json:"improvement,omitempty"`
	LocalReview                *types.WorkflowLocalReviewView   `json:"local_review,omitempty"`
	WorkflowStatus             *types.WorkspaceWorkflowStatus   `json:"workflow_status,omitempty"`
	KnowledgeQuality           *types.KnowledgeQualityReport    `json:"knowledge_quality,omitempty"`
	ModelReasoning             *types.ModelReasoningSummary     `json:"model_reasoning,omitempty"`
	ReasoningTrace             []types.ReasoningLayerRecord     `json:"reasoning_trace,omitempty"`
	DeveloperSummary           *types.EngineeringSummary        `json:"developer_summary,omitempty"`
	ReasoningStatus            types.ReasoningExecutionStatus   `json:"reasoning_status,omitempty"`
	ReasoningStatusLabel       string                           `json:"reasoning_status_label,omitempty"`
	ReasoningStatusExplanation string                           `json:"reasoning_status_explanation,omitempty"`
	DeeperReasoningHint        string                           `json:"deeper_reasoning_hint,omitempty"`
	InvalidatedScope           string                           `json:"invalidated_scope,omitempty"`
	CostLedgerPreserved        bool                             `json:"cost_ledger_preserved,omitempty"`
	CostLedger                 *types.CostLedgerSnapshot        `json:"cost_ledger,omitempty"`
	EstimatedCostUSD           *float64                         `json:"estimated_cost_usd,omitempty"`
	Warnings                   []string                         `json:"warnings,omitempty"`
	NextAction                 string                           `json:"next_action,omitempty"`
}

// NormalizeAndValidateProjectRequest is the single shared validator and normalizer
// used by both MCP `verify_project` and CLI `crossverify project` (F-011).
func NormalizeAndValidateProjectRequest(req ProjectRequest) (ProjectRequest, error) {
	rawAction := req.Action
	action := strings.ToLower(strings.TrimSpace(rawAction))
	switch action {
	case ProjectActionSync,
		ProjectActionInvalidate,
		ProjectActionQuery,
		ProjectActionUnderstand,
		ProjectActionDiscover,
		ProjectActionImpact,
		ProjectActionImprove,
		ProjectActionReview,
		ProjectActionWorkflowStatus:
	default:
		return ProjectRequest{}, fmt.Errorf("unsupported project action %q (expected sync|invalidate|query|understand|discover|impact|improve|review|workflow_status)", rawAction)
	}

	ws := strings.TrimSpace(req.WorkspacePath)
	if ws == "" {
		return ProjectRequest{}, errors.New("workspace_path is required")
	}

	rawDetail := req.Detail
	detail := strings.ToLower(strings.TrimSpace(rawDetail))
	if detail == "" {
		detail = "full"
	}
	if detail != "compact" && detail != "full" {
		return ProjectRequest{}, fmt.Errorf("invalid detail %q (allowed: compact, full)", rawDetail)
	}

	if req.CostBudgetUSD < 0 || math.IsNaN(req.CostBudgetUSD) || math.IsInf(req.CostBudgetUSD, 0) {
		return ProjectRequest{}, errors.New("cost_budget_usd must be a non-negative finite number")
	}

	if req.UseModel && req.DisableModel {
		return ProjectRequest{}, errors.New("use_model=true and disable_model=true cannot both be set")
	}
	if req.DeepMode && req.DisableModel {
		return ProjectRequest{}, errors.New("deep_mode=true and disable_model=true cannot both be set")
	}
	if req.MaxModelCalls < 0 {
		return ProjectRequest{}, fmt.Errorf("max_model_calls must be >= 0 (got %d)", req.MaxModelCalls)
	}
	if req.MaxModelCalls > MaxProjectModelCalls {
		return ProjectRequest{}, fmt.Errorf("max_model_calls %d exceeds maximum %d", req.MaxModelCalls, MaxProjectModelCalls)
	}

	if req.MaxFiles < 0 {
		return ProjectRequest{}, fmt.Errorf("max_files must be >= 0 (got %d)", req.MaxFiles)
	}
	maxFiles := req.MaxFiles
	if maxFiles == 0 {
		maxFiles = DefaultProjectMaxFiles
	} else if maxFiles > MaxProjectMaxFiles {
		return ProjectRequest{}, fmt.Errorf("max_files %d exceeds maximum %d", maxFiles, MaxProjectMaxFiles)
	}

	if req.MaxOpportunities < 0 {
		return ProjectRequest{}, fmt.Errorf("max_opportunities must be >= 0 (got %d)", req.MaxOpportunities)
	}
	maxOpportunities := req.MaxOpportunities
	if maxOpportunities == 0 {
		maxOpportunities = DefaultProjectMaxOpportunities
	} else if maxOpportunities > MaxProjectMaxOpportunities {
		return ProjectRequest{}, fmt.Errorf("max_opportunities %d exceeds maximum %d", maxOpportunities, MaxProjectMaxOpportunities)
	}

	if req.MaxDepth < 0 {
		return ProjectRequest{}, fmt.Errorf("max_depth must be >= 0 (got %d)", req.MaxDepth)
	}
	maxDepth := req.MaxDepth
	if maxDepth == 0 {
		maxDepth = DefaultProjectMaxDepth
	} else if maxDepth > MaxProjectMaxDepth {
		return ProjectRequest{}, fmt.Errorf("max_depth %d exceeds maximum %d", maxDepth, MaxProjectMaxDepth)
	}

	if req.ReasoningDepth != "" && !req.ReasoningDepth.IsValid() {
		return ProjectRequest{}, fmt.Errorf("invalid reasoning_depth %q (allowed: fast, standard, deep)", req.ReasoningDepth)
	}
	normTaskType := types.TaskType(strings.ToUpper(strings.TrimSpace(string(req.TaskType))))
	if normTaskType != "" && !normTaskType.IsValid() {
		return ProjectRequest{}, fmt.Errorf("invalid task_type %q", req.TaskType)
	}

	out := req
	out.Action = action
	out.WorkspacePath = ws
	out.Detail = detail
	out.TaskType = normTaskType
	out.Objective = strings.TrimSpace(req.Objective)
	out.CallerFamily = strings.TrimSpace(req.CallerFamily)
	out.MaxFiles = maxFiles
	out.MaxOpportunities = maxOpportunities
	out.MaxDepth = maxDepth
	if out.CostBudgetUSD == 0 {
		out.CostBudgetUSD = 0 // normalize -0.0 to +0.0
	}
	out.Target = strings.TrimSpace(req.Target)
	out.ProposedChange = strings.TrimSpace(req.ProposedChange)
	out.Paths = cleanStringList(req.Paths)
	out.TargetPaths = cleanStringList(req.TargetPaths)
	cleanedFocus := cleanStringList(req.FocusPaths)
	if req.hasFocusSpecified() {
		out.FocusSpecified = true
		if len(cleanedFocus) == 0 {
			out.FocusPaths = []string{}
			out.ExplicitEmptyFocus = true
		} else {
			out.FocusPaths = cleanedFocus
			out.ExplicitEmptyFocus = false
		}
	} else {
		out.FocusPaths = nil
		out.FocusSpecified = false
		out.ExplicitEmptyFocus = false
	}
	if out.DeepMode {
		out.DeepModeSet = true
	}
	out.Models = cleanStringList(req.Models)
	out.VerifyContent = cloneBoolPtr(req.VerifyContent)
	out.IncludeEvolutionRisks = cloneBoolPtr(req.IncludeEvolutionRisks)
	out.AutoSync = cloneBoolPtr(req.AutoSync)
	out.AdaptiveReasoning = cloneBoolPtr(req.AdaptiveReasoning)
	if len(req.Perspectives) > 0 {
		out.Perspectives = append([]string(nil), req.Perspectives...)
	} else {
		out.Perspectives = nil
	}

	if out.DeepMode && action != ProjectActionImprove {
		return ProjectRequest{}, errors.New(`deep_mode is only supported for action="improve" (use reasoning_depth="deep" for understand/discover/impact)`)
	}

	if IsStaticOnlyProjectAction(action) {
		if out.UseModel {
			if action == ProjectActionReview {
				return ProjectRequest{}, errors.New(`action "review" is strictly observational and does not support use_model=true; run active budgeted local review via ` + "`crossverify review`" + ` or native PostToolUse/Stop hooks`)
			}
			if action == ProjectActionWorkflowStatus {
				return ProjectRequest{}, errors.New(`action "workflow_status" is strictly observational and does not support use_model=true`)
			}
			return ProjectRequest{}, fmt.Errorf("action %q is strictly static and does not support use_model=true", action)
		}
		if out.AdaptiveReasoning != nil && *out.AdaptiveReasoning {
			return ProjectRequest{}, fmt.Errorf("action %q is strictly static and does not support adaptive_reasoning=true", action)
		}
		if out.MaxModelCalls > 0 {
			return ProjectRequest{}, fmt.Errorf("action %q is strictly static and does not support max_model_calls", action)
		}
	}

	switch action {
	case ProjectActionQuery:
		rawKind := req.QueryKind
		kind := types.GraphQueryKind(strings.ToLower(strings.TrimSpace(string(rawKind))))
		if !kind.IsValid() {
			return ProjectRequest{}, fmt.Errorf("invalid or missing query_kind %q", rawKind)
		}
		out.QueryKind = kind
		switch kind {
		case types.QueryModulesForFeature, types.QueryFeaturesDependingOnModule:
			if out.Target == "" {
				return ProjectRequest{}, fmt.Errorf("query_kind %q requires non-empty target", kind)
			}
		case types.QueryBlastRadius:
			if len(out.TargetPaths) == 0 && out.Target == "" {
				return ProjectRequest{}, fmt.Errorf("query_kind %q requires non-empty target_paths or target", kind)
			}
		}

	case ProjectActionDiscover:
		if len(req.Perspectives) > 0 {
			perspectives := make([]string, 0, len(req.Perspectives))
			seen := make(map[string]struct{}, len(req.Perspectives))
			for _, raw := range req.Perspectives {
				p := strings.ToLower(strings.TrimSpace(raw))
				if !types.DiscoveryPerspective(p).IsValid() {
					return ProjectRequest{}, fmt.Errorf("invalid discovery perspective %q", raw)
				}
				if _, exists := seen[p]; !exists {
					seen[p] = struct{}{}
					perspectives = append(perspectives, p)
				}
			}
			out.Perspectives = perspectives
		}

	case ProjectActionImpact:
		if len(out.TargetPaths) == 0 && out.ProposedChange == "" {
			return ProjectRequest{}, errors.New(`action "impact" requires non-empty target_paths or proposed_change`)
		}
	}

	return out, nil
}

func cleanStringList(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if trimmed := strings.TrimSpace(s); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func cloneBoolPtr(v *bool) *bool {
	if v == nil {
		return nil
	}
	c := *v
	return &c
}
