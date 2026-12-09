package orchestrator

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"crossverify/internal/collab"
	"crossverify/internal/config"
	"crossverify/internal/intel"
	"crossverify/internal/pathutil"
	"crossverify/internal/persistence"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

const (
	consequentialReasonDestructiveOps    = "destructive_operations"
	consequentialReasonIrreversibleMigr  = "irreversible_migrations"
	consequentialReasonMajorArchitecture = "major_architectural_changes"
	consequentialReasonExternalDeploy    = "external_publication_or_deployment"
	consequentialReasonScopeExpansion    = "scope_expansion_beyond_affected_files"
	consequentialReasonRestrictedActions = "restricted_actions"
	defaultExecutionLeaseTTLSeconds      = 300
	maxKnowledgeRefreshCASRetries        = 3
)

func newExecutionAttemptID() (string, error) {
	var buf [6]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", fmt.Errorf("generate execution attempt_id: %w", err)
	}
	return "exec_" + hex.EncodeToString(buf[:]), nil
}

func normalizeConfirmationCategory(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "destructive_ops", consequentialReasonDestructiveOps:
		return consequentialReasonDestructiveOps
	case consequentialReasonIrreversibleMigr:
		return consequentialReasonIrreversibleMigr
	case "major_architecture_changes", consequentialReasonMajorArchitecture:
		return consequentialReasonMajorArchitecture
	case "external_publish_or_deploy", consequentialReasonExternalDeploy:
		return consequentialReasonExternalDeploy
	case "outside_workspace", consequentialReasonScopeExpansion:
		return consequentialReasonScopeExpansion
	case consequentialReasonRestrictedActions, "restricted_paths":
		return consequentialReasonRestrictedActions
	default:
		return strings.ToLower(strings.TrimSpace(raw))
	}
}

func isOutsideWorkspacePath(rawPath string) bool {
	slashed := strings.ReplaceAll(strings.TrimSpace(rawPath), "\\", "/")
	if slashed == "" {
		return false
	}
	if strings.HasPrefix(slashed, "/") || (len(slashed) >= 2 && slashed[1] == ':') {
		return true
	}
	cleaned := path.Clean(slashed)
	return cleaned == ".." || strings.HasPrefix(cleaned, "../")
}

func isMigrationOrSchemaPath(relSlash string) bool {
	low := strings.ToLower(normalizeRelSlash(relSlash))
	return strings.HasPrefix(low, "migrations/") ||
		strings.Contains(low, "/migrations/") ||
		strings.HasSuffix(low, ".sql") ||
		strings.Contains(low, "schema") ||
		strings.HasPrefix(low, "persistence/") ||
		strings.Contains(low, "/persistence/")
}

func isCoreArchitecturePath(relSlash string) bool {
	low := strings.ToLower(normalizeRelSlash(relSlash))
	if low == "" || low == "." {
		return false
	}
	base := path.Base(low)
	switch base {
	case "go.mod", "go.sum", "package.json", "pnpm-lock.yaml", "cargo.toml", "pyproject.toml", "requirements.txt":
		return true
	}
	for _, dir := range []string{
		"schema",
		"migrations",
		"proto",
		"internal/types",
		"internal/transport",
		"src/types",
	} {
		if low == dir || strings.HasPrefix(low, dir+"/") || strings.Contains(low, "/"+dir+"/") {
			return true
		}
	}
	return low == "api/schema" ||
		strings.HasPrefix(low, "api/schema/") ||
		strings.HasPrefix(low, "api/schema.") ||
		strings.Contains(low, "/api/schema/") ||
		strings.HasSuffix(low, "/api/schema")
}

func topLevelModuleKey(relSlash string) string {
	norm := normalizeRelSlash(relSlash)
	if norm == "" || norm == "." {
		return "."
	}
	dir := path.Dir(norm)
	if dir == "" || dir == "." {
		return "."
	}
	parts := strings.Split(dir, "/")
	if len(parts) >= 2 && (parts[0] == "internal" || parts[0] == "pkg" || parts[0] == "cmd" || parts[0] == "src") {
		return parts[0] + "/" + parts[1]
	}
	return parts[0]
}

func isExternalDeployOrPublishPath(relSlash string) bool {
	low := strings.ToLower(normalizeRelSlash(relSlash))
	base := path.Base(low)
	if strings.HasPrefix(low, ".github/workflows/") || strings.Contains(low, "/.github/workflows/") {
		return true
	}
	if base == "dockerfile" || strings.HasPrefix(base, "dockerfile.") || strings.HasSuffix(base, ".dockerfile") {
		return true
	}
	if strings.HasPrefix(low, "deploy/") || strings.Contains(low, "/deploy/") ||
		strings.HasPrefix(low, "deployments/") || strings.Contains(low, "/deployments/") ||
		strings.HasPrefix(low, "release/") || strings.Contains(low, "/release/") ||
		strings.HasPrefix(low, "releases/") || strings.Contains(low, "/releases/") {
		return true
	}
	switch base {
	case "goreleaser.yml", "goreleaser.yaml", ".goreleaser.yml", ".goreleaser.yaml",
		"helmfile.yaml", "helmfile.yml", "chart.yaml", "chart.yml",
		"vercel.json", "fly.toml", "netlify.toml":
		return true
	}
	if strings.HasPrefix(base, "docker-compose") && (strings.HasSuffix(base, ".yml") || strings.HasSuffix(base, ".yaml")) {
		return true
	}
	if strings.Contains(base, "deploy") || strings.Contains(base, "release") {
		switch path.Ext(base) {
		case ".yml", ".yaml", ".json", ".toml", ".sh", ".ps1", ".hcl", ".tf", ".tfvars", ".conf", ".ini", ".env":
			return true
		}
	}
	return false
}

// detectConsequentialOperations inspects normalized edits and target paths against operator
// confirmation policy and task-declared affected files, returning deterministic confirmation reasons.
func detectConsequentialOperations(
	normEdits []types.FileEditOp,
	targetPaths []string,
	declaredAffectedFiles []string,
	requireConfirmationFor []string,
) []string {
	return detectConsequentialOperationsWithRestricted(normEdits, targetPaths, declaredAffectedFiles, requireConfirmationFor, nil)
}

// detectConsequentialOperationsWithRestricted extends consequential-operation detection with
// operator-configured autonomy.restricted_paths globs, which always require confirmation.
func detectConsequentialOperationsWithRestricted(
	normEdits []types.FileEditOp,
	targetPaths []string,
	declaredAffectedFiles []string,
	requireConfirmationFor []string,
	restrictedPaths []string,
) []string {
	if len(targetPaths) == 0 && len(normEdits) > 0 {
		targetPaths = make([]string, 0, len(normEdits))
		for _, e := range normEdits {
			targetPaths = append(targetPaths, e.Path)
		}
	}

	enabled := make(map[string]bool, len(requireConfirmationFor))
	for _, item := range requireConfirmationFor {
		if norm := normalizeConfirmationCategory(item); norm != "" {
			enabled[norm] = true
		}
	}

	var (
		hasDelete         bool
		hasMigration      bool
		hasCoreArchPath   bool
		hasDeployConfig   bool
		hasRestrictedPath bool
		modules           = make(map[string]bool, len(targetPaths))
	)
	for _, edit := range normEdits {
		if strings.EqualFold(strings.TrimSpace(edit.Action), "delete") {
			hasDelete = true
			break
		}
	}
	for _, p := range targetPaths {
		if isMigrationOrSchemaPath(p) {
			hasMigration = true
		}
		if isCoreArchitecturePath(p) {
			hasCoreArchPath = true
		}
		if isExternalDeployOrPublishPath(p) {
			hasDeployConfig = true
		}
		if config.MatchRestrictedPath(p, restrictedPaths) {
			hasRestrictedPath = true
		}
		modules[topLevelModuleKey(p)] = true
	}

	var reasons []string
	if enabled[consequentialReasonDestructiveOps] && hasDelete {
		reasons = append(reasons, consequentialReasonDestructiveOps)
	}
	if enabled[consequentialReasonIrreversibleMigr] && hasMigration {
		reasons = append(reasons, consequentialReasonIrreversibleMigr)
	}
	if enabled[consequentialReasonMajorArchitecture] && (hasCoreArchPath || len(modules) >= 4) {
		reasons = append(reasons, consequentialReasonMajorArchitecture)
	}
	if enabled[consequentialReasonExternalDeploy] && hasDeployConfig {
		reasons = append(reasons, consequentialReasonExternalDeploy)
	}
	if hasRestrictedPath {
		reasons = append(reasons, consequentialReasonRestrictedActions)
	}

	if len(targetPaths) > 0 {
		allowed := make(map[string]bool, len(declaredAffectedFiles))
		for _, af := range declaredAffectedFiles {
			norm := normalizeRelSlash(af)
			if norm == "" || norm == "." {
				continue
			}
			if runtime.GOOS == "windows" {
				norm = strings.ToLower(norm)
			}
			allowed[norm] = true
		}
		for _, p := range targetPaths {
			if isOutsideWorkspacePath(p) {
				reasons = append(reasons, consequentialReasonScopeExpansion)
				break
			}
			if len(allowed) == 0 {
				continue
			}
			key := normalizeRelSlash(p)
			if runtime.GOOS == "windows" {
				key = strings.ToLower(key)
			}
			if !allowed[key] {
				reasons = append(reasons, consequentialReasonScopeExpansion)
				break
			}
		}
	}

	return reasons
}

// IsFindingVerifiedForTaskLineage reports whether a finding enrichment carries a server-owned
// positive validation state (CONFIRMED or PARTIALLY_CONFIRMED, excluding PENDING, REJECTED,
// UNKNOWN, and WITHDRAWN findings) qualifying it for verified_finding task lineage.
func IsFindingVerifiedForTaskLineage(f *types.FindingEnrichment) bool {
	if f == nil || f.Status == types.StatusWithdrawn {
		return false
	}
	switch f.ValidationState {
	case types.ValidationConfirmed, types.ValidationPartiallyConfirmed:
		return true
	default:
		return false
	}
}

func resolveFindingKeyInState(rawFID string, st *persistence.CollabState) (string, bool) {
	fid := strings.TrimSpace(rawFID)
	if fid == "" || st == nil || len(st.Enrichments) == 0 {
		return "", false
	}
	if _, ok := st.Enrichments[fid]; ok {
		return fid, true
	}
	if resolved, err := collab.ResolveFindingID(fid, st.Enrichments); err == nil {
		if _, ok := st.Enrichments[resolved]; ok {
			return resolved, true
		}
	}
	return "", false
}

func isFindingVerifiedForTaskLineageInState(rawFID string, st *persistence.CollabState) bool {
	cid, ok := resolveFindingKeyInState(rawFID, st)
	if !ok {
		return false
	}
	enr := st.Enrichments[cid]
	if !IsFindingVerifiedForTaskLineage(&enr) {
		return false
	}
	return collab.HasQualifyingServerEvidence(cid, st.Enrichments, st.Evidence)
}

// ResolveEffectiveTaskOriginClass returns the authoritative task provenance class for task.
// Optional product/speculative classification is ALWAYS preserved independently of finding validation,
// except when upgraded in a single step by a user-selected objective grant.
// Tasks linking only unverified (PENDING/REJECTED/UNKNOWN) findings without a verified accepted
// DecisionRecord fail safe to TaskOriginUnclassifiedAgent.
func ResolveEffectiveTaskOriginClass(task types.ImprovementTask, st *persistence.CollabState) string {
	persistedOrigin := strings.ToLower(strings.TrimSpace(task.TaskOriginClass))
	if persistedOrigin == types.TaskOriginUserAuthorizedRequest &&
		strings.TrimSpace(task.ObjectiveGrantID) != "" &&
		!task.OptionalProductOpportunity &&
		(!isOptionalRecommendationBucket(task.RecommendationBucket) || (task.UserSelectedOpportunity && strings.TrimSpace(task.SourceOpportunityID) != "")) {
		return types.TaskOriginUserAuthorizedRequest
	}
	if task.OptionalProductOpportunity ||
		isOptionalRecommendationBucket(task.RecommendationBucket) ||
		persistedOrigin == types.TaskOriginOptionalProductOpportunity {
		return types.TaskOriginOptionalProductOpportunity
	}

	switch persistedOrigin {
	case types.TaskOriginOptionalProductOpportunity:
		return types.TaskOriginOptionalProductOpportunity
	case types.TaskOriginUnclassifiedAgent:
		return types.TaskOriginUnclassifiedAgent
	case types.TaskOriginUserAuthorizedRequest:
		// Persisted user_authorized_request without a valid objective_grant_id fails closed.
		return types.TaskOriginUnclassifiedAgent
	case types.TaskOriginVerifiedFinding:
		if st == nil {
			return types.TaskOriginVerifiedFinding
		}
	case types.TaskOriginAcceptedDecision:
		if st == nil {
			return types.TaskOriginAcceptedDecision
		}
	}

	if st == nil {
		return types.TaskOriginUnclassifiedAgent
	}

	decID := strings.TrimSpace(task.DecisionID)
	var linkedDec *types.DecisionRecord
	decisionVerifiedAccepted := false
	var decisionScope []string
	decisionOpt := false
	if decID != "" {
		linkedDec = findDecisionByID(st.Decisions, decID)
		if linkedDec != nil {
			var decScope []string
			decScope, decisionOpt = extractDecisionScopeFiles(linkedDec, st)
			if types.VerifyDecisionRecordDigest(*linkedDec) == nil &&
				(linkedDec.Outcome == types.DecisionAccept || linkedDec.Outcome == types.DecisionPartialAccept) {
				decisionVerifiedAccepted = true
				decisionScope = decScope
			}
		}
	}

	resolvedFIDs := make([]string, 0, len(task.FindingIDs))
	allFindingsVerified := len(task.FindingIDs) > 0
	for _, rawFID := range task.FindingIDs {
		cid, ok := resolveFindingKeyInState(rawFID, st)
		if !ok {
			allFindingsVerified = false
			continue
		}
		resolvedFIDs = append(resolvedFIDs, cid)
		if !isFindingVerifiedForTaskLineageInState(cid, st) {
			allFindingsVerified = false
		}
	}
	findingScope, findingOpt := extractFindingScopeFiles(resolvedFIDs, st)

	// Optional product/speculative classification is ALWAYS preserved regardless of finding validation.
	if findingOpt || decisionOpt {
		return types.TaskOriginOptionalProductOpportunity
	}

	// Explicit invalid/rejected decision cannot be masked by other links.
	if decID != "" && !decisionVerifiedAccepted {
		return types.TaskOriginUnclassifiedAgent
	}

	if persistedOrigin == types.TaskOriginAcceptedDecision {
		if decisionVerifiedAccepted {
			combinedScope := unionSortedScopeFiles(decisionScope, task.OriginScopeFiles)
			if affectedFilesWithinOriginScope(task.AffectedFiles, combinedScope) {
				return types.TaskOriginAcceptedDecision
			}
		}
		return types.TaskOriginUnclassifiedAgent
	}

	if len(task.FindingIDs) > 0 && allFindingsVerified {
		combinedScope := unionSortedScopeFiles(findingScope, decisionScope, task.OriginScopeFiles)
		if affectedFilesWithinOriginScope(task.AffectedFiles, combinedScope) {
			return types.TaskOriginVerifiedFinding
		}
		return types.TaskOriginUnclassifiedAgent
	}

	if decisionVerifiedAccepted {
		combinedScope := unionSortedScopeFiles(decisionScope, task.OriginScopeFiles)
		if affectedFilesWithinOriginScope(task.AffectedFiles, combinedScope) {
			return types.TaskOriginAcceptedDecision
		}
		return types.TaskOriginUnclassifiedAgent
	}

	return types.TaskOriginUnclassifiedAgent
}

// ResolveEffectiveTaskOriginClassWithGrant live-revalidates bound ObjectiveGrantRecords for
// user_authorized_request tasks (and any task carrying ObjectiveGrantID) against
// (wsHash, auditID, callerSessionID, now), failing closed on expiry, revocation, tamper,
// workspace/audit mismatch, or host-session mismatch.
func ResolveEffectiveTaskOriginClassWithGrant(
	task *types.ImprovementTask,
	st *persistence.CollabState,
	execLease *session.ExecutionLeaseStore,
	wsHash, auditID, callerSessionID string,
	now time.Time,
) (originClass string, grant *types.ObjectiveGrantRecord, grantErr error) {
	if task == nil {
		return types.TaskOriginUnclassifiedAgent, nil, nil
	}
	persistedOrigin := strings.ToLower(strings.TrimSpace(task.TaskOriginClass))
	grantID := strings.TrimSpace(task.ObjectiveGrantID)
	if persistedOrigin == types.TaskOriginUserAuthorizedRequest || grantID != "" {
		fallbackOrigin := types.TaskOriginUnclassifiedAgent
		if task.UserSelectedOpportunity ||
			task.OptionalProductOpportunity ||
			isOptionalRecommendationBucket(task.RecommendationBucket) {
			fallbackOrigin = types.TaskOriginOptionalProductOpportunity
		}
		if task.OptionalProductOpportunity && !task.UserSelectedOpportunity {
			return types.TaskOriginOptionalProductOpportunity, nil, nil
		}
		if grantID == "" {
			return fallbackOrigin, nil, fmt.Errorf("%w: task %s claims user_authorized_request without objective_grant_id", session.ErrInvalidObjectiveGrant, task.ID)
		}
		if isOptionalRecommendationBucket(task.RecommendationBucket) && !task.UserSelectedOpportunity {
			return types.TaskOriginOptionalProductOpportunity, nil, fmt.Errorf("%w: optional task %s was not explicitly selected by user objective grant %s", session.ErrInvalidObjectiveGrant, task.ID, grantID)
		}
		resolvedGrant, gerr := resolveAuthorizedObjectiveGrantWithStore(execLease, wsHash, auditID, grantID, callerSessionID, now)
		if gerr != nil || resolvedGrant == nil {
			if gerr == nil {
				gerr = fmt.Errorf("%w: objective grant %s not found or unauthorized", session.ErrInvalidObjectiveGrant, grantID)
			}
			return fallbackOrigin, nil, gerr
		}
		if task.UserSelectedOpportunity {
			if strings.TrimSpace(task.SourceOpportunityID) == "" || !grantSelectsOpportunity(resolvedGrant, task.SourceOpportunityID) {
				return types.TaskOriginOptionalProductOpportunity, nil, fmt.Errorf("%w: objective grant %s does not authorize selected opportunity %q", session.ErrInvalidObjectiveGrant, resolvedGrant.GrantID, task.SourceOpportunityID)
			}
		}
		return types.TaskOriginUserAuthorizedRequest, resolvedGrant, nil
	}
	return ResolveEffectiveTaskOriginClass(*task, st), nil, nil
}

func resolveEffectiveTaskOriginScopeFiles(task types.ImprovementTask, st *persistence.CollabState) []string {
	if len(task.OriginScopeFiles) > 0 {
		return unionSortedScopeFiles(task.OriginScopeFiles)
	}
	if st == nil {
		return nil
	}
	var verifiedFIDs []string
	for _, rawFID := range task.FindingIDs {
		if cid, ok := resolveFindingKeyInState(rawFID, st); ok && isFindingVerifiedForTaskLineageInState(cid, st) {
			verifiedFIDs = append(verifiedFIDs, cid)
		}
	}
	findingScope, _ := extractFindingScopeFiles(verifiedFIDs, st)
	var decisionScope []string
	if decID := strings.TrimSpace(task.DecisionID); decID != "" {
		if linkedDec := findDecisionByID(st.Decisions, decID); linkedDec != nil &&
			types.VerifyDecisionRecordDigest(*linkedDec) == nil &&
			(linkedDec.Outcome == types.DecisionAccept || linkedDec.Outcome == types.DecisionPartialAccept) {
			decisionScope, _ = extractDecisionScopeFiles(linkedDec, st)
		}
	}
	return unionSortedScopeFiles(findingScope, decisionScope)
}

func pathMatchesDeclaredScopeEntry(rawTarget, rawDeclared string) bool {
	if isOutsideWorkspacePath(rawTarget) || isOutsideWorkspacePath(rawDeclared) {
		return false
	}
	tp := normalizeRelSlash(rawTarget)
	if tp == "" || tp == "." {
		return false
	}
	trimmedDecl := strings.TrimSpace(rawDeclared)
	if trimmedDecl == "" {
		return false
	}
	slashedDecl := strings.ReplaceAll(trimmedDecl, "\\", "/")
	explicitDir := strings.HasSuffix(slashedDecl, "/")
	decl := normalizeRelSlash(slashedDecl)
	if decl == "" || decl == "." {
		return false
	}
	tpCmp := tp
	declCmp := decl
	if runtime.GOOS == "windows" {
		tpCmp = strings.ToLower(tpCmp)
		declCmp = strings.ToLower(declCmp)
	}
	if tpCmp == declCmp {
		return true
	}
	if explicitDir || path.Ext(path.Base(decl)) == "" {
		return strings.HasPrefix(tpCmp, declCmp+"/")
	}
	return false
}

// targetPathsWithinDeclaredAffectedFiles checks whether every target path matches an exact
// normalized declared entry, or falls under a declared directory entry (explicit trailing '/'
// or extensionless directory path). Unlike affectedFilesWithinOriginScope, it NEVER accepts
// undeclared sibling files in the same directory when only a specific file is declared.
func targetPathsWithinDeclaredAffectedFiles(targetPaths, declaredAffected []string) bool {
	if len(targetPaths) == 0 {
		return true
	}
	if len(declaredAffected) == 0 {
		return false
	}
	for _, tp := range targetPaths {
		matched := false
		for _, decl := range declaredAffected {
			if pathMatchesDeclaredScopeEntry(tp, decl) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

func validateExpandedScopeApproval(
	approval *types.TaskApprovalRecord,
	expectedOrigin string,
	targetPaths []string,
) error {
	if approval == nil {
		return errors.New("missing valid operator task approval record covering expanded staged target paths")
	}
	if appOrigin := strings.TrimSpace(approval.TaskOriginClass); appOrigin != "" && !strings.EqualFold(appOrigin, expectedOrigin) {
		return fmt.Errorf("operator task approval %s origin class %q does not match task origin %q", approval.ApprovalID, appOrigin, expectedOrigin)
	}
	normApprovalScope := normalizeApprovalScopeFiles(approval.ScopeFiles)
	if len(normApprovalScope) == 0 {
		return fmt.Errorf("operator task approval %s has empty scope_files and does not cover expanded staged target paths %v", approval.ApprovalID, targetPaths)
	}
	if !targetPathsWithinDeclaredAffectedFiles(targetPaths, approval.ScopeFiles) {
		for _, tp := range targetPaths {
			if !targetPathsWithinDeclaredAffectedFiles([]string{tp}, approval.ScopeFiles) {
				return fmt.Errorf("staged target path %q exceeds operator-approved scope %v", tp, normApprovalScope)
			}
		}
		return fmt.Errorf("staged target paths %v exceed operator-approved scope %v", targetPaths, normApprovalScope)
	}
	return nil
}

func normalizeApprovalScopeFiles(paths []string) []string {
	if len(paths) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(paths))
	out := make([]string, 0, len(paths))
	for _, raw := range paths {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		slash := strings.ReplaceAll(trimmed, "\\", "/")
		cleaned := strings.TrimPrefix(path.Clean(slash), "./")
		if cleaned == "" || cleaned == "." {
			continue
		}
		if _, dup := seen[cleaned]; dup {
			continue
		}
		seen[cleaned] = struct{}{}
		out = append(out, cleaned)
	}
	sort.Strings(out)
	return out
}

func validateTaskApprovalRecord(
	approval *types.TaskApprovalRecord,
	expectedOrigin string,
	taskAffected []string,
	originScope []string,
	targetPaths []string,
	requireOptIn bool,
) error {
	if approval == nil {
		return errors.New("missing valid operator task approval record")
	}
	if requireOptIn && !approval.OptInOptional {
		return fmt.Errorf("operator task approval %s does not include --opt-in-optional authorization", approval.ApprovalID)
	}
	if appOrigin := strings.TrimSpace(approval.TaskOriginClass); appOrigin != "" && !strings.EqualFold(appOrigin, expectedOrigin) {
		return fmt.Errorf("operator task approval %s origin class %q does not match task origin %q", approval.ApprovalID, appOrigin, expectedOrigin)
	}
	normAffected := normalizeApprovalScopeFiles(taskAffected)
	normApprovalScope := normalizeApprovalScopeFiles(approval.ScopeFiles)
	if len(normApprovalScope) > 0 && len(normAffected) > 0 && !targetPathsWithinDeclaredAffectedFiles(normAffected, approval.ScopeFiles) {
		return fmt.Errorf("operator task approval %s scope_files %v do not cover task affected_files %v", approval.ApprovalID, normApprovalScope, normAffected)
	}

	// Enforce that staged target paths do not exceed operator-authorized scope.
	if len(targetPaths) > 0 {
		authorizedRaw := approval.ScopeFiles
		authorizedDisplay := normApprovalScope
		if len(normApprovalScope) == 0 {
			authorizedRaw = taskAffected
			authorizedDisplay = normAffected
		}
		if len(authorizedDisplay) > 0 {
			if !targetPathsWithinDeclaredAffectedFiles(targetPaths, authorizedRaw) {
				for _, tp := range targetPaths {
					if !targetPathsWithinDeclaredAffectedFiles([]string{tp}, authorizedRaw) {
						return fmt.Errorf("staged target path %q exceeds operator-approved scope %v", tp, authorizedDisplay)
					}
				}
				return fmt.Errorf("staged target paths %v exceed operator-approved scope %v", targetPaths, authorizedDisplay)
			}
		} else if len(originScope) > 0 && !affectedFilesWithinOriginScope(targetPaths, originScope) {
			return fmt.Errorf("staged target paths %v exceed authorized origin scope %v", targetPaths, originScope)
		}
	}
	return nil
}

func validateTaskApprovalRecordWithGrantFallback(
	approval *types.TaskApprovalRecord,
	expectedOrigin string,
	persistedOrigin string,
	grantInvalidated bool,
	taskAffected []string,
	originScope []string,
	targetPaths []string,
	requireOptIn bool,
) error {
	if approval != nil &&
		grantInvalidated &&
		!requireOptIn &&
		strings.EqualFold(strings.TrimSpace(persistedOrigin), types.TaskOriginUserAuthorizedRequest) &&
		strings.EqualFold(strings.TrimSpace(approval.TaskOriginClass), types.TaskOriginUserAuthorizedRequest) {
		return validateTaskApprovalRecord(approval, types.TaskOriginUserAuthorizedRequest, taskAffected, originScope, targetPaths, false)
	}
	return validateTaskApprovalRecord(approval, expectedOrigin, taskAffected, originScope, targetPaths, requireOptIn)
}

func isExecutableTaskStatus(status types.ImprovementTaskStatus) bool {
	switch status {
	case types.TaskOpen,
		types.TaskInProgress,
		types.TaskRegressed,
		types.TaskImplemented,
		types.TaskReReviewPending:
		return true
	default:
		return false
	}
}

func canReuseTaskAttemptID(ae *types.TaskExecutionAttempt) bool {
	if ae == nil || strings.TrimSpace(ae.AttemptID) == "" {
		return false
	}
	switch ae.Status {
	case types.TaskExecPlanned,
		types.TaskExecStaged,
		types.TaskExecTested,
		types.TaskExecPaused,
		types.TaskExecAwaitingConfirmation:
		return true
	default:
		return false
	}
}

// isActiveStagedExecution is the single shared staged-ownership predicate used by both routing
// and lifecycle transactions for pause/resume/cancel. It returns true ONLY when exec represents
// active/in-progress staged work or unresolved promotion/quarantine state; retained terminal
// records (FAILED, CANCELLED, PROMOTED, ROLLED_BACK, INTERRUPTED, reconciled ROLLBACK_CONFLICT)
// return false so they remain preserved for diagnostics without blocking metadata-only actions.
func isActiveStagedExecution(exec *types.TaskExecutionAttempt) bool {
	if exec == nil {
		return false
	}
	if exec.PromotionIntent != nil &&
		(exec.PromotionIntent.Status == types.PromotionIntentPromoting ||
			exec.PromotionIntent.Status == types.PromotionIntentInterrupted) {
		return true
	}
	switch exec.Status {
	case types.TaskExecPlanned,
		types.TaskExecStaged,
		types.TaskExecTested,
		types.TaskExecAwaitingConfirmation,
		types.TaskExecPaused,
		types.TaskExecPromoting,
		types.TaskExecPromotionInterrupted:
		return true
	case types.TaskExecRollbackConflict:
		return exec.CompletedAt == nil
	default:
		return false
	}
}

func validateTaskDependenciesVerified(tasks []types.ImprovementTask, task types.ImprovementTask) error {
	for _, depID := range task.DependsOnTaskIDs {
		dIdx := findTaskIdxByID(tasks, depID)
		if dIdx < 0 {
			return fmt.Errorf("task %s depends on missing task %q", task.ID, depID)
		}
		if tasks[dIdx].Status != types.TaskVerified {
			return fmt.Errorf("task %s dependency %q is not yet VERIFIED (status=%s)", task.ID, depID, tasks[dIdx].Status)
		}
	}
	return nil
}

func validateRequestedCommandIDs(cmdIDs []string, trustedCmds map[string]types.VerifyCommand) error {
	for _, cid := range cmdIDs {
		cmd, ok := trustedCmds[cid]
		if !ok || len(cmd.Cmd) == 0 {
			return fmt.Errorf("verify_command_id %q is not registered in trusted workspace commands", cid)
		}
	}
	return nil
}

func redactCommandResults(in []types.ExecutedCommandResult) []types.ExecutedCommandResult {
	if in == nil {
		return nil
	}
	out := make([]types.ExecutedCommandResult, len(in))
	for i, res := range in {
		cp := res
		cp.Command = types.CloneStringSlice(res.Command)
		cp.Output, _ = sandbox.RedactSecrets(res.Output)
		cp.Reason, _ = sandbox.RedactSecrets(res.Reason)
		out[i] = cp
	}
	return out
}

func redactSecretString(s string) string {
	if s == "" {
		return ""
	}
	redacted, _ := sandbox.RedactSecrets(s)
	return redacted
}

func checkTasksReplayOp(st *persistence.CollabState, opKey, idempFP, rawKey string) (*types.ImprovementTask, bool, error) {
	if opKey == "" || st == nil {
		return nil, false, nil
	}
	prev, exists := st.AppliedOpIDs[opKey]
	if !exists {
		return nil, false, nil
	}
	if prev.RequestFingerprint != idempFP {
		return nil, false, fmt.Errorf("IDEMPOTENCY_CONFLICT: %w: key %q reused with different parameters", session.ErrIdempotencyConflict, strings.TrimSpace(rawKey))
	}
	idx := findTaskIdxByID(st.Tasks, prev.ResourceID)
	if idx < 0 {
		return nil, false, fmt.Errorf("IDEMPOTENCY_CONFLICT: %w: task %q missing for key %q", session.ErrIdempotencyConflict, prev.ResourceID, strings.TrimSpace(rawKey))
	}
	cp := types.CloneImprovementTask(st.Tasks[idx])
	return &cp, true, nil
}

func resolveTaskMaxDiagnosisIterations(reqMax int, task types.ImprovementTask) int {
	if reqMax > 0 {
		return reqMax
	}
	if task.ActiveExecution != nil && task.ActiveExecution.MaxDiagnosisIterations > 0 {
		return task.ActiveExecution.MaxDiagnosisIterations
	}
	for i := len(task.ExecutionHistory) - 1; i >= 0; i-- {
		if task.ExecutionHistory[i].MaxDiagnosisIterations > 0 {
			return task.ExecutionHistory[i].MaxDiagnosisIterations
		}
	}
	return 0
}

func currentTaskDiagnosisIterations(task types.ImprovementTask) int {
	maxSeen := 0
	failedCount := 0
	if task.ActiveExecution != nil && task.ActiveExecution.DiagnosisIterations > maxSeen {
		maxSeen = task.ActiveExecution.DiagnosisIterations
	}
	for _, h := range task.ExecutionHistory {
		if h.DiagnosisIterations > maxSeen {
			maxSeen = h.DiagnosisIterations
		}
		if h.Status == types.TaskExecFailed {
			failedCount++
		}
	}
	if task.ActiveExecution != nil && task.ActiveExecution.Status == types.TaskExecFailed && failedCount == 0 {
		failedCount = 1
	}
	if failedCount > maxSeen {
		return failedCount
	}
	return maxSeen
}

func truncateDiagnosisOutputTail(raw string, maxBytes int) string {
	clean := strings.TrimSpace(redactSecretString(raw))
	if clean == "" || maxBytes <= 0 {
		return ""
	}
	clean = strings.ReplaceAll(clean, "\r\n", "\n")
	lines := strings.Split(clean, "\n")
	var nonEmpty []string
	for _, line := range lines {
		if t := strings.TrimSpace(line); t != "" {
			nonEmpty = append(nonEmpty, t)
		}
	}
	if len(nonEmpty) == 0 {
		return ""
	}
	joined := strings.Join(nonEmpty, " | ")
	if len(joined) > maxBytes {
		joined = "..." + joined[len(joined)-(maxBytes-3):]
	}
	return joined
}

func buildTaskFailureDiagnosisSummary(
	taskID, attemptID string,
	diagIter, maxDiag int,
	cmdResults []types.ExecutedCommandResult,
	cause error,
) string {
	var parts []string
	iterLabel := fmt.Sprintf("diagnosis iteration %d", diagIter)
	if maxDiag > 0 {
		iterLabel = fmt.Sprintf("diagnosis iteration %d/%d", diagIter, maxDiag)
	}
	parts = append(parts, fmt.Sprintf("Task %s attempt %s failed (%s)", taskID, fallbackTaskDetail(attemptID, "-"), iterLabel))

	var cmdNotes []string
	for _, cr := range cmdResults {
		if cr.Status == "executed" && cr.ExitCode == 0 {
			continue
		}
		note := fmt.Sprintf("cmd=%s status=%s exit=%d", fallbackTaskDetail(cr.CommandID, "-"), fallbackTaskDetail(cr.Status, "-"), cr.ExitCode)
		if r := strings.TrimSpace(redactSecretString(cr.Reason)); r != "" {
			note += fmt.Sprintf(" reason=%s", r)
		}
		if tail := truncateDiagnosisOutputTail(cr.Output, 240); tail != "" {
			note += fmt.Sprintf(" output=%q", tail)
		}
		cmdNotes = append(cmdNotes, note)
	}
	if len(cmdNotes) > 0 {
		parts = append(parts, strings.Join(cmdNotes, "; "))
	} else if cause != nil && strings.TrimSpace(cause.Error()) != "" {
		parts = append(parts, redactSecretString(cause.Error()))
	}
	return redactSecretString(strings.Join(parts, ": "))
}

func buildExecTasksResponse(
	auditID string,
	cs *persistence.CollabState,
	task *types.ImprovementTask,
	detailMode string,
	replayed bool,
	warnings []string,
	plan *types.TaskExecutionPlan,
	activeExec *types.TaskExecutionAttempt,
	confirmationRequired bool,
	recoveryEntries []types.PromotionRecoveryEntry,
) *transport.TasksResponse {
	resp := buildTasksResponse(auditID, cs, task, nil, detailMode, replayed, warnings)
	if plan != nil {
		cp := types.CloneTaskExecutionPlan(*plan)
		resp.ExecutionPlan = &cp
	}
	if activeExec != nil {
		cp := types.CloneTaskExecutionAttempt(*activeExec)
		resp.ActiveExecution = &cp
		if len(cp.CommandResults) > 0 && len(resp.CommandResults) == 0 {
			resp.CommandResults = redactCommandResults(cp.CommandResults)
		}
	}
	resp.ConfirmationRequired = confirmationRequired
	if len(recoveryEntries) > 0 {
		resp.RecoveryEntries = types.ClonePromotionRecoveryEntries(recoveryEntries)
	}
	if confirmationRequired {
		resp.NextAction = "Confirm consequential operation out-of-band via `crossverify tasks confirm` and resume execution."
	}
	return resp
}

// resolveEffectiveTaskAutonomyMode computes the monotonically tightened effective
// autonomy mode across operator config, persisted audit session settings
// (sess.Request.AutonomyMode and sess.WorkflowPlan.EffectiveAutonomyMode), and
// the incoming task request mode. It never escalates beyond the tightest bound.
func resolveEffectiveTaskAutonomyMode(cfg *config.Config, sess *persistence.Session, reqMode string) (string, error) {
	operatorMode := ""
	if cfg != nil {
		operatorMode = cfg.Autonomy.Mode
	}
	effectiveMode, err := intel.TightenAutonomyMode(operatorMode, "")
	if err != nil {
		return "", err
	}
	if sess != nil {
		if reqAutonomy := strings.TrimSpace(sess.Request.AutonomyMode); reqAutonomy != "" {
			effectiveMode, err = intel.TightenAutonomyMode(effectiveMode, reqAutonomy)
			if err != nil {
				return "", err
			}
		}
		if sess.WorkflowPlan != nil {
			if planAutonomy := strings.TrimSpace(sess.WorkflowPlan.EffectiveAutonomyMode); planAutonomy != "" {
				effectiveMode, err = intel.TightenAutonomyMode(effectiveMode, planAutonomy)
				if err != nil {
					return "", err
				}
			}
		}
	}
	return intel.TightenAutonomyMode(effectiveMode, reqMode)
}

func buildEffectiveTaskPermissionSummary(cfg *config.Config, sess *persistence.Session, reqMode string) string {
	if cfg == nil {
		return ""
	}
	effAutonomy := cfg.Autonomy
	if effMode, err := resolveEffectiveTaskAutonomyMode(cfg, sess, reqMode); err == nil {
		effAutonomy.Mode = effMode
		if effMode == config.AutonomyModeAdvisory {
			effAutonomy.AllowWrites = false
		}
	} else {
		// Fail closed as Read-only when persisted or requested autonomy metadata is invalid.
		effAutonomy.Mode = config.AutonomyModeAdvisory
		effAutonomy.AllowWrites = false
	}

	effCfg := *cfg
	effCfg.Autonomy = effAutonomy
	canonWS := ""
	if sess != nil {
		if rawWS := session.ResolveSessionWorkspace(sess); strings.TrimSpace(rawWS) != "" {
			if norm, err := config.NormalizeWorkspacePath(rawWS); err == nil {
				canonWS = norm
			} else {
				canonWS = rawWS
			}
		}
	}
	wsWriteAuth := config.ResolveWorkspaceWriteAuthorization(&effCfg, canonWS)

	displayAutonomy := effAutonomy
	var writeAuthDesc string
	switch wsWriteAuth.Source {
	case "global_allow_writes":
		writeAuthDesc = "global_allow_writes"
	case "workspace_grant":
		displayAutonomy.AllowWrites = true
		if len(wsWriteAuth.ScopePaths) > 0 {
			writeAuthDesc = fmt.Sprintf("workspace_grant (scope_paths=[%s])", strings.Join(wsWriteAuth.ScopePaths, ", "))
		} else {
			writeAuthDesc = "workspace_grant"
		}
	default:
		writeAuthDesc = "denied"
	}
	return config.ExplainAutonomyPolicy(displayAutonomy) + " | Writes: " + writeAuthDesc + " | Git: " + config.ExplainEffectiveGitPolicy()
}

func (tc *tasksCoordinator) planTask(
	ctx context.Context,
	auditID string,
	sess *persistence.Session,
	req transport.TasksRequest,
	detailMode string,
) (*transport.TasksResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	taskID := strings.TrimSpace(req.TaskID)
	if taskID == "" {
		return nil, errors.New("task_id is required for action=plan")
	}
	if req.ExpectedRevision == 0 {
		return nil, fmt.Errorf("%w: expected_revision (> 0) is required for optimistic CAS task plan", collab.ErrTaskRevisionMismatch)
	}
	if req.MaxDiagnosisIterations < 0 {
		return nil, errors.New("max_diagnosis_iterations must be >= 0")
	}

	effectiveMode, err := resolveEffectiveTaskAutonomyMode(tc.cfg, sess, req.AutonomyMode)
	if err != nil {
		return nil, err
	}

	return tc.withIdempotencyInFlight(ctx, auditID, req, func(opKey, idempFP string) (*transport.TasksResponse, error) {
		preCS, err := tc.loadAndLazyIngest(auditID, sess)
		if err != nil {
			return nil, err
		}
		if replayedTask, ok, rerr := checkTasksReplayOp(preCS, opKey, idempFP, req.IdempotencyKey); rerr != nil {
			return nil, rerr
		} else if ok {
			var planOut *types.TaskExecutionPlan
			var activeOut *types.TaskExecutionAttempt
			var confReq bool
			if replayedTask.ActiveExecution != nil {
				cp := types.CloneTaskExecutionAttempt(*replayedTask.ActiveExecution)
				activeOut = &cp
				confReq = cp.ConfirmationRequired
				planOut = &types.TaskExecutionPlan{
					AttemptID:            cp.AttemptID,
					TaskID:               cp.TaskID,
					TaskRevision:         cp.TaskRevision,
					Summary:              strings.TrimSpace(req.Reason),
					TargetPaths:          types.CloneStringSlice(cp.TargetFiles),
					Edits:                types.CloneFileEditOps(cp.Edits),
					VerifyCommandIDs:     types.CloneStringSlice(cp.VerifyCommandIDs),
					ConsequentialReasons: types.CloneStringSlice(cp.ConsequentialReasons),
					RequiresConfirmation: cp.ConfirmationRequired,
					CreatedAt:            cp.StartedAt,
				}
			}
			return buildExecTasksResponse(auditID, preCS, replayedTask, detailMode, true, nil, planOut, activeOut, confReq, nil), nil
		}

		if preCS.ActiveAttempt != nil {
			return nil, fmt.Errorf("%w: audit %s has active collaboration attempt %s (%s)", session.ErrCollabAttemptActive, auditID, preCS.ActiveAttempt.AttemptID, preCS.ActiveAttempt.Kind)
		}
		preIdx := findTaskIdxByID(preCS.Tasks, taskID)
		if preIdx < 0 {
			return nil, fmt.Errorf("improvement task %q not found in audit %s", taskID, auditID)
		}
		preTask := preCS.Tasks[preIdx]
		if preTask.Revision != req.ExpectedRevision {
			return nil, fmt.Errorf("%w: task %s has revision %d, expected %d", collab.ErrTaskRevisionMismatch, preTask.ID, preTask.Revision, req.ExpectedRevision)
		}
		if !isExecutableTaskStatus(preTask.Status) {
			return nil, fmt.Errorf("task %s status %s does not permit execution planning", preTask.ID, preTask.Status)
		}
		if preTask.ActiveExecution != nil {
			switch preTask.ActiveExecution.Status {
			case types.TaskExecPromotionInterrupted:
				return nil, fmt.Errorf("%w: task %s has interrupted promotion (%s); rollback or reconcile before planning", session.ErrWorkspaceLeaseQuarantined, preTask.ID, preTask.ActiveExecution.Status)
			case types.TaskExecPromoting:
				return nil, fmt.Errorf("%w: task %s has active promotion in progress (%s); rollback or reconcile before planning", session.ErrWorkspaceLeaseBusy, preTask.ID, preTask.ActiveExecution.Status)
			}
		}

		ws := session.ResolveSessionWorkspace(sess)
		if ws == "" {
			return nil, fmt.Errorf("audit %s has no workspace_path for task planning", auditID)
		}
		sessionsDir := tc.effectiveSessionsDir()
		if err := config.ValidateNoWorkspaceStoreOverlap(ws, sessionsDir); err != nil {
			return nil, err
		}
		sb, _, trustedCmds, warnings, err := buildStrictWorkspaceSandboxForTasks(ws, tc.cfg)
		if err != nil {
			return nil, err
		}

		normEdits, targetPaths, err := sandbox.ValidateAndNormalizeFileEdits(sb, req.Edits)
		if err != nil {
			return nil, err
		}
		baseManifestSHA, stagedPatchSHA, _, _, err := sandbox.ComputeBaseManifestAndStagedPatchSHA(sb, normEdits)
		if err != nil {
			return nil, err
		}

		verifyCmdIDs := normalizeCommandIDList(req.VerifyCommandIDs)
		if len(verifyCmdIDs) == 0 {
			verifyCmdIDs = normalizeCommandIDList(preTask.VerifyCommandIDs)
		}
		if err := validateRequestedCommandIDs(verifyCmdIDs, trustedCmds); err != nil {
			return nil, err
		}

		consequentialReasons := detectConsequentialOperationsWithRestricted(normEdits, targetPaths, preTask.AffectedFiles, tc.cfg.Autonomy.RequireConfirmationFor, tc.cfg.Autonomy.RestrictedPaths)
		maxDiag := resolveTaskMaxDiagnosisIterations(req.MaxDiagnosisIterations, preTask)
		prevDiag := currentTaskDiagnosisIterations(preTask)
		if maxDiag > 0 && prevDiag >= maxDiag {
			return nil, fmt.Errorf("diagnosis iteration budget exhausted for task %s (%d/%d iterations used)", preTask.ID, prevDiag, maxDiag)
		}
		attemptID, err := newExecutionAttemptID()
		if err != nil {
			return nil, err
		}

		var (
			updatedTask *types.ImprovementTask
			planOut     *types.TaskExecutionPlan
			attemptOut  *types.TaskExecutionAttempt
			replayed    bool
		)
		updatedCS, err := tc.collab.UpdateTxCAS(auditID, preCS.Revision, func(st *persistence.CollabState) error {
			if err := ensureLiveSessionInStore(tc.store, auditID); err != nil {
				return err
			}
			if replayT, ok, rerr := checkTasksReplayOp(st, opKey, idempFP, req.IdempotencyKey); rerr != nil {
				return rerr
			} else if ok {
				updatedTask = replayT
				if replayT.ActiveExecution != nil {
					cp := types.CloneTaskExecutionAttempt(*replayT.ActiveExecution)
					attemptOut = &cp
					planOut = &types.TaskExecutionPlan{
						AttemptID:            cp.AttemptID,
						TaskID:               cp.TaskID,
						TaskRevision:         cp.TaskRevision,
						Summary:              strings.TrimSpace(req.Reason),
						TargetPaths:          types.CloneStringSlice(cp.TargetFiles),
						Edits:                types.CloneFileEditOps(cp.Edits),
						VerifyCommandIDs:     types.CloneStringSlice(cp.VerifyCommandIDs),
						ConsequentialReasons: types.CloneStringSlice(cp.ConsequentialReasons),
						RequiresConfirmation: cp.ConfirmationRequired,
						CreatedAt:            cp.StartedAt,
					}
				}
				replayed = true
				return nil
			}
			if st.ActiveAttempt != nil {
				return fmt.Errorf("%w: audit %s has active collaboration attempt %s (%s)", session.ErrCollabAttemptActive, auditID, st.ActiveAttempt.AttemptID, st.ActiveAttempt.Kind)
			}
			idx := findTaskIdxByID(st.Tasks, taskID)
			if idx < 0 {
				return fmt.Errorf("improvement task %q not found in audit %s", taskID, auditID)
			}
			t := &st.Tasks[idx]
			if t.Revision != req.ExpectedRevision {
				return fmt.Errorf("%w: task %s has revision %d, expected %d", collab.ErrTaskRevisionMismatch, t.ID, t.Revision, req.ExpectedRevision)
			}
			if !isExecutableTaskStatus(t.Status) {
				return fmt.Errorf("task %s status %s does not permit execution planning", t.ID, t.Status)
			}
			if t.ActiveExecution != nil {
				switch t.ActiveExecution.Status {
				case types.TaskExecPromotionInterrupted:
					return fmt.Errorf("%w: task %s has interrupted promotion (%s); rollback or reconcile before planning", session.ErrWorkspaceLeaseQuarantined, t.ID, t.ActiveExecution.Status)
				case types.TaskExecPromoting:
					return fmt.Errorf("%w: task %s has active promotion in progress (%s); rollback or reconcile before planning", session.ErrWorkspaceLeaseBusy, t.ID, t.ActiveExecution.Status)
				}
			}

			now := time.Now().UTC()
			effMaxDiag := resolveTaskMaxDiagnosisIterations(req.MaxDiagnosisIterations, *t)
			effPrevDiag := currentTaskDiagnosisIterations(*t)
			if effMaxDiag > 0 && effPrevDiag >= effMaxDiag {
				return fmt.Errorf("diagnosis iteration budget exhausted for task %s (%d/%d iterations used)", t.ID, effPrevDiag, effMaxDiag)
			}
			t.Revision++
			t.UpdatedAt = now
			confRequired := len(consequentialReasons) > 0
			attempt := types.TaskExecutionAttempt{
				AttemptID:              attemptID,
				TaskID:                 t.ID,
				TaskRevision:           int(t.Revision),
				AutonomyMode:           effectiveMode,
				Status:                 types.TaskExecPlanned,
				BaseManifestSHA256:     baseManifestSHA,
				StagedPatchSHA256:      stagedPatchSHA,
				TargetFiles:            slices.Clone(targetPaths),
				Edits:                  types.CloneFileEditOps(normEdits),
				VerifyCommandIDs:       slices.Clone(verifyCmdIDs),
				DiagnosisIterations:    effPrevDiag,
				MaxDiagnosisIterations: effMaxDiag,
				ConsequentialReasons:   slices.Clone(consequentialReasons),
				ConfirmationRequired:   confRequired,
				StartedAt:              now,
				UpdatedAt:              now,
			}
			t.ActiveExecution = &attempt

			if opKey != "" {
				if st.AppliedOpIDs == nil {
					st.AppliedOpIDs = map[string]types.OpReceipt{}
				}
				st.AppliedOpIDs[opKey] = types.OpReceipt{
					Key:                opKey,
					RequestFingerprint: idempFP,
					ResourceID:         t.ID,
					Status:             "applied",
					RecordedAt:         now,
				}
			}

			cpTask := types.CloneImprovementTask(*t)
			updatedTask = &cpTask
			cpAttempt := types.CloneTaskExecutionAttempt(attempt)
			attemptOut = &cpAttempt
			planOut = &types.TaskExecutionPlan{
				AttemptID:            attemptID,
				TaskID:               t.ID,
				TaskRevision:         int(t.Revision),
				Summary:              strings.TrimSpace(req.Reason),
				TargetPaths:          slices.Clone(targetPaths),
				Edits:                types.CloneFileEditOps(normEdits),
				VerifyCommandIDs:     slices.Clone(verifyCmdIDs),
				ConsequentialReasons: slices.Clone(consequentialReasons),
				RequiresConfirmation: confRequired,
				CreatedAt:            now,
			}
			return nil
		})
		if err != nil {
			return nil, err
		}

		confReq := attemptOut != nil && attemptOut.ConfirmationRequired
		return buildExecTasksResponse(auditID, updatedCS, updatedTask, detailMode, replayed, warnings, planOut, attemptOut, confReq, nil), nil
	})
}

func (tc *tasksCoordinator) executeTask(
	ctx context.Context,
	auditID string,
	sess *persistence.Session,
	req transport.TasksRequest,
	detailMode string,
) (*transport.TasksResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(req.TaskID) == "" {
		return nil, errors.New("task_id is required for action=execute")
	}
	if req.ExpectedRevision == 0 {
		return nil, fmt.Errorf("%w: expected_revision (> 0) is required for optimistic CAS task execute", collab.ErrTaskRevisionMismatch)
	}
	return tc.withIdempotencyInFlight(ctx, auditID, req, func(opKey, idempFP string) (*transport.TasksResponse, error) {
		return tc.executeTaskAttempt(ctx, auditID, sess, req, detailMode, opKey, idempFP, false)
	})
}

func (tc *tasksCoordinator) resumeTask(
	ctx context.Context,
	auditID string,
	sess *persistence.Session,
	req transport.TasksRequest,
	detailMode string,
) (*transport.TasksResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	taskID := strings.TrimSpace(req.TaskID)
	if taskID == "" {
		return nil, errors.New("task_id is required for action=resume")
	}
	return tc.withIdempotencyInFlight(ctx, auditID, req, func(opKey, idempFP string) (*transport.TasksResponse, error) {
		preCS, err := tc.loadAndLazyIngest(auditID, sess)
		if err != nil {
			return nil, err
		}
		if replayedTask, ok, rerr := checkTasksReplayOp(preCS, opKey, idempFP, req.IdempotencyKey); rerr != nil {
			return nil, rerr
		} else if ok {
			var activeOut *types.TaskExecutionAttempt
			var confReq bool
			if replayedTask.ActiveExecution != nil {
				cp := types.CloneTaskExecutionAttempt(*replayedTask.ActiveExecution)
				activeOut = &cp
				confReq = cp.Status == types.TaskExecAwaitingConfirmation && cp.ConfirmationRequired
			}
			return buildExecTasksResponse(auditID, preCS, replayedTask, detailMode, true, nil, nil, activeOut, confReq, nil), nil
		}
		idx := findTaskIdxByID(preCS.Tasks, taskID)
		if idx < 0 {
			return nil, fmt.Errorf("improvement task %q not found in audit %s", taskID, auditID)
		}
		if !isActiveStagedExecution(preCS.Tasks[idx].ActiveExecution) {
			return tc.resumeMetadataOnlyTask(auditID, sess, req, detailMode, opKey, idempFP)
		}
		return tc.executeTaskAttempt(ctx, auditID, sess, req, detailMode, opKey, idempFP, true)
	})
}

func (tc *tasksCoordinator) resumeMetadataOnlyTask(
	auditID string,
	sess *persistence.Session,
	req transport.TasksRequest,
	detailMode, opKey, idempFP string,
) (*transport.TasksResponse, error) {
	taskID := strings.TrimSpace(req.TaskID)
	if req.ExpectedRevision == 0 {
		return nil, fmt.Errorf("%w: expected_revision (> 0) is required for optimistic CAS task resume", collab.ErrTaskRevisionMismatch)
	}
	if reqAtt := strings.TrimSpace(req.AttemptID); reqAtt != "" {
		return nil, fmt.Errorf("task %s has no active execution attempt %q to resume", taskID, reqAtt)
	}
	if len(req.Edits) > 0 {
		return nil, errors.New("cannot supply staged edits to metadata-only resume when no active execution exists; use action=execute or plan")
	}
	if err := ensureTaskLeaseSafeForMetadataChange(tc.effectiveExecLeaseStore(), sess, auditID, taskID, "resume"); err != nil {
		return nil, err
	}
	var (
		updatedTask *types.ImprovementTask
		replayed    bool
	)
	updatedCS, err := tc.collab.UpdateTx(auditID, func(st *persistence.CollabState) error {
		if err := ensureLiveSessionInStore(tc.store, auditID); err != nil {
			return err
		}
		if replayT, ok, rerr := checkTasksReplayOp(st, opKey, idempFP, req.IdempotencyKey); rerr != nil {
			return rerr
		} else if ok {
			updatedTask = replayT
			replayed = true
			return nil
		}
		if st.ActiveAttempt != nil {
			return fmt.Errorf("%w: audit %s has active collaboration attempt %s (%s)", session.ErrCollabAttemptActive, auditID, st.ActiveAttempt.AttemptID, st.ActiveAttempt.Kind)
		}
		ensureCollabInitializedWithSession(st, sess, time.Now().UTC())
		idx := findTaskIdxByID(st.Tasks, taskID)
		if idx < 0 {
			return fmt.Errorf("improvement task %q not found in audit %s", taskID, auditID)
		}
		t := &st.Tasks[idx]
		if isActiveStagedExecution(t.ActiveExecution) {
			return fmt.Errorf("%w: task %s gained an active execution attempt concurrently", collab.ErrTaskRevisionMismatch, t.ID)
		}
		if req.ExpectedRevision == 0 || t.Revision != req.ExpectedRevision {
			return fmt.Errorf("%w: task %s has revision %d, expected %d", collab.ErrTaskRevisionMismatch, t.ID, t.Revision, req.ExpectedRevision)
		}
		if t.Status == types.TaskVerified || t.Status == types.TaskRegressed {
			return fmt.Errorf("cannot resume task %s in server-owned status %s; re-open explicitly via update(status=OPEN|IN_PROGRESS) first", t.ID, t.Status)
		}
		if t.HostLifecycleStatus != "paused" {
			return fmt.Errorf("task %s has no active execution attempt and host_lifecycle_status is %q (expected \"paused\")", t.ID, t.HostLifecycleStatus)
		}

		now := time.Now().UTC()
		reason := redactSecretString(strings.TrimSpace(req.Reason))
		t.HostLifecycleStatus = "active"
		t.HostLifecycleReason = reason
		t.Revision++
		t.UpdatedAt = now
		histReason := "host lifecycle resumed"
		if reason != "" {
			histReason += ": " + reason
		}
		t.History = append(t.History, types.TaskTransition{
			FromStatus:   t.Status,
			ToStatus:     t.Status,
			TaskRevision: t.Revision,
			Actor:        "primary",
			Reason:       histReason,
			RecordedAt:   now,
		})

		if opKey != "" {
			if st.AppliedOpIDs == nil {
				st.AppliedOpIDs = map[string]types.OpReceipt{}
			}
			st.AppliedOpIDs[opKey] = types.OpReceipt{
				Key:                opKey,
				RequestFingerprint: idempFP,
				ResourceID:         t.ID,
				Status:             "applied",
				RecordedAt:         now,
			}
		}

		cpTask := types.CloneImprovementTask(*t)
		updatedTask = &cpTask
		return nil
	})
	if err != nil {
		return nil, err
	}

	var warnings []string
	if updatedTask != nil && updatedCS != nil {
		if unmet := computeUnmetDependencies(updatedCS.Tasks, *updatedTask); len(unmet) > 0 {
			warnings = append(warnings, fmt.Sprintf("task %s resumed while dependencies remain unverified (%s)", updatedTask.ID, strings.Join(unmet, ", ")))
		}
	}
	return buildTasksResponse(auditID, updatedCS, updatedTask, nil, detailMode, replayed, warnings), nil
}

func (tc *tasksCoordinator) pauseTask(
	ctx context.Context,
	auditID string,
	sess *persistence.Session,
	req transport.TasksRequest,
	detailMode string,
) (*transport.TasksResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	taskID := strings.TrimSpace(req.TaskID)
	if taskID == "" {
		return nil, errors.New("task_id is required for action=pause")
	}
	if req.ExpectedRevision == 0 {
		return nil, fmt.Errorf("%w: expected_revision (> 0) is required for optimistic CAS task pause", collab.ErrTaskRevisionMismatch)
	}

	return tc.withIdempotencyInFlight(ctx, auditID, req, func(opKey, idempFP string) (*transport.TasksResponse, error) {
		preCS, err := tc.loadAndLazyIngest(auditID, sess)
		if err != nil {
			return nil, err
		}
		if replayedTask, ok, rerr := checkTasksReplayOp(preCS, opKey, idempFP, req.IdempotencyKey); rerr != nil {
			return nil, rerr
		} else if ok {
			var pausedAttempt *types.TaskExecutionAttempt
			if replayedTask.ActiveExecution != nil {
				cp := types.CloneTaskExecutionAttempt(*replayedTask.ActiveExecution)
				pausedAttempt = &cp
			}
			return buildExecTasksResponse(auditID, preCS, replayedTask, detailMode, true, nil, nil, pausedAttempt, false, nil), nil
		}
		idx := findTaskIdxByID(preCS.Tasks, taskID)
		if idx < 0 {
			return nil, fmt.Errorf("improvement task %q not found in audit %s", taskID, auditID)
		}
		if !isActiveStagedExecution(preCS.Tasks[idx].ActiveExecution) {
			return tc.pauseMetadataOnlyTask(auditID, sess, req, detailMode, opKey, idempFP)
		}

		wsHash, werr := resolveTaskWorkspaceHashStrict(sess, "pause")
		if werr != nil {
			return nil, werr
		}
		execLease := tc.effectiveExecLeaseStore()

		var (
			updatedTask   *types.ImprovementTask
			pausedAttempt *types.TaskExecutionAttempt
			replayed      bool
		)
		updatedCS, err := tc.collab.UpdateTx(auditID, func(st *persistence.CollabState) error {
			if err := ensureLiveSessionInStore(tc.store, auditID); err != nil {
				return err
			}
			if replayT, ok, rerr := checkTasksReplayOp(st, opKey, idempFP, req.IdempotencyKey); rerr != nil {
				return rerr
			} else if ok {
				updatedTask = replayT
				if replayT.ActiveExecution != nil {
					cp := types.CloneTaskExecutionAttempt(*replayT.ActiveExecution)
					pausedAttempt = &cp
				}
				replayed = true
				return nil
			}
			if st.ActiveAttempt != nil {
				return fmt.Errorf("%w: audit %s has active collaboration attempt %s (%s)", session.ErrCollabAttemptActive, auditID, st.ActiveAttempt.AttemptID, st.ActiveAttempt.Kind)
			}
			idx := findTaskIdxByID(st.Tasks, taskID)
			if idx < 0 {
				return fmt.Errorf("improvement task %q not found in audit %s", taskID, auditID)
			}
			t := &st.Tasks[idx]
			if t.Revision != req.ExpectedRevision {
				return fmt.Errorf("%w: task %s has revision %d, expected %d", collab.ErrTaskRevisionMismatch, t.ID, t.Revision, req.ExpectedRevision)
			}
			if !isActiveStagedExecution(t.ActiveExecution) {
				return fmt.Errorf("task %s has no active execution attempt to pause", t.ID)
			}
			ae := t.ActiveExecution
			if reqAtt := strings.TrimSpace(req.AttemptID); reqAtt != "" && ae.AttemptID != reqAtt {
				return fmt.Errorf("task %s active execution attempt_id %q does not match requested %q", t.ID, ae.AttemptID, reqAtt)
			}
			if ae.Status == types.TaskExecPromoting || ae.Status == types.TaskExecPromotionInterrupted ||
				(ae.PromotionIntent != nil && ae.PromotionIntent.Status == types.PromotionIntentPromoting) {
				return fmt.Errorf("cannot pause task %s while promotion is in progress or interrupted (status=%s)", t.ID, ae.Status)
			}
			switch ae.Status {
			case types.TaskExecPlanned, types.TaskExecStaged, types.TaskExecTested, types.TaskExecAwaitingConfirmation:
			default:
				return fmt.Errorf("task %s active execution status %s cannot be paused", t.ID, ae.Status)
			}

			if err := ensureAttemptLeaseSafeForStateChange(execLease, wsHash, t.ID, ae.AttemptID, "pause"); err != nil {
				return err
			}

			now := time.Now().UTC()
			t.Revision++
			t.UpdatedAt = now
			ae.Status = types.TaskExecPaused
			ae.TaskRevision = int(t.Revision)
			ae.UpdatedAt = now

			if opKey != "" {
				if st.AppliedOpIDs == nil {
					st.AppliedOpIDs = map[string]types.OpReceipt{}
				}
				st.AppliedOpIDs[opKey] = types.OpReceipt{
					Key:                opKey,
					RequestFingerprint: idempFP,
					ResourceID:         t.ID,
					Status:             "applied",
					RecordedAt:         now,
				}
			}

			cpTask := types.CloneImprovementTask(*t)
			updatedTask = &cpTask
			cpAttempt := types.CloneTaskExecutionAttempt(*ae)
			pausedAttempt = &cpAttempt
			return nil
		})
		if err != nil {
			return nil, err
		}

		return buildExecTasksResponse(auditID, updatedCS, updatedTask, detailMode, replayed, nil, nil, pausedAttempt, false, nil), nil
	})
}

func (tc *tasksCoordinator) pauseMetadataOnlyTask(
	auditID string,
	sess *persistence.Session,
	req transport.TasksRequest,
	detailMode, opKey, idempFP string,
) (*transport.TasksResponse, error) {
	taskID := strings.TrimSpace(req.TaskID)
	if req.ExpectedRevision == 0 {
		return nil, fmt.Errorf("%w: expected_revision (> 0) is required for optimistic CAS task pause", collab.ErrTaskRevisionMismatch)
	}
	if reqAtt := strings.TrimSpace(req.AttemptID); reqAtt != "" {
		return nil, fmt.Errorf("task %s has no active execution attempt %q to pause", taskID, reqAtt)
	}
	if err := ensureTaskLeaseSafeForMetadataChange(tc.effectiveExecLeaseStore(), sess, auditID, taskID, "pause"); err != nil {
		return nil, err
	}
	var (
		updatedTask *types.ImprovementTask
		replayed    bool
	)
	updatedCS, err := tc.collab.UpdateTx(auditID, func(st *persistence.CollabState) error {
		if err := ensureLiveSessionInStore(tc.store, auditID); err != nil {
			return err
		}
		if replayT, ok, rerr := checkTasksReplayOp(st, opKey, idempFP, req.IdempotencyKey); rerr != nil {
			return rerr
		} else if ok {
			updatedTask = replayT
			replayed = true
			return nil
		}
		if st.ActiveAttempt != nil {
			return fmt.Errorf("%w: audit %s has active collaboration attempt %s (%s)", session.ErrCollabAttemptActive, auditID, st.ActiveAttempt.AttemptID, st.ActiveAttempt.Kind)
		}
		ensureCollabInitializedWithSession(st, sess, time.Now().UTC())
		idx := findTaskIdxByID(st.Tasks, taskID)
		if idx < 0 {
			return fmt.Errorf("improvement task %q not found in audit %s", taskID, auditID)
		}
		t := &st.Tasks[idx]
		if isActiveStagedExecution(t.ActiveExecution) {
			return fmt.Errorf("%w: task %s gained an active execution attempt concurrently", collab.ErrTaskRevisionMismatch, t.ID)
		}
		if req.ExpectedRevision == 0 || t.Revision != req.ExpectedRevision {
			return fmt.Errorf("%w: task %s has revision %d, expected %d", collab.ErrTaskRevisionMismatch, t.ID, t.Revision, req.ExpectedRevision)
		}
		if t.Status == types.TaskVerified || t.Status == types.TaskRegressed {
			return fmt.Errorf("cannot pause task %s in server-owned status %s", t.ID, t.Status)
		}
		if t.Status == types.TaskDeferred || t.HostLifecycleStatus == "cancelled" {
			return fmt.Errorf("cannot pause cancelled/deferred task %s", t.ID)
		}
		if t.HostLifecycleStatus == "paused" {
			return fmt.Errorf("task %s host lifecycle is already paused", t.ID)
		}

		now := time.Now().UTC()
		reason := redactSecretString(strings.TrimSpace(req.Reason))
		if reason == "" {
			reason = "paused by host coding agent"
		}
		t.HostLifecycleStatus = "paused"
		t.HostLifecycleReason = reason
		t.Revision++
		t.UpdatedAt = now
		t.History = append(t.History, types.TaskTransition{
			FromStatus:   t.Status,
			ToStatus:     t.Status,
			TaskRevision: t.Revision,
			Actor:        "primary",
			Reason:       "host lifecycle paused: " + reason,
			RecordedAt:   now,
		})

		if opKey != "" {
			if st.AppliedOpIDs == nil {
				st.AppliedOpIDs = map[string]types.OpReceipt{}
			}
			st.AppliedOpIDs[opKey] = types.OpReceipt{
				Key:                opKey,
				RequestFingerprint: idempFP,
				ResourceID:         t.ID,
				Status:             "applied",
				RecordedAt:         now,
			}
		}

		cpTask := types.CloneImprovementTask(*t)
		updatedTask = &cpTask
		return nil
	})
	if err != nil {
		return nil, err
	}
	return buildTasksResponse(auditID, updatedCS, updatedTask, nil, detailMode, replayed, nil), nil
}

func (tc *tasksCoordinator) cancelTask(
	ctx context.Context,
	auditID string,
	sess *persistence.Session,
	req transport.TasksRequest,
	detailMode string,
) (*transport.TasksResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	taskID := strings.TrimSpace(req.TaskID)
	if taskID == "" {
		return nil, errors.New("task_id is required for action=cancel")
	}
	if req.ExpectedRevision == 0 {
		return nil, fmt.Errorf("%w: expected_revision (> 0) is required for optimistic CAS task cancel", collab.ErrTaskRevisionMismatch)
	}

	return tc.withIdempotencyInFlight(ctx, auditID, req, func(opKey, idempFP string) (*transport.TasksResponse, error) {
		preCS, err := tc.loadAndLazyIngest(auditID, sess)
		if err != nil {
			return nil, err
		}
		if replayedTask, ok, rerr := checkTasksReplayOp(preCS, opKey, idempFP, req.IdempotencyKey); rerr != nil {
			return nil, rerr
		} else if ok {
			var cancelledAttempt *types.TaskExecutionAttempt
			if replayedTask.ActiveExecution != nil {
				cp := types.CloneTaskExecutionAttempt(*replayedTask.ActiveExecution)
				cancelledAttempt = &cp
			}
			return buildExecTasksResponse(auditID, preCS, replayedTask, detailMode, true, nil, nil, cancelledAttempt, false, nil), nil
		}
		idx := findTaskIdxByID(preCS.Tasks, taskID)
		if idx < 0 {
			return nil, fmt.Errorf("improvement task %q not found in audit %s", taskID, auditID)
		}
		if !isActiveStagedExecution(preCS.Tasks[idx].ActiveExecution) {
			return tc.cancelMetadataOnlyTask(auditID, sess, req, detailMode, opKey, idempFP)
		}

		wsHash, werr := resolveTaskWorkspaceHashStrict(sess, "cancel")
		if werr != nil {
			return nil, werr
		}
		execLease := tc.effectiveExecLeaseStore()

		var (
			updatedTask      *types.ImprovementTask
			cancelledAttempt *types.TaskExecutionAttempt
			cancelledAttID   string
			replayed         bool
		)
		updatedCS, err := tc.collab.UpdateTx(auditID, func(st *persistence.CollabState) error {
			if err := ensureLiveSessionInStore(tc.store, auditID); err != nil {
				return err
			}
			if replayT, ok, rerr := checkTasksReplayOp(st, opKey, idempFP, req.IdempotencyKey); rerr != nil {
				return rerr
			} else if ok {
				updatedTask = replayT
				if replayT.ActiveExecution != nil {
					cp := types.CloneTaskExecutionAttempt(*replayT.ActiveExecution)
					cancelledAttempt = &cp
				}
				replayed = true
				return nil
			}
			if st.ActiveAttempt != nil {
				return fmt.Errorf("%w: audit %s has active collaboration attempt %s (%s)", session.ErrCollabAttemptActive, auditID, st.ActiveAttempt.AttemptID, st.ActiveAttempt.Kind)
			}
			idx := findTaskIdxByID(st.Tasks, taskID)
			if idx < 0 {
				return fmt.Errorf("improvement task %q not found in audit %s", taskID, auditID)
			}
			t := &st.Tasks[idx]
			if t.Revision != req.ExpectedRevision {
				return fmt.Errorf("%w: task %s has revision %d, expected %d", collab.ErrTaskRevisionMismatch, t.ID, t.Revision, req.ExpectedRevision)
			}
			if !isActiveStagedExecution(t.ActiveExecution) {
				return fmt.Errorf("task %s has no active execution attempt to cancel", t.ID)
			}
			ae := t.ActiveExecution
			if reqAtt := strings.TrimSpace(req.AttemptID); reqAtt != "" && ae.AttemptID != reqAtt {
				return fmt.Errorf("task %s active execution attempt_id %q does not match requested %q", t.ID, ae.AttemptID, reqAtt)
			}
			if ae.Status == types.TaskExecPromoting || ae.Status == types.TaskExecPromotionInterrupted ||
				(ae.PromotionIntent != nil && ae.PromotionIntent.Status == types.PromotionIntentPromoting) {
				return fmt.Errorf("cannot cancel task %s while promotion is in progress or interrupted (status=%s); use action=rollback instead", t.ID, ae.Status)
			}
			switch ae.Status {
			case types.TaskExecPlanned, types.TaskExecStaged, types.TaskExecTested, types.TaskExecAwaitingConfirmation, types.TaskExecPaused:
			default:
				return fmt.Errorf("task %s active execution status %s cannot be cancelled", t.ID, ae.Status)
			}

			if err := ensureAttemptLeaseSafeForStateChange(execLease, wsHash, t.ID, ae.AttemptID, "cancel"); err != nil {
				return err
			}

			now := time.Now().UTC()
			t.Revision++
			t.UpdatedAt = now
			ae.Status = types.TaskExecCancelled
			ae.TaskRevision = int(t.Revision)
			ae.UpdatedAt = now
			ae.CompletedAt = &now
			if reason := strings.TrimSpace(req.Reason); reason != "" {
				ae.LastError = redactSecretString(reason)
			} else {
				ae.LastError = "cancelled by user"
			}
			t.ExecutionHistory = append(t.ExecutionHistory, types.CloneTaskExecutionAttempt(*ae))
			cancelledAttID = ae.AttemptID

			if opKey != "" {
				if st.AppliedOpIDs == nil {
					st.AppliedOpIDs = map[string]types.OpReceipt{}
				}
				st.AppliedOpIDs[opKey] = types.OpReceipt{
					Key:                opKey,
					RequestFingerprint: idempFP,
					ResourceID:         t.ID,
					Status:             "applied",
					RecordedAt:         now,
				}
			}

			cpTask := types.CloneImprovementTask(*t)
			updatedTask = &cpTask
			cpAttempt := types.CloneTaskExecutionAttempt(*ae)
			cancelledAttempt = &cpAttempt
			return nil
		})
		if err != nil {
			return nil, err
		}

		// Best-effort cleanup of any leftover isolated staging directory (never touches live workspace).
		if !replayed && cancelledAttID != "" {
			if sessionsDir := tc.effectiveSessionsDir(); sessionsDir != "" {
				stagingRoot := filepath.Join(sessionsDir, "staging", cancelledAttID)
				ws := session.ResolveSessionWorkspace(sess)
				if ws == "" || (!pathutil.IsWithinCanonicalRoot(ws, stagingRoot) && !pathutil.IsWithinCanonicalRoot(stagingRoot, ws)) {
					_ = os.RemoveAll(stagingRoot)
				}
			}
		}

		return buildExecTasksResponse(auditID, updatedCS, updatedTask, detailMode, replayed, nil, nil, cancelledAttempt, false, nil), nil
	})
}

func (tc *tasksCoordinator) cancelMetadataOnlyTask(
	auditID string,
	sess *persistence.Session,
	req transport.TasksRequest,
	detailMode, opKey, idempFP string,
) (*transport.TasksResponse, error) {
	taskID := strings.TrimSpace(req.TaskID)
	if req.ExpectedRevision == 0 {
		return nil, fmt.Errorf("%w: expected_revision (> 0) is required for optimistic CAS task cancel", collab.ErrTaskRevisionMismatch)
	}
	if reqAtt := strings.TrimSpace(req.AttemptID); reqAtt != "" {
		return nil, fmt.Errorf("task %s has no active execution attempt %q to cancel", taskID, reqAtt)
	}
	if err := ensureTaskLeaseSafeForMetadataChange(tc.effectiveExecLeaseStore(), sess, auditID, taskID, "cancel"); err != nil {
		return nil, err
	}
	var (
		updatedTask *types.ImprovementTask
		replayed    bool
	)
	updatedCS, err := tc.collab.UpdateTx(auditID, func(st *persistence.CollabState) error {
		if err := ensureLiveSessionInStore(tc.store, auditID); err != nil {
			return err
		}
		if replayT, ok, rerr := checkTasksReplayOp(st, opKey, idempFP, req.IdempotencyKey); rerr != nil {
			return rerr
		} else if ok {
			updatedTask = replayT
			replayed = true
			return nil
		}
		if st.ActiveAttempt != nil {
			return fmt.Errorf("%w: audit %s has active collaboration attempt %s (%s)", session.ErrCollabAttemptActive, auditID, st.ActiveAttempt.AttemptID, st.ActiveAttempt.Kind)
		}
		ensureCollabInitializedWithSession(st, sess, time.Now().UTC())
		idx := findTaskIdxByID(st.Tasks, taskID)
		if idx < 0 {
			return fmt.Errorf("improvement task %q not found in audit %s", taskID, auditID)
		}
		t := &st.Tasks[idx]
		if isActiveStagedExecution(t.ActiveExecution) {
			return fmt.Errorf("%w: task %s gained an active execution attempt concurrently", collab.ErrTaskRevisionMismatch, t.ID)
		}
		if req.ExpectedRevision == 0 || t.Revision != req.ExpectedRevision {
			return fmt.Errorf("%w: task %s has revision %d, expected %d", collab.ErrTaskRevisionMismatch, t.ID, t.Revision, req.ExpectedRevision)
		}
		if t.ActiveExecution != nil && t.ActiveExecution.Status == types.TaskExecPromoted &&
			(t.Status == types.TaskImplemented || t.Status == types.TaskReReviewPending) {
			return fmt.Errorf("cannot cancel task %s after execution attempt %s was already PROMOTED; use action=rollback instead", t.ID, t.ActiveExecution.AttemptID)
		}
		if t.Status == types.TaskVerified || t.Status == types.TaskRegressed {
			return fmt.Errorf("cannot cancel task %s in server-owned status %s", t.ID, t.Status)
		}
		if t.HostLifecycleStatus == "cancelled" {
			return fmt.Errorf("task %s is already cancelled", t.ID)
		}

		now := time.Now().UTC()
		reason := redactSecretString(strings.TrimSpace(req.Reason))
		if reason == "" {
			reason = "cancelled by host coding agent"
		}
		prevStatus := t.Status
		t.HostLifecycleStatus = "cancelled"
		t.HostLifecycleReason = reason
		t.Status = types.TaskDeferred
		t.Revision++
		t.UpdatedAt = now
		t.History = append(t.History, types.TaskTransition{
			FromStatus:   prevStatus,
			ToStatus:     types.TaskDeferred,
			TaskRevision: t.Revision,
			Actor:        "primary",
			Reason:       "host lifecycle cancelled: " + reason,
			RecordedAt:   now,
		})
		if countOpenTasks(st.Tasks) == 0 {
			if cerr := validateCollabTransitionPath(st.CollaborationState, types.CollabUnresolved); cerr == nil {
				st.CollaborationState = types.CollabUnresolved
				st.UnresolvedReason = fmt.Sprintf("task %s cancelled/deferred: %s", t.ID, reason)
			}
		}

		if opKey != "" {
			if st.AppliedOpIDs == nil {
				st.AppliedOpIDs = map[string]types.OpReceipt{}
			}
			st.AppliedOpIDs[opKey] = types.OpReceipt{
				Key:                opKey,
				RequestFingerprint: idempFP,
				ResourceID:         t.ID,
				Status:             "applied",
				RecordedAt:         now,
			}
		}

		cpTask := types.CloneImprovementTask(*t)
		updatedTask = &cpTask
		return nil
	})
	if err != nil {
		return nil, err
	}
	return buildTasksResponse(auditID, updatedCS, updatedTask, nil, detailMode, replayed, nil), nil
}
