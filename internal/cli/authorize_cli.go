package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/session"
	"crossverify/internal/types"
)

const (
	defaultObjectiveGrantTTL = time.Duration(config.DefaultObjectiveGrantTTLMinutes) * time.Minute
	minObjectiveGrantTTL     = time.Duration(config.MinObjectiveGrantTTLMinutes) * time.Minute
	maxObjectiveGrantTTL     = time.Duration(config.MaxObjectiveGrantTTLMinutes) * time.Minute
)

type authorizeGrantJSON struct {
	ObjectiveGrantID       string   `json:"objective_grant_id"`
	TaskAuditID            string   `json:"task_audit_id"`
	WorkspacePath          string   `json:"workspace_path"`
	WorkspaceHash          string   `json:"workspace_hash"`
	ObjectiveSummary       string   `json:"objective_summary"`
	AllowedScopePaths      []string `json:"allowed_scope_paths,omitempty"`
	SelectedOpportunityIDs []string `json:"selected_opportunity_ids,omitempty"`
	AllowedAuditIDs        []string `json:"allowed_audit_ids,omitempty"`
	HostSessionID          string   `json:"host_session_id,omitempty"`
	IssuedBy               string   `json:"issued_by"`
	HostFormat             string   `json:"host_format"`
	IssuedAt               string   `json:"issued_at"`
	ExpiresAt              string   `json:"expires_at"`
}

type authorizeStatusJSON struct {
	WorkspacePath string               `json:"workspace_path"`
	WorkspaceHash string               `json:"workspace_hash"`
	ActiveGrants  []authorizeGrantJSON `json:"active_grants"`
}

type authorizeRevokeJSON struct {
	ObjectiveGrantID string `json:"objective_grant_id"`
	WorkspacePath    string `json:"workspace_path"`
	WorkspaceHash    string `json:"workspace_hash"`
	Revoked          bool   `json:"revoked"`
	RevokedAt        string `json:"revoked_at,omitempty"`
	RevokeReason     string `json:"revoke_reason,omitempty"`
}

func objectiveGrantToJSON(rec *types.ObjectiveGrantRecord) authorizeGrantJSON {
	if rec == nil {
		return authorizeGrantJSON{}
	}
	return authorizeGrantJSON{
		ObjectiveGrantID:       redactCLIString(rec.GrantID),
		TaskAuditID:            redactCLIString(rec.DefaultAuditID),
		WorkspacePath:          redactCLIString(rec.WorkspacePath),
		WorkspaceHash:          redactCLIString(rec.WorkspaceHash),
		ObjectiveSummary:       redactCLIString(rec.ObjectiveSummary),
		AllowedScopePaths:      redactStringSlice(rec.AllowedScopePaths),
		SelectedOpportunityIDs: redactStringSlice(rec.SelectedOpportunityIDs),
		AllowedAuditIDs:        redactStringSlice(rec.AllowedAuditIDs),
		HostSessionID:          redactCLIString(rec.HostSessionID),
		IssuedBy:               redactCLIString(rec.IssuedBy),
		HostFormat:             redactCLIString(rec.HostFormat),
		IssuedAt:               rec.IssuedAt.UTC().Format(time.RFC3339),
		ExpiresAt:              rec.ExpiresAt.UTC().Format(time.RFC3339),
	}
}

func loadOptionalAuthorizeConfig(cfgFlag string, cfgVisited bool) (*config.Config, []string, error) {
	cfgPath := strings.TrimSpace(cfgFlag)
	if !cfgVisited {
		cfgPath = config.DefaultConfigPath()
	}
	cfg, warnings, err := config.LoadWithWarnings(cfgPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && !cfgVisited {
			return config.DefaultConfig(), nil, nil
		}
		return nil, nil, err
	}
	return cfg, warnings, nil
}

// runAuthorize implements `crossverify authorize` (W1, F-001, F-002):
//   - `--status`: strictly read-only, artifact-free listing of active objective grants (no TTY required).
//   - Grant creation: TTY-only interactive `"AUTHORIZE"` confirmation that saves a digest-verified
//     ObjectiveGrantRecord (IssuedBy="operator_tty", HostFormat="tty") and bootstraps a non-passing
//     advisory container audit (`aud_obj_*`, VerdictFail, PassBinding=nil — INV-1 safe).
//   - `--revoke <grant_id>`: TTY-only interactive `"REVOKE"` confirmation that atomically revokes the grant.
func runAuthorize(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if ctx == nil {
		ctx = context.Background()
	}
	fs := flag.NewFlagSet("authorize", flag.ContinueOnError)
	workspaceFlag := fs.String("workspace", "", "Target workspace directory (defaults to current Git repo root / working directory)")
	objectiveFlag := fs.String("objective", "", "Scoped engineering objective summary to authorize")
	scopePathsFlag := fs.String("scope-paths", "", "Optional comma-separated workspace-relative path/glob patterns restricting edits")
	selectOppFlag := fs.String("select-opportunity", "", "Optional comma-separated discovery/improvement opportunity IDs explicitly selected")
	allowAuditFlag := fs.String("allow-audit", "", "Optional comma-separated existing audit IDs covered by this objective grant")
	sessionIDFlag := fs.String("session-id", "", "Optional host session ID to bind this objective grant to")
	ttlFlag := fs.Duration("ttl", defaultObjectiveGrantTTL, "Objective grant TTL (default 4h, range 5m..24h)")
	revokeFlag := fs.String("revoke", "", "Objective grant ID to revoke interactively (TTY required)")
	reasonFlag := fs.String("reason", "", "Optional revocation rationale (used with --revoke)")
	statusFlag := fs.Bool("status", false, "List active objective grants for the workspace (read-only, no TTY required)")
	cfgPathFlag := fs.String("config", "", "Path to config.yaml (defaults to CROSSVERIFY_CONFIG or standard path)")
	sessionsDirFlag := fs.String("sessions-dir", "", "Optional sessions directory override (defaults to CROSSVERIFY_SESSIONS_DIR or standard path)")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := parseFlagSetRedacted(fs, args, stderr); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		writeRedactedErrf(stderr, "authorize error: unexpected positional arguments (%d argument(s))\n", fs.NArg())
		return 2
	}

	var (
		workspaceVisited   bool
		objectiveVisited   bool
		scopePathsVisited  bool
		selectOppVisited   bool
		allowAuditVisited  bool
		ttlVisited         bool
		revokeVisited      bool
		cfgVisited         bool
		sessionsDirVisited bool
	)
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "workspace":
			workspaceVisited = true
		case "objective":
			objectiveVisited = true
		case "scope-paths":
			scopePathsVisited = true
		case "select-opportunity":
			selectOppVisited = true
		case "allow-audit":
			allowAuditVisited = true
		case "ttl":
			ttlVisited = true
		case "revoke":
			revokeVisited = true
		case "config":
			cfgVisited = true
		case "sessions-dir":
			sessionsDirVisited = true
		}
	})

	if workspaceVisited && strings.TrimSpace(*workspaceFlag) == "" {
		writeRedactedErr(stderr, "authorize error: --workspace must not be empty\n")
		return 2
	}
	if cfgVisited && strings.TrimSpace(*cfgPathFlag) == "" {
		writeRedactedErr(stderr, "authorize error: --config must not be empty\n")
		return 2
	}
	if sessionsDirVisited && strings.TrimSpace(*sessionsDirFlag) == "" {
		writeRedactedErr(stderr, "authorize error: --sessions-dir must not be empty\n")
		return 2
	}

	revokeID := strings.TrimSpace(*revokeFlag)
	if revokeVisited && revokeID == "" {
		writeRedactedErr(stderr, "authorize error: --revoke must not be empty\n")
		return 2
	}

	if *statusFlag && revokeVisited {
		writeRedactedErr(stderr, "authorize error: --status and --revoke cannot be combined\n")
		return 2
	}
	if *statusFlag && (objectiveVisited || scopePathsVisited || selectOppVisited || allowAuditVisited) {
		writeRedactedErr(stderr, "authorize error: --status cannot be combined with grant creation flags\n")
		return 2
	}
	if revokeVisited && (objectiveVisited || scopePathsVisited || selectOppVisited || allowAuditVisited) {
		writeRedactedErr(stderr, "authorize error: --revoke cannot be combined with grant creation flags\n")
		return 2
	}

	// Read-only --status path (no TTY required; strictly artifact-free).
	if *statusFlag {
		wsRoot, err := resolveDefaultWorkspaceRoot(*workspaceFlag)
		if err != nil {
			writeRedactedErrf(stderr, "authorize status error: %v\n", err)
			return 1
		}
		canonWS, wsHash, err := config.WorkspaceIdentity(wsRoot)
		if err != nil {
			writeRedactedErrf(stderr, "authorize status error: %v\n", err)
			return 1
		}
		sessDir := resolveEffectiveSessionsDir(*sessionsDirFlag, sessionsDirVisited)
		if err := config.ValidateNoWorkspaceStoreOverlap(canonWS, sessDir); err != nil {
			writeRedactedErrf(stderr, "authorize status error: %v\n", err)
			return 1
		}
		if cfgVisited {
			if _, _, err := loadOptionalAuthorizeConfig(*cfgPathFlag, true); err != nil {
				writeRedactedErrf(stderr, "authorize status config error: %v\n", err)
				return 1
			}
		}

		execLease := session.NewExecutionLeaseStore(sessDir)
		grants, err := execLease.FindActiveObjectiveGrantsArtifactFree(wsHash, time.Now().UTC())
		if err != nil {
			writeRedactedErrf(stderr, "authorize status error: %v\n", err)
			return 1
		}

		if *asJSON {
			out := authorizeStatusJSON{
				WorkspacePath: redactCLIString(canonWS),
				WorkspaceHash: redactCLIString(wsHash),
				ActiveGrants:  make([]authorizeGrantJSON, 0, len(grants)),
			}
			for _, g := range grants {
				out.ActiveGrants = append(out.ActiveGrants, objectiveGrantToJSON(g))
			}
			b, _ := json.MarshalIndent(out, "", "  ")
			fmt.Fprintln(stdout, string(b))
			return 0
		}

		writeRedactedf(stdout, "Objective Authorizations for %s\n", canonWS)
		if len(grants) == 0 {
			writeRedacted(stdout, "  Active grants: (none)\n")
			return 0
		}
		writeRedactedf(stdout, "  Active grants (%d):\n", len(grants))
		for _, g := range grants {
			writeRedactedf(stdout, "  - objective_grant_id=%s | task_audit_id=%s | issued_by=%s | expires_at=%s\n",
				g.GrantID, g.DefaultAuditID, g.IssuedBy, g.ExpiresAt.UTC().Format(time.RFC3339))
			writeRedactedf(stdout, "      objective: %s\n", singleLineRedacted(g.ObjectiveSummary))
			if len(g.AllowedScopePaths) > 0 {
				writeRedactedf(stdout, "      scope_paths: %s\n", singleLineRedacted(strings.Join(g.AllowedScopePaths, ", ")))
			}
			if len(g.SelectedOpportunityIDs) > 0 {
				writeRedactedf(stdout, "      selected_opportunities: %s\n", singleLineRedacted(strings.Join(g.SelectedOpportunityIDs, ", ")))
			}
			if len(g.AllowedAuditIDs) > 0 {
				writeRedactedf(stdout, "      allowed_audits: %s\n", singleLineRedacted(strings.Join(g.AllowedAuditIDs, ", ")))
			}
		}
		return 0
	}

	// Parse and validate grant creation flags BEFORE TTY check (so usage errors always return exit 2).
	var (
		objective     string
		scopePaths    []string
		selectedOpps  []string
		allowedAudits []string
		sessionID     string
		ttl           time.Duration
	)
	if !revokeVisited {
		objective = strings.TrimSpace(*objectiveFlag)
		if objective == "" {
			writeRedactedErr(stderr, "authorize error: --objective is required (or pass --status / --revoke <grant_id>)\n")
			return 2
		}
		var spErr error
		scopePaths, spErr = parseCommaSeparatedPatterns(*scopePathsFlag, "--scope-paths")
		if spErr != nil {
			writeRedactedErrf(stderr, "authorize error: %v\n", spErr)
			return 2
		}
		if scopePathsVisited && len(scopePaths) == 0 {
			writeRedactedErr(stderr, "authorize error: --scope-paths must contain at least one workspace-relative pattern when specified\n")
			return 2
		}
		if len(scopePaths) > 0 {
			if verr := config.ValidateAutonomy(&config.AutonomyConfig{
				AuthorizedWorkspaces: []config.WorkspaceWriteGrant{{
					WorkspacePath:     ".",
					AllowedScopePaths: scopePaths,
				}},
			}); verr != nil {
				writeRedactedErrf(stderr, "authorize error: %v\n", verr)
				return 2
			}
		}
		selectedOpps = splitCSV(*selectOppFlag)
		if selectOppVisited && len(selectedOpps) == 0 {
			writeRedactedErr(stderr, "authorize error: --select-opportunity must contain at least one ID when specified\n")
			return 2
		}
		allowedAudits = splitCSV(*allowAuditFlag)
		if allowAuditVisited && len(allowedAudits) == 0 {
			writeRedactedErr(stderr, "authorize error: --allow-audit must contain at least one audit ID when specified\n")
			return 2
		}
		sessionID = strings.TrimSpace(*sessionIDFlag)
		ttl = *ttlFlag
		if ttlVisited && (ttl < minObjectiveGrantTTL || ttl > maxObjectiveGrantTTL) {
			writeRedactedErrf(stderr, "authorize error: --ttl must be in [%s, %s] (got %s)\n", minObjectiveGrantTTL, maxObjectiveGrantTTL, ttl)
			return 2
		}
	}

	// Strictly human-only interactive terminal guard BEFORE touching stores or creating directories!
	if !isInteractiveTerminal(stdin) {
		writeRedactedErr(stderr, "authorize error: crossverify authorize must be run interactively by a human in a terminal (TTY required)\n")
		return 1
	}
	if err := ctx.Err(); err != nil {
		return writePromptReadError(stderr, "authorize error", "cancelled", err)
	}

	wsRoot, err := resolveDefaultWorkspaceRoot(*workspaceFlag)
	if err != nil {
		writeRedactedErrf(stderr, "authorize error: %v\n", err)
		return 1
	}
	canonWS, wsHash, err := config.WorkspaceIdentity(wsRoot)
	if err != nil {
		writeRedactedErrf(stderr, "authorize error: %v\n", err)
		return 1
	}
	sessDir := resolveEffectiveSessionsDir(*sessionsDirFlag, sessionsDirVisited)
	if err := config.ValidateNoWorkspaceStoreOverlap(canonWS, sessDir); err != nil {
		writeRedactedErrf(stderr, "authorize error: %v\n", err)
		return 1
	}

	cfg, warnings, err := loadOptionalAuthorizeConfig(*cfgPathFlag, cfgVisited)
	if err != nil {
		writeRedactedErrf(stderr, "authorize config error: %v\n", err)
		return 1
	}
	for _, w := range warnings {
		writeRedactedErrf(stderr, "Warning: %s\n", w)
	}
	if !revokeVisited && !ttlVisited && cfg != nil && cfg.Autonomy.ObjectiveGrantTTLMinutes > 0 {
		cfgTTL := time.Duration(cfg.Autonomy.EffectiveObjectiveGrantTTLMinutes()) * time.Minute
		if cfgTTL >= minObjectiveGrantTTL && cfgTTL <= maxObjectiveGrantTTL {
			ttl = cfgTTL
		}
	}

	// Keep --json stdout strictly machine-readable by writing interactive confirmation prompts to stderr.
	promptOut := stdout
	if *asJSON {
		promptOut = stderr
	}

	execLease := session.NewExecutionLeaseStore(sessDir)

	// Revoke path: interactive TTY + exact "REVOKE" confirmation.
	if revokeVisited {
		existing, lerr := execLease.LoadObjectiveGrantArtifactFree(revokeID)
		if lerr != nil {
			writeRedactedErrf(stderr, "authorize revoke error: load grant %s: %v\n", revokeID, lerr)
			return 1
		}
		if existing.WorkspaceHash != wsHash {
			writeRedactedErrf(stderr, "authorize revoke error: grant %s belongs to another workspace\n", revokeID)
			return 1
		}
		reasonText := strings.TrimSpace(*reasonFlag)
		if reasonText == "" {
			reasonText = "operator revoked via CLI"
		}

		writeRedacted(promptOut, "CrossVerify Revoke Objective Authorization\n")
		writeRedactedf(promptOut, "  Grant ID:   %s\n", existing.GrantID)
		writeRedactedf(promptOut, "  Workspace:  %s\n", canonWS)
		writeRedactedf(promptOut, "  Objective:  %s\n", singleLineRedacted(existing.ObjectiveSummary))
		writeRedactedf(promptOut, "  Reason:     %s\n", reasonText)

		br := bufio.NewReader(stdin)
		line, readErr := readPromptLineCtx(ctx, `Type "REVOKE" to revoke this objective authorization: `, br, stdin, promptOut)
		if readErr != nil {
			return writePromptReadError(stderr, "authorize revoke error", "failed to read confirmation", readErr)
		}
		if strings.TrimSpace(line) != "REVOKE" {
			writeRedactedErr(stderr, "Objective revocation cancelled (confirmation did not match \"REVOKE\").\n")
			return 1
		}

		now := time.Now().UTC()
		revoked, rerr := execLease.RevokeObjectiveGrant(wsHash, revokeID, reasonText, now)
		if rerr != nil {
			writeRedactedErrf(stderr, "authorize revoke error: %v\n", rerr)
			return 1
		}

		if *asJSON {
			revAt := ""
			if revoked.RevokedAt != nil {
				revAt = revoked.RevokedAt.UTC().Format(time.RFC3339)
			}
			out := authorizeRevokeJSON{
				ObjectiveGrantID: redactCLIString(revoked.GrantID),
				WorkspacePath:    redactCLIString(revoked.WorkspacePath),
				WorkspaceHash:    redactCLIString(revoked.WorkspaceHash),
				Revoked:          revoked.Revoked,
				RevokedAt:        revAt,
				RevokeReason:     redactCLIString(revoked.RevokeReason),
			}
			b, _ := json.MarshalIndent(out, "", "  ")
			fmt.Fprintln(stdout, string(b))
			return 0
		}

		writeRedacted(stdout, "Objective authorization revoked.\n")
		writeRedactedf(stdout, "  objective_grant_id: %s\n", revoked.GrantID)
		writeRedactedf(stdout, "  workspace:          %s\n", revoked.WorkspacePath)
		if revoked.RevokedAt != nil {
			writeRedactedf(stdout, "  revoked_at:         %s\n", revoked.RevokedAt.UTC().Format(time.RFC3339))
		}
		if revoked.RevokeReason != "" {
			writeRedactedf(stdout, "  reason:             %s\n", revoked.RevokeReason)
		}
		return 0
	}

	// Grant creation path: interactive TTY + exact "AUTHORIZE" confirmation.
	writeRedacted(promptOut, "CrossVerify Scoped Objective Authorization\n")
	writeRedactedf(promptOut, "  Workspace:              %s\n", canonWS)
	writeRedactedf(promptOut, "  Objective:              %s\n", singleLineRedacted(objective))
	if len(scopePaths) > 0 {
		writeRedactedf(promptOut, "  Scope Paths:            %s\n", singleLineRedacted(strings.Join(scopePaths, ", ")))
	} else {
		writeRedacted(promptOut, "  Scope Paths:            (entire workspace)\n")
	}
	if len(selectedOpps) > 0 {
		writeRedactedf(promptOut, "  Selected Opportunities: %s\n", singleLineRedacted(strings.Join(selectedOpps, ", ")))
	} else {
		writeRedacted(promptOut, "  Selected Opportunities: (none)\n")
	}
	if len(allowedAudits) > 0 {
		writeRedactedf(promptOut, "  Allowed Audits:         %s\n", singleLineRedacted(strings.Join(allowedAudits, ", ")))
	}
	if sessionID != "" {
		writeRedactedf(promptOut, "  Host Session ID:        %s\n", singleLineRedacted(sessionID))
	}
	writeRedactedf(promptOut, "  TTL:                    %s\n", ttl)

	br := bufio.NewReader(stdin)
	line, readErr := readPromptLineCtx(ctx, `Type "AUTHORIZE" to authorize scoped development for this objective: `, br, stdin, promptOut)
	if readErr != nil {
		return writePromptReadError(stderr, "authorize error", "failed to read confirmation", readErr)
	}
	if strings.TrimSpace(line) != "AUTHORIZE" {
		writeRedactedErr(stderr, "Objective authorization cancelled (confirmation did not match \"AUTHORIZE\").\n")
		return 1
	}

	now := time.Now().UTC()
	saved, err := execLease.SaveObjectiveGrant(&types.ObjectiveGrantRecord{
		SchemaVersion:          types.ObjectiveGrantSchemaVersion,
		AllowedAuditIDs:        allowedAudits,
		HostSessionID:          sessionID,
		WorkspaceHash:          wsHash,
		WorkspacePath:          canonWS,
		ObjectiveSummary:       objective,
		PromptDigest:           types.SHA256Hex([]byte(objective)),
		AllowedScopePaths:      scopePaths,
		SelectedOpportunityIDs: selectedOpps,
		IssuedBy:               "operator_tty",
		HostFormat:             "tty",
		IssuedAt:               now,
		ExpiresAt:              now.Add(ttl),
	})
	if err != nil {
		writeRedactedErrf(stderr, "authorize error: save objective grant: %v\n", err)
		return 1
	}

	store := session.NewStoreLazy(sessDir)
	if err := store.BootstrapObjectiveAudit(saved.DefaultAuditID, canonWS, saved.ObjectiveSummary, now); err != nil {
		_, _ = execLease.RevokeObjectiveGrant(wsHash, saved.GrantID, "bootstrap_objective_audit_failed", now)
		writeRedactedErrf(stderr, "authorize error: bootstrap objective container audit %s: %v\n", saved.DefaultAuditID, err)
		return 1
	}

	if *asJSON {
		out := objectiveGrantToJSON(saved)
		b, _ := json.MarshalIndent(out, "", "  ")
		fmt.Fprintln(stdout, string(b))
		return 0
	}

	writeRedacted(stdout, "Objective authorization granted.\n")
	writeRedactedf(stdout, "  objective_grant_id: %s\n", saved.GrantID)
	writeRedactedf(stdout, "  task_audit_id:      %s\n", saved.DefaultAuditID)
	writeRedactedf(stdout, "  workspace:          %s\n", saved.WorkspacePath)
	writeRedactedf(stdout, "  expires_at:         %s\n", saved.ExpiresAt.UTC().Format(time.RFC3339))
	return 0
}
