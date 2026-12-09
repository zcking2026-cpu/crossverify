package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"

	"crossverify/internal/hook"
	"crossverify/internal/orchestrator"
)

func init() {
	orchestrator.RegisterDefaultPublishDeliveryAuthorizer(authorizePublishDeliveryWithHook)
}

func authorizePublishDeliveryWithHook(req orchestrator.PublishDeliveryCheckRequest) orchestrator.PublishDeliveryCheckResult {
	var action hook.DeliveryAction
	switch req.Action {
	case "commit":
		action = hook.DeliveryCommit
	case "push":
		action = hook.DeliveryPush
	default:
		return orchestrator.PublishDeliveryCheckResult{Allowed: false, Reason: fmt.Sprintf("unsupported publish delivery action %q", req.Action)}
	}
	dreq := hook.DeliveryRequest{
		Action:           action,
		WorkDir:          req.WorkDir,
		GitDir:           req.GitDir,
		WorkTree:         req.WorkTree,
		IndexFile:        req.IndexFile,
		OverrideToken:    req.OverrideToken,
		PassTTL:          req.PassTTL,
		HumanApprovalTTL: req.HumanApprovalTTL,
		Now:              req.Now,
	}
	if action == hook.DeliveryPush && req.Ref != "" {
		dreq.TargetRefSpecs = []hook.TargetRefSpec{{
			Ref:       req.Ref,
			RemoteRef: req.RemoteRef,
			CommitSHA: req.CommitSHA,
			TreeSHA:   req.TreeSHA,
		}}
	}
	dec := hook.NewAuthorizer(req.SessionsDir).AuthorizeDelivery(dreq)
	return orchestrator.PublishDeliveryCheckResult{
		Allowed: dec.Allowed,
		Reason:  dec.Reason,
	}
}

func printPublishUsage(w io.Writer) {
	writeRedacted(w, `Usage:
  crossverify publish [flags]

Perform explicitly opted-in, materialized-tree-validated feature-branch Git commit and/or
single-ref push publication (strictly separate from verify_project).

By default, publication is disabled in operator config until git_policy.auto_commit_feature_branches
(and optionally git_policy.auto_push_feature_branches + allowed_remote_names) plus
git_policy.allowed_branch_patterns are explicitly configured. Protected branches/refs are
unconditionally rejected in all git_policy modes.

When neither --commit nor --push is specified, defaults to --commit only (never silently pushes).

Flags:
  -w, --workspace <dir>         Target workspace directory (defaults to current Git root or working directory)
      --branch <name>           Target feature branch name (defaults to checked-out branch)
      --create-branch           Create the target feature branch atomically at publication time
      --remote <name>           Target Git remote for --push (must be in git_policy.allowed_remote_names)
      --message <msg>           Commit message for --commit
      --commit                  Create a commit from the validated prospective Git tree (default if neither --commit nor --push is set)
      --push                    Execute a strictly single-ref push (--no-follow-tags) to the allowed remote/branch
      --run-checks              Materialize the exact prospective tree into StagingDir and run execution_safe verify_commands first
      --verify-cmd <csv>        Comma-separated or repeatable execution_safe verify_command IDs for --run-checks
      --paths <csv>             Comma-separated or repeatable workspace-relative paths to publish
      --dry-run                 Validate policy, receipt, tree, and Git gates without mutating branches, commits, or remotes
      --config <path>           Path to operator config.yaml (defaults to CROSSVERIFY_CONFIG or standard path)
      --sessions-dir <path>     Optional sessions directory override (defaults to CROSSVERIFY_SESSIONS_DIR or standard path)
      --json                    Output indented JSON of PublishFeatureBranchResult
  -h, --help                    Show this help message
`)
}

func runPublish(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if ctx == nil {
		ctx = context.Background()
	}
	fs := flag.NewFlagSet("publish", flag.ContinueOnError)
	var flagBuf bytes.Buffer
	fs.SetOutput(&flagBuf)
	fs.Usage = func() {}

	var workspaceFlag string
	fs.StringVar(&workspaceFlag, "workspace", "", "Target workspace directory")
	fs.StringVar(&workspaceFlag, "w", "", "Target workspace directory (shorthand)")
	branchFlag := fs.String("branch", "", "Target feature branch name")
	createBranchFlag := fs.Bool("create-branch", false, "Create target feature branch atomically")
	remoteFlag := fs.String("remote", "", "Target Git remote for --push")
	messageFlag := fs.String("message", "", "Commit message")
	commitFlag := fs.Bool("commit", false, "Commit validated prospective tree to target feature branch")
	pushFlag := fs.Bool("push", false, "Push single feature-branch ref to allowed remote")
	runChecksFlag := fs.Bool("run-checks", false, "Run execution_safe checks against materialized prospective tree before publishing")
	var verifyCmdFlag multiStringFlag
	fs.Var(&verifyCmdFlag, "verify-cmd", "Comma-separated or repeatable verify_command IDs for --run-checks")
	var pathsFlag multiStringFlag
	fs.Var(&pathsFlag, "paths", "Comma-separated or repeatable workspace-relative file paths to publish")
	dryRunFlag := fs.Bool("dry-run", false, "Preview publication without mutating Git refs or remotes")
	cfgPathFlag := fs.String("config", "", "Path to operator config.yaml")
	sessionsDirFlag := fs.String("sessions-dir", "", "Optional sessions directory override")
	asJSON := fs.Bool("json", false, "Output indented JSON of PublishFeatureBranchResult")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printPublishUsage(stdout)
			return 0
		}
		if flagBuf.Len() > 0 {
			writeRedactedErr(stderr, flagBuf.String())
		} else {
			writeRedactedErrf(stderr, "publish error: %v\n", err)
		}
		return 2
	}
	if fs.NArg() > 0 {
		writeRedactedErrf(stderr, "publish error: unexpected positional arguments (%d argument(s))\n", fs.NArg())
		return 2
	}

	var workspaceVisited, cfgVisited, sessionsDirVisited, commitVisited, pushVisited bool
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "workspace", "w":
			workspaceVisited = true
		case "config":
			cfgVisited = true
		case "sessions-dir":
			sessionsDirVisited = true
		case "commit":
			commitVisited = true
		case "push":
			pushVisited = true
		}
	})
	if cfgVisited && strings.TrimSpace(*cfgPathFlag) == "" {
		writeRedactedErr(stderr, "publish error: --config must not be empty\n")
		return 2
	}
	if sessionsDirVisited && strings.TrimSpace(*sessionsDirFlag) == "" {
		writeRedactedErr(stderr, "publish error: --sessions-dir must not be empty\n")
		return 2
	}

	wsRoot, err := resolveDefaultWorkspaceDir(workspaceFlag, workspaceVisited)
	if err != nil {
		writeRedactedErrf(stderr, "publish error: %v\n", err)
		return 2
	}

	// Default action when neither --commit nor --push is specified: --commit only (never silently pushes).
	doCommit := *commitFlag
	doPush := *pushFlag
	if !commitVisited && !pushVisited {
		doCommit = true
		doPush = false
	}
	if !doCommit && !doPush {
		writeRedactedErr(stderr, "publish error: at least one of --commit or --push must be enabled\n")
		return 2
	}

	_, svc, warnings, err := buildTasksService(*cfgPathFlag, cfgVisited, *sessionsDirFlag, sessionsDirVisited)
	if err != nil {
		writeRedactedErrf(stderr, "publish init error: %v\n", err)
		return 1
	}
	if !*asJSON {
		for _, w := range warnings {
			writeRedactedErrf(stderr, "Warning: %s\n", w)
		}
	}

	req := orchestrator.PublishFeatureBranchRequest{
		WorkspacePath:      wsRoot,
		Branch:             strings.TrimSpace(*branchFlag),
		CreateBranch:       *createBranchFlag,
		Remote:             strings.TrimSpace(*remoteFlag),
		CommitMessage:      *messageFlag,
		Commit:             doCommit,
		Push:               doPush,
		RunChecks:          *runChecksFlag,
		VerifyCommandIDs:   expandMultiCSV(verifyCmdFlag),
		Paths:              expandMultiCSV(pathsFlag),
		DryRun:             *dryRunFlag,
		DeliveryAuthorizer: authorizePublishDeliveryWithHook,
	}

	res, err := svc.PublishFeatureBranch(ctx, req)
	if err != nil {
		if res != nil && (res.Committed || res.Pushed) {
			if *asJSON {
				if b, merr := json.MarshalIndent(res, "", "  "); merr == nil {
					_, _ = fmt.Fprintln(stdout, string(b))
				}
			} else {
				printPublishFeatureBranchResult(stdout, res)
			}
		}
		writeRedactedErrf(stderr, "publish error: %v\n", err)
		return 1
	}

	if *asJSON {
		b, merr := json.MarshalIndent(res, "", "  ")
		if merr != nil {
			writeRedactedErrf(stderr, "publish error: encode JSON output: %v\n", merr)
			return 1
		}
		_, _ = fmt.Fprintln(stdout, string(b))
		return 0
	}

	printPublishFeatureBranchResult(stdout, res)
	return 0
}

func printPublishFeatureBranchResult(w io.Writer, res *orchestrator.PublishFeatureBranchResult) {
	if w == nil || res == nil {
		return
	}
	header := "CrossVerify Feature-Branch Publication"
	if res.DryRun {
		header += " [DRY-RUN]"
	}
	writeRedactedf(w, "%s\n", header)
	writeRedactedf(w, "  Branch:              %s\n", fallbackDash(res.Branch))
	if strings.TrimSpace(res.Remote) != "" {
		writeRedactedf(w, "  Remote:              %s\n", res.Remote)
	}
	writeRedactedf(w, "  Destination Ref:     %s\n", fallbackDash(res.DestinationRef))
	writeRedactedf(w, "  Outcome:             committed=%t | pushed=%t\n", res.Committed, res.Pushed)
	if strings.TrimSpace(res.BaseHeadSHA) != "" {
		writeRedactedf(w, "  Base HEAD SHA:       %s\n", res.BaseHeadSHA)
	}
	commitSHA := strings.TrimSpace(res.CommitSHA)
	if commitSHA == "" && res.Record != nil {
		commitSHA = strings.TrimSpace(res.Record.CommitSHA)
	}
	if commitSHA != "" {
		writeRedactedf(w, "  Commit SHA:          %s\n", commitSHA)
	}
	treeSHA := strings.TrimSpace(res.TreeSHA)
	if treeSHA == "" {
		treeSHA = strings.TrimSpace(res.ProspectiveTreeSHA)
	}
	if treeSHA == "" && res.Record != nil {
		treeSHA = strings.TrimSpace(res.Record.TreeSHA)
	}
	if treeSHA != "" {
		writeRedactedf(w, "  Tree SHA:            %s\n", treeSHA)
	}
	if res.ValidationReceipt != nil {
		writeRedactedf(w, "  Validation Receipt:  %s (paths=%d, commands=%s)\n",
			fallbackDash(res.ValidationReceipt.ReceiptID),
			len(res.ValidationReceipt.ValidatedPaths),
			fallbackDash(strings.Join(res.ValidationReceipt.ValidationCommands, ", ")))
	}
	if res.Record != nil && strings.TrimSpace(res.Record.PublicationID) != "" {
		writeRedactedf(w, "  Publication Record:  %s\n", res.Record.PublicationID)
	}
	if len(res.LiveIndexReconciled) > 0 {
		writeRedactedf(w, "  Live Index Reconciled (%d): %s\n",
			len(res.LiveIndexReconciled), singleLineRedacted(strings.Join(res.LiveIndexReconciled, ", ")))
	}
	if len(res.LiveIndexPreserved) > 0 {
		writeRedactedf(w, "  Live Index Preserved (%d):  %s\n",
			len(res.LiveIndexPreserved), singleLineRedacted(strings.Join(res.LiveIndexPreserved, ", ")))
	}
	if res.Record != nil && len(res.Record.RecoveryCommands) > 0 {
		writeRedacted(w, "  Rollback Recovery Commands:\n")
		for _, cmd := range res.Record.RecoveryCommands {
			writeRedactedf(w, "    - %s\n", singleLineRedacted(cmd))
		}
	}
	if strings.TrimSpace(res.Message) != "" {
		writeRedactedf(w, "  Summary:             %s\n", singleLineRedacted(res.Message))
	}
}
