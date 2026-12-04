package orchestrator

import (
	"slices"

	"crossverify/internal/gate"
	"crossverify/internal/persistence"
	"crossverify/internal/types"
)

func isFailedCmdResult(cr types.ExecutedCommandResult) bool {
	return (cr.Status == "executed" && cr.ExitCode != 0) || cr.Status == "timeout"
}

func sameCmdIdentity(a, b types.ExecutedCommandResult) bool {
	return a.CommandID == b.CommandID && slices.Equal(a.Command, b.Command)
}

func recoverFailedVerifyCmds(sess *persistence.Session, alias string, st *persistence.ReviewerState) []types.ExecutedCommandResult {
	if st == nil {
		return nil
	}
	if st.FailedVerifyCmdsTracked || st.FailedVerifyCmds != nil {
		return append([]types.ExecutedCommandResult{}, st.FailedVerifyCmds...)
	}
	// Legacy v1.0 session recovery: replay historical observed command results chronologically.
	var tracked []types.ExecutedCommandResult
	applyList := func(cmds []types.ExecutedCommandResult) {
		for _, cr := range cmds {
			if isFailedCmdResult(cr) {
				found := false
				for i, ex := range tracked {
					if sameCmdIdentity(ex, cr) {
						tracked[i] = cr
						found = true
						break
					}
				}
				if !found {
					tracked = append(tracked, cr)
				}
			} else if cr.Status == "executed" && cr.ExitCode == 0 {
				kept := tracked[:0]
				for _, ex := range tracked {
					if sameCmdIdentity(ex, cr) {
						continue
					}
					kept = append(kept, ex)
				}
				tracked = kept
			}
		}
	}
	for _, h := range sess.History {
		if h.SingleResult != nil && len(sess.ReviewerOrder) == 1 {
			applyList(h.SingleResult.Stage2CodeAndTests.CommandsRun)
		}
		if h.Report != nil {
			if mr := h.Report.PerModelResults[alias]; mr != nil {
				applyList(mr.Stage2CodeAndTests.CommandsRun)
			}
		}
	}
	if st.LatestResult != nil {
		applyList(st.LatestResult.Stage2CodeAndTests.CommandsRun)
	}
	return tracked
}

func updateFailedVerifyCmds(prior, observed []types.ExecutedCommandResult, hostOutputs []types.HostCommandOutput, trusted map[string]types.VerifyCommand) []types.ExecutedCommandResult {
	out, _ := gate.ReconcileFailedVerifyCommandsWithTrust(prior, observed, hostOutputs, trusted)
	for idx, cr := range observed {
		if !isFailedCmdResult(cr) {
			continue
		}
		if _, clearedLater := gate.ReconcileFailedVerifyCommandsWithTrust([]types.ExecutedCommandResult{cr}, observed[idx+1:], nil, trusted); clearedLater {
			continue
		}
		found := false
		for i, ex := range out {
			if sameCmdIdentity(ex, cr) {
				out[i] = cr
				found = true
				break
			}
		}
		if !found {
			out = append(out, cr)
		}
	}
	if out == nil {
		out = []types.ExecutedCommandResult{}
	}
	return out
}

// mergeLateFailedVerifyCmds merges ONLY newly failed verifier commands from a cancelled or
// late-returning worker into existing without erasing newer failures or treating passing commands
// from a stale worker as clearing newer obligations.
func mergeLateFailedVerifyCmds(existing, observed []types.ExecutedCommandResult) ([]types.ExecutedCommandResult, bool) {
	out := append([]types.ExecutedCommandResult{}, existing...)
	changed := false
	for _, cr := range observed {
		if !isFailedCmdResult(cr) {
			continue
		}
		found := false
		for _, ex := range out {
			if sameCmdIdentity(ex, cr) {
				found = true
				break
			}
		}
		if !found {
			out = append(out, cr)
			changed = true
		}
	}
	if out == nil {
		out = []types.ExecutedCommandResult{}
	}
	return out, changed
}

// cloneExecutedCommands returns a fresh copy of cmds, always non-nil so callers can safely overwrite
// RoundResult.Stage2CodeAndTests.CommandsRun without exposing backing slices or emitting nil JSON.
func cloneExecutedCommands(cmds []types.ExecutedCommandResult) []types.ExecutedCommandResult {
	if len(cmds) == 0 {
		return []types.ExecutedCommandResult{}
	}
	out := make([]types.ExecutedCommandResult, len(cmds))
	copy(out, cmds)
	return out
}

// mergeFailedVerifyCmds combines failed verification commands from multiple sources (e.g. persisted
// prior-round failures and same-round prior-candidate failures), preserving order and deduplicating by identity.
func mergeFailedVerifyCmds(groups ...[]types.ExecutedCommandResult) []types.ExecutedCommandResult {
	var out []types.ExecutedCommandResult
	for _, group := range groups {
		for _, cr := range group {
			if !isFailedCmdResult(cr) {
				continue
			}
			replaced := false
			for i, ex := range out {
				if sameCmdIdentity(ex, cr) {
					out[i] = cr
					replaced = true
					break
				}
			}
			if !replaced {
				out = append(out, cr)
			}
		}
	}
	if out == nil {
		return []types.ExecutedCommandResult{}
	}
	return out
}

// reconcileFailedVerifyCmds reconciles diskFailed (read inside UpdateTx) against priorFailed (snapshot
// at round start) so any mid-round backfilled failure from a concurrent/late attempt is checked for
// clearing this round and otherwise preserved and surfaced as unclearedMidRound (F-003).
func reconcileFailedVerifyCmds(
	diskFailed, priorFailed, observed []types.ExecutedCommandResult,
	hostOutputs []types.HostCommandOutput,
	trusted map[string]types.VerifyCommand,
) (updated []types.ExecutedCommandResult, unclearedMidRound []types.ExecutedCommandResult) {
	var midRoundBackfilled []types.ExecutedCommandResult
	for _, df := range diskFailed {
		inPrior := false
		for _, pf := range priorFailed {
			if sameCmdIdentity(df, pf) {
				inPrior = true
				break
			}
		}
		if !inPrior {
			midRoundBackfilled = append(midRoundBackfilled, df)
		}
	}

	base := append([]types.ExecutedCommandResult{}, priorFailed...)
	for _, bf := range midRoundBackfilled {
		already := false
		for _, b := range base {
			if sameCmdIdentity(b, bf) {
				already = true
				break
			}
		}
		if !already {
			base = append(base, bf)
		}
	}

	updated = updateFailedVerifyCmds(base, observed, hostOutputs, trusted)
	for _, bf := range midRoundBackfilled {
		failedThisRound := false
		for _, obs := range observed {
			if sameCmdIdentity(bf, obs) && isFailedCmdResult(obs) {
				failedThisRound = true
				break
			}
		}
		if failedThisRound {
			continue
		}
		for _, rem := range updated {
			if sameCmdIdentity(bf, rem) {
				unclearedMidRound = append(unclearedMidRound, rem)
				break
			}
		}
	}
	return updated, unclearedMidRound
}
