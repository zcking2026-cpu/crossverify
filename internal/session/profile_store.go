package session

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"crossverify/internal/persistence"
	"crossverify/internal/types"
)

const (
	// ColdStartMinReviews is the minimum number of reviews before a reviewer model
	// graduates out of cold-start exploration scoring.
	ColdStartMinReviews = 5

	profileLedgerFile    = "reviewers.json"
	profileLedgerLock    = "reviewers.lock"
	profileLedgerLockKey = "reviewers"

	coldStartMaxBonus          = 0.45
	falsePositivePenaltyWeight = 0.50
	wilsonConfidenceZ95        = 1.96
)

// ProfileDelta captures an atomic incremental update to a logical reviewer's
// cross-session performance profile.
type ProfileDelta struct {
	ModelAlias          string
	Provider            string
	CanonicalModelID    string
	Family              string
	ReviewsDelta        int
	FindingsDelta       int
	ConfirmedDelta      int
	FalsePositivesDelta int
	UniqueGapsDelta     int
	ValidRebuttalsDelta int
	CostUSDDelta        float64
	DurationMsDelta     int64
}

// ProfileStore manages the cross-session ReviewerPerformanceProfile ledger at
// <sessionsDir>/profiles/reviewers.json under its dedicated lock
// <sessionsDir>/profiles/reviewers.lock (F-004).
//
// Callers MUST NEVER acquire ProfileStore locks while holding per-audit or per-collab locks.
type ProfileStore struct {
	fileStoreCore
	storeClock
}

// NewProfileStore creates a ProfileStore rooted at <sessionsDir>/profiles.
func NewProfileStore(sessionsDir string) *ProfileStore {
	return &ProfileStore{
		fileStoreCore: newSubdirFileStoreCore(sessionsDir, "profiles", "profile", "reviewer profiles"),
		storeClock:    newStoreClock(),
	}
}

// ActiveLockCount returns the number of currently active in-process lock entries.
func (p *ProfileStore) ActiveLockCount() int {
	if p == nil {
		return 0
	}
	return p.fileStoreCore.ActiveLockCount()
}

func (p *ProfileStore) requireInit() error {
	if p == nil {
		return errors.New("profile store is not initialized")
	}
	return p.fileStoreCore.requireInit("profile")
}

// Path returns <sessionsDir>/profiles/reviewers.json.
func (p *ProfileStore) Path() string {
	if p == nil {
		return ""
	}
	return filepath.Join(p.dir, profileLedgerFile)
}

func (p *ProfileStore) lockPath() string {
	return filepath.Join(p.dir, profileLedgerLock)
}

func decodeReviewerProfileLedger(raw []byte) (*persistence.ReviewerProfileLedger, error) {
	var ledger persistence.ReviewerProfileLedger
	if err := json.Unmarshal(raw, &ledger); err != nil {
		return nil, fmt.Errorf("parse reviewer profile ledger: %w", err)
	}
	if ledger.ProfileSchemaVersion != persistence.CurrentProfileSchemaVersion {
		return nil, fmt.Errorf("unsupported profile_schema_version %d (current=%d)",
			ledger.ProfileSchemaVersion, persistence.CurrentProfileSchemaVersion)
	}
	if ledger.Profiles == nil {
		ledger.Profiles = map[string]types.ReviewerPerformanceProfile{}
	}
	return &ledger, nil
}

func clampNonNegInt(v int) int {
	if v < 0 {
		return 0
	}
	return v
}

func clampNonNegInt64(v int64) int64 {
	if v < 0 {
		return 0
	}
	return v
}

func clampNonNegFloat(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0
	}
	return v
}

func clampUnitFloat(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
		return 0
	}
	if v >= 1 {
		return 1
	}
	return v
}

// Load reads and validates <sessionsDir>/profiles/reviewers.json under lock.
// Returns os.ErrNotExist cleanly when absent without creating orphan directories or lock files.
// Fails closed on symlinked directories/files and unsupported profile_schema_version != 1.
func (p *ProfileStore) Load() (*persistence.ReviewerProfileLedger, error) {
	if err := p.requireInit(); err != nil {
		return nil, err
	}
	raw, err := p.readFileLocked(profileLedgerLockKey, p.Path(), p.lockPath(), "", true)
	if err != nil {
		return nil, err
	}
	return decodeReviewerProfileLedger(raw)
}

// RecordOutcome atomically applies delta to the logical reviewer profile in
// <sessionsDir>/profiles/reviewers.json, recomputes derived accuracy/reliability metrics
// (AvgDurationMs, ConfirmedRate, FalsePositiveRate, WilsonLowerBound, ColdStartExploration),
// and publishes the updated ledger atomically.
func (p *ProfileStore) RecordOutcome(delta ProfileDelta) (types.ReviewerPerformanceProfile, error) {
	if err := p.requireInit(); err != nil {
		return types.ReviewerPerformanceProfile{}, err
	}
	alias := strings.TrimSpace(delta.ModelAlias)
	if alias == "" {
		return types.ReviewerPerformanceProfile{}, errors.New("model_alias is required")
	}
	if math.IsNaN(delta.CostUSDDelta) || math.IsInf(delta.CostUSDDelta, 0) {
		return types.ReviewerPerformanceProfile{}, fmt.Errorf("invalid cost_usd_delta %v", delta.CostUSDDelta)
	}

	target := p.Path()
	var saved types.ReviewerPerformanceProfile
	err := p.withWriteLock(profileLedgerLockKey, target, p.lockPath(), writeLockOpts{}, func() error {
		var ledger *persistence.ReviewerProfileLedger
		raw, err := readFileNoSymlink(target, "reviewer profiles")
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return err
			}
			ledger = &persistence.ReviewerProfileLedger{
				ProfileSchemaVersion: persistence.CurrentProfileSchemaVersion,
				Profiles:             map[string]types.ReviewerPerformanceProfile{},
			}
		} else {
			ledger, err = decodeReviewerProfileLedger(raw)
			if err != nil {
				return err
			}
		}

		prof := ledger.Profiles[alias]
		prof.ModelAlias = alias
		if delta.ReviewsDelta > 0 {
			if v := strings.TrimSpace(delta.Provider); v != "" {
				prof.Provider = v
			}
			if v := strings.TrimSpace(delta.CanonicalModelID); v != "" {
				prof.CanonicalModelID = v
			}
			if v := strings.TrimSpace(delta.Family); v != "" {
				prof.Family = v
			}
		} else {
			if prof.Provider == "" {
				if v := strings.TrimSpace(delta.Provider); v != "" {
					prof.Provider = v
				}
			}
			if prof.CanonicalModelID == "" {
				if v := strings.TrimSpace(delta.CanonicalModelID); v != "" {
					prof.CanonicalModelID = v
				}
			}
			if prof.Family == "" {
				if v := strings.TrimSpace(delta.Family); v != "" {
					prof.Family = v
				}
			}
		}

		prof.TotalReviews = clampNonNegInt(prof.TotalReviews + delta.ReviewsDelta)
		prof.TotalFindings = clampNonNegInt(prof.TotalFindings + delta.FindingsDelta)
		prof.ConfirmedFindings = clampNonNegInt(prof.ConfirmedFindings + delta.ConfirmedDelta)
		prof.FalsePositives = clampNonNegInt(prof.FalsePositives + delta.FalsePositivesDelta)
		prof.UniqueFunctionalGaps = clampNonNegInt(prof.UniqueFunctionalGaps + delta.UniqueGapsDelta)
		prof.ValidRebuttals = clampNonNegInt(prof.ValidRebuttals + delta.ValidRebuttalsDelta)
		prof.TotalCostUSD = clampNonNegFloat(prof.TotalCostUSD + delta.CostUSDDelta)
		prof.TotalDurationMs = clampNonNegInt64(prof.TotalDurationMs + delta.DurationMsDelta)

		if prof.TotalReviews > 0 {
			prof.AvgDurationMs = prof.TotalDurationMs / int64(prof.TotalReviews)
		} else {
			prof.AvgDurationMs = 0
		}

		validated := prof.ConfirmedFindings + prof.FalsePositives
		if validated > 0 {
			prof.ConfirmedRate = float64(prof.ConfirmedFindings) / float64(validated)
			prof.FalsePositiveRate = float64(prof.FalsePositives) / float64(validated)
			prof.WilsonLowerBound = types.WilsonScoreLowerBound(prof.ConfirmedFindings, validated, wilsonConfidenceZ95)
		} else {
			prof.ConfirmedRate = 0
			prof.FalsePositiveRate = 0
			prof.WilsonLowerBound = 0
		}
		prof.ColdStartExploration = prof.TotalReviews < ColdStartMinReviews

		now := p.nowUTC()
		prof.UpdatedAt = now
		ledger.ProfileSchemaVersion = persistence.CurrentProfileSchemaVersion
		ledger.Profiles[alias] = prof
		ledger.UpdatedAt = now

		if err := writeAtomicJSON(target, ledger, "reviewer profile ledger"); err != nil {
			return err
		}
		saved = prof
		return nil
	})
	if err != nil {
		return types.ReviewerPerformanceProfile{}, err
	}
	return saved, nil
}

// ListProfiles returns all persisted ReviewerPerformanceProfile records sorted
// deterministically by ModelAlias ascending. Returns an empty slice without creating
// orphan directories or lock files when profiles/reviewers.json is absent.
func (p *ProfileStore) ListProfiles() ([]types.ReviewerPerformanceProfile, error) {
	ledger, err := p.Load()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return []types.ReviewerPerformanceProfile{}, nil
		}
		return nil, err
	}
	if len(ledger.Profiles) == 0 {
		return []types.ReviewerPerformanceProfile{}, nil
	}
	out := make([]types.ReviewerPerformanceProfile, 0, len(ledger.Profiles))
	for alias, prof := range ledger.Profiles {
		if strings.TrimSpace(prof.ModelAlias) == "" {
			prof.ModelAlias = alias
		}
		out = append(out, prof)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].ModelAlias < out[j].ModelAlias
	})
	return out, nil
}

// ScoreCandidateColdStartFair scores a reviewer candidate in [0.0, 1.0] by combining its
// Wilson score lower bound with a bounded cold-start exploration bonus when
// profile == nil || profile.TotalReviews < ColdStartMinReviews, while penalizing high
// FalsePositiveRate so new models receive fair evaluation without starving proven
// high-precision reviewers.
func ScoreCandidateColdStartFair(profile *types.ReviewerPerformanceProfile) float64 {
	if profile == nil {
		return coldStartMaxBonus
	}

	wilson := profile.WilsonLowerBound
	fpr := profile.FalsePositiveRate
	if validated := profile.ConfirmedFindings + profile.FalsePositives; validated > 0 {
		if (wilson <= 0 || math.IsNaN(wilson) || math.IsInf(wilson, 0)) && profile.ConfirmedFindings > 0 {
			wilson = types.WilsonScoreLowerBound(profile.ConfirmedFindings, validated, wilsonConfidenceZ95)
		}
		if (fpr <= 0 || math.IsNaN(fpr) || math.IsInf(fpr, 0)) && profile.FalsePositives > 0 {
			fpr = float64(profile.FalsePositives) / float64(validated)
		}
	}
	wilson = clampUnitFloat(wilson)
	fpr = clampUnitFloat(fpr)

	precisionScore := wilson * (1.0 - falsePositivePenaltyWeight*fpr)

	explorationBonus := 0.0
	reviews := profile.TotalReviews
	if reviews < 0 {
		reviews = 0
	}
	if reviews < ColdStartMinReviews {
		remaining := float64(ColdStartMinReviews-reviews) / float64(ColdStartMinReviews)
		explorationBonus = coldStartMaxBonus * remaining * (1.0 - wilson) * (1.0 - fpr)
	}

	return clampUnitFloat(precisionScore + explorationBonus)
}
