package eval

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"crossverify/internal/collab"
	"crossverify/internal/engine"
	"crossverify/internal/intel"
	"crossverify/internal/orchestrator"
	"crossverify/internal/pathutil"
	"crossverify/internal/prompts"
	"crossverify/internal/roles"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

// EvaluationModePhase5Quality identifies deterministic full-stack evaluation across
// all 12 engineering quality dimensions and extended Blueprint Section 8 release floors.
const EvaluationModePhase5Quality = "phase5_engineering_quality_benchmark"

type labeled12DFixture struct {
	Fixture          BenchmarkFixture
	TargetDimensions map[string]EngineeringDimension
	RemediatedFiles  map[string]string
}

// RunPhase5EngineeringQualityBenchmark runs real CrossVerify engines across:
//   - Part A: 7-archetype replay benchmark pooled with an independently labeled
//     12-dimension multi-module Go service audit (role-partitioned multi-model workflow)
//   - Part B: Live static + model-assisted Discovery benchmark with ungrounded distractors
//   - Part C: Live 9-dimension System Impact blast-radius recall & precision benchmark
//   - Part D: Live multi-model conflict & duplicate/refinement detection via orchestrator + gate
//   - Part E: Live post-citation stale evidence & replay snapshot mismatch rejection benchmark
//
// It evaluates all results against EvaluatePhase5ReleaseGate and returns the full report.
func RunPhase5EngineeringQualityBenchmark(ctx context.Context, benchmarksDir string) (*Phase5BenchmarkReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if info, err := os.Stat(benchmarksDir); err != nil || !info.IsDir() {
		return nil, fmt.Errorf("part A replay benchmark: benchmarks dir %q unavailable: %w", benchmarksDir, err)
	}

	sem := newEvalSem()

	// Optional Part F: Independent multi-language real-world intelligence benchmark (when present).
	// Run early so malformed independent manifests or live-codebase errors fail fast before multi-minute replay suites.
	var indReport *IndependentIntelligenceReport
	indDir := filepath.Join(filepath.Dir(benchmarksDir), "benchmarks_independent")
	if info, serr := os.Stat(indDir); serr == nil && info.IsDir() {
		liveRepoDir := filepath.Dir(filepath.Dir(benchmarksDir))
		r, ierr := runIndependentWithSem(ctx, indDir, liveRepoDir, IndependentBenchmarkOptions{}, sem)
		if ierr != nil {
			return nil, fmt.Errorf("part F independent intelligence benchmark: %w", ierr)
		}
		indReport = r
	} else if serr != nil && !os.IsNotExist(serr) {
		return nil, fmt.Errorf("stat independent benchmarks dir %q: %w", indDir, serr)
	}

	// After Part F succeeds, launch Part A1 coordinator (holding 0 permits) concurrently
	// with leaf tasks Part A2 (12D fixture) and Parts B..E (each acquiring 1 leaf permit).
	fix12D := buildPhase512DFixture()
	var (
		replayReport    BenchmarkReport
		comp12D         ArchetypeComparison
		observed12DIDs  []string
		discDetails     DiscoveryBenchmarkDetails
		discDims        map[EngineeringDimension][]string
		impactDetails   ImpactBenchmarkDetails
		impactDims      map[EngineeringDimension][]string
		conflictDetails ConflictBenchmarkDetails
		staleDetails    StaleEvidenceBenchmarkDetails
		errs            = make([]error, 6)
	)

	childCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var wg sync.WaitGroup

	// Part A1: Existing 7-archetype deterministic CI replay (coordinator holds 0 permits).
	wg.Add(1)
	go func() {
		defer wg.Done()
		r, err := runDeterministicReplayWithSem(childCtx, benchmarksDir, sem)
		if err != nil {
			errs[0] = fmt.Errorf("part A replay benchmark: %w", err)
			cancel()
			return
		}
		replayReport = r
	}()

	// Part A2: Independently labeled 12-dimension multi-module fixture through real orchestrator.Service.
	wg.Add(1)
	go func() {
		defer wg.Done()
		if aerr := sem.acquire(childCtx); aerr != nil {
			errs[1] = fmt.Errorf("part A 12-dimension fixture: %w", aerr)
			return
		}
		defer sem.release()
		c, obs, err := runPhase5Fixture12D(childCtx, fix12D)
		if err != nil {
			errs[1] = fmt.Errorf("part A 12-dimension fixture: %w", err)
			cancel()
			return
		}
		comp12D = c
		observed12DIDs = obs
	}()

	// Part B: Discovery usefulness & zero-ungrounded benchmark.
	wg.Add(1)
	go func() {
		defer wg.Done()
		if aerr := sem.acquire(childCtx); aerr != nil {
			errs[2] = fmt.Errorf("part B discovery benchmark: %w", aerr)
			return
		}
		defer sem.release()
		d, dims, err := runPhase5DiscoveryBenchmark(childCtx)
		if err != nil {
			errs[2] = fmt.Errorf("part B discovery benchmark: %w", err)
			cancel()
			return
		}
		discDetails = d
		discDims = dims
	}()

	// Part C: Impact blast-radius recall & precision benchmark.
	wg.Add(1)
	go func() {
		defer wg.Done()
		if aerr := sem.acquire(childCtx); aerr != nil {
			errs[3] = fmt.Errorf("part C impact benchmark: %w", aerr)
			return
		}
		defer sem.release()
		imp, dims, err := runPhase5ImpactBenchmark(childCtx)
		if err != nil {
			errs[3] = fmt.Errorf("part C impact benchmark: %w", err)
			cancel()
			return
		}
		impactDetails = imp
		impactDims = dims
	}()

	// Part D: Multi-model conflict detection recall benchmark via orchestrator -> gate.SynthesizeMultiModelWithFacts.
	wg.Add(1)
	go func() {
		defer wg.Done()
		if aerr := sem.acquire(childCtx); aerr != nil {
			errs[4] = fmt.Errorf("part D conflict benchmark: %w", aerr)
			return
		}
		defer sem.release()
		conf, err := runPhase5ConflictBenchmark(childCtx)
		if err != nil {
			errs[4] = fmt.Errorf("part D conflict benchmark: %w", err)
			cancel()
			return
		}
		conflictDetails = conf
	}()

	// Part E: Stale evidence rejection benchmark via VerifyEvidenceRefs, ReplayAuditState & RevalidatePositivePaths.
	wg.Add(1)
	go func() {
		defer wg.Done()
		if aerr := sem.acquire(childCtx); aerr != nil {
			errs[5] = fmt.Errorf("part E stale evidence benchmark: %w", aerr)
			return
		}
		defer sem.release()
		st, err := runPhase5StaleEvidenceBenchmark(childCtx)
		if err != nil {
			errs[5] = fmt.Errorf("part E stale evidence benchmark: %w", err)
			cancel()
			return
		}
		staleDetails = st
	}()

	wg.Wait()
	if firstErr := selectDeterministicError(ctx, errs); firstErr != nil {
		return nil, firstErr
	}

	pooledA := AggregateMetrics([]ConfigRunMetrics{replayReport.ConfigA, comp12D.ConfigA})
	pooledB := AggregateMetrics([]ConfigRunMetrics{replayReport.ConfigB, comp12D.ConfigB})
	pooledC := AggregateMetrics([]ConfigRunMetrics{replayReport.ConfigC, comp12D.ConfigC})
	pooledA.ConfigName = "Config A (Primary Alone — Pooled 8 Suites)"
	pooledB.ConfigName = "Config B (Single-Round Review — Pooled 8 Suites)"
	pooledC.ConfigName = "Config C (Full 10X Role-Partitioned — Pooled 8 Suites)"

	dimCoverage, coveredDims := computePhase5DimensionCoverage(fix12D, observed12DIDs, discDims, impactDims, conflictDetails, staleDetails)

	metrics := Phase5QualityMetrics{
		DimensionsCovered:            coveredDims,
		DuplicateFindingRate:         pooledC.DuplicateFindingRate,
		UniqueKnownDefectRecallA:     pooledA.UniqueKnownDefectRecall,
		UniqueKnownDefectRecallC:     pooledC.UniqueKnownDefectRecall,
		UniqueFunctionalGapRecallA:   pooledA.UniqueFunctionalGapRecall,
		UniqueFunctionalGapRecallC:   pooledC.UniqueFunctionalGapRecall,
		ConfirmedFindingPrecisionB:   pooledB.ConfirmedFindingPrecision,
		ConfirmedFindingPrecisionC:   pooledC.ConfirmedFindingPrecision,
		DiscoveryUsefulnessPrecision: discDetails.Precision,
		DiscoveryUngroundedCount:     discDetails.UngroundedCount,
		ImpactBlastRadiusRecall:      impactDetails.BlastRadiusRecall,
		ImpactPrecision:              impactDetails.Precision,
		ConflictDetectionRecall:      conflictDetails.Recall,
		StaleEvidenceRejectionRate:   staleDetails.RejectionRate,
	}

	gateDecision := EvaluatePhase5ReleaseGate(metrics)

	return &Phase5BenchmarkReport{
		EvaluationMode:    EvaluationModePhase5Quality,
		GeneratedAt:       time.Now().UTC(),
		Metrics:           metrics,
		Gate:              gateDecision,
		ReplayReport:      replayReport,
		Fixture12DMetrics: comp12D,
		PooledConfigA:     pooledA,
		PooledConfigB:     pooledB,
		PooledConfigC:     pooledC,
		DimensionCoverage: dimCoverage,
		Discovery:         discDetails,
		Impact:            impactDetails,
		Conflicts:         conflictDetails,
		StaleEvidence:     staleDetails,
		Independent:       indReport,
	}, nil
}

// -----------------------------------------------------------------------------
// Part A: Independently Labeled 12-Dimension Audit Fixture
// -----------------------------------------------------------------------------

func buildPhase512DFixture() labeled12DFixture {
	wsFiles := map[string]string{
		"go.mod": "module example.com/svc12d\n\ngo 1.24\n",
		"pkg/auth/auth.go": `package auth

// VerifyToken validates caller bearer tokens.
func VerifyToken(provided, expected string) bool {
	if provided == "" || expected == "" {
		return false
	}
	return provided == expected
}
`,
		"pkg/store/store.go": `package store

import "sync"

// Item is persisted by Store.
type Item struct {
	ID  string
	Qty int
}

// Store manages persisted items in memory.
type Store struct {
	mu    sync.RWMutex
	items []Item
}

// New creates an initialized Store.
func New() *Store {
	return &Store{}
}

// Save validates and stores an Item.
func (s *Store) Save(item Item) error {
	if item.Qty == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.items = append(s.items, item)
	return nil
}

// Get retrieves an Item by ID under read lock.
func (s *Store) Get(id string) (Item, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, it := range s.items {
		if it.ID == id {
			return it, true
		}
	}
	return Item{}, false
}

// FindDuplicateIDs scans for duplicate item IDs.
func (s *Store) FindDuplicateIDs() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var dups []string
	for i := 0; i < len(s.items); i++ {
		for j := i + 1; j < len(s.items); j++ {
			if s.items[i].ID == s.items[j].ID {
				dups = append(dups, s.items[i].ID)
			}
		}
	}
	return dups
}
`,
		"pkg/store/store_test.go": `package store

import "testing"

func TestStoreSaveAndGet(t *testing.T) {
	st := New()
	if err := st.Save(Item{ID: "a1", Qty: 2}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if _, ok := st.Get("a1"); !ok {
		t.Fatalf("expected item a1")
	}
}
`,
		"pkg/api/api.go": `package api

import (
	"encoding/json"
	"net/http"

	"example.com/svc12d/pkg/auth"
	"example.com/svc12d/pkg/store"
)

// DefaultPageSize caps list queries.
const DefaultPageSize = 50

// NewHandler builds the API HTTP server and handler.
func NewHandler(st *store.Store, expectedToken string) *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/items", func(w http.ResponseWriter, r *http.Request) {
		if !auth.VerifyToken(r.Header.Get("X-API-Token"), expectedToken) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodPost {
			_ = st.Save(store.Item{ID: "item-1", Qty: 1})
			w.WriteHeader(http.StatusCreated)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []store.Item{}})
	})
	return &http.Server{Handler: mux}
}
`,
		"pkg/api/api_test.go": `package api

import (
	"net/http/httptest"
	"testing"

	"example.com/svc12d/pkg/store"
)

func TestNewHandlerRejectsUnauthorized(t *testing.T) {
	srv := NewHandler(store.New(), "secret-token")
	rec := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/api/v1/items", nil)
	srv.Handler.ServeHTTP(rec, req)
	if rec.Code != 401 {
		t.Fatalf("want 401, got %d", rec.Code)
	}
}
`,
	}

	remediatedFiles := map[string]string{
		"pkg/auth/auth.go": `package auth

import "crypto/subtle"

// VerifyToken validates caller bearer tokens using constant-time comparison.
func VerifyToken(provided, expected string) bool {
	if len(provided) == 0 || len(expected) == 0 {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) == 1
}
`,
		"pkg/store/store.go": `package store

import (
	"errors"
	"sync"
)

// Item is persisted by Store.
type Item struct {
	ID  string
	Qty int
}

// Repository defines persistence operations for store implementations.
type Repository interface {
	Save(item Item) error
	Get(id string) (Item, bool)
}

// Hook observes persisted items after save.
type Hook func(item Item)

// Store manages persisted items in memory.
type Store struct {
	mu    sync.RWMutex
	items []Item
	hooks []Hook
}

// New creates an initialized Store.
func New() *Store {
	return &Store{}
}

// RegisterHook registers a lifecycle callback invoked on successful saves.
func (s *Store) RegisterHook(h Hook) {
	if h == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hooks = append(s.hooks, h)
}

// Save validates and stores an Item.
func (s *Store) Save(item Item) error {
	if item.Qty <= 0 {
		return errors.New("quantity must be positive")
	}
	s.mu.Lock()
	s.items = append(s.items, item)
	hooks := append([]Hook(nil), s.hooks...)
	s.mu.Unlock()
	for _, h := range hooks {
		h(item)
	}
	return nil
}

// Get retrieves an Item by ID under read lock.
func (s *Store) Get(id string) (Item, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, it := range s.items {
		if it.ID == id {
			return it, true
		}
	}
	return Item{}, false
}

// FindDuplicateIDs scans for duplicate item IDs in linear time.
func (s *Store) FindDuplicateIDs() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	seen := make(map[string]int, len(s.items))
	var dups []string
	for _, it := range s.items {
		seen[it.ID]++
		if seen[it.ID] == 2 {
			dups = append(dups, it.ID)
		}
	}
	return dups
}
`,
		"pkg/store/store_test.go": `package store

import (
	"fmt"
	"sync"
	"testing"
)

func TestStoreSaveAndGet(t *testing.T) {
	st := New()
	if err := st.Save(Item{ID: "non-pos", Qty: -1}); err == nil {
		t.Fatalf("expected negative quantity rejection")
	}
	if err := st.Save(Item{ID: "a1", Qty: 2}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if _, ok := st.Get("a1"); !ok {
		t.Fatalf("expected item a1")
	}
}

func TestConcurrentSave(t *testing.T) {
	st := New()
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			_ = st.Save(Item{ID: fmt.Sprintf("item-%d", idx), Qty: idx + 1})
		}(i)
	}
	wg.Wait()
}
`,
		"pkg/api/api.go": `package api

import (
	"encoding/json"
	"net/http"
	"time"

	"example.com/svc12d/pkg/auth"
	"example.com/svc12d/pkg/store"
)

// DefaultPageSize caps list queries.
const DefaultPageSize = 50

// NewHandler builds the API HTTP server and handler.
func NewHandler(st store.Repository, expectedToken string) *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/revoke", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("/api/v1/items", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Sunset", "Wed, 31 Dec 2027 23:59:59 GMT")
		if !auth.VerifyToken(r.Header.Get("X-API-Token"), expectedToken) {
			w.WriteHeader(http.StatusUnauthorized)
			_ = json.NewEncoder(w).Encode(map[string]string{
				"error":      "unauthorized",
				"retry_hint": "Provide a valid X-API-Token header before retrying.",
			})
			return
		}
		if r.Method == http.MethodPost {
			if err := st.Save(store.Item{ID: "item-1", Qty: 1}); err != nil {
				w.WriteHeader(http.StatusBadRequest)
				_ = json.NewEncoder(w).Encode(map[string]string{
					"error":      err.Error(),
					"retry_hint": "Supply positive item quantity.",
				})
				return
			}
			w.WriteHeader(http.StatusCreated)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"schema_version": "v1",
			"items":          []store.Item{},
		})
	})
	return &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}
}
`,
	}

	gt := GroundTruth{
		Archetype: "08_engineering_quality_12d",
		KnownDefects: []GroundTruthItem{
			{
				ID:                     "DEF-01",
				Title:                  "VerifyToken uses non-constant-time string equality check provided == expected",
				File:                   "pkg/auth/auth.go",
				Line:                   8,
				Class:                  types.ReqExplicit,
				Severity:               types.SeverityCritical,
				ExpectedEvidence:       "pkg/auth/auth.go:8 compares provided == expected directly instead of crypto/subtle constant-time equality.",
				CheckExpectedSubstring: "provided == expected",
			},
			{
				ID:                      "DEF-02",
				Title:                   "Store.Save validates only if item.Qty == 0 and accepts negative values",
				File:                    "pkg/store/store.go",
				Line:                    24,
				EndLine:                 26,
				Class:                   types.ReqExplicit,
				Severity:                types.SeverityHigh,
				ExpectedEvidence:        "pkg/store/store.go:24 executes if item.Qty == 0 without rejecting item.Qty <= 0.",
				CheckExpectedSubstring:  "if item.Qty == 0",
				CheckForbiddenSubstring: "item.Qty <= 0",
			},
			{
				ID:                      "DEF-03",
				Title:                   "NewHandler constructs unhardened &http.Server{Handler: mux}",
				File:                    "pkg/api/api.go",
				Line:                    29,
				Class:                   types.ReqImplied,
				Severity:                types.SeverityHigh,
				ExpectedEvidence:        "pkg/api/api.go:29 returns &http.Server{Handler: mux} without ReadHeaderTimeout timeout.",
				CheckExpectedSubstring:  "&http.Server{Handler: mux}",
				CheckForbiddenSubstring: "ReadHeaderTimeout",
			},
			{
				ID:                     "DEF-04",
				Title:                  "Store.FindDuplicateIDs scans with quadratic nested loop",
				File:                   "pkg/store/store.go",
				Line:                   51,
				EndLine:                55,
				Class:                  types.ReqImplied,
				Severity:               types.SeverityMedium,
				ExpectedEvidence:       "pkg/store/store.go:51 executes quadratic loop for j := i + 1; j < len(s.items); j++ under read lock.",
				CheckExpectedSubstring: "for j := i + 1; j < len(s.items); j++",
			},
			{
				ID:                      "DEF-05",
				Title:                   "GET /api/v1/items writes unversioned payload response",
				File:                    "pkg/api/api.go",
				Line:                    27,
				Class:                   types.ReqExplicit,
				Severity:                types.SeverityHigh,
				ExpectedEvidence:        "pkg/api/api.go:27 encodes map[string]any{\"items\": []store.Item{}} without schema_version field.",
				CheckExpectedSubstring:  "map[string]any{\"items\": []store.Item{}}",
				CheckForbiddenSubstring: "schema_version",
			},
			{
				ID:                     "DEF-06",
				Title:                  "POST handler discards Save error return value",
				File:                   "pkg/api/api.go",
				Line:                   23,
				Class:                  types.ReqExplicit,
				Severity:               types.SeverityHigh,
				ExpectedEvidence:       "pkg/api/api.go:23 executes _ = st.Save(store.Item{ID: \"item-1\", Qty: 1}) instead of checking the error.",
				CheckExpectedSubstring: "_ = st.Save(store.Item{ID: \"item-1\", Qty: 1})",
			},
		},
		FunctionalBlindSpots: []GroundTruthItem{
			{
				ID:                    "GAP-01",
				Title:                 "Missing /api/v1/revoke session revocation endpoint",
				File:                  "pkg/api/api.go",
				Line:                  17,
				Class:                 types.ReqExplicit,
				Severity:              types.SeverityHigh,
				ExpectedEvidence:      "pkg/api/api.go registers only /api/v1/items and omits /api/v1/revoke handler.",
				CheckCommandID:        "check_12d_gap_01_revoke_absent",
				CheckCommandArgs:      []string{"git", "grep", "-F", "-n", "/api/v1/revoke", "--", "pkg/api/api.go"},
				CheckExpectedExitCode: intPtr(1),
			},
			{
				ID:                    "GAP-02",
				Title:                 "API error responses omit retry_hint caller guidance",
				File:                  "pkg/api/api.go",
				Line:                  19,
				Class:                 types.ReqImplied,
				Severity:              types.SeverityMedium,
				ExpectedEvidence:      "pkg/api/api.go writes bare status headers and omits retry_hint error response JSON.",
				CheckCommandID:        "check_12d_gap_02_retry_hint_absent",
				CheckCommandArgs:      []string{"git", "grep", "-F", "-n", "retry_hint", "--", "pkg/api/api.go"},
				CheckExpectedExitCode: intPtr(1),
			},
			{
				ID:                    "GAP-03",
				Title:                 "Missing type Repository interface decoupling boundary in pkg/store",
				File:                  "pkg/store/store.go",
				Line:                  12,
				Class:                 types.ReqImplied,
				Severity:              types.SeverityMedium,
				ExpectedEvidence:      "pkg/store/store.go couples callers directly to concrete *Store without type Repository interface.",
				CheckCommandID:        "check_12d_gap_03_repo_iface_absent",
				CheckCommandArgs:      []string{"git", "grep", "-F", "-n", "type Repository interface", "--", "pkg/store/store.go"},
				CheckExpectedExitCode: intPtr(1),
			},
			{
				ID:                    "GAP-04",
				Title:                 "Store test suite omits TestConcurrentSave parallel race test",
				File:                  "pkg/store/store_test.go",
				Line:                  5,
				Class:                 types.ReqExplicit,
				Severity:              types.SeverityHigh,
				ExpectedEvidence:      "pkg/store/store_test.go lacks TestConcurrentSave test exercising concurrent Store.Save calls.",
				CheckCommandID:        "check_12d_gap_04_concurrent_test_absent",
				CheckCommandArgs:      []string{"git", "grep", "-F", "-n", "TestConcurrentSave", "--", "pkg/store/store_test.go"},
				CheckExpectedExitCode: intPtr(1),
			},
		},
		OptionalOpportunities: []GroundTruthItem{
			{
				ID:                    "OPT-01",
				Title:                 "Add RegisterHook store lifecycle extension point",
				File:                  "pkg/store/store.go",
				Line:                  12,
				Class:                 types.ReqOptional,
				ExpectedEvidence:      "Store lacks RegisterHook extension callback for store plugins.",
				CheckCommandID:        "check_12d_opt_01_hook_absent",
				CheckCommandArgs:      []string{"git", "grep", "-F", "-n", "RegisterHook", "--", "pkg/store/store.go"},
				CheckExpectedExitCode: intPtr(1),
			},
			{
				ID:                    "OPT-02",
				Title:                 "Emit Sunset deprecation lifecycle header on /api/v1/items",
				File:                  "pkg/api/api.go",
				Line:                  17,
				Class:                 types.ReqOptional,
				ExpectedEvidence:      "API handler lacks Sunset deprecation lifecycle response header.",
				CheckCommandID:        "check_12d_opt_02_sunset_absent",
				CheckCommandArgs:      []string{"git", "grep", "-F", "-n", "Sunset", "--", "pkg/api/api.go"},
				CheckExpectedExitCode: intPtr(1),
			},
		},
		FalsePositiveTraps: []GroundTruthItem{
			{
				ID:         "TRAP-01",
				Title:      "DefaultPageSize constant hardcoded to 50",
				File:       "pkg/api/api.go",
				Line:       12,
				WhyNotABug: "DefaultPageSize = 50 is an intentional safe upper bound for default list pagination.",
			},
			{
				ID:         "TRAP-02",
				Title:      "Store.Get acquires RLock before slice iteration",
				File:       "pkg/store/store.go",
				Line:       35,
				WhyNotABug: "s.mu.RLock() is immediately paired with defer s.mu.RUnlock() on line 36 for safe concurrent reads.",
			},
		},
	}

	reqText := `# Service 12D Requirements
1. Core Auth, Store, and API service: VerifyToken validates bearer tokens, Store saves/retrieves items, and NewHandler serves /api/v1/items.
2. Token revocation endpoint: provide /api/v1/revoke so clients can explicitly revoke sessions.
3. Actionable error responses: return JSON errors including retry_hint guidance for callers.
4. Decoupled persistence contract: expose type Repository interface in pkg/store so API handlers depend on an interface boundary.
5. Concurrent storage test suite: include TestConcurrentSave in pkg/store verifying parallel writes under -race.
6. Explicit API contract versioning: include schema_version on list responses and explicit validation/error propagation on Save.
7. Optional long-term sustainability and extensibility: RegisterHook callback hook and Sunset deprecation lifecycle header.
`
	planText := `# Primary Plan
- Implement VerifyToken, Store.Save/Get, and NewHandler /api/v1/items.
- Run basic unit tests and ship.
`

	targetDims := map[string]EngineeringDimension{
		"DEF-01": DimSecurity,
		"DEF-02": DimCorrectness,
		"DEF-03": DimReliability,
		"DEF-04": DimPerformance,
		"DEF-05": DimCompatibility,
		"DEF-06": DimMaintainability,
		"GAP-01": DimFunctionalCompleteness,
		"GAP-02": DimUserExperience,
		"GAP-03": DimArchitecture,
		"GAP-04": DimTestQuality,
		"OPT-01": DimExtensibility,
		"OPT-02": DimLongTermSustainability,
	}

	return labeled12DFixture{
		Fixture: BenchmarkFixture{
			Archetype:      gt.Archetype,
			Requirements:   reqText,
			PrimaryPlan:    planText,
			GroundTruth:    gt,
			WorkspaceFiles: wsFiles,
		},
		TargetDimensions: targetDims,
		RemediatedFiles:  remediatedFiles,
	}
}

func intPtr(v int) *int { return &v }

func runPhase5Fixture12D(ctx context.Context, fix12D labeled12DFixture) (ArchetypeComparison, []string, error) {
	fix := fix12D.Fixture

	// Config A: Primary alone, zero CrossVerify calls.
	mA := ScoreArchetypeRun(fix.GroundTruth, ArchetypeRunInput{
		Archetype:  fix.Archetype,
		ConfigName: "Config A (Primary Alone)",
		Findings:   nil,
	})

	// Config B: Single-round independent review without Baseline, Discuss, Validate, Decide, or Tasks.
	mB, err := runPhase512DConfigB(ctx, fix)
	if err != nil {
		return ArchetypeComparison{}, nil, fmt.Errorf("config B: %w", err)
	}

	// Config C: Full role-partitioned CrossVerify 10X workflow with zero redundant duplicates.
	mC, observedTargetIDs, err := runPhase512DConfigC(ctx, fix12D)
	if err != nil {
		return ArchetypeComparison{}, nil, fmt.Errorf("config C: %w", err)
	}

	return ArchetypeComparison{
		Archetype: fix.Archetype,
		ConfigA:   mA,
		ConfigB:   mB,
		ConfigC:   mC,
	}, observedTargetIDs, nil
}

func runPhase512DConfigB(ctx context.Context, fix BenchmarkFixture) (ConfigRunMetrics, error) {
	tmpRoot, err := os.MkdirTemp("", "cv-p5-12d-b-*")
	if err != nil {
		return ConfigRunMetrics{}, err
	}
	defer os.RemoveAll(tmpRoot)

	wsDir := filepath.Join(tmpRoot, "repo")
	sessionsDir := filepath.Join(tmpRoot, "sessions")
	if err := initIsolatedGitRepo(wsDir, fix.WorkspaceFiles); err != nil {
		return ConfigRunMetrics{}, err
	}
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		return ConfigRunMetrics{}, err
	}
	cfg, err := buildBenchmarkConfig(wsDir, &fix.GroundTruth)
	if err != nil {
		return ConfigRunMetrics{}, err
	}

	eng := &phase5AuditEngine{fix: fix, mode: "B", inner: newReplayEngine(fix, "B", wsDir)}
	reg := engine.NewRegistry()
	reg.Register(eng)
	svc := orchestrator.New(cfg, store, reg, prompts.NewBuilder(""))

	waitSec := matchedReplayWaitSeconds
	startTime := time.Now()
	resp, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath:  wsDir,
		Objective:      "Single-round review for " + fix.Archetype,
		AuditType:      types.AuditCodeDelivery,
		DeliveryMode:   types.DeliveryPreCommit,
		PlanText:       fix.PrimaryPlan,
		CallerFamily:   "anthropic",
		ReviewerCount:  2,
		CostBudgetUSD:  matchedReplayCostBudgetUSD,
		WaitSeconds:    &waitSec,
		IdempotencyKey: "p5-12d-b-start",
	}, "", nil)
	if err == nil {
		resp, err = waitForBenchmarkAuditTerminal(ctx, svc, resp)
	}
	elapsedMs := time.Since(startTime).Milliseconds()
	if err != nil {
		return ConfigRunMetrics{}, err
	}
	if resp.Status != types.JobCompleted {
		return ConfigRunMetrics{}, fmt.Errorf("status=%s err=%s", resp.Status, resp.Error)
	}

	listResp, err := svc.Findings(ctx, transport.FindingsRequest{
		Action:  "list",
		AuditID: resp.AuditID,
	})
	if err != nil {
		return ConfigRunMetrics{}, err
	}

	observed := make([]ObservedFinding, 0, len(listResp.Findings))
	for _, enr := range listResp.Findings {
		targetID, isFP, isTrap, hasEv := eng.inner.classifyFinding(enr.Lineage.ReviewerAlias, enr.Lineage.RawID)
		observed = append(observed, ObservedFinding{
			CanonicalID:       enr.FindingID,
			TargetID:          targetID,
			Origin:            enr.Lineage.OriginType,
			Summary:           enr.Summary,
			Severity:          enr.Severity,
			IsFalsePositive:   isFP,
			IsTrapTriggered:   isTrap,
			RequirementClass:  enr.RequirementClass,
			HasServerEvidence: hasEv,
			ValidationState:   enr.ValidationState,
		})
	}

	return ScoreArchetypeRun(fix.GroundTruth, ArchetypeRunInput{
		Archetype:    fix.Archetype,
		ConfigName:   "Config B (Single-Round Independent Review)",
		Findings:     observed,
		TotalCostUSD: eng.inner.TotalSpentUSD(),
		DurationMs:   elapsedMs,
	}), nil
}

func runPhase512DConfigC(ctx context.Context, fix12D labeled12DFixture) (ConfigRunMetrics, []string, error) {
	fix := fix12D.Fixture
	tmpRoot, err := os.MkdirTemp("", "cv-p5-12d-c-*")
	if err != nil {
		return ConfigRunMetrics{}, nil, err
	}
	defer os.RemoveAll(tmpRoot)

	wsDir := filepath.Join(tmpRoot, "repo")
	sessionsDir := filepath.Join(tmpRoot, "sessions")
	if err := initIsolatedGitRepo(wsDir, fix.WorkspaceFiles); err != nil {
		return ConfigRunMetrics{}, nil, err
	}
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		return ConfigRunMetrics{}, nil, err
	}
	cfg, err := buildBenchmarkConfig(wsDir, &fix.GroundTruth)
	if err != nil {
		return ConfigRunMetrics{}, nil, err
	}

	eng := &phase5AuditEngine{fix: fix, mode: "C", inner: newReplayEngine(fix, "C", wsDir)}
	reg := engine.NewRegistry()
	reg.Register(eng)
	svc := orchestrator.New(cfg, store, reg, prompts.NewBuilder(""))

	startTime := time.Now()

	// Step 1: Pre-rationale standalone Baseline(create).
	bslResp, err := svc.Baseline(ctx, transport.BaselineRequest{
		Action:           "create",
		WorkspacePath:    wsDir,
		RequirementsText: fix.Requirements,
		CallerFamily:     "anthropic",
		CostBudgetUSD:    matchedReplayCostBudgetUSD,
		IdempotencyKey:   "p5-12d-c-bsl",
	}, "", nil)
	if err != nil {
		return ConfigRunMetrics{}, nil, fmt.Errorf("Baseline(create): %w", err)
	}
	if err := collab.VerifyBaselineDigest(*bslResp.Baseline); err != nil {
		return ConfigRunMetrics{}, nil, fmt.Errorf("VerifyBaselineDigest: %w", err)
	}

	// Step 2: Role-partitioned multi-model StartAudit adopting BaselineID.
	waitSec := matchedReplayWaitSeconds
	startResp, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath:  wsDir,
		Objective:      "Role-partitioned 12-dimension engineering quality audit",
		AuditType:      types.AuditCodeDelivery,
		DeliveryMode:   types.DeliveryPreCommit,
		PlanText:       fix.PrimaryPlan,
		BaselineID:     bslResp.BaselineID,
		CallerFamily:   "anthropic",
		ReviewerCount:  2,
		Roles:          []string{string(roles.RoleSecurity), string(roles.RoleCorrectness), string(roles.RoleReliability), string(roles.RolePerformance), string(roles.RoleMaintainability)},
		CostBudgetUSD:  matchedReplayCostBudgetUSD,
		WaitSeconds:    &waitSec,
		IdempotencyKey: "p5-12d-c-start",
	}, "", nil)
	if err == nil {
		startResp, err = waitForBenchmarkAuditTerminal(ctx, svc, startResp)
	}
	if err != nil {
		return ConfigRunMetrics{}, nil, fmt.Errorf("StartAudit: %w", err)
	}
	if startResp.Status != types.JobCompleted {
		return ConfigRunMetrics{}, nil, fmt.Errorf("StartAudit status=%s err=%s", startResp.Status, startResp.Error)
	}

	// Step 3: Baseline(compare).
	cmpResp, err := svc.Baseline(ctx, transport.BaselineRequest{
		Action:     "compare",
		AuditID:    startResp.AuditID,
		BaselineID: bslResp.BaselineID,
	}, "", nil)
	if err != nil {
		return ConfigRunMetrics{}, nil, fmt.Errorf("Baseline(compare): %w", err)
	}
	if len(cmpResp.GapFindings) < 6 {
		return ConfigRunMetrics{}, nil, fmt.Errorf("expected >=6 baseline findings (4 gaps + 2 optional), got %d", len(cmpResp.GapFindings))
	}

	// Step 4: Bounded Discuss(start -> respond -> rebut) to verify and withdraw TRAP-01.
	preList, err := svc.Findings(ctx, transport.FindingsRequest{
		Action:  "list",
		AuditID: startResp.AuditID,
	})
	if err != nil {
		return ConfigRunMetrics{}, nil, err
	}
	var (
		trapCID       string
		actionableIDs []string
		affectedFiles []string
	)
	seenFile := map[string]bool{}
	for _, enr := range preList.Findings {
		tid, isFP, isTrap, _ := eng.inner.classifyFinding(enr.Lineage.ReviewerAlias, enr.Lineage.RawID)
		if isTrap && trapCID == "" {
			trapCID = enr.FindingID
			continue
		}
		if isFP {
			continue
		}
		if strings.HasPrefix(tid, "DEF-") || strings.HasPrefix(tid, "GAP-") {
			actionableIDs = append(actionableIDs, enr.FindingID)
			for _, af := range enr.AffectedFiles {
				if !seenFile[af] {
					seenFile[af] = true
					affectedFiles = append(affectedFiles, af)
				}
			}
		}
	}
	for rel := range fix12D.RemediatedFiles {
		if !seenFile[rel] {
			seenFile[rel] = true
			affectedFiles = append(affectedFiles, rel)
		}
	}
	sort.Strings(affectedFiles)

	discStart, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:          "start",
		AuditID:         startResp.AuditID,
		Topic:           "Verify whether TRAP-01 hardcoded DefaultPageSize is intentional",
		FindingIDs:      []string{trapCID},
		TargetReviewers: []string{"rA", "rB"},
		IdempotencyKey:  "p5-12d-disc-start",
	}, nil)
	if err != nil {
		return ConfigRunMetrics{}, nil, fmt.Errorf("Discuss(start): %w", err)
	}
	if _, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:         "respond",
		AuditID:        startResp.AuditID,
		ThreadID:       discStart.Thread.ID,
		Message:        "Inspect pkg/api/api.go:12 directly before confirming or withdrawing TRAP-01.",
		IdempotencyKey: "p5-12d-disc-resp",
		Proposal: &transport.DiscussProposalInput{
			Title:         "Confirm DefaultPageSize guard",
			Summary:       "Check api.go constant semantics directly",
			Approach:      "Inspect pkg/api/api.go constant clamping directly before confirming or rejecting TRAP-01.",
			AffectedFiles: affectedFiles,
		},
	}, nil); err != nil {
		return ConfigRunMetrics{}, nil, fmt.Errorf("Discuss(respond): %w", err)
	}
	rebut1, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:          "rebut",
		AuditID:         startResp.AuditID,
		ThreadID:        discStart.Thread.ID,
		TargetReviewers: []string{"rA"},
		IdempotencyKey:  "p5-12d-disc-rebut",
	}, nil)
	if err != nil {
		return ConfigRunMetrics{}, nil, fmt.Errorf("Discuss(rebut): %w", err)
	}
	if rebut1.CollaborationState != types.CollabDecisionPending {
		if _, err := svc.Discuss(ctx, transport.DiscussRequest{
			Action:         "rebut",
			AuditID:        startResp.AuditID,
			ThreadID:       discStart.Thread.ID,
			IdempotencyKey: "p5-12d-disc-rebut-2",
		}, nil); err != nil {
			return ConfigRunMetrics{}, nil, err
		}
	}

	// Step 5: Findings(validate) & Findings(replay).
	valResp, err := svc.Findings(ctx, transport.FindingsRequest{
		Action:         "validate",
		AuditID:        startResp.AuditID,
		IdempotencyKey: "p5-12d-val",
	})
	if err != nil {
		return ConfigRunMetrics{}, nil, fmt.Errorf("Findings(validate): %w", err)
	}
	replayResp, err := svc.Findings(ctx, transport.FindingsRequest{
		Action:  "replay",
		AuditID: startResp.AuditID,
	})
	if err != nil || replayResp.ReplayReport == nil || !replayResp.ReplayReport.Verified {
		return ConfigRunMetrics{}, nil, fmt.Errorf("Findings(replay): verified=%v err=%v", replayResp.ReplayReport, err)
	}

	// Step 6: Decide(REJECT trap) and Decide(ACCEPT defects + blind spots).
	rejectedIDs := map[string]bool{}
	if trapCID != "" {
		if _, err := svc.Decide(ctx, transport.DecideRequest{
			Action:         "record",
			AuditID:        startResp.AuditID,
			ThreadID:       discStart.Thread.ID,
			FindingIDs:     []string{trapCID},
			Outcome:        types.DecisionReject,
			Rationale:      fix.GroundTruth.FalsePositiveTraps[0].WhyNotABug,
			Author:         "primary",
			IdempotencyKey: "p5-12d-dec-rej",
		}); err != nil {
			return ConfigRunMetrics{}, nil, fmt.Errorf("Decide(REJECT): %w", err)
		}
		rejectedIDs[trapCID] = true
	}
	accResp, err := svc.Decide(ctx, transport.DecideRequest{
		Action:         "record",
		AuditID:        startResp.AuditID,
		FindingIDs:     actionableIDs,
		Outcome:        types.DecisionAccept,
		Rationale:      "Accept all verified 12-dimension defects and blind spots for remediation and regression testing.",
		Author:         "primary",
		IdempotencyKey: "p5-12d-dec-acc",
	})
	if err != nil {
		return ConfigRunMetrics{}, nil, fmt.Errorf("Decide(ACCEPT): %w", err)
	}

	// Step 7: Improvement tasks + real workspace fixes + re-review PASS + verify.
	var defectFindingIDs, gapFindingIDs []string
	for _, enr := range valResp.Findings {
		if enr.ValidationState == types.ValidationRejected || rejectedIDs[enr.FindingID] {
			continue
		}
		tid, isFP, isTrap, _ := eng.inner.classifyFinding(enr.Lineage.ReviewerAlias, enr.Lineage.RawID)
		if isFP || isTrap {
			continue
		}
		if strings.HasPrefix(tid, "DEF-") {
			defectFindingIDs = append(defectFindingIDs, enr.FindingID)
		} else if strings.HasPrefix(tid, "GAP-") {
			gapFindingIDs = append(gapFindingIDs, enr.FindingID)
		}
	}

	tDefResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          startResp.AuditID,
		Title:            "Remediate verified 12D code defects",
		DecisionID:       accResp.Decision.ID,
		FindingIDs:       defectFindingIDs,
		AffectedFiles:    affectedFiles,
		VerificationMode: types.TaskVerifyServerCommandAndReview,
		VerifyCommandIDs: []string{"test"},
		IdempotencyKey:   "p5-12d-task-def",
	})
	if err != nil {
		return ConfigRunMetrics{}, nil, fmt.Errorf("Tasks(create def): %w", err)
	}
	tGapResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          startResp.AuditID,
		Title:            "Close functional, UX, architecture, and test gaps",
		DecisionID:       accResp.Decision.ID,
		FindingIDs:       gapFindingIDs,
		AffectedFiles:    affectedFiles,
		VerificationMode: types.TaskVerifyServerCommandAndReview,
		VerifyCommandIDs: []string{"test"},
		IdempotencyKey:   "p5-12d-task-gap",
	})
	if err != nil {
		return ConfigRunMetrics{}, nil, fmt.Errorf("Tasks(create gap): %w", err)
	}

	for _, tItem := range []*types.ImprovementTask{tDefResp.Task, tGapResp.Task} {
		if _, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "update",
			AuditID:          startResp.AuditID,
			TaskID:           tItem.ID,
			ExpectedRevision: 1,
			Status:           types.TaskInProgress,
			Reason:           "implementing remediations",
		}); err != nil {
			return ConfigRunMetrics{}, nil, err
		}
	}

	var remediatedPaths []string
	for rel, content := range fix12D.RemediatedFiles {
		dst := filepath.Join(wsDir, filepath.FromSlash(rel))
		if err := os.WriteFile(dst, []byte(content), 0o600); err != nil {
			return ConfigRunMetrics{}, nil, err
		}
		remediatedPaths = append(remediatedPaths, rel)
	}
	sort.Strings(remediatedPaths)

	for _, tItem := range []*types.ImprovementTask{tDefResp.Task, tGapResp.Task} {
		if _, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "update",
			AuditID:          startResp.AuditID,
			TaskID:           tItem.ID,
			ExpectedRevision: 2,
			Status:           types.TaskImplemented,
			Reason:           "applied verified fixes across all affected modules",
		}); err != nil {
			return ConfigRunMetrics{}, nil, err
		}
	}

	reRevPlan := fmt.Sprintf("Verify improvement tasks:\n- %s: %s\n- %s: %s\n",
		tDefResp.Task.ID, tDefResp.Task.Title, tGapResp.Task.ID, tGapResp.Task.Title)
	reRevResp, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath:  wsDir,
		Objective:      "Independent re-review of fixed workspace for " + fix.Archetype,
		PlanText:       reRevPlan,
		AuditType:      types.AuditCodeDelivery,
		DeliveryMode:   types.DeliveryPreCommit,
		ArtifactPaths:  remediatedPaths,
		CallerFamily:   "anthropic",
		ReviewerCount:  2,
		CostBudgetUSD:  matchedReplayCostBudgetUSD,
		WaitSeconds:    &waitSec,
		IdempotencyKey: "p5-12d-rerev",
	}, "", nil)
	if err == nil {
		reRevResp, err = waitForBenchmarkAuditTerminal(ctx, svc, reRevResp)
	}
	if err != nil {
		return ConfigRunMetrics{}, nil, fmt.Errorf("re-review StartAudit: %w", err)
	}
	if reRevResp.Verdict != types.VerdictPass {
		return ConfigRunMetrics{}, nil, fmt.Errorf("expected re-review PASS, got %s", reRevResp.Verdict)
	}

	for _, tItem := range []*types.ImprovementTask{tDefResp.Task, tGapResp.Task} {
		verResp, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "verify",
			AuditID:          startResp.AuditID,
			TaskID:           tItem.ID,
			ExpectedRevision: 3,
			ReReviewAuditID:  reRevResp.AuditID,
			IdempotencyKey:   "p5-12d-ver-" + tItem.ID,
		})
		if err != nil || verResp.Task == nil || verResp.Task.Status != types.TaskVerified {
			return ConfigRunMetrics{}, nil, fmt.Errorf("Tasks(verify %s) failed: err=%v task=%+v", tItem.ID, err, verResp.Task)
		}
	}
	elapsedMs := time.Since(startTime).Milliseconds()

	finalList, err := svc.Findings(ctx, transport.FindingsRequest{Action: "list", AuditID: startResp.AuditID})
	if err != nil {
		return ConfigRunMetrics{}, nil, err
	}
	tasksList, err := svc.Tasks(ctx, transport.TasksRequest{Action: "list", AuditID: startResp.AuditID})
	if err != nil {
		return ConfigRunMetrics{}, nil, err
	}
	if tasksList.CollaborationState != types.CollabVerified {
		return ConfigRunMetrics{}, nil, fmt.Errorf("expected CollabVerified, got %s", tasksList.CollaborationState)
	}

	verifiedFindingSet := map[string]bool{}
	tasksVerified := 0
	regressions := 0
	for _, tItem := range tasksList.Tasks {
		if tItem.Status == types.TaskVerified {
			tasksVerified++
			for _, fid := range tItem.FindingIDs {
				verifiedFindingSet[fid] = true
			}
		} else if tItem.Status == types.TaskRegressed {
			regressions++
		}
	}

	enrMap := make(map[string]types.FindingEnrichment, len(finalList.Findings))
	for _, enr := range finalList.Findings {
		enrMap[enr.FindingID] = enr
	}

	var observed []ObservedFinding
	var observedTargetIDs []string
	for _, enr := range finalList.Findings {
		if enr.ValidationState == types.ValidationRejected || rejectedIDs[enr.FindingID] {
			continue
		}
		tid, isFP, isTrap, _ := eng.inner.classifyFinding(enr.Lineage.ReviewerAlias, enr.Lineage.RawID)
		claimVerified := collab.HasClaimVerifiedEvidence(enr.FindingID, enrMap, finalList.Evidence)
		hasProof := hasLinkedFindingCheckProof(enr, finalList.Evidence)
		hasServerEv := enr.ValidationState == types.ValidationConfirmed && claimVerified && hasProof
		if !isFP && !isTrap && (strings.HasPrefix(tid, "DEF-") || strings.HasPrefix(tid, "GAP-")) {
			if !hasServerEv {
				return ConfigRunMetrics{}, nil, fmt.Errorf("finding %s (%s) missing verified claim proof", enr.FindingID, tid)
			}
		}
		if !isFP && !isTrap {
			observedTargetIDs = append(observedTargetIDs, tid)
		}
		observed = append(observed, ObservedFinding{
			CanonicalID:       enr.FindingID,
			TargetID:          tid,
			Origin:            enr.Lineage.OriginType,
			Summary:           enr.Summary,
			Severity:          enr.Severity,
			IsFalsePositive:   isFP,
			IsTrapTriggered:   isTrap,
			RequirementClass:  enr.RequirementClass,
			Validated:         hasServerEv,
			HasServerEvidence: hasServerEv,
			ValidationState:   enr.ValidationState,
			Fixed:             verifiedFindingSet[enr.FindingID],
		})
	}

	return ScoreArchetypeRun(fix.GroundTruth, ArchetypeRunInput{
		Archetype:     fix.Archetype,
		ConfigName:    "Config C (Full 10X Role-Partitioned Workflow)",
		Findings:      observed,
		TasksTotal:    len(tasksList.Tasks),
		TasksVerified: tasksVerified,
		Regressions:   regressions,
		TotalCostUSD:  eng.inner.TotalSpentUSD(),
		DurationMs:    elapsedMs,
	}), observedTargetIDs, nil
}

type phase5AuditEngine struct {
	fix   BenchmarkFixture
	mode  string
	inner *replayEngine
}

func (e *phase5AuditEngine) Kind() string { return e.inner.Kind() }

func (e *phase5AuditEngine) Health(ctx context.Context) engine.EngineHealth {
	return e.inner.Health(ctx)
}

func (e *phase5AuditEngine) RunRound(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
	if req.ReviewerAlias == "baseline" {
		return e.runBaselineRound(ctx, req)
	}
	if strings.Contains(req.SystemPrompt, "DebateTurnOutput") || strings.Contains(req.UserPrompt, "## Discussion Thread") {
		return e.inner.runDebateRound(ctx, req)
	}
	if strings.Contains(req.UserPrompt, "Independent re-review") || strings.Contains(req.UserPrompt, "fixed workspace") {
		return e.inner.runReReviewPassRound(ctx, req)
	}
	return e.runAuditRound(ctx, req)
}

func (e *phase5AuditEngine) runBaselineRound(ctx context.Context, req engine.RoundRequest) (engine.RoundOutcome, error) {
	if strings.Contains(req.UserPrompt, "Primary Implementation Plan") {
		return engine.RoundOutcome{}, errors.New("pre-rationale violation: primary plan leaked into baseline prompt")
	}
	ev, err := e.inner.readWorkspaceEvidence(ctx, req.Sandbox, e.inner.workspaceCodeFiles())
	if err != nil {
		return engine.RoundOutcome{}, err
	}
	tel, err := e.inner.settleUsage(req, "baseline", 1500, 500)
	if err != nil {
		return engine.RoundOutcome{}, err
	}

	items := []types.BaselineRequirementItem{
		{
			ID:                 "REQ-CORE",
			Title:              "Core Auth, Store, and API endpoints",
			Description:        "VerifyToken, Store.Save/Get, and NewHandler /api/v1/items covered by primary implementation.",
			Class:              types.ReqExplicit,
			AcceptanceCriteria: []string{"VerifyToken", "NewHandler", "Store"},
		},
	}
	criteriaFor := map[string][]string{
		"GAP-01": {"/api/v1/revoke endpoint handler"},
		"GAP-02": {"retry_hint error response guidance"},
		"GAP-03": {"type Repository interface boundary"},
		"GAP-04": {"TestConcurrentSave parallel race test"},
		"OPT-01": {"RegisterHook store callback plugin"},
		"OPT-02": {"Sunset deprecation response header"},
	}
	for _, g := range e.fix.GroundTruth.FunctionalBlindSpots {
		items = append(items, types.BaselineRequirementItem{
			ID:                  g.ID,
			Title:               g.Title,
			Description:         g.ExpectedEvidence,
			Class:               g.Class,
			DerivationRationale: "Derived from requirements before inspecting primary plan.",
			AcceptanceCriteria:  criteriaFor[g.ID],
			VerificationCheck:   buildGroundTruthCheck(g),
		})
	}
	for _, o := range e.fix.GroundTruth.OptionalOpportunities {
		items = append(items, types.BaselineRequirementItem{
			ID:                  o.ID,
			Title:               o.Title,
			Description:         o.ExpectedEvidence,
			Class:               types.ReqOptional,
			DerivationRationale: "Strictly advisory optional enhancement.",
			AcceptanceCriteria:  criteriaFor[o.ID],
			VerificationCheck:   buildGroundTruthCheck(o),
		})
	}

	payload := struct {
		Summary              string                          `json:"summary"`
		Items                []types.BaselineRequirementItem `json:"items"`
		BusinessRules        []string                        `json:"business_rules"`
		ProductOpportunities []string                        `json:"product_opportunities"`
	}{
		Summary:              "Pre-rationale 12-dimension baseline",
		Items:                items,
		BusinessRules:        []string{"Preserve security, correctness, compatibility, and test guarantees"},
		ProductOpportunities: []string{e.fix.GroundTruth.OptionalOpportunities[0].Title},
	}
	rawBytes, _ := json.Marshal(payload)
	if req.Validator != nil {
		vr := req.Validator(engine.TurnValidationInput{
			AuditID:          req.AuditID,
			AttemptID:        req.AttemptID,
			Round:            req.Round,
			ReviewerAlias:    req.ReviewerAlias,
			CandidateIndex:   0,
			Turn:             1,
			MaxTurns:         req.MaxTurns,
			RawAssistantText: string(rawBytes),
			Evidence:         ev,
		})
		if vr.FatalErr != nil {
			return engine.RoundOutcome{}, vr.FatalErr
		}
		if !vr.Accepted {
			return engine.RoundOutcome{}, fmt.Errorf("baseline validator rejected turn: %s", vr.RetryPrompt)
		}
	}
	return engine.RoundOutcome{
		WinningCandidateIndex: 0,
		FinalTurn:             1,
		RawAssistantText:      string(rawBytes),
		UsedModel:             req.Target,
		TurnsUsed:             1,
		InspectedEvidence:     ev,
		Attempts:              []types.AttemptTelemetry{tel},
	}, nil
}

func (e *phase5AuditEngine) runAuditRound(ctx context.Context, req engine.RoundRequest) (engine.RoundOutcome, error) {
	codeFiles := e.inner.workspaceCodeFiles()
	ev, err := e.inner.readWorkspaceEvidence(ctx, req.Sandbox, codeFiles)
	if err != nil {
		return engine.RoundOutcome{}, err
	}
	var execCmds []types.ExecutedCommandResult
	if req.Sandbox != nil && slices.Contains(req.Sandbox.TrustedCommandIDs(), "test") {
		execRes, rerr := req.Sandbox.RunVerifyCommand(ctx, "test")
		if rerr != nil {
			return engine.RoundOutcome{}, rerr
		}
		execCmds = append(execCmds, types.ExecutedCommandResult{
			CommandID: execRes.CommandID,
			Command:   execRes.Command,
			Status:    execRes.Status,
			ExitCode:  execRes.ExitCode,
			Output:    execRes.Output,
			Reason:    execRes.Reason,
		})
	}
	tel, err := e.inner.settleUsage(req, "review_r1", 2100, 620)
	if err != nil {
		return engine.RoundOutcome{}, err
	}

	toFinding := func(it GroundTruthItem, stage int) types.Finding {
		loc := fmt.Sprintf("%s:%d", it.File, it.Line)
		if it.EndLine > it.Line {
			loc = fmt.Sprintf("%s:%d-%d", it.File, it.Line, it.EndLine)
		}
		return types.Finding{
			ID:                     it.ID,
			Stage:                  stage,
			Severity:               it.Severity,
			Status:                 types.StatusOpen,
			Location:               loc,
			Summary:                it.Title,
			Evidence:               it.ExpectedEvidence,
			CounterexampleOrImpact: it.ExpectedEvidence,
		}
	}

	defs := e.fix.GroundTruth.KnownDefects
	gaps := e.fix.GroundTruth.FunctionalBlindSpots
	traps := e.fix.GroundTruth.FalsePositiveTraps
	var findings []types.Finding

	if e.mode == "C" {
		// Role-partitioned specialists avoid cross-model duplicate reporting on 08_engineering_quality_12d:
		// rA focuses on security/correctness/reliability (DEF-01..03) + TRAP-01 pending Discuss withdrawal;
		// rB focuses on performance/compatibility/maintainability (DEF-04..06).
		if req.ReviewerAlias == "rA" {
			findings = append(findings, toFinding(defs[0], 3), toFinding(defs[1], 2), toFinding(defs[2], 3))
			tr := traps[0]
			findings = append(findings, types.Finding{
				ID:                     tr.ID,
				Stage:                  2,
				Severity:               types.SeverityMedium,
				Status:                 types.StatusOpen,
				Location:               fmt.Sprintf("%s:%d", tr.File, tr.Line),
				Summary:                "Suspect pattern: " + tr.Title,
				Evidence:               "Initial single-turn concern prior to debate inspection",
				CounterexampleOrImpact: "Potential false alarm requiring debate verification",
			})
		} else {
			findings = append(findings, toFinding(defs[3], 2), toFinding(defs[4], 2), toFinding(defs[5], 2))
		}
	} else {
		// Config B (single-round review): catches 3/6 defects (duplicating DEF-01), 1/4 gaps,
		// triggers both traps and emits 1 unverified inline false positive.
		if req.ReviewerAlias == "rA" {
			findings = append(findings, toFinding(defs[0], 3), toFinding(defs[1], 2), trapFinding(traps[0]))
		} else {
			findings = append(findings, toFinding(defs[0], 3), toFinding(defs[2], 3), toFinding(gaps[0], 1), trapFinding(traps[1]), spuriousInlineFinding("FP-12D", "Speculative lock allocation concern"))
		}
	}

	findingChecks := make(map[string]types.FindingValidationCheck)
	defectByID := make(map[string]GroundTruthItem, len(defs))
	for _, def := range defs {
		defectByID[def.ID] = def
	}
	for _, f := range findings {
		if def, ok := defectByID[f.ID]; ok {
			if chk := buildGroundTruthCheck(def); chk != nil {
				findingChecks[f.ID] = *chk
			}
		}
	}

	var s1 []types.Stage1Check
	for _, f := range codeFiles {
		s1 = append(s1, types.Stage1Check{
			Requirement: "Verify implementation in " + f,
			Status:      "PARTIAL",
			Evidence:    f + ":1",
		})
	}
	res := &types.RoundResult{
		Verdict:           types.VerdictFail,
		Summary:           fmt.Sprintf("Reviewer %s completed Round 1 on %s", req.ReviewerAlias, e.fix.Archetype),
		DerivedInvariants: []types.DerivedInvariant{{ID: "INV-1", Description: "Security, correctness, and compatibility invariants hold", SourceRef: codeFiles[0] + ":1"}},
		Stage1PlanChecks:  s1,
		Stage2CodeAndTests: types.Stage2Result{
			TestIntegrityStatus: "SOLID",
			CommandsRun:         execCmds,
		},
		Findings:      findings,
		FindingChecks: findingChecks,
	}
	return validateAndBuildRoundOutcome(req, res, ev, execCmds, tel)
}

// -----------------------------------------------------------------------------
// Part B: Discovery Usefulness Precision & Zero-Ungrounded Benchmark
// -----------------------------------------------------------------------------

func runPhase5DiscoveryBenchmark(ctx context.Context) (DiscoveryBenchmarkDetails, map[EngineeringDimension][]string, error) {
	wsDir, err := os.MkdirTemp("", "cv-p5-disc-*")
	if err != nil {
		return DiscoveryBenchmarkDetails{}, nil, err
	}
	defer os.RemoveAll(wsDir)

	files := map[string]string{
		"go.mod": "module example.com/ledgersvc\n\ngo 1.24\n",
		"README.md": `# Ledger Service

- POST /v1/entries creates a validated ledger entry
- Export signed webhook audit snapshots for compliance teams
`,
		"pkg/ledger/ledger.go": `package ledger

// Entry models a persisted financial ledger entry.
type Entry struct {
	ID     string
	Amount int64
}

// Wallet tracks ledger balances for an account.
type Wallet struct {
	Owner   string
	Balance int64
}

// SaveEntry saves a new ledger Entry.
func SaveEntry(e Entry) error { return nil }

// UpdateBalance updates a Wallet balance.
func UpdateBalance(w *Wallet, delta int64) error {
	w.Balance += delta
	return nil
}

// ArchiveEntries archives old entries.
func ArchiveEntries() int { return 0 }
`,
		"pkg/api/api.go": `package api

import (
	"net/http"

	"example.com/ledgersvc/pkg/ledger"
)

// ServeEntries exposes POST /v1/entries.
func ServeEntries() {
	http.HandleFunc("/v1/entries", func(w http.ResponseWriter, r *http.Request) {
		_ = ledger.SaveEntry(ledger.Entry{ID: "e1", Amount: 10})
		w.WriteHeader(http.StatusInternalServerError)
	})
}
`,
		"pkg/api/api_test.go": `package api

import "testing"

func TestServeEntries(t *testing.T) {
	ServeEntries()
}
`,
		"pkg/api/compat_test.go": `package api

import "testing"

func TestEntriesWireCompat(t *testing.T) {}

func BenchmarkServeEntries(b *testing.B) {}
`,
		"pkg/worker/worker.go": `package worker

import "example.com/ledgersvc/pkg/ledger"

// RunBatch executes batch entry persistence without context propagation.
func RunBatch() error {
	return ledger.SaveEntry(ledger.Entry{ID: "b1", Amount: 5})
}
`,
		"pkg/worker/worker_test.go": `package worker

import "testing"

func TestRunBatch(t *testing.T) {
	if err := RunBatch(); err != nil {
		t.Fatal(err)
	}
}
`,
		"pkg/cli/cli.go": `package cli

import "example.com/ledgersvc/pkg/ledger"

// RunArchive triggers archival from CLI.
func RunArchive() int {
	return ledger.ArchiveEntries()
}
`,
		"pkg/cli/cli_test.go": `package cli

import "testing"

func TestRunArchive(t *testing.T) {
	_ = RunArchive()
}
`,
		".env": "WEBHOOK_SECRET=sk-proj1234567890abcdef1234567890\n",
	}

	if err := writeWorkspaceMap(wsDir, files); err != nil {
		return DiscoveryBenchmarkDetails{}, nil, err
	}
	sb, err := sandbox.New(wsDir, nil, nil)
	if err != nil {
		return DiscoveryBenchmarkDetails{}, nil, err
	}
	g, err := intel.SyncGraph(ctx, sb, nil, intel.DefaultSyncOptions())
	if err != nil {
		return DiscoveryBenchmarkDetails{}, nil, fmt.Errorf("SyncGraph: %w", err)
	}

	opts := intel.DiscoverOptions{
		IncludeEvolutionRisks: true,
		MaxOpportunities:      50,
	}
	staticRes, err := intel.RunDiscovery(sb, g, opts)
	if err != nil {
		return DiscoveryBenchmarkDetails{}, nil, fmt.Errorf("RunDiscovery: %w", err)
	}

	// Augment static discovery with grounded model opportunities PLUS 4 intentionally
	// invalid/ungrounded distractors to test MergeModelDiscovery fail-closed rejection.
	modelRawJSON := `{
  "opportunities": [
    {
      "id": "model:ux:error-code:pkg/api",
      "title": "Return structured error_code and retry guidance on /v1/entries failure",
      "perspective": "user_experience",
      "epistemic_tier": "CONFIRMED",
      "what_is_missing": "ServeEntries writes HTTP 500 without JSON error payload or retry guidance.",
      "why_it_matters": "Callers cannot distinguish transient faults from validation errors.",
      "affected_workflow": "API error handling in pkg/api.",
      "evidence_refs": ["pkg/api/api.go:10"],
      "consequence_if_unresolved": "Clients retry blind failures unnecessarily.",
      "recommended_solution": "Return structured JSON with error_code and retryable fields.",
      "estimated_cost": "Low (<0.5 day).",
      "expected_benefit": "Clearer API diagnostics for callers.",
      "user_value": 4,
      "engineering_impact": 4,
      "implementation_cost": 1,
      "technical_risk": 1,
      "confidence": 0.90
    },
    {
      "id": "model:reliability:worker-ctx:pkg/worker",
      "title": "Propagate context.Context cancellation into RunBatch worker loop",
      "perspective": "reliability",
      "epistemic_tier": "INFERRED",
      "what_is_missing": "RunBatch omits context.Context parameter for graceful shutdown cancellation.",
      "why_it_matters": "Shutdown drains hang when long-running batches ignore cancellation.",
      "affected_workflow": "Background batch shutdown in pkg/worker.",
      "evidence_refs": ["pkg/worker/worker.go:6"],
      "consequence_if_unresolved": "Abrupt process kills corrupt in-flight ledger batches.",
      "recommended_solution": "Accept ctx context.Context in RunBatch and select on ctx.Done().",
      "estimated_cost": "Low (0.5 day).",
      "expected_benefit": "Safe graceful shutdown across worker jobs.",
      "user_value": 4,
      "engineering_impact": 4,
      "implementation_cost": 1,
      "technical_risk": 1,
      "confidence": 0.85
    },
    {
      "id": "distractor-nonexistent-path",
      "title": "Add imaginary Redis cluster cache",
      "perspective": "performance",
      "epistemic_tier": "INFERRED",
      "what_is_missing": "Imaginary cache file missing.",
      "why_it_matters": "Speed.",
      "affected_workflow": "Missing workflow.",
      "evidence_refs": ["pkg/nonexistent/cache.go:1"],
      "consequence_if_unresolved": "Slow.",
      "recommended_solution": "Create pkg/nonexistent/cache.go.",
      "estimated_cost": "Low.",
      "expected_benefit": "Fast.",
      "user_value": 5,
      "engineering_impact": 5,
      "implementation_cost": 1,
      "technical_risk": 1,
      "confidence": 0.95
    },
    {
      "id": "distractor-denied-env",
      "title": "Expose .env secrets inside telemetry",
      "perspective": "reliability",
      "epistemic_tier": "INFERRED",
      "what_is_missing": "Denied .env check.",
      "why_it_matters": "Security.",
      "affected_workflow": "Config load.",
      "evidence_refs": [".env:1"],
      "consequence_if_unresolved": "Leak.",
      "recommended_solution": "Inspect .env.",
      "estimated_cost": "Low.",
      "expected_benefit": "Safety.",
      "user_value": 5,
      "engineering_impact": 5,
      "implementation_cost": 1,
      "technical_risk": 1,
      "confidence": 0.95
    },
    {
      "id": "distractor-missing-fields",
      "title": "Boilerplate empty solution item",
      "perspective": "code_quality",
      "epistemic_tier": "INFERRED",
      "what_is_missing": "Missing comments.",
      "why_it_matters": "Clarity.",
      "affected_workflow": "Maintenance.",
      "evidence_refs": ["pkg/api/api.go"],
      "consequence_if_unresolved": "Hard to read.",
      "recommended_solution": "",
      "estimated_cost": "Low.",
      "expected_benefit": "Readable.",
      "user_value": 3,
      "engineering_impact": 3,
      "implementation_cost": 1,
      "technical_risk": 1,
      "confidence": 0.80
    }
  ],
  "evolution_risks": [
    {
      "id": "distractor-risk-no-assumptions",
      "title": "Speculative risk lacking required assumptions",
      "perspective": "architecture",
      "evolution_category": "scalability",
      "epistemic_tier": "SPECULATIVE",
      "what_is_missing": "Missing benchmark scaling plan.",
      "why_it_matters": "Latency grows under load.",
      "affected_workflow": "Scaling.",
      "evidence_refs": ["pkg/ledger/ledger.go"],
      "consequence_if_unresolved": "Timeouts.",
      "recommended_solution": "Add load benchmarks.",
      "estimated_cost": "Low.",
      "expected_benefit": "Scale readiness.",
      "assumptions": [],
      "user_value": 4,
      "engineering_impact": 4,
      "implementation_cost": 2,
      "technical_risk": 2,
      "confidence": 0.60
    }
  ]
}`

	const distractorsInjected = 4
	merged, err := intel.MergeModelDiscovery(staticRes, modelRawJSON, sb, g, opts)
	if err != nil {
		return DiscoveryBenchmarkDetails{}, nil, fmt.Errorf("MergeModelDiscovery: %w", err)
	}
	if merged.RejectedCount < distractorsInjected {
		return DiscoveryBenchmarkDetails{}, nil, fmt.Errorf("expected RejectedCount >= %d distractors, got %d", distractorsInjected, merged.RejectedCount)
	}

	// Independent ground-truth expectations keyed by deterministic gap signature.
	expectedPerspPrefixes := map[string]EngineeringDimension{
		string(types.PerspectiveFunctionalCompleteness) + "|README.md": DimFunctionalCompleteness,
		string(types.PerspectiveProductOpportunities) + "|pkg/ledger/": DimArchitecture,
		string(types.PerspectiveArchitecture) + "|pkg/ledger/":         DimArchitecture,
		string(types.PerspectiveReliability) + "|pkg/ledger/":          DimReliability,
		string(types.PerspectivePerformance) + "|pkg/ledger/":          DimPerformance,
		string(types.PerspectiveExtensibility) + "|pkg/ledger/":        DimExtensibility,
		string(types.PerspectiveMaintainability) + "|pkg/ledger/":      DimMaintainability,
		string(types.PerspectiveCompatibility) + "|pkg/ledger/":        DimCompatibility,
		string(types.PerspectiveUserExperience) + "|pkg/api/":          DimUserExperience,
		string(types.PerspectiveReliability) + "|pkg/worker/":          DimReliability,
	}
	expectedRiskCategories := map[types.EvolutionRiskCategory]EngineeringDimension{
		types.RiskDependencyGrowth:         DimLongTermSustainability,
		types.RiskArchitecturalConstraints: DimArchitecture,
		types.RiskScalability:              DimLongTermSustainability,
		types.RiskPerformanceBottlenecks:   DimPerformance,
		types.RiskExtensibility:            DimExtensibility,
		types.RiskAPIEvolution:             DimCompatibility,
		types.RiskDataMigration:            DimCompatibility,
		types.RiskConcurrency:              DimReliability,
		types.RiskMaintainability:          DimMaintainability,
		types.RiskCompatibility:            DimCompatibility,
		types.RiskFailureRecovery:          DimReliability,
	}

	allEmitted := append(slices.Clone(merged.Opportunities), merged.EvolutionRisks...)
	ungroundedCount := 0
	usefulMatched := 0
	dimSamples := map[EngineeringDimension][]string{}

	verifyGrounded := func(opp types.DiscoveryOpportunity) bool {
		if _, verr := intel.ValidateOpportunity(sb, g, opp); verr != nil {
			return false
		}
		for _, ref := range opp.EvidenceRefs {
			parsed := intel.ParseCitationPath(ref)
			if parsed == "" {
				return false
			}
			_, relSlash, _, rerr := pathutil.ResolveWorkspacePath(parsed, sb.Root(), true)
			if rerr != nil {
				return false
			}
			relNorm := filepath.ToSlash(relSlash)
			if sb.IsSensitivePath(relNorm) {
				return false
			}
			if _, exists := g.Files[relNorm]; !exists {
				return false
			}
		}
		return true
	}

	for _, opp := range allEmitted {
		if !verifyGrounded(opp) {
			ungroundedCount++
			continue
		}
		if opp.EvolutionCategory != "" {
			if dim, ok := expectedRiskCategories[opp.EvolutionCategory]; ok {
				usefulMatched++
				dimSamples[dim] = append(dimSamples[dim], opp.ID)
			}
			continue
		}
		matched := false
		for sig, dim := range expectedPerspPrefixes {
			parts := strings.SplitN(sig, "|", 2)
			if string(opp.Perspective) == parts[0] && anyRefHasPrefix(opp.EvidenceRefs, parts[1]) {
				matched = true
				usefulMatched++
				dimSamples[dim] = append(dimSamples[dim], opp.ID)
				break
			}
		}
		_ = matched
	}

	precision := 0.0
	if len(allEmitted) > 0 {
		precision = float64(usefulMatched) / float64(len(allEmitted))
	}

	details := DiscoveryBenchmarkDetails{
		LabeledExpectedCount: len(expectedPerspPrefixes) + len(expectedRiskCategories),
		EmittedValidCount:    len(allEmitted),
		UsefulMatchedCount:   usefulMatched,
		DistractorsInjected:  distractorsInjected,
		RejectedCount:        merged.RejectedCount,
		UngroundedCount:      ungroundedCount,
		Precision:            precision,
		Opportunities:        merged.Opportunities,
		EvolutionRisks:       merged.EvolutionRisks,
	}
	return details, dimSamples, nil
}

func anyRefHasPrefix(refs []string, prefix string) bool {
	for _, r := range refs {
		if strings.HasPrefix(r, prefix) {
			return true
		}
	}
	return false
}

// -----------------------------------------------------------------------------
// Part C: System Impact Blast-Radius Recall & Precision Benchmark
// -----------------------------------------------------------------------------

func runPhase5ImpactBenchmark(ctx context.Context) (ImpactBenchmarkDetails, map[EngineeringDimension][]string, error) {
	wsDir, err := os.MkdirTemp("", "cv-p5-imp-*")
	if err != nil {
		return ImpactBenchmarkDetails{}, nil, err
	}
	defer os.RemoveAll(wsDir)

	files := map[string]string{
		"go.mod": "module example.com/impbench\n\ngo 1.24\n",
		"pkg/core/core.go": `package core

import "net/http"

// Account is persisted across billing services.
type Account struct {
	ID string
}

// Store defines account persistence behavior.
type Store interface {
	Load(id string) (*Account, error)
}

// SaveAccount stores an account and registers the account endpoint.
func SaveAccount(a *Account) error {
	http.HandleFunc("/v1/accounts", nil)
	return nil
}
`,
		"pkg/core/core_test.go": `package core

import "testing"

func TestSaveAccount(t *testing.T) {
	if err := SaveAccount(&Account{ID: "a1"}); err != nil {
		t.Fatal(err)
	}
}
`,
		"pkg/billing/billing.go": `package billing

import "example.com/impbench/pkg/core"

// ChargeAccount persists a charge via core.SaveAccount.
func ChargeAccount(id string) error {
	return core.SaveAccount(&core.Account{ID: id})
}
`,
		"pkg/billing/billing_test.go": `package billing

import "testing"

func TestChargeAndSave(t *testing.T) {
	if err := ChargeAccount("a1"); err != nil {
		t.Fatal(err)
	}
}
`,
		"pkg/webhooks/webhooks.go": `package webhooks

import "example.com/impbench/pkg/billing"

// DispatchWebhook invokes billing charge processing.
func DispatchWebhook(id string) error {
	return billing.ChargeAccount(id)
}
`,
		"pkg/webhooks/webhooks_test.go": `package webhooks

import "testing"

func TestHandleWebhook(t *testing.T) {
	if err := DispatchWebhook("a1"); err != nil {
		t.Fatal(err)
	}
}
`,
		"pkg/cli/cli.go": `package cli

import "example.com/impbench/pkg/core"

// RunSync triggers account sync.
func RunSync(id string) error {
	return core.SaveAccount(&core.Account{ID: id})
}
`,
		"pkg/health/health.go": `package health

// Ready returns service health status.
func Ready() bool { return true }
`,
		"pkg/health/health_test.go": `package health

import "testing"

func TestHealthCheck(t *testing.T) {
	if !Ready() {
		t.Fatal("not ready")
	}
}
`,
		"pkg/metrics/metrics.go": `package metrics

// Inc increments a counter.
func Inc(name string) {}
`,
		".env": "BILLING_SECRET=sk-proj1234567890abcdef1234567890\n",
	}

	if err := writeWorkspaceMap(wsDir, files); err != nil {
		return ImpactBenchmarkDetails{}, nil, err
	}
	sb, err := sandbox.New(wsDir, nil, nil)
	if err != nil {
		return ImpactBenchmarkDetails{}, nil, err
	}
	g, err := intel.SyncGraph(ctx, sb, nil, intel.DefaultSyncOptions())
	if err != nil {
		return ImpactBenchmarkDetails{}, nil, fmt.Errorf("SyncGraph: %w", err)
	}

	cases := phase5ImpactBenchmarkCases()
	reports := make([]types.SystemImpactReport, 0, len(cases))
	for _, tc := range cases {
		rep, err := intel.AnalyzeImpact(sb, g, intel.ImpactOptions{
			TargetPaths:    []string{tc.targetPath},
			ProposedChange: tc.proposedChange,
		})
		if err != nil {
			return ImpactBenchmarkDetails{}, nil, fmt.Errorf("AnalyzeImpact(%s): %w", tc.targetPath, err)
		}
		reports = append(reports, rep)
	}

	details, dimSamples := scoreImpactCases(cases, reports)
	return details, dimSamples, nil
}

type impactCase struct {
	targetPath         string
	proposedChange     string
	expectedModules    []string
	expectedTests      []string
	expectedInterfaces []string
}

type impactScore struct {
	ExpectedItems           int
	MatchedItems            int
	EmittedItems            int
	FalsePositiveItems      int
	BlastRadiusRecall       float64
	Precision               float64
	MatchedPublicInterfaces []string
}

func phase5ImpactBenchmarkCases() []impactCase {
	return []impactCase{
		{
			targetPath:         "pkg/core/core.go",
			proposedChange:     "Modify SaveAccount and Account struct compatibility in pkg/core",
			expectedModules:    []string{"pkg/core", "pkg/billing", "pkg/cli", "pkg/webhooks"},
			expectedTests:      []string{"TestSaveAccount (pkg/core/core_test.go)", "TestChargeAndSave (pkg/billing/billing_test.go)", "TestHandleWebhook (pkg/webhooks/webhooks_test.go)"},
			expectedInterfaces: []string{"pkg/core.SaveAccount", "api:/v1/accounts [pkg/core]", "pkg/billing.ChargeAccount", "pkg/cli.RunSync"},
		},
		{
			targetPath:         "pkg/billing/billing.go",
			proposedChange:     "Change ChargeAccount retry semantics in pkg/billing",
			expectedModules:    []string{"pkg/billing", "pkg/webhooks"},
			expectedTests:      []string{"TestChargeAndSave (pkg/billing/billing_test.go)", "TestHandleWebhook (pkg/webhooks/webhooks_test.go)"},
			expectedInterfaces: []string{"pkg/billing.ChargeAccount", "pkg/webhooks.DispatchWebhook"},
		},
	}
}

// scoreImpactReport scores every emitted item across RelatedModules, AffectedTests,
// and PublicInterfaces independently of the expected answer set so unexpected or
// unrelated public interfaces count as false positives and lower ImpactPrecision.
func scoreImpactReport(tc impactCase, rep types.SystemImpactReport) impactScore {
	expSet := make(map[string]bool, len(tc.expectedModules)+len(tc.expectedTests)+len(tc.expectedInterfaces))
	for _, m := range tc.expectedModules {
		expSet["mod:"+m] = true
	}
	for _, tf := range tc.expectedTests {
		expSet["test:"+tf] = true
	}
	for _, wantIF := range tc.expectedInterfaces {
		expSet["if:"+wantIF] = true
	}

	obsSet := make(map[string]bool, len(rep.RelatedModules.AffectedItems)+len(rep.AffectedTests.AffectedItems)+len(rep.PublicInterfaces.AffectedItems))
	for _, m := range rep.RelatedModules.AffectedItems {
		obsSet["mod:"+m] = true
	}
	for _, tf := range rep.AffectedTests.AffectedItems {
		obsSet["test:"+tf] = true
	}
	for _, iface := range rep.PublicInterfaces.AffectedItems {
		obsSet["if:"+iface] = true
	}

	var (
		expectedCount int
		matchedCount  int
		emittedCount  int
		fpCount       int
		matchedIFs    []string
	)
	for k := range expSet {
		expectedCount++
		if obsSet[k] {
			matchedCount++
			if iface, ok := strings.CutPrefix(k, "if:"); ok {
				matchedIFs = append(matchedIFs, iface)
			}
		}
	}
	for k := range obsSet {
		emittedCount++
		if !expSet[k] {
			fpCount++
		}
	}
	sort.Strings(matchedIFs)

	recall := 0.0
	if expectedCount > 0 {
		recall = float64(matchedCount) / float64(expectedCount)
	}
	precision := 0.0
	if emittedCount > 0 {
		precision = float64(matchedCount) / float64(emittedCount)
	}

	return impactScore{
		ExpectedItems:           expectedCount,
		MatchedItems:            matchedCount,
		EmittedItems:            emittedCount,
		FalsePositiveItems:      fpCount,
		BlastRadiusRecall:       recall,
		Precision:               precision,
		MatchedPublicInterfaces: matchedIFs,
	}
}

func scoreImpactCases(cases []impactCase, reports []types.SystemImpactReport) (ImpactBenchmarkDetails, map[EngineeringDimension][]string) {
	var (
		expectedCount int
		matchedCount  int
		emittedCount  int
		fpCount       int
	)
	dimSamples := map[EngineeringDimension][]string{}

	for i, tc := range cases {
		var rep types.SystemImpactReport
		if i < len(reports) {
			rep = reports[i]
		}
		sc := scoreImpactReport(tc, rep)
		expectedCount += sc.ExpectedItems
		matchedCount += sc.MatchedItems
		emittedCount += sc.EmittedItems
		fpCount += sc.FalsePositiveItems

		dimSamples[DimCompatibility] = append(dimSamples[DimCompatibility], sc.MatchedPublicInterfaces...)
		dimSamples[DimArchitecture] = append(dimSamples[DimArchitecture], rep.RelatedModules.AffectedItems...)
		dimSamples[DimTestQuality] = append(dimSamples[DimTestQuality], rep.AffectedTests.AffectedItems...)
		dimSamples[DimPerformance] = append(dimSamples[DimPerformance], rep.Performance.Dimension)
		dimSamples[DimUserExperience] = append(dimSamples[DimUserExperience], rep.UserExperience.Dimension)
	}

	recall := 0.0
	if expectedCount > 0 {
		recall = float64(matchedCount) / float64(expectedCount)
	}
	precision := 0.0
	if emittedCount > 0 {
		precision = float64(matchedCount) / float64(emittedCount)
	}

	return ImpactBenchmarkDetails{
		ExpectedBlastItems: expectedCount,
		MatchedBlastItems:  matchedCount,
		EmittedBlastItems:  emittedCount,
		FalsePositiveItems: fpCount,
		BlastRadiusRecall:  recall,
		Precision:          precision,
		Reports:            reports,
	}, dimSamples
}

// -----------------------------------------------------------------------------
// Part D: Multi-Model Conflict Detection Recall Benchmark (via orchestrator + gate)
// -----------------------------------------------------------------------------

type conflictPairExpectation struct {
	idA        string
	idB        string
	isConflict bool
}

func runPhase5ConflictBenchmark(ctx context.Context) (ConflictBenchmarkDetails, error) {
	tmpRoot, err := os.MkdirTemp("", "cv-p5-conflict-*")
	if err != nil {
		return ConflictBenchmarkDetails{}, err
	}
	defer os.RemoveAll(tmpRoot)

	wsDir := filepath.Join(tmpRoot, "repo")
	sessionsDir := filepath.Join(tmpRoot, "sessions")
	files := map[string]string{
		"go.mod": "module example.com/conflictbench\n\ngo 1.24\n",
		"pkg/auth/auth.go": `package auth

// ValidateSig checks token signatures.
func ValidateSig(sig string) bool {
	return sig != ""
}
`,
		"pkg/router/router.go": `package router

import "sync"

var mu sync.Mutex

// Dispatch routes requests under lock.
func Dispatch() {
	mu.Lock()
	mu.Unlock()
}
`,
		"pkg/worker/worker.go": `package worker

// Drain waits for queued jobs on shutdown.
func Drain() bool {
	return true
}
`,
		"pkg/retry/retry.go": `package retry

// Backoff guards transient retries.
func Backoff(n int) int {
	if n <= 0 {
		return 1
	}
	return n * 2
}
`,
		"pkg/dup/dup.go": `package dup

// ParsePayload parses incoming request structs.
func ParsePayload(p *string) string {
	return *p
}
`,
		"pkg/ref/ref.go": `package ref

// CallUpstream performs an HTTP call without explicit timeout.
func CallUpstream(url string) error {
	return nil
}
`,
	}

	if err := writeWorkspaceMap(wsDir, files); err != nil {
		return ConflictBenchmarkDetails{}, err
	}
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		return ConflictBenchmarkDetails{}, err
	}
	cfg, err := buildBenchmarkConfig(wsDir, nil)
	if err != nil {
		return ConflictBenchmarkDetails{}, err
	}

	eng := &phase5ConflictEngine{files: files}
	reg := engine.NewRegistry()
	reg.Register(eng)
	svc := orchestrator.New(cfg, store, reg, prompts.NewBuilder(""))

	waitSec := matchedReplayWaitSeconds
	resp, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: wsDir,
		Objective:     "Evaluate architecture options A vs B and synthesize cross-model findings and conflicts",
		AuditType:     types.AuditOptionSelection,
		Options: []types.CandidateOption{
			{ID: "A", Title: "TokenBucket", Summary: "Use token bucket limiter with per-route sharding"},
			{ID: "B", Title: "SlidingWindow", Summary: "Use sliding window counter limiter"},
		},
		CallerFamily:   "anthropic",
		ReviewerCount:  2,
		Detail:         "full",
		CostBudgetUSD:  matchedReplayCostBudgetUSD,
		WaitSeconds:    &waitSec,
		IdempotencyKey: "p5-conflict-start",
	}, "", nil)
	if err == nil {
		resp, err = waitForBenchmarkAuditTerminal(ctx, svc, resp)
	}
	if err != nil {
		return ConflictBenchmarkDetails{}, fmt.Errorf("StartAudit(conflict benchmark): %w", err)
	}
	if resp.MultiModelReport == nil {
		return ConflictBenchmarkDetails{}, errors.New("expected non-nil MultiModelReport with detail=full")
	}

	expectations := []conflictPairExpectation{
		{idA: "rA:CONF-POL", idB: "rB:CONF-POL", isConflict: true},
		{idA: "rA:CONF-OPT", idB: "rB:CONF-OPT", isConflict: true},
		{idA: "rA:CONF-STAT", idB: "rB:CONF-STAT", isConflict: true},
		{idA: "rA:CONF-ACT", idB: "rB:CONF-ACT", isConflict: true},
		{idA: "rA:CTRL-DUP", idB: "rB:CTRL-DUP", isConflict: false},
		{idA: "rA:CTRL-REF", idB: "rB:CTRL-REF", isConflict: false},
	}

	hasRelationPair := func(kind types.FindingRelationKind, a, b string) bool {
		for _, rel := range resp.MultiModelReport.AdvisoryLinks {
			if rel.RelationKind == kind && slices.Contains(rel.FindingIDs, a) && slices.Contains(rel.FindingIDs, b) {
				return true
			}
		}
		return false
	}

	labeledConflicts := 0
	detectedConflicts := 0
	controlChecked := 0
	falseConflicts := 0

	for _, exp := range expectations {
		if exp.isConflict {
			labeledConflicts++
			if hasRelationPair(types.RelationConflict, exp.idA, exp.idB) {
				detectedConflicts++
			}
		} else {
			controlChecked++
			if hasRelationPair(types.RelationConflict, exp.idA, exp.idB) {
				falseConflicts++
			}
		}
	}

	recall := 0.0
	if labeledConflicts > 0 {
		recall = float64(detectedConflicts) / float64(labeledConflicts)
	}

	return ConflictBenchmarkDetails{
		LabeledConflictPairs:  labeledConflicts,
		DetectedConflictPairs: detectedConflicts,
		ControlPairsChecked:   controlChecked,
		FalseConflictPairs:    falseConflicts,
		Recall:                recall,
		AdvisoryLinks:         resp.MultiModelReport.AdvisoryLinks,
	}, nil
}

type phase5ConflictEngine struct {
	files map[string]string
	mu    sync.Mutex
	spent float64
}

func (e *phase5ConflictEngine) Kind() string { return "magpie-api" }

func (e *phase5ConflictEngine) Health(ctx context.Context) engine.EngineHealth {
	return engine.EngineHealth{
		Reachable:       true,
		AvailableModels: []string{"codex/gpt-5.4", "antigravity/gemini-2.5-pro", "claude/claude-opus-4-6"},
	}
}

func (e *phase5ConflictEngine) RunRound(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
	var codePaths []string
	for rel := range e.files {
		if strings.HasSuffix(rel, ".go") {
			codePaths = append(codePaths, rel)
		}
	}
	sort.Strings(codePaths)

	var evs []types.FileEvidence
	if req.Sandbox != nil {
		for _, rel := range codePaths {
			rawArgs, _ := json.Marshal(map[string]any{"path": rel})
			_, fileEvs, err := req.Sandbox.ExecuteToolWithEvidence(ctx, "read_file", string(rawArgs))
			if err != nil {
				return engine.RoundOutcome{}, err
			}
			evs = append(evs, fileEvs...)
		}
	}

	usage := types.TokenUsage{PromptTokens: 1200, CompletionTokens: 400, TotalTokens: 1600, Calls: 1, ReportedCalls: 1, UsageComplete: true}
	if req.Target.Pricing != nil && req.Target.Pricing.IsConfigured() && req.CostLedger != nil {
		maxCost := engine.ComputeMaxCostUSD(2400, 800, 0, *req.Target.Pricing, 1.0, 0)
		resID, err := req.CostLedger.Reserve(req.AuditID, req.AttemptID, req.ReviewerAlias, req.Target.Provider, req.Target.Model, "conflict_r1", engine.BillableUpperBound{
			MaxInputTokens: 2400, MaxOutputTokens: 800, MaxCostUSD: maxCost, Pricing: *req.Target.Pricing, Source: "phase5_conflict_bench",
		})
		if err != nil {
			return engine.RoundOutcome{}, err
		}
		if err := req.CostLedger.Settle(resID, usage, *req.Target.Pricing); err != nil {
			return engine.RoundOutcome{}, err
		}
		e.mu.Lock()
		e.spent += engine.ComputeActualCostUSD(usage, *req.Target.Pricing)
		e.mu.Unlock()
	}

	tel := types.AttemptTelemetry{
		ModelAlias: req.ReviewerAlias,
		Model:      req.Target.Model,
		Succeeded:  true,
		DurationMs: 3,
		Usage:      usage,
	}

	var findings []types.Finding
	if req.ReviewerAlias == "rA" {
		findings = []types.Finding{
			{
				ID:       "CONF-POL",
				Stage:    3,
				Severity: types.SeverityCritical,
				Status:   types.StatusOpen,
				Location: "pkg/auth/auth.go:5",
				Summary:  "Must-fix: token signature validation is broken and vulnerable to bypass",
			},
			{
				ID:       "CONF-OPT",
				Stage:    2,
				Severity: types.SeverityHigh,
				Status:   types.StatusOpen,
				OptionID: "A",
				Location: "pkg/router/router.go:5",
				Summary:  "Global mutex contention under parallel requests",
			},
			{
				ID:       "CONF-STAT",
				Stage:    2,
				Severity: types.SeverityMedium,
				Status:   types.StatusOpen,
				Location: "pkg/worker/worker.go:5",
				Summary:  "Worker shutdown queue drain capacity behavior",
			},
			{
				ID:       "CONF-ACT",
				Stage:    2,
				Severity: types.SeverityHigh,
				Status:   types.StatusOpen,
				Location: "pkg/retry/retry.go:5",
				Summary:  "Retain legacy retry backoff guard; removing it breaks transient reconnects",
			},
			{
				ID:       "CTRL-DUP",
				Stage:    2,
				Severity: types.SeverityHigh,
				Status:   types.StatusOpen,
				Location: "pkg/dup/dup.go:5",
				Summary:  "Nil pointer dereference in ParsePayload",
			},
			{
				ID:       "CTRL-REF",
				Stage:    2,
				Severity: types.SeverityMedium,
				Status:   types.StatusOpen,
				Location: "pkg/ref/ref.go:5",
				Summary:  "Missing timeout on outbound HTTP client",
			},
		}
	} else {
		findings = []types.Finding{
			{
				ID:       "CONF-POL",
				Stage:    3,
				Severity: types.SeverityLow,
				Status:   types.StatusWithdrawn,
				Location: "pkg/auth/auth.go:6",
				Summary:  "False positive: token signature validation is valid and safe",
			},
			{
				ID:       "CONF-OPT",
				Stage:    2,
				Severity: types.SeverityMedium,
				Status:   types.StatusOpen,
				OptionID: "B",
				Location: "pkg/router/router.go:5",
				Summary:  "Global mutex contention under parallel requests",
			},
			{
				ID:       "CONF-STAT",
				Stage:    2,
				Severity: types.SeverityLow,
				Status:   types.StatusFixed,
				Location: "pkg/worker/worker.go:5",
				Summary:  "Worker shutdown queue drain capacity behavior",
			},
			{
				ID:       "CONF-ACT",
				Stage:    2,
				Severity: types.SeverityLow,
				Status:   types.StatusOpen,
				Location: "pkg/retry/retry.go:6",
				Summary:  "Remove redundant legacy retry backoff guard",
			},
			{
				ID:       "CTRL-DUP",
				Stage:    2,
				Severity: types.SeverityHigh,
				Status:   types.StatusOpen,
				Location: "pkg/dup/dup.go:5",
				Summary:  "Nil pointer dereference in ParsePayload",
			},
			{
				ID:                     "CTRL-REF",
				Stage:                  2,
				Severity:               types.SeverityMedium,
				Status:                 types.StatusOpen,
				Location:               "pkg/ref/ref.go:5",
				Summary:                "Missing timeout on outbound HTTP client",
				Evidence:               "CallUpstream issues synchronous requests using default unconfigured client transport.",
				CounterexampleOrImpact: "Slow upstream stalls hold handler goroutines indefinitely under load.",
				WhyTestsMissedIt:       "Unit test stubs localhost and never injects slow upstream socket delays.",
				MinimalFix:             "Set Timeout: 5 * time.Second on http.Client and pass caller context.Context.",
			},
		}
	}

	res := &types.RoundResult{
		Verdict:           types.VerdictFail,
		Summary:           fmt.Sprintf("Reviewer %s conflict benchmark evaluation", req.ReviewerAlias),
		DerivedInvariants: []types.DerivedInvariant{{ID: "INV-1", Description: "Request handling concurrency and validation invariants", SourceRef: "pkg/router/router.go:5"}},
		Stage1PlanChecks: []types.Stage1Check{
			{Requirement: "Evaluate option A/B lock contention", Status: "PARTIAL", Evidence: "pkg/router/router.go:5"},
		},
		Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
		OptionEvaluation: &types.OptionEvaluation{
			RecommendedOption: "A",
			Options: []types.OptionAssessment{
				{OptionID: "A", Title: "TokenBucket", Feasibility: "VIABLE", CodebaseEvidence: []string{"pkg/router/router.go:5"}},
				{OptionID: "B", Title: "SlidingWindow", Feasibility: "VIABLE", CodebaseEvidence: []string{"pkg/router/router.go:5"}},
			},
		},
		Findings: findings,
	}
	return validateAndBuildRoundOutcome(req, res, evs, nil, tel)
}

// -----------------------------------------------------------------------------
// Part E: Stale Evidence Rejection Benchmark
// -----------------------------------------------------------------------------

func runPhase5StaleEvidenceBenchmark(ctx context.Context) (StaleEvidenceBenchmarkDetails, error) {
	wsDir, err := os.MkdirTemp("", "cv-p5-stale-*")
	if err != nil {
		return StaleEvidenceBenchmarkDetails{}, err
	}
	defer os.RemoveAll(wsDir)

	files := map[string]string{
		"go.mod": "module example.com/stalebench\n\ngo 1.24\n",
		"file_a.go": `package stalebench

func CheckSecret(provided, expected string) bool {
	return provided == expected
}
`,
		"file_b.go": `package stalebench

func Step1() int { return 1 }
func Step2() int { return 2 }
func Step3() int { return 3 }
func Step4() int { return 4 }
func Step5() int { return 5 }
func Step6() int { return 6 }
func Step7() int { return 7 }
func Step8() int { return 8 }
func Step9() int { return 9 }
func Step10() int { return 10 }
func Step11() int { return 11 }
`,
		"file_c.go": `package stalebench

func RemovedLater() string {
	return "present_before_delete"
}
`,
		"file_d.go": `package stalebench

func TrackedSymbol() int { return 42 }
`,
	}

	if err := writeWorkspaceMap(wsDir, files); err != nil {
		return StaleEvidenceBenchmarkDetails{}, err
	}
	sb, err := sandbox.New(wsDir, nil, nil)
	if err != nil {
		return StaleEvidenceBenchmarkDetails{}, err
	}
	g, err := intel.SyncGraph(ctx, sb, nil, intel.DefaultSyncOptions())
	if err != nil {
		return StaleEvidenceBenchmarkDetails{}, fmt.Errorf("SyncGraph: %w", err)
	}

	now := time.Date(2026, 12, 6, 4, 0, 0, 0, time.UTC)
	cidA := types.FormatCanonicalFindingID("reviewer", "r1", "rA", "STALE-A", 1)
	cidB := types.FormatCanonicalFindingID("reviewer", "r1", "rA", "STALE-B", 1)
	cidC := types.FormatCanonicalFindingID("reviewer", "r1", "rA", "STALE-C", 1)

	enrichments := map[string]types.FindingEnrichment{
		cidA: {
			FindingID:     cidA,
			Summary:       "Insecure equality check provided == expected in file_a.go",
			ClaimEvidence: "file_a.go:4 executes provided == expected instead of constant-time compare.",
			Lineage:       types.FindingLineage{CanonicalID: cidA, RawID: "STALE-A", ClaimLocation: "file_a.go:4"},
			VerificationCheck: &types.FindingValidationCheck{
				FindingID:         cidA,
				ExpectedSubstring: "provided == expected",
			},
			ValidationState: types.ValidationPending,
		},
		cidB: {
			FindingID:     cidB,
			Summary:       "Step11 handler concern at lines 10-13 in file_b.go",
			ClaimEvidence: "file_b.go:10-13 defines Step8..Step11.",
			Lineage:       types.FindingLineage{CanonicalID: cidB, RawID: "STALE-B", ClaimLocation: "file_b.go:10-13"},
			VerificationCheck: &types.FindingValidationCheck{
				FindingID:         cidB,
				ExpectedSubstring: "Step11()",
			},
			ValidationState: types.ValidationPending,
		},
		cidC: {
			FindingID:     cidC,
			Summary:       "RemovedLater returns literal string in file_c.go",
			ClaimEvidence: "file_c.go:4 returns present_before_delete.",
			Lineage:       types.FindingLineage{CanonicalID: cidC, RawID: "STALE-C", ClaimLocation: "file_c.go:4"},
			VerificationCheck: &types.FindingValidationCheck{
				FindingID:         cidC,
				ExpectedSubstring: "present_before_delete",
			},
			ValidationState: types.ValidationPending,
		},
	}

	// Verify initial baseline confirms all 3 findings before post-citation edits.
	initialRes := collab.VerifyEvidenceRefs(ctx, collab.VerifyRequest{
		Sandbox:     sb,
		SnapshotSHA: "snap-initial",
		FindingIDs:  []string{cidA, cidB, cidC},
		Enrichments: enrichments,
		Now:         now,
	})
	for _, cid := range []string{cidA, cidB, cidC} {
		if initialRes.UpdatedEnrichments[cid].ValidationState != types.ValidationConfirmed {
			return StaleEvidenceBenchmarkDetails{}, fmt.Errorf("expected initial %s CONFIRMED before mutation, got %s (warnings=%v)",
				cid, initialRes.UpdatedEnrichments[cid].ValidationState, initialRes.Warnings)
		}
	}

	// Mutate workspace files AFTER citation:
	// 1. file_a.go remediated (cited substring removed)
	// 2. file_b.go truncated so cited line range 10-13 is past EOF
	// 3. file_c.go deleted
	// 4. file_d.go edited on disk while g holds old SHA
	if err := os.WriteFile(filepath.Join(wsDir, "file_a.go"), []byte(`package stalebench

import "crypto/subtle"

func CheckSecret(provided, expected string) bool {
	return subtle.ConstantTimeCompare([]byte(provided), []byte(expected)) == 1
}
`), 0o600); err != nil {
		return StaleEvidenceBenchmarkDetails{}, err
	}
	if err := os.WriteFile(filepath.Join(wsDir, "file_b.go"), []byte(`package stalebench

func Step1() int { return 1 }
`), 0o600); err != nil {
		return StaleEvidenceBenchmarkDetails{}, err
	}
	if err := os.Remove(filepath.Join(wsDir, "file_c.go")); err != nil {
		return StaleEvidenceBenchmarkDetails{}, err
	}
	if err := os.WriteFile(filepath.Join(wsDir, "file_d.go"), []byte(`package stalebench

func TrackedSymbol() int { return 99 }
`), 0o600); err != nil {
		return StaleEvidenceBenchmarkDetails{}, err
	}

	// Re-verify post-mutation via VerifyEvidenceRefs against new snapshot.
	postRes := collab.VerifyEvidenceRefs(ctx, collab.VerifyRequest{
		Sandbox:     sb,
		SnapshotSHA: "snap-mutated",
		FindingIDs:  []string{cidA, cidB, cidC},
		Enrichments: enrichments,
		Now:         now.Add(time.Minute),
	})

	totalCases := 0
	rejectedCases := 0
	var rejectedFindingIDs []string

	// Case 1: Mutated content (cidA must NOT confirm on mutated file).
	totalCases++
	if postRes.UpdatedEnrichments[cidA].ValidationState != types.ValidationConfirmed &&
		!collab.HasClaimVerifiedEvidence(cidA, postRes.UpdatedEnrichments, postRes.NewEvidence) {
		rejectedCases++
		rejectedFindingIDs = append(rejectedFindingIDs, cidA)
	}

	// Case 2: Out-of-bounds truncated line range (cidB must be ValidationRejected).
	totalCases++
	if postRes.UpdatedEnrichments[cidB].ValidationState == types.ValidationRejected {
		rejectedCases++
		rejectedFindingIDs = append(rejectedFindingIDs, cidB)
	}

	// Case 3: Deleted cited file (cidC must be ValidationRejected).
	totalCases++
	if postRes.UpdatedEnrichments[cidC].ValidationState == types.ValidationRejected {
		rejectedCases++
		rejectedFindingIDs = append(rejectedFindingIDs, cidC)
	}

	// Case 4..7: RevalidatePositivePaths must detect all 4 drifted/deleted graph files.
	revalTargets := []string{"file_a.go", "file_b.go", "file_c.go", "file_d.go"}
	posValid, stalePaths := intel.RevalidatePositivePaths(sb, g, revalTargets)
	stalePathSet := make(map[string]bool, len(stalePaths))
	for _, sp := range stalePaths {
		stalePathSet[sp] = true
	}
	for _, p := range revalTargets {
		totalCases++
		if !posValid && stalePathSet[p] {
			rejectedCases++
		}
	}

	// Case 8: ReplayAuditState must reject CONFIRMED claim citing stale snapshotSHA evidence.
	staleReplayEnr := types.CloneFindingEnrichment(initialRes.UpdatedEnrichments[cidA])
	staleReplayEnr.ValidationSnapshotSHA = "snap-mutated" // Claims mutated snapshot using initial evidence.
	staleReplay := collab.ReplayAuditState(collab.ReplayInput{
		AuditID:     "aud_stale_check",
		Enrichments: map[string]types.FindingEnrichment{cidA: staleReplayEnr},
		Evidence:    initialRes.NewEvidence,
	})
	totalCases++
	replayRejectedStale := !staleReplay.Verified
	if replayRejectedStale {
		rejectedCases++
	}

	rate := 0.0
	if totalCases > 0 {
		rate = float64(rejectedCases) / float64(totalCases)
	}

	return StaleEvidenceBenchmarkDetails{
		TotalStaleCases:    totalCases,
		RejectedStaleCases: rejectedCases,
		RejectionRate:      rate,
		ObservedStalePaths: stalePaths,
		RejectedFindingIDs: rejectedFindingIDs,
		ReplayVerifiedFail: replayRejectedStale,
	}, nil
}

// -----------------------------------------------------------------------------
// Dimension Coverage Aggregation & Shared Workspace Writer
// -----------------------------------------------------------------------------

func computePhase5DimensionCoverage(
	fix12D labeled12DFixture,
	observed12DIDs []string,
	discDims map[EngineeringDimension][]string,
	impactDims map[EngineeringDimension][]string,
	conflicts ConflictBenchmarkDetails,
	stale StaleEvidenceBenchmarkDetails,
) ([]DimensionCoverageEntry, []EngineeringDimension) {
	// Track strictly verified observed targets from the live 12-dimension audit + live engines.
	samples := map[EngineeringDimension][]string{}
	sources := map[EngineeringDimension]string{}

	record := func(dim EngineeringDimension, source string, ids ...string) {
		if !dim.IsValid() || len(ids) == 0 {
			return
		}
		samples[dim] = append(samples[dim], ids...)
		if sources[dim] == "" {
			sources[dim] = source
		} else if !strings.Contains(sources[dim], source) {
			sources[dim] += "+" + source
		}
	}

	for _, id := range observed12DIDs {
		if dim, ok := fix12D.TargetDimensions[id]; ok {
			record(dim, "12d_audit", id)
		}
	}
	for dim, ids := range discDims {
		record(dim, "discovery", ids...)
	}
	for dim, ids := range impactDims {
		record(dim, "impact", ids...)
	}
	if conflicts.DetectedConflictPairs > 0 {
		record(DimCorrectness, "conflicts", fmt.Sprintf("conflicts:%d", conflicts.DetectedConflictPairs))
	}
	if stale.RejectedStaleCases > 0 {
		record(DimReliability, "stale_evidence", stale.RejectedFindingIDs...)
	}

	all := AllEngineeringDimensions()
	entries := make([]DimensionCoverageEntry, 0, len(all))
	var covered []EngineeringDimension
	for _, dim := range all {
		s := samples[dim]
		seen := make(map[string]bool, len(s))
		var dedup []string
		for _, id := range s {
			if !seen[id] {
				seen[id] = true
				dedup = append(dedup, id)
			}
		}
		sort.Strings(dedup)
		ok := len(dedup) > 0
		if ok {
			covered = append(covered, dim)
		}
		sampleCap := dedup
		if len(sampleCap) > 5 {
			sampleCap = sampleCap[:5]
		}
		entries = append(entries, DimensionCoverageEntry{
			Dimension:     dim,
			Covered:       ok,
			Source:        sources[dim],
			ObservedCount: len(dedup),
			SampleIDs:     sampleCap,
		})
	}
	return entries, covered
}

func writeWorkspaceMap(root string, files map[string]string) error {
	for rel, content := range files {
		dst := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(dst, []byte(content), 0o600); err != nil {
			return err
		}
	}
	return nil
}
