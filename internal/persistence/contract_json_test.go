package persistence

import (
	"encoding/json"
	"reflect"
	"sort"
	"testing"
	"time"

	"crossverify/internal/types"
)

func assertExactObjectKeys(t *testing.T, label string, raw []byte, want []string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("%s: unmarshal JSON object: %v\nraw=%s", label, err, string(raw))
	}
	got := make([]string, 0, len(m))
	for k := range m {
		got = append(got, k)
	}
	sort.Strings(got)
	wantSorted := append([]string(nil), want...)
	sort.Strings(wantSorted)
	if !reflect.DeepEqual(got, wantSorted) {
		t.Fatalf("%s: JSON keys mismatch\n got:  %v\n want: %v\n raw:  %s", label, got, wantSorted, string(raw))
	}
	return m
}

func intPtr(v int) *int {
	return &v
}

func boolPtr(v bool) *bool {
	return &v
}

func TestSchemaV2TypesAndTransientLegacyTag(t *testing.T) {
	if CurrentSessionSchemaVersion != 2 {
		t.Fatalf("CurrentSessionSchemaVersion = %d, want 2", CurrentSessionSchemaVersion)
	}

	sess := Session{
		AuditID:            "aud_v2_test",
		SchemaVersion:      CurrentSessionSchemaVersion,
		MigratedFromLegacy: true,
		PassBinding: &types.PassBinding{
			PolicyVersion:       "v2.0",
			EvidenceDigest:      "abc123",
			HeadSHA:             "deadbeef",
			FileHashesTracked:   true,
			DeletedFilesTracked: true,
			FileHashes:          map[string]string{"main.go": "100644:cafe"},
		},
		HumanApproval: &HumanApproval{
			Reason:        "manual check",
			ApprovedByTTY: true,
			Binding: &types.PassBinding{
				PolicyVersion: "v2.0",
				HeadSHA:       "deadbeef",
			},
		},
		Reviewers: map[string]*ReviewerState{
			"r1": {
				EvaluatedPolicyVersion:  "v2.0",
				EvaluatedEvidenceDigest: "digest123",
			},
		},
	}

	raw, err := json.Marshal(sess)
	if err != nil {
		t.Fatalf("Marshal Session: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("Unmarshal map: %v", err)
	}
	if _, exists := m["migrated_from_legacy"]; exists {
		t.Fatalf("MigratedFromLegacy must not serialize to JSON, got %s", string(raw))
	}
	if got, ok := m["schema_version"].(float64); !ok || int(got) != 2 {
		t.Fatalf("schema_version = %v, want 2", m["schema_version"])
	}

	spoofed := `{"audit_id":"aud_v2","schema_version":2,"migrated_from_legacy":true}`
	var decoded Session
	if err := json.Unmarshal([]byte(spoofed), &decoded); err != nil {
		t.Fatalf("Unmarshal spoofed: %v", err)
	}
	if decoded.MigratedFromLegacy {
		t.Fatalf("MigratedFromLegacy must never be populated from JSON")
	}
}

func TestContractJSONSessionV1AndV2AndWaitSeconds(t *testing.T) {
	ts := time.Date(2026, 12, 3, 11, 30, 0, 0, time.UTC)

	// 1. Legacy v1 session disk shape (no pass_binding, wait_seconds=0 preserved, MigratedFromLegacy never serialized).
	v1Sess := Session{
		SchemaVersion: 1,
		AuditID:       "aud_v1_disk",
		Status:        types.JobCompleted,
		OwnerPID:      4242,
		HostFamily:    "anthropic",
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		WorkspacePath: "/repo/demo",
		Request: PersistedAuditSpec{
			WorkspacePath: "/repo/demo",
			Objective:     "verify v1",
			AuditType:     types.AuditCodeDelivery,
			WaitSeconds:   intPtr(0),
		},
		ExplicitTargets:             false,
		TotalRounds:                 1,
		SubstantiveRound:            1,
		MaxRounds:                   3,
		LatestVerdict:               types.VerdictPass,
		VerifiedDeletedFiles:        []string{"old.go"},
		VerifiedDeletedFilesTracked: true,
		VerifiedHeadSHA:             "1111222233334444555566667777888899990000",
		VerifiedTreeSHA:             "aaaabbbbccccddddeeeeffff0000111122223333",
		VerifiedFileHashes:          map[string]string{"app.go": "100644:cafe"},
		VerifiedStagedFileHashes:    map[string]string{"app.go": "100644:beef"},
		VerifiedFileHashesTracked:   true,
		VerifiedGitUnavailable:      false,
		MigratedFromLegacy:          true,
		Reviewers:                   map[string]*ReviewerState{},
		ReviewerOrder:               []string{},
		Progress: types.ProgressSnapshot{
			AuditID:   "aud_v1_disk",
			Status:    types.JobCompleted,
			Round:     1,
			Activity:  "completed",
			UpdatedAt: ts,
		},
		CreatedAt: ts,
		UpdatedAt: ts,
	}

	rawV1, err := json.Marshal(v1Sess)
	if err != nil {
		t.Fatalf("marshal v1 Session: %v", err)
	}
	v1Map := assertExactObjectKeys(t, "Session(v1)", rawV1, []string{
		"schema_version", "audit_id", "status", "owner_pid", "host_family",
		"audit_type", "delivery_mode", "workspace_path", "request",
		"explicit_targets", "total_rounds", "substantive_round", "max_rounds",
		"latest_verdict", "cumulative_usage",
		"verified_deleted_files", "verified_deleted_files_tracked",
		"verified_head_sha", "verified_tree_sha",
		"verified_file_hashes", "verified_staged_file_hashes", "verified_file_hashes_tracked",
		"reviewers", "reviewer_order", "progress", "created_at", "updated_at",
	})
	reqMap, _ := v1Map["request"].(map[string]any)
	if wsVal, exists := reqMap["wait_seconds"]; !exists || wsVal != float64(0) {
		t.Fatalf("request.wait_seconds=0 must be preserved in JSON, got exists=%v val=%v", exists, wsVal)
	}
	if _, exists := v1Map["migrated_from_legacy"]; exists {
		t.Fatalf("MigratedFromLegacy must never be serialized")
	}

	var decodedV1 Session
	if err := json.Unmarshal(rawV1, &decodedV1); err != nil {
		t.Fatalf("unmarshal v1 Session: %v", err)
	}
	if decodedV1.MigratedFromLegacy {
		t.Fatalf("decoded v1 Session must have MigratedFromLegacy=false")
	}
	decodedV1.MigratedFromLegacy = true // expected transient field excluded from JSON
	if !reflect.DeepEqual(decodedV1, v1Sess) {
		t.Fatalf("v1 Session round-trip mismatch:\n got:  %+v\n want: %+v", decodedV1, v1Sess)
	}

	// 2. Native v2 session disk shape (with pass_binding, human_approval, active_attempt, attempt_log, inline_revs, history, request.wait_seconds=25).
	v2Sess := Session{
		SchemaVersion:       CurrentSessionSchemaVersion,
		AuditID:             "aud_v2_disk",
		Status:              types.JobCompleted,
		OwnerPID:            9001,
		HostFamily:          "google",
		AuditType:           types.AuditCodeDelivery,
		DeliveryMode:        types.DeliveryPreCommit,
		WorkspacePath:       "/repo/demo",
		Request:             PersistedAuditSpec{WorkspacePath: "/repo/demo", Objective: "verify v2", WaitSeconds: intPtr(25)},
		ExplicitTargets:     true,
		TotalRounds:         2,
		SubstantiveRound:    1,
		LastRoundTriageOnly: true,
		MaxRounds:           3,
		LatestVerdict:       types.VerdictEscalate,
		LatestTelemetry:     &types.RoundTelemetry{DurationMs: 500, TotalUsage: types.TokenUsage{TotalTokens: 100, Calls: 1, ReportedCalls: 1, UsageComplete: true}},
		CumulativeUsage:     types.TokenUsage{TotalTokens: 100, Calls: 1, ReportedCalls: 1, UsageComplete: true},
		ActiveAttempt:       &ActiveAttempt{AttemptID: "att_123456", StartedAt: ts},
		AttemptLog: []AttemptRecord{{
			AttemptID: "att_111111", RoundNumber: 1, Status: "completed", StartedAt: ts, CompletedAt: ts,
			Telemetry: types.RoundTelemetry{DurationMs: 500},
		}},
		VerifiedGitUnavailable: true,
		PassBinding: &types.PassBinding{
			PolicyVersion:       "v2.0",
			EvidenceDigest:      "digest_pass",
			HeadSHA:             "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			FileHashes:          map[string]string{"main.go": "100644:deadbeef"},
			DeletedFilesTracked: true,
			FileHashesTracked:   true,
			BoundAt:             ts,
		},
		HumanApproval: &HumanApproval{
			ApprovedAt:      ts,
			Reason:          "approved by human",
			AcknowledgedIDs: []string{"F-002"},
			ApprovedByTTY:   true,
			OriginalVerdict: types.VerdictEscalate,
			Binding: &types.PassBinding{
				PolicyVersion: "v2.0",
				HeadSHA:       "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				TreeSHA:       "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
				BoundAt:       ts,
			},
		},
		Reviewers: map[string]*ReviewerState{
			"codex-gpt": {
				Model:                   types.ModelConfig{Alias: "codex-gpt", Family: "openai", Engine: "magpie-api", Model: "codex/gpt-5.4"},
				LatestVerdict:           types.VerdictEscalate,
				EvaluatedPolicyVersion:  "v2.0",
				EvaluatedEvidenceDigest: "digest_r1",
				TurnsUsed:               3,
			},
		},
		ReviewerOrder: []string{"codex-gpt"},
		InlineRevs:    []types.InlineArtifactRev{{Round: 1, SHA256: "abc", Changed: true, Text: "doc"}},
		History:       []RoundHistoryEntry{{RoundNumber: 1, SubstantiveRound: 1, Verdict: types.VerdictEscalate, CompletedAt: ts}},
		Warnings:      []string{"w1"},
		LastError:     "none",
		Progress:      types.ProgressSnapshot{AuditID: "aud_v2_disk", Status: types.JobCompleted, Round: 2, Activity: "done", UpdatedAt: ts},
		CreatedAt:     ts,
		UpdatedAt:     ts,
	}

	rawV2, err := json.Marshal(v2Sess)
	if err != nil {
		t.Fatalf("marshal v2 Session: %v", err)
	}
	v2Map := assertExactObjectKeys(t, "Session(v2)", rawV2, []string{
		"schema_version", "audit_id", "status", "owner_pid", "host_family",
		"audit_type", "delivery_mode", "workspace_path", "request",
		"explicit_targets", "total_rounds", "substantive_round", "last_round_triage_only",
		"max_rounds", "latest_verdict", "latest_telemetry", "cumulative_usage",
		"active_attempt", "attempt_log", "verified_git_unavailable", "pass_binding",
		"human_approval", "reviewers", "reviewer_order", "inline_revs",
		"history", "warnings", "last_error", "progress", "created_at", "updated_at",
	})
	reqV2Map, _ := v2Map["request"].(map[string]any)
	if wsVal, exists := reqV2Map["wait_seconds"]; !exists || wsVal != float64(25) {
		t.Fatalf("request.wait_seconds=25 mismatch: exists=%v val=%v", exists, wsVal)
	}

	var decodedV2 Session
	if err := json.Unmarshal(rawV2, &decodedV2); err != nil {
		t.Fatalf("unmarshal v2 Session: %v", err)
	}
	if !reflect.DeepEqual(decodedV2, v2Sess) {
		t.Fatalf("v2 Session round-trip mismatch:\n got:  %+v\n want: %+v", decodedV2, v2Sess)
	}

	// Verify nil WaitSeconds is omitted from serialized request.
	v2NilWait := v2Sess
	v2NilWait.Request.WaitSeconds = nil
	rawNilWait, err := json.Marshal(v2NilWait)
	if err != nil {
		t.Fatalf("marshal v2NilWait: %v", err)
	}
	var mNil map[string]any
	_ = json.Unmarshal(rawNilWait, &mNil)
	reqNilMap, _ := mNil["request"].(map[string]any)
	if _, exists := reqNilMap["wait_seconds"]; exists {
		t.Fatalf("nil request.wait_seconds should be omitted, got %+v", reqNilMap)
	}
}

func TestContractJSONHumanOverrideV1V2AndAuthV1(t *testing.T) {
	ts := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	revoked := ts.Add(5 * time.Minute)

	// 1. HumanOverrideAuth v1
	auth := HumanOverrideAuth{
		SchemaVersion: CurrentOverrideAuthSchemaVersion,
		Algorithm:     "pbkdf2-sha256",
		Iterations:    600000,
		SaltHex:       "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
		HashHex:       "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100",
		UpdatedAt:     ts,
	}
	rawAuth, err := json.Marshal(auth)
	if err != nil {
		t.Fatalf("marshal HumanOverrideAuth: %v", err)
	}
	assertExactObjectKeys(t, "HumanOverrideAuth(v1)", rawAuth, []string{
		"schema_version", "algorithm", "iterations", "salt_hex", "hash_hex", "updated_at",
	})
	var decodedAuth HumanOverrideAuth
	if err := json.Unmarshal(rawAuth, &decodedAuth); err != nil {
		t.Fatalf("unmarshal HumanOverrideAuth: %v", err)
	}
	if !reflect.DeepEqual(decodedAuth, auth) {
		t.Fatalf("HumanOverrideAuth round-trip mismatch: got %+v want %+v", decodedAuth, auth)
	}

	// 2. HumanOverride v1 (push without remote_ref or target_branch)
	ovrV1 := HumanOverride{
		SchemaVersion:       1,
		OverrideID:          "ovr_1111222233334444",
		WorkspacePath:       "/repo/demo",
		GitDir:              "/repo/demo/.git",
		Action:              "push",
		Reason:              "legacy emergency push",
		TokenSHA256:         "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		AuthFingerprint:     "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		CreatedByTTY:        true,
		HumanSecretVerified: true,
		CreatedAt:           ts,
		ExpiresAt:           ts.Add(15 * time.Minute),
		AuthorizedRefs: []AuthorizedRefSnapshot{
			{
				Ref:       "refs/heads/feat",
				CommitSHA: "cccccccccccccccccccccccccccccccccccccccc",
				TreeSHA:   "dddddddddddddddddddddddddddddddddddddddd",
			},
		},
	}
	rawOvrV1, err := json.Marshal(ovrV1)
	if err != nil {
		t.Fatalf("marshal HumanOverride v1: %v", err)
	}
	mOvrV1 := assertExactObjectKeys(t, "HumanOverride(v1)", rawOvrV1, []string{
		"schema_version", "override_id", "workspace_path", "git_dir", "action",
		"reason", "token_sha256", "auth_fingerprint", "created_by_tty",
		"human_secret_verified", "created_at", "expires_at", "authorized_refs",
	})
	refsV1, _ := mOvrV1["authorized_refs"].([]any)
	refV1Raw, _ := json.Marshal(refsV1[0])
	assertExactObjectKeys(t, "AuthorizedRefSnapshot(v1)", refV1Raw, []string{
		"ref", "commit_sha", "tree_sha",
	})
	var decodedOvrV1 HumanOverride
	if err := json.Unmarshal(rawOvrV1, &decodedOvrV1); err != nil {
		t.Fatalf("unmarshal HumanOverride v1: %v", err)
	}
	if !reflect.DeepEqual(decodedOvrV1, ovrV1) {
		t.Fatalf("HumanOverride v1 round-trip mismatch: got %+v want %+v", decodedOvrV1, ovrV1)
	}

	// 3. HumanOverride v2 push (with authorized_refs[].remote_ref)
	ovrV2Push := HumanOverride{
		SchemaVersion:       CurrentOverrideRecordSchemaVersion,
		OverrideID:          "ovr_5555666677778888",
		WorkspacePath:       "/repo/demo",
		GitDir:              "/repo/demo/.git",
		Action:              "push",
		Reason:              "v2 cross-ref push",
		TokenSHA256:         "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		AuthFingerprint:     "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		CreatedByTTY:        true,
		HumanSecretVerified: true,
		CreatedAt:           ts,
		ExpiresAt:           ts.Add(15 * time.Minute),
		RevokedAt:           &revoked,
		AuthorizedRefs: []AuthorizedRefSnapshot{
			{
				Ref:       "refs/heads/feat",
				RemoteRef: "refs/heads/staging",
				CommitSHA: "cccccccccccccccccccccccccccccccccccccccc",
				TreeSHA:   "dddddddddddddddddddddddddddddddddddddddd",
			},
		},
	}
	rawOvrV2Push, err := json.Marshal(ovrV2Push)
	if err != nil {
		t.Fatalf("marshal HumanOverride v2 push: %v", err)
	}
	mOvrV2Push := assertExactObjectKeys(t, "HumanOverride(v2 push)", rawOvrV2Push, []string{
		"schema_version", "override_id", "workspace_path", "git_dir", "action",
		"reason", "token_sha256", "auth_fingerprint", "created_by_tty",
		"human_secret_verified", "created_at", "expires_at", "revoked_at", "authorized_refs",
	})
	refsV2, _ := mOvrV2Push["authorized_refs"].([]any)
	refV2Raw, _ := json.Marshal(refsV2[0])
	assertExactObjectKeys(t, "AuthorizedRefSnapshot(v2 push)", refV2Raw, []string{
		"ref", "remote_ref", "commit_sha", "tree_sha",
	})
	var decodedOvrV2Push HumanOverride
	if err := json.Unmarshal(rawOvrV2Push, &decodedOvrV2Push); err != nil {
		t.Fatalf("unmarshal HumanOverride v2 push: %v", err)
	}
	if !reflect.DeepEqual(decodedOvrV2Push, ovrV2Push) {
		t.Fatalf("HumanOverride v2 push round-trip mismatch: got %+v want %+v", decodedOvrV2Push, ovrV2Push)
	}

	// 4. HumanOverride v2 merge (with target_branch)
	ovrV2Merge := HumanOverride{
		SchemaVersion:       CurrentOverrideRecordSchemaVersion,
		OverrideID:          "ovr_9999aaaabbbbcccc",
		WorkspacePath:       "/repo/demo",
		GitDir:              "/repo/demo/.git",
		Action:              "merge",
		Reason:              "v2 merge to main",
		TokenSHA256:         "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		AuthFingerprint:     "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		CreatedByTTY:        true,
		HumanSecretVerified: true,
		CreatedAt:           ts,
		ExpiresAt:           ts.Add(15 * time.Minute),
		TargetBranch:        "refs/heads/main",
		AuthorizedRefs: []AuthorizedRefSnapshot{
			{
				Ref:       "refs/heads/feat",
				CommitSHA: "cccccccccccccccccccccccccccccccccccccccc",
				TreeSHA:   "dddddddddddddddddddddddddddddddddddddddd",
			},
		},
	}
	rawOvrV2Merge, err := json.Marshal(ovrV2Merge)
	if err != nil {
		t.Fatalf("marshal HumanOverride v2 merge: %v", err)
	}
	assertExactObjectKeys(t, "HumanOverride(v2 merge)", rawOvrV2Merge, []string{
		"schema_version", "override_id", "workspace_path", "git_dir", "action",
		"reason", "token_sha256", "auth_fingerprint", "created_by_tty",
		"human_secret_verified", "created_at", "expires_at", "authorized_refs", "target_branch",
	})
	var decodedOvrV2Merge HumanOverride
	if err := json.Unmarshal(rawOvrV2Merge, &decodedOvrV2Merge); err != nil {
		t.Fatalf("unmarshal HumanOverride v2 merge: %v", err)
	}
	if !reflect.DeepEqual(decodedOvrV2Merge, ovrV2Merge) {
		t.Fatalf("HumanOverride v2 merge round-trip mismatch: got %+v want %+v", decodedOvrV2Merge, ovrV2Merge)
	}

	// 5. HumanOverride v2 commit (with commit_binding)
	ovrV2Commit := HumanOverride{
		SchemaVersion:       CurrentOverrideRecordSchemaVersion,
		OverrideID:          "ovr_ddddeeeeffff0000",
		WorkspacePath:       "/repo/demo",
		GitDir:              "/repo/demo/.git",
		Action:              "commit",
		Reason:              "v2 commit",
		TokenSHA256:         "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		AuthFingerprint:     "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		CreatedByTTY:        true,
		HumanSecretVerified: true,
		CreatedAt:           ts,
		ExpiresAt:           ts.Add(15 * time.Minute),
		CommitBinding: &types.PassBinding{
			PolicyVersion:       "v2.0",
			HeadSHA:             "cccccccccccccccccccccccccccccccccccccccc",
			TreeSHA:             "dddddddddddddddddddddddddddddddddddddddd",
			FileHashesTracked:   true,
			DeletedFilesTracked: true,
			BoundAt:             ts,
		},
	}
	rawOvrV2Commit, err := json.Marshal(ovrV2Commit)
	if err != nil {
		t.Fatalf("marshal HumanOverride v2 commit: %v", err)
	}
	assertExactObjectKeys(t, "HumanOverride(v2 commit)", rawOvrV2Commit, []string{
		"schema_version", "override_id", "workspace_path", "git_dir", "action",
		"reason", "token_sha256", "auth_fingerprint", "created_by_tty",
		"human_secret_verified", "created_at", "expires_at", "commit_binding",
	})
	var decodedOvrV2Commit HumanOverride
	if err := json.Unmarshal(rawOvrV2Commit, &decodedOvrV2Commit); err != nil {
		t.Fatalf("unmarshal HumanOverride v2 commit: %v", err)
	}
	if !reflect.DeepEqual(decodedOvrV2Commit, ovrV2Commit) {
		t.Fatalf("HumanOverride v2 commit round-trip mismatch: got %+v want %+v", decodedOvrV2Commit, ovrV2Commit)
	}
}

func TestContractJSONKnowledgeGraphRecord(t *testing.T) {
	if CurrentKnowledgeSchemaVersion != 1 {
		t.Fatalf("CurrentKnowledgeSchemaVersion = %d, want 1", CurrentKnowledgeSchemaVersion)
	}

	ts := time.Date(2026, 12, 5, 11, 30, 0, 0, time.UTC)
	rec := KnowledgeGraphRecord{
		KnowledgeSchemaVersion: CurrentKnowledgeSchemaVersion,
		WorkspaceHash:          "ws_hash_0123456789abcdef",
		WorkspacePath:          "/repo/demo",
		Generation:             7,
		Graph: &types.ProjectKnowledgeGraph{
			WorkspaceHash:            "ws_hash_0123456789abcdef",
			WorkspacePath:            "/repo/demo",
			Generation:               7,
			DenyPolicyDigest:         "deny_sha256_abc",
			Complete:                 true,
			AuthoritativeEnumeration: true,
			SourceSnapshotDigest:     "snap_sha256_xyz",
			Files: map[string]types.KnowledgeFileState{
				"internal/app.go": {
					Path:                  "internal/app.go",
					Language:              "go",
					ExtractorKind:         "go_ast",
					Size:                  512,
					ModTimeUnixNano:       ts.UnixNano(),
					ContentSHA256:         "file_sha256",
					ContentDigestVerified: true,
					IndexedAt:             ts,
				},
			},
			Nodes: map[string]types.KnowledgeNode{
				"file:internal/app.go": {
					ID:       "file:internal/app.go",
					Kind:     types.NodeFile,
					Name:     "app.go",
					Module:   "internal",
					Path:     "internal/app.go",
					Exported: true,
				},
			},
			Edges: []types.KnowledgeEdge{
				{
					ID:         "edge:1",
					Kind:       types.EdgeDefines,
					FromID:     "file:internal/app.go",
					ToID:       "fn:internal/app.go:Run",
					Confidence: 1.0,
				},
			},
			PurgedDeniedCount: 2,
			Warnings:          []string{"skipped generated file"},
			SyncedAt:          ts,
		},
		CostLedger: types.CostLedgerSnapshot{
			BudgetUSD: 5.0,
			SpentUSD:  0.42,
		},
		CreatedAt: ts,
		UpdatedAt: ts.Add(time.Minute),
	}

	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatalf("marshal KnowledgeGraphRecord: %v", err)
	}
	assertExactObjectKeys(t, "KnowledgeGraphRecord(full)", raw, []string{
		"knowledge_schema_version",
		"workspace_hash",
		"workspace_path",
		"generation",
		"graph",
		"cost_ledger",
		"created_at",
		"updated_at",
	})

	var decoded KnowledgeGraphRecord
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal KnowledgeGraphRecord: %v", err)
	}
	if !reflect.DeepEqual(decoded, rec) {
		t.Fatalf("KnowledgeGraphRecord round-trip mismatch:\n got:  %+v\n want: %+v", decoded, rec)
	}

	// Verify nil Graph is omitted from JSON.
	minimal := KnowledgeGraphRecord{
		KnowledgeSchemaVersion: CurrentKnowledgeSchemaVersion,
		WorkspaceHash:          "ws_hash_min",
		WorkspacePath:          "/repo/min",
		Generation:             1,
		CreatedAt:              ts,
		UpdatedAt:              ts,
	}
	rawMin, err := json.Marshal(minimal)
	if err != nil {
		t.Fatalf("marshal minimal KnowledgeGraphRecord: %v", err)
	}
	var mMin map[string]any
	if err := json.Unmarshal(rawMin, &mMin); err != nil {
		t.Fatalf("unmarshal minimal KnowledgeGraphRecord map: %v", err)
	}
	if _, exists := mMin["graph"]; exists {
		t.Fatalf("nil Graph must be omitted from KnowledgeGraphRecord JSON, got %s", string(rawMin))
	}
}

func TestContractJSONSessionWorkflowPlanAndDenyPolicyDigest(t *testing.T) {
	ts := time.Date(2026, 12, 5, 11, 45, 0, 0, time.UTC)

	sess := Session{
		SchemaVersion: CurrentSessionSchemaVersion,
		AuditID:       "aud_workflow_plan",
		Status:        types.JobCompleted,
		OwnerPID:      1234,
		HostFamily:    "google",
		AuditType:     types.AuditCodeDelivery,
		WorkspacePath: "/repo/demo",
		Request: PersistedAuditSpec{
			WorkspacePath:         "/repo/demo",
			Objective:             "verify workflow plan fields",
			TaskType:              types.TaskFeatureImplementation,
			WorkflowDepth:         types.WorkflowDepthStandard,
			IncludeDiscovery:      boolPtr(false),
			IncludeImpactAnalysis: boolPtr(true),
			AutonomyMode:          "advisory",
			UseKnowledgeGraph:     boolPtr(true),
		},
		TotalRounds:      1,
		SubstantiveRound: 1,
		MaxRounds:        3,
		Reviewers: map[string]*ReviewerState{
			"codex-gpt": {
				Model:                     types.ModelConfig{Alias: "codex-gpt", Family: "openai", Engine: "magpie-api", Model: "codex/gpt-5.4"},
				EvaluatedPolicyVersion:    "v2.0",
				EvaluatedEvidenceDigest:   "ev_digest_1",
				EvaluatedDenyPolicyDigest: "deny_digest_1",
				TurnsUsed:                 2,
			},
		},
		ReviewerOrder: []string{"codex-gpt"},
		Progress: types.ProgressSnapshot{
			AuditID:   "aud_workflow_plan",
			Status:    types.JobCompleted,
			Round:     1,
			Activity:  "completed",
			UpdatedAt: ts,
		},
		WorkflowPlan: &types.EffectiveWorkflowPlan{
			PlanVersion:              types.CurrentWorkflowPlanVersion,
			TaskType:                 types.TaskFeatureImplementation,
			Depth:                    types.WorkflowDepthStandard,
			AuditType:                types.AuditCodeDelivery,
			UnderstandingDepth:       "standard",
			EnableDiscovery:          false,
			EnableImpactAnalysis:     true,
			RecommendedRoles:         []string{"architecture", "security"},
			SuggestedMaxDebateRounds: 2,
			UseKnowledgeGraph:        true,
			EffectiveAutonomyMode:    "advisory",
			Rationale:                "feature implementation with impact check",
		},
		WorkflowPlanVersion:          types.CurrentWorkflowPlanVersion,
		GraphContextDenyPolicyDigest: "deny_digest_1",
		CreatedAt:                    ts,
		UpdatedAt:                    ts,
	}

	raw, err := json.Marshal(sess)
	if err != nil {
		t.Fatalf("marshal Session with WorkflowPlan: %v", err)
	}
	sessMap := assertExactObjectKeys(t, "Session(workflow_plan)", raw, []string{
		"schema_version", "audit_id", "status", "owner_pid", "host_family",
		"audit_type", "workspace_path", "request",
		"explicit_targets", "total_rounds", "substantive_round", "max_rounds",
		"cumulative_usage", "reviewers", "reviewer_order", "progress",
		"workflow_plan", "workflow_plan_version", "graph_context_deny_policy_digest",
		"created_at", "updated_at",
	})

	reviewersMap, _ := sessMap["reviewers"].(map[string]any)
	r1Raw, _ := json.Marshal(reviewersMap["codex-gpt"])
	assertExactObjectKeys(t, "ReviewerState(evaluated_deny_policy_digest)", r1Raw, []string{
		"model", "evaluated_policy_version", "evaluated_evidence_digest",
		"evaluated_deny_policy_digest", "turns_used",
	})

	var decoded Session
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal Session with WorkflowPlan: %v", err)
	}
	if !reflect.DeepEqual(decoded, sess) {
		t.Fatalf("Session(workflow_plan) round-trip mismatch:\n got:  %+v\n want: %+v", decoded, sess)
	}
}

func TestContractJSONPersistedAuditSpecLegacyZeroNewKeysAndExplicitFalse(t *testing.T) {
	// Legacy spec with all 6 new optional fields omitted must emit ZERO new JSON keys.
	legacy := PersistedAuditSpec{
		WorkspacePath: "/repo/legacy",
		Objective:     "legacy check",
		AuditType:     types.AuditCodeDelivery,
	}
	rawLegacy, err := json.Marshal(legacy)
	if err != nil {
		t.Fatalf("marshal legacy PersistedAuditSpec: %v", err)
	}
	assertExactObjectKeys(t, "PersistedAuditSpec(legacy)", rawLegacy, []string{
		"workspace_path", "objective", "audit_type",
	})

	// Explicit &false for all 3 *bool fields MUST serialize false (never omitted).
	explicitFalse := PersistedAuditSpec{
		WorkspacePath:         "/repo/explicit",
		Objective:             "explicit false flags",
		AuditType:             types.AuditCodeDelivery,
		TaskType:              types.TaskBugFix,
		WorkflowDepth:         types.WorkflowDepthFast,
		IncludeDiscovery:      boolPtr(false),
		IncludeImpactAnalysis: boolPtr(false),
		AutonomyMode:          "manual",
		UseKnowledgeGraph:     boolPtr(false),
	}
	rawExplicit, err := json.Marshal(explicitFalse)
	if err != nil {
		t.Fatalf("marshal explicitFalse PersistedAuditSpec: %v", err)
	}
	m := assertExactObjectKeys(t, "PersistedAuditSpec(explicit_false)", rawExplicit, []string{
		"workspace_path", "objective", "audit_type",
		"task_type", "workflow_depth", "include_discovery",
		"include_impact_analysis", "autonomy_mode", "use_knowledge_graph",
	})
	for _, key := range []string{"include_discovery", "include_impact_analysis", "use_knowledge_graph"} {
		val, ok := m[key].(bool)
		if !ok || val != false {
			t.Fatalf("PersistedAuditSpec.%s = %#v (ok=%v), want false", key, m[key], ok)
		}
	}

	var decoded PersistedAuditSpec
	if err := json.Unmarshal(rawExplicit, &decoded); err != nil {
		t.Fatalf("unmarshal explicitFalse PersistedAuditSpec: %v", err)
	}
	if !reflect.DeepEqual(decoded, explicitFalse) {
		t.Fatalf("PersistedAuditSpec(explicit_false) round-trip mismatch:\n got:  %+v\n want: %+v", decoded, explicitFalse)
	}
	if decoded.IncludeDiscovery == nil || *decoded.IncludeDiscovery != false {
		t.Fatalf("decoded IncludeDiscovery = %v, want non-nil &false", decoded.IncludeDiscovery)
	}
	if decoded.IncludeImpactAnalysis == nil || *decoded.IncludeImpactAnalysis != false {
		t.Fatalf("decoded IncludeImpactAnalysis = %v, want non-nil &false", decoded.IncludeImpactAnalysis)
	}
	if decoded.UseKnowledgeGraph == nil || *decoded.UseKnowledgeGraph != false {
		t.Fatalf("decoded UseKnowledgeGraph = %v, want non-nil &false", decoded.UseKnowledgeGraph)
	}
}
