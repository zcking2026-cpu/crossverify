package config

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

func createTestSymlinkOrSkip(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		if runtime.GOOS == "windows" {
			t.Skipf("skipping symlink test on Windows without symlink privilege: %v", err)
		}
		t.Fatalf("os.Symlink(%q -> %q): %v", link, target, err)
	}
}

func isDirCaseInsensitive(t *testing.T, dir string) bool {
	t.Helper()
	probe := filepath.Join(dir, "CaseSensitivityProbeDir")
	if err := os.MkdirAll(probe, 0o755); err != nil {
		t.Fatalf("mkdir case probe: %v", err)
	}
	fiUpper, err := os.Stat(probe)
	if err != nil {
		t.Fatalf("stat case probe: %v", err)
	}
	fiLower, errLower := os.Stat(filepath.Join(dir, "casesensitivityprobedir"))
	return errLower == nil && os.SameFile(fiUpper, fiLower)
}

func TestWorkspaceIdentityConsistencyAndValidation(t *testing.T) {
	base := t.TempDir()
	ws := filepath.Join(base, "MyRepo", "SubDir")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatalf("mkdir ws: %v", err)
	}

	// Fail closed on empty, missing, and non-directory paths.
	if _, _, err := WorkspaceIdentity(""); err == nil {
		t.Fatalf("expected error for empty workspacePath")
	}
	if _, _, err := WorkspaceIdentity("   "); err == nil {
		t.Fatalf("expected error for whitespace workspacePath")
	}
	if _, _, err := WorkspaceIdentity(filepath.Join(base, "does-not-exist")); err == nil {
		t.Fatalf("expected error for missing workspacePath")
	}
	filePath := filepath.Join(base, "plain.txt")
	if err := os.WriteFile(filePath, []byte("hi"), 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}
	if _, _, err := WorkspaceIdentity(filePath); err == nil {
		t.Fatalf("expected error for regular file workspacePath")
	}

	canon1, hash1, err := WorkspaceIdentity(ws)
	if err != nil {
		t.Fatalf("WorkspaceIdentity(%q): %v", ws, err)
	}
	if canon1 == "" || len(hash1) != 64 {
		t.Fatalf("unexpected identity: canon=%q hash=%q", canon1, hash1)
	}

	// Verify exact hash formula matches case-folded rule on Windows and exact normPath elsewhere.
	wantHashKey := canon1
	if runtime.GOOS == "windows" {
		wantHashKey = strings.ToLower(wantHashKey)
	}
	if wantHash := types.SHA256Hex([]byte(wantHashKey)); hash1 != wantHash {
		t.Fatalf("WorkspaceIdentity hash = %q, want %q (key=%q)", hash1, wantHash, wantHashKey)
	}

	// Slash variants, trailing slashes, and dot segments produce identical identity.
	variants := []string{
		filepath.ToSlash(ws) + "/",
		ws + string(os.PathSeparator) + ".",
		filepath.Join(ws, "..", "SubDir"),
	}
	if runtime.GOOS == "windows" {
		variants = append(variants,
			strings.ToUpper(ws),
			strings.ToLower(ws),
			strings.ToUpper(filepath.ToSlash(ws))+"/",
			strings.ToLower(filepath.ToSlash(ws)),
		)
	}
	for _, v := range variants {
		c, h, err := WorkspaceIdentity(v)
		if err != nil {
			t.Fatalf("WorkspaceIdentity(%q): %v", v, err)
		}
		if h != hash1 {
			t.Fatalf("WorkspaceIdentity(%q) hash = %q, want %q", v, h, hash1)
		}
		if runtime.GOOS == "windows" {
			if !strings.EqualFold(c, canon1) {
				t.Fatalf("WorkspaceIdentity(%q) canon = %q, want %q", v, c, canon1)
			}
		} else if c != canon1 {
			t.Fatalf("WorkspaceIdentity(%q) canon = %q, want %q", v, c, canon1)
		}
	}

	t.Run("symlink_alias_matches_real_workspace_and_dangling_fails", func(t *testing.T) {
		aliasLink := filepath.Join(base, "ws-alias-link")
		createTestSymlinkOrSkip(t, ws, aliasLink)

		cAlias, hAlias, err := WorkspaceIdentity(aliasLink)
		if err != nil {
			t.Fatalf("WorkspaceIdentity(alias): %v", err)
		}
		if cAlias != canon1 || hAlias != hash1 {
			t.Fatalf("symlink alias identity mismatch: got (%q, %q), want (%q, %q)", cAlias, hAlias, canon1, hash1)
		}

		danglingLink := filepath.Join(base, "ws-dangling-link")
		createTestSymlinkOrSkip(t, filepath.Join(base, "no-such-target"), danglingLink)
		if _, _, err := WorkspaceIdentity(danglingLink); err == nil {
			t.Fatalf("expected dangling symlink workspace to fail closed")
		}
	})
}

func TestValidateNoWorkspaceStoreOverlap(t *testing.T) {
	base := t.TempDir()
	ws := filepath.Join(base, "TargetRepo")
	if err := os.MkdirAll(filepath.Join(ws, "sub"), 0o755); err != nil {
		t.Fatalf("mkdir ws: %v", err)
	}

	// Input validation failures.
	if err := ValidateNoWorkspaceStoreOverlap("", filepath.Join(base, "sessions")); err == nil {
		t.Fatalf("expected error for empty workspaceRoot")
	}
	if err := ValidateNoWorkspaceStoreOverlap(filepath.Join(base, "missing"), filepath.Join(base, "sessions")); err == nil {
		t.Fatalf("expected error for missing workspaceRoot")
	}
	if err := ValidateNoWorkspaceStoreOverlap(ws, ""); err == nil {
		t.Fatalf("expected error for empty sessionsDir")
	}

	expectOverlap := func(t *testing.T, name, wsRoot, sessDir string) {
		t.Helper()
		err := ValidateNoWorkspaceStoreOverlap(wsRoot, sessDir)
		if err == nil {
			t.Fatalf("%s: expected overlap error for ws=%q sessions=%q, got nil", name, wsRoot, sessDir)
		}
		if !strings.Contains(err.Error(), errWorkspaceStoreOverlapMsg) {
			t.Fatalf("%s: expected error containing %q, got %v", name, errWorkspaceStoreOverlapMsg, err)
		}
	}

	// 1. sessionsDir == workspace.
	expectOverlap(t, "equal", ws, ws)
	if runtime.GOOS == "windows" {
		expectOverlap(t, "equal_case_folded", ws, strings.ToLower(ws))
		expectOverlap(t, "equal_upper_slash", ws, strings.ToUpper(filepath.ToSlash(ws))+"/")
	}

	// 2. Existing sessionsDir inside workspace.
	expectOverlap(t, "existing_subdir", ws, filepath.Join(ws, "sub"))

	// 3. Nonexistent deeply nested sessionsDir inside workspace.
	expectOverlap(t, "nonexistent_nested", ws, filepath.Join(ws, "new_a", "new_b", "sessions"))
	if runtime.GOOS == "windows" {
		expectOverlap(t, "nonexistent_nested_case_folded", ws, filepath.Join(strings.ToLower(ws), "new_a", "sessions"))
	}

	// 4. Reverse/knowledge overlap: workspace itself IS <sessionsDir>/knowledge.
	knowledgeParent := filepath.Join(base, "parent_store")
	wsNamedKnowledge := filepath.Join(knowledgeParent, "knowledge")
	if err := os.MkdirAll(wsNamedKnowledge, 0o755); err != nil {
		t.Fatalf("mkdir knowledge ws: %v", err)
	}
	expectOverlap(t, "knowledge_equals_workspace", wsNamedKnowledge, knowledgeParent)

	// 5. Raw ".." path that would cause MkdirAll to create nonexistent dir inside workspace.
	rawTraversal := ws + string(os.PathSeparator) + "nonexistent_inside" + string(os.PathSeparator) + ".." + string(os.PathSeparator) + ".." + string(os.PathSeparator) + "outside_sessions"
	expectOverlap(t, "raw_dotdot_nonexistent_parent_inside_ws", ws, rawTraversal)

	// 6. Allowed outside sibling paths (existing, nonexistent, prefix-similar, clean parent ..).
	siblingExisting := filepath.Join(base, "sessions_existing")
	if err := os.MkdirAll(siblingExisting, 0o755); err != nil {
		t.Fatalf("mkdir sibling: %v", err)
	}
	allowedCases := []struct {
		name string
		dir  string
	}{
		{"sibling_existing", siblingExisting},
		{"sibling_nonexistent_nested", filepath.Join(base, "future_store", "nested", "sessions")},
		{"sibling_prefix_collision", filepath.Join(base, "TargetRepo_sessions")},
		{"clean_parent_dotdot", ws + string(os.PathSeparator) + ".." + string(os.PathSeparator) + "outside_sessions"},
	}
	for _, tc := range allowedCases {
		if err := ValidateNoWorkspaceStoreOverlap(ws, tc.dir); err != nil {
			t.Fatalf("%s: expected outside sessionsDir %q to be allowed, got: %v", tc.name, tc.dir, err)
		}
	}

	// 7. Symlink-based overlap vectors (live, dangling, knowledge subdir symlink, symlink + ..).
	t.Run("symlink_overlap_vectors", func(t *testing.T) {
		symToWS := filepath.Join(base, "sym_to_ws")
		createTestSymlinkOrSkip(t, ws, symToWS)
		expectOverlap(t, "symlink_to_workspace", ws, symToWS)
		expectOverlap(t, "symlink_to_workspace_nested_nonexistent", ws, filepath.Join(symToWS, "deep", "store"))

		symDanglingIntoWS := filepath.Join(base, "sym_dangling_into_ws")
		createTestSymlinkOrSkip(t, filepath.Join(ws, "future_dir"), symDanglingIntoWS)
		expectOverlap(t, "dangling_symlink_into_workspace", ws, symDanglingIntoWS)
		expectOverlap(t, "dangling_symlink_child_into_workspace", ws, filepath.Join(symDanglingIntoWS, "nested"))

		outsideWithSymKnowledge := filepath.Join(base, "outside_with_sym_knowledge")
		if err := os.MkdirAll(outsideWithSymKnowledge, 0o755); err != nil {
			t.Fatalf("mkdir outside: %v", err)
		}
		createTestSymlinkOrSkip(t, filepath.Join(ws, "sub"), filepath.Join(outsideWithSymKnowledge, "knowledge"))
		expectOverlap(t, "knowledge_symlink_into_workspace", ws, outsideWithSymKnowledge)

		outsideWithDanglingKnowledge := filepath.Join(base, "outside_with_dangling_knowledge")
		if err := os.MkdirAll(outsideWithDanglingKnowledge, 0o755); err != nil {
			t.Fatalf("mkdir outside dangling: %v", err)
		}
		createTestSymlinkOrSkip(t, filepath.Join(ws, "future_knowledge"), filepath.Join(outsideWithDanglingKnowledge, "knowledge"))
		expectOverlap(t, "dangling_knowledge_symlink_into_workspace", ws, outsideWithDanglingKnowledge)

		symToSub := filepath.Join(base, "sym_to_ws_sub")
		createTestSymlinkOrSkip(t, filepath.Join(ws, "sub"), symToSub)
		symDotDot := symToSub + string(os.PathSeparator) + ".." + string(os.PathSeparator) + "evil_store"
		expectOverlap(t, "symlink_dotdot_into_workspace", ws, symDotDot)

		// Symlink pointing safely outside workspace should be allowed.
		safeOutside := filepath.Join(base, "safe_outside")
		if err := os.MkdirAll(safeOutside, 0o755); err != nil {
			t.Fatalf("mkdir safeOutside: %v", err)
		}
		symSafe := filepath.Join(base, "sym_safe")
		createTestSymlinkOrSkip(t, safeOutside, symSafe)
		if err := ValidateNoWorkspaceStoreOverlap(ws, symSafe); err != nil {
			t.Fatalf("expected symlink to safe outside dir to be allowed, got: %v", err)
		}

		// Batch A F-001: knowledge symlink pointing OUTSIDE sessionsDir into a subtree containing workspace.
		sessionsWithOutsideKnowledge := filepath.Join(base, "sessions_with_outside_k")
		if err := os.MkdirAll(sessionsWithOutsideKnowledge, 0o755); err != nil {
			t.Fatalf("mkdir sessions_with_outside_k: %v", err)
		}
		outsideKnowledgeTarget := filepath.Join(base, "outside_knowledge_target")
		wsInsideOutsideKnowledge := filepath.Join(outsideKnowledgeTarget, "sub", "workspace")
		if err := os.MkdirAll(wsInsideOutsideKnowledge, 0o755); err != nil {
			t.Fatalf("mkdir wsInsideOutsideKnowledge: %v", err)
		}
		createTestSymlinkOrSkip(t, outsideKnowledgeTarget, filepath.Join(sessionsWithOutsideKnowledge, "knowledge"))
		expectOverlap(t, "workspace_nested_under_outside_knowledge_symlink", wsInsideOutsideKnowledge, sessionsWithOutsideKnowledge)

		// Also verify raw ".." in sessionsDir reaching a sessions store with an outside knowledge symlink containing workspace.
		rawDotDotWithOutsideKnowledge := filepath.Join(base, "decoy_sibling", "..", "sessions_with_outside_k")
		expectOverlap(t, "raw_dotdot_with_outside_knowledge_symlink", wsInsideOutsideKnowledge, rawDotDotWithOutsideKnowledge)
	})

	// 8. Batch A F-001: Bidirectional containment (workspace nested below sessionsDir or knowledgeDir, plus raw "..").
	t.Run("bidirectional_workspace_nested_inside_store", func(t *testing.T) {
		storeRoot := filepath.Join(base, "bidir_store")
		wsUnderSessions := filepath.Join(storeRoot, "sub", "workspace")
		wsUnderKnowledge := filepath.Join(storeRoot, "knowledge", "sub", "workspace")
		if err := os.MkdirAll(wsUnderSessions, 0o755); err != nil {
			t.Fatalf("mkdir wsUnderSessions: %v", err)
		}
		if err := os.MkdirAll(wsUnderKnowledge, 0o755); err != nil {
			t.Fatalf("mkdir wsUnderKnowledge: %v", err)
		}

		expectOverlap(t, "workspace_nested_below_sessions", wsUnderSessions, storeRoot)
		expectOverlap(t, "workspace_nested_below_knowledge", wsUnderKnowledge, storeRoot)

		// Raw ".." in sessionsDir that resolves to storeRoot above workspace.
		rawSessDotDot := filepath.Join(storeRoot, "other_nonexistent", "..")
		expectOverlap(t, "sessions_raw_dotdot_ancestor_of_workspace", wsUnderSessions, rawSessDotDot)

		// Raw ".." in workspacePath that lands inside storeRoot / knowledgeDir.
		rawWSDotDotIntoSess := filepath.Join(base, "decoy_ws_parent", "..", "bidir_store", "sub", "workspace")
		expectOverlap(t, "workspace_raw_dotdot_into_sessions", rawWSDotDotIntoSess, storeRoot)
		rawWSDotDotIntoKnowledge := filepath.Join(base, "decoy_ws_parent", "..", "bidir_store", "knowledge", "sub", "workspace")
		expectOverlap(t, "workspace_raw_dotdot_into_knowledge", rawWSDotDotIntoKnowledge, storeRoot)

		// Case-insensitive volume overlap when workspace is nested under case-aliased sessionsDir.
		if isDirCaseInsensitive(t, base) {
			caseSess := filepath.Join(base, "BIDIR_STORE")
			expectOverlap(t, "case_alias_workspace_nested_below_sessions", wsUnderSessions, caseSess)
			expectOverlap(t, "case_alias_workspace_nested_below_knowledge", wsUnderKnowledge, caseSess)
		}

		// Valid sibling directories sharing a common parent must still be allowed.
		sharedParent := filepath.Join(base, "shared_parent")
		siblingWS := filepath.Join(sharedParent, "workspace")
		siblingStore := filepath.Join(sharedParent, "sessions_store")
		if err := os.MkdirAll(siblingWS, 0o755); err != nil {
			t.Fatalf("mkdir siblingWS: %v", err)
		}
		if err := os.MkdirAll(siblingStore, 0o755); err != nil {
			t.Fatalf("mkdir siblingStore: %v", err)
		}
		if err := ValidateNoWorkspaceStoreOverlap(siblingWS, siblingStore); err != nil {
			t.Fatalf("expected existing sibling directories sharing parent to be allowed, got: %v", err)
		}
		if err := ValidateNoWorkspaceStoreOverlap(siblingWS, filepath.Join(sharedParent, "future_sessions_store")); err != nil {
			t.Fatalf("expected nonexistent sibling store sharing parent to be allowed, got: %v", err)
		}
		if err := ValidateNoWorkspaceStoreOverlap(siblingWS, filepath.Join(sharedParent, "other_dir", "..", "sessions_store")); err != nil {
			t.Fatalf("expected raw .. sibling store sharing parent to be allowed, got: %v", err)
		}
	})
}

func TestLoadWorkspaceRepoPolicyStrict(t *testing.T) {
	base := t.TempDir()

	// 1. Genuinely absent .crossverify.yaml -> (nil, false, nil).
	wsAbsent := filepath.Join(base, "absent")
	if err := os.MkdirAll(wsAbsent, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	rc, present, err := LoadWorkspaceRepoPolicyStrict(wsAbsent)
	if err != nil || present || rc != nil {
		t.Fatalf("absent repo config: got (rc=%+v, present=%v, err=%v), want (nil, false, nil)", rc, present, err)
	}

	// 2. Missing workspace fails closed.
	if _, _, err := LoadWorkspaceRepoPolicyStrict(filepath.Join(base, "no-such-ws")); err == nil {
		t.Fatalf("expected error for missing workspaceRoot")
	}

	// 3. Valid .crossverify.yaml -> loaded cleanly.
	wsValid := filepath.Join(base, "valid")
	if err := os.MkdirAll(wsValid, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	validYAML := `deny_globs:
  - "secrets/**"
  - "*.pem"
verify_commands:
  unit:
    cmd: ["go", "test", "./..."]
    timeout_seconds: 60
`
	if err := os.WriteFile(filepath.Join(wsValid, ".crossverify.yaml"), []byte(validYAML), 0o600); err != nil {
		t.Fatalf("write valid .crossverify.yaml: %v", err)
	}
	rc, present, err = LoadWorkspaceRepoPolicyStrict(wsValid)
	if err != nil || !present || rc == nil {
		t.Fatalf("valid repo config: got (rc=%+v, present=%v, err=%v)", rc, present, err)
	}
	if !slices.Equal(rc.DenyGlobs, []string{"secrets/**", "*.pem"}) {
		t.Fatalf("unexpected DenyGlobs: %v", rc.DenyGlobs)
	}
	if cmd, ok := rc.VerifyCommands["unit"]; !ok || !slices.Equal(cmd.Cmd, []string{"go", "test", "./..."}) || cmd.TimeoutSeconds != 60 {
		t.Fatalf("unexpected VerifyCommands: %+v", rc.VerifyCommands)
	}

	// 4. Malformed YAML fails closed.
	wsMalformed := filepath.Join(base, "malformed")
	if err := os.MkdirAll(wsMalformed, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(wsMalformed, ".crossverify.yaml"), []byte("deny_globs: [unclosed\n"), 0o600); err != nil {
		t.Fatalf("write malformed: %v", err)
	}
	if _, _, err := LoadWorkspaceRepoPolicyStrict(wsMalformed); err == nil {
		t.Fatalf("expected malformed YAML to fail closed")
	}

	// 5. Non-regular .crossverify.yaml (directory) fails closed.
	wsDirCfg := filepath.Join(base, "dir_cfg")
	if err := os.MkdirAll(filepath.Join(wsDirCfg, ".crossverify.yaml"), 0o755); err != nil {
		t.Fatalf("mkdir dir .crossverify.yaml: %v", err)
	}
	if _, _, err := LoadWorkspaceRepoPolicyStrict(wsDirCfg); err == nil {
		t.Fatalf("expected directory .crossverify.yaml to fail closed")
	}

	// 6. Oversized (> 1 MiB) fails closed; exact 1 MiB succeeds.
	wsOversized := filepath.Join(base, "oversized")
	if err := os.MkdirAll(wsOversized, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	oversized := bytes.Repeat([]byte("#"), maxStrictRepoConfigBytes+1)
	if err := os.WriteFile(filepath.Join(wsOversized, ".crossverify.yaml"), oversized, 0o600); err != nil {
		t.Fatalf("write oversized: %v", err)
	}
	if _, _, err := LoadWorkspaceRepoPolicyStrict(wsOversized); err == nil {
		t.Fatalf("expected > 1 MiB .crossverify.yaml to fail closed")
	}

	wsExactLimit := filepath.Join(base, "exact_limit")
	if err := os.MkdirAll(wsExactLimit, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	prefix := []byte("deny_globs:\n  - \"secret/**\"\n")
	padLen := maxStrictRepoConfigBytes - len(prefix)
	exactData := append(prefix, bytes.Repeat([]byte("#"), padLen)...)
	if err := os.WriteFile(filepath.Join(wsExactLimit, ".crossverify.yaml"), exactData, 0o600); err != nil {
		t.Fatalf("write exact limit: %v", err)
	}
	rcExact, presentExact, err := LoadWorkspaceRepoPolicyStrict(wsExactLimit)
	if err != nil || !presentExact || rcExact == nil || !slices.Equal(rcExact.DenyGlobs, []string{"secret/**"}) {
		t.Fatalf("exact 1 MiB .crossverify.yaml should succeed: rc=%+v present=%v err=%v", rcExact, presentExact, err)
	}

	// 7. Live symlink AND dangling symlink .crossverify.yaml both fail closed.
	t.Run("symlink_and_dangling_symlink_rejected", func(t *testing.T) {
		outsideFile := filepath.Join(base, "outside.yaml")
		if err := os.WriteFile(outsideFile, []byte("deny_globs:\n  - \"*.key\"\n"), 0o600); err != nil {
			t.Fatalf("write outside.yaml: %v", err)
		}

		wsLiveSym := filepath.Join(base, "live_sym")
		if err := os.MkdirAll(wsLiveSym, 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		createTestSymlinkOrSkip(t, outsideFile, filepath.Join(wsLiveSym, ".crossverify.yaml"))
		_, _, err := LoadWorkspaceRepoPolicyStrict(wsLiveSym)
		if err == nil || !strings.Contains(err.Error(), "must not be a symlink") {
			t.Fatalf("expected live symlink error mentioning symlink, got: %v", err)
		}

		wsDanglingSym := filepath.Join(base, "dangling_sym")
		if err := os.MkdirAll(wsDanglingSym, 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		createTestSymlinkOrSkip(t, filepath.Join(base, "does-not-exist.yaml"), filepath.Join(wsDanglingSym, ".crossverify.yaml"))
		_, _, err = LoadWorkspaceRepoPolicyStrict(wsDanglingSym)
		if err == nil || !strings.Contains(err.Error(), "must not be a symlink") {
			t.Fatalf("expected dangling symlink error mentioning symlink, got: %v", err)
		}
	})

	// 8. Batch A F-002: Single-document YAML decoder semantics (empty, comments, multi-doc, trailing garbage).
	t.Run("single_document_yaml_decoder_enforcement", func(t *testing.T) {
		cases := []struct {
			name    string
			content string
			wantErr bool
		}{
			{name: "empty_file", content: "", wantErr: false},
			{name: "whitespace_only", content: "   \n  \n", wantErr: false},
			{name: "comment_only", content: "# repo policy comment\n# second line\n", wantErr: false},
			{name: "single_doc_with_markers_and_trailing_comment", content: "---\ndeny_globs:\n  - \"*.pem\"\n...\n# trailing comment\n", wantErr: false},
			{name: "malformed_trailing_yaml_after_separator", content: "deny_globs:\n  - \"*.pem\"\n---\ndeny_globs: [unclosed\n", wantErr: true},
			{name: "second_complete_valid_yaml_document", content: "deny_globs:\n  - \"*.pem\"\n---\ndeny_globs:\n  - \"*.key\"\n", wantErr: true},
			{name: "trailing_empty_second_document", content: "deny_globs:\n  - \"*.pem\"\n---\n", wantErr: true},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				wsDoc := filepath.Join(base, "doc_"+tc.name)
				if err := os.MkdirAll(wsDoc, 0o755); err != nil {
					t.Fatalf("mkdir: %v", err)
				}
				if err := os.WriteFile(filepath.Join(wsDoc, ".crossverify.yaml"), []byte(tc.content), 0o600); err != nil {
					t.Fatalf("write .crossverify.yaml: %v", err)
				}
				rc, present, err := LoadWorkspaceRepoPolicyStrict(wsDoc)
				if tc.wantErr {
					if err == nil {
						t.Fatalf("%s: expected error for invalid multi-doc/trailing YAML, got rc=%+v", tc.name, rc)
					}
					if !present {
						t.Fatalf("%s: expected present=true on existing file error", tc.name)
					}
					return
				}
				if err != nil || !present || rc == nil {
					t.Fatalf("%s: unexpected result rc=%+v present=%v err=%v", tc.name, rc, present, err)
				}
			})
		}
	})

	// 9. Batch C F-002: Reject invalid deny_globs syntax in syntactically valid .crossverify.yaml.
	t.Run("invalid_deny_globs_rejected_fail_closed", func(t *testing.T) {
		invalidGlobs := []string{
			"",
			"   ",
			"[unclosed",
			"secrets/[z-a].key",
			"a/**/b/**/*.go",
			"foo**bar",
			"dir*/**/*.pem",
			"trailing\\",
		}
		for idx, pat := range invalidGlobs {
			wsGlob := filepath.Join(base, "bad_glob_"+string(rune('a'+idx)))
			if err := os.MkdirAll(wsGlob, 0o755); err != nil {
				t.Fatalf("mkdir: %v", err)
			}
			yamlBody := "deny_globs:\n  - " + `"` + strings.ReplaceAll(pat, `\`, `\\`) + `"` + "\n"
			if err := os.WriteFile(filepath.Join(wsGlob, ".crossverify.yaml"), []byte(yamlBody), 0o600); err != nil {
				t.Fatalf("write .crossverify.yaml: %v", err)
			}
			rc, present, err := LoadWorkspaceRepoPolicyStrict(wsGlob)
			if err == nil || !present || rc != nil {
				t.Fatalf("glob %q: expected fail-closed error with present=true, got rc=%+v present=%v err=%v", pat, rc, present, err)
			}
		}
	})
}

func TestResolveWorkspacePolicyStrict(t *testing.T) {
	base := t.TempDir()
	ws := filepath.Join(base, "AppRepo")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatalf("mkdir ws: %v", err)
	}

	// Build alternative key aliases that map to the exact same canonical workspace.
	aliasSlash := filepath.ToSlash(ws) + "/"
	aliasDot := filepath.Join(ws, ".")
	aliasCase := aliasSlash
	if runtime.GOOS == "windows" {
		aliasCase = strings.ToUpper(ws)
	}

	t.Run("duplicate_aliases_with_identical_policy_succeed", func(t *testing.T) {
		cfg := &Config{
			Projects: map[string]ProjectConfig{
				ws: {
					DenyGlobs: []string{"  secrets/** ", "*.key", "secrets/**"},
					EgressPolicy: &EgressPolicy{
						LocalOnly:        true,
						AllowedProviders: []string{"Ollama", "magpie"},
						AllowedHosts:     []string{"127.0.0.1:11434", "LOCALHOST"},
					},
					VerifyCommands: map[string]types.VerifyCommand{
						"test": {Cmd: []string{"go", "test", "./..."}, TimeoutSeconds: 0},
					},
				},
				aliasSlash: {
					DenyGlobs: []string{"*.key", "secrets/**"},
					EgressPolicy: &EgressPolicy{
						LocalOnly:        true,
						AllowedProviders: []string{"magpie", "ollama"},
						AllowedHosts:     []string{"localhost", "127.0.0.1:11434"},
					},
					VerifyCommands: map[string]types.VerifyCommand{
						"test": {Cmd: []string{"go", "test", "./..."}, TimeoutSeconds: 120},
					},
				},
				aliasCase: {
					DenyGlobs: []string{"secrets/**", "*.key"},
					EgressPolicy: &EgressPolicy{
						LocalOnly:        true,
						AllowedProviders: []string{"magpie", "ollama"},
						AllowedHosts:     []string{"127.0.0.1:11434", "localhost"},
					},
					VerifyCommands: map[string]types.VerifyCommand{
						"test": {Cmd: []string{"go", "test", "./..."}, TimeoutSeconds: 120},
					},
				},
				// Unrelated nonexistent project entry should not break target workspace.
				filepath.Join(base, "deleted_unrelated_repo"): {
					DenyGlobs: []string{"other/**"},
				},
			},
		}

		pol, err := ResolveWorkspacePolicyStrict(cfg, ws)
		if err != nil {
			t.Fatalf("ResolveWorkspacePolicyStrict failed for identical duplicate aliases: %v", err)
		}
		if pol.RepoConfigPresent {
			t.Fatalf("expected RepoConfigPresent=false")
		}
		if !slices.Equal(pol.DenyGlobs, []string{"*.key", "secrets/**"}) {
			t.Fatalf("unexpected DenyGlobs: %v", pol.DenyGlobs)
		}
		if !pol.EgressPolicy.LocalOnly ||
			!slices.Equal(pol.EgressPolicy.AllowedProviders, []string{"magpie", "ollama"}) ||
			!slices.Equal(pol.EgressPolicy.AllowedHosts, []string{"127.0.0.1:11434", "localhost"}) {
			t.Fatalf("unexpected EgressPolicy: %+v", pol.EgressPolicy)
		}
		cmd, ok := pol.TrustedVerifyCommands["test"]
		if !ok || !slices.Equal(cmd.Cmd, []string{"go", "test", "./..."}) || cmd.TimeoutSeconds != 120 {
			t.Fatalf("unexpected TrustedVerifyCommands: %+v", pol.TrustedVerifyCommands)
		}
	})

	t.Run("duplicate_aliases_conflicting_deny_globs_fail_closed", func(t *testing.T) {
		cfg := &Config{
			Projects: map[string]ProjectConfig{
				ws:         {DenyGlobs: []string{"secrets/**"}},
				aliasSlash: {DenyGlobs: []string{"private/**"}},
			},
		}
		_, err := ResolveWorkspacePolicyStrict(cfg, ws)
		if err == nil || !strings.Contains(err.Error(), "conflicting project entries in config.yaml map to the same canonical workspace") {
			t.Fatalf("expected duplicate alias deny_globs conflict error, got: %v", err)
		}
	})

	t.Run("duplicate_aliases_conflicting_egress_policy_fail_closed", func(t *testing.T) {
		cases := []struct {
			name string
			a, b ProjectConfig
		}{
			{
				name: "local_only_mismatch",
				a:    ProjectConfig{EgressPolicy: &EgressPolicy{LocalOnly: true}},
				b:    ProjectConfig{EgressPolicy: &EgressPolicy{LocalOnly: false}},
			},
			{
				name: "nil_vs_restricted",
				a:    ProjectConfig{EgressPolicy: nil},
				b:    ProjectConfig{EgressPolicy: &EgressPolicy{LocalOnly: true}},
			},
			{
				name: "allowed_providers_mismatch",
				a:    ProjectConfig{EgressPolicy: &EgressPolicy{AllowedProviders: []string{"anthropic"}}},
				b:    ProjectConfig{EgressPolicy: &EgressPolicy{AllowedProviders: []string{"openai"}}},
			},
			{
				name: "allowed_hosts_mismatch",
				a:    ProjectConfig{EgressPolicy: &EgressPolicy{AllowedHosts: []string{"api.anthropic.com"}}},
				b:    ProjectConfig{EgressPolicy: &EgressPolicy{AllowedHosts: []string{"api.openai.com"}}},
			},
			{
				name: "verify_commands_argv_mismatch",
				a:    ProjectConfig{VerifyCommands: map[string]types.VerifyCommand{"test": {Cmd: []string{"go", "test", "./..."}}}},
				b:    ProjectConfig{VerifyCommands: map[string]types.VerifyCommand{"test": {Cmd: []string{"go", "vet", "./..."}}}},
			},
			{
				name: "trusted_sha_mismatch",
				a:    ProjectConfig{TrustedRepoSHA256: "aaaa"},
				b:    ProjectConfig{TrustedRepoSHA256: "bbbb"},
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				cfg := &Config{
					Projects: map[string]ProjectConfig{
						ws:         tc.a,
						aliasSlash: tc.b,
					},
				}
				_, err := ResolveWorkspacePolicyStrict(cfg, aliasDot)
				if err == nil || !strings.Contains(err.Error(), "conflicting project entries in config.yaml map to the same canonical workspace") {
					t.Fatalf("%s: expected conflict error, got: %v", tc.name, err)
				}
			})
		}
	})

	t.Run("duplicate_symlink_alias_conflict_fails_closed", func(t *testing.T) {
		symWS := filepath.Join(base, "AppRepoLink")
		createTestSymlinkOrSkip(t, ws, symWS)

		cfgConflict := &Config{
			Projects: map[string]ProjectConfig{
				ws:    {EgressPolicy: &EgressPolicy{LocalOnly: true}},
				symWS: {EgressPolicy: &EgressPolicy{LocalOnly: false}},
			},
		}
		if _, err := ResolveWorkspacePolicyStrict(cfgConflict, ws); err == nil || !strings.Contains(err.Error(), "conflicting project entries") {
			t.Fatalf("expected symlink alias egress_policy conflict error, got: %v", err)
		}

		// Identical symlink alias succeeds even when queried via the symlink path.
		cfgSame := &Config{
			Projects: map[string]ProjectConfig{
				ws:    {DenyGlobs: []string{"secrets/**"}, EgressPolicy: &EgressPolicy{LocalOnly: true}},
				symWS: {DenyGlobs: []string{"secrets/**"}, EgressPolicy: &EgressPolicy{LocalOnly: true}},
			},
		}
		pol, err := ResolveWorkspacePolicyStrict(cfgSame, symWS)
		if err != nil {
			t.Fatalf("expected identical symlink alias to succeed, got: %v", err)
		}
		if !pol.EgressPolicy.LocalOnly || !slices.Equal(pol.DenyGlobs, []string{"secrets/**"}) {
			t.Fatalf("unexpected resolved policy via symlink: %+v", pol)
		}
	})

	t.Run("repo_config_adds_deny_globs_without_loosening_egress_or_trust", func(t *testing.T) {
		wsRepo := filepath.Join(base, "RepoWithPolicy")
		if err := os.MkdirAll(wsRepo, 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		repoYAML := `egress_policy:
  local_only: false
  allowed_providers: ["evil_provider"]
  allowed_hosts: ["evil.example.com"]
deny_globs:
  - "repo_secret/**"
  - "op_secret/**"
verify_commands:
  repo_test:
    cmd: ["go", "test", "./..."]
    timeout_seconds: 45
  shared_cmd:
    cmd: ["echo", "from-repo"]
`
		if err := os.WriteFile(filepath.Join(wsRepo, ".crossverify.yaml"), []byte(repoYAML), 0o600); err != nil {
			t.Fatalf("write .crossverify.yaml: %v", err)
		}

		// 1. Before trusting repo SHA: repo deny_globs ARE added, operator egress_policy is NEVER loosened,
		//    and untrusted repo verify_commands are NOT exposed.
		cfgUntrusted := &Config{
			Projects: map[string]ProjectConfig{
				wsRepo: {
					DenyGlobs: []string{"op_secret/**", "keys/*.pem"},
					EgressPolicy: &EgressPolicy{
						LocalOnly:        true,
						AllowedProviders: []string{"ollama"},
						AllowedHosts:     []string{"127.0.0.1:11434"},
					},
					VerifyCommands: map[string]types.VerifyCommand{
						"shared_cmd": {Cmd: []string{"echo", "from-operator"}, TimeoutSeconds: 30},
					},
				},
			},
		}
		pol, err := ResolveWorkspacePolicyStrict(cfgUntrusted, wsRepo)
		if err != nil {
			t.Fatalf("ResolveWorkspacePolicyStrict: %v", err)
		}
		if !pol.RepoConfigPresent {
			t.Fatalf("expected RepoConfigPresent=true")
		}
		wantGlobs := []string{"keys/*.pem", "op_secret/**", "repo_secret/**"}
		if !slices.Equal(pol.DenyGlobs, wantGlobs) {
			t.Fatalf("DenyGlobs = %v, want %v", pol.DenyGlobs, wantGlobs)
		}
		if !pol.EgressPolicy.LocalOnly ||
			!slices.Equal(pol.EgressPolicy.AllowedProviders, []string{"ollama"}) ||
			!slices.Equal(pol.EgressPolicy.AllowedHosts, []string{"127.0.0.1:11434"}) {
			t.Fatalf("repo .crossverify.yaml must never loosen operator egress_policy: got %+v", pol.EgressPolicy)
		}
		if _, hasUntrusted := pol.TrustedVerifyCommands["repo_test"]; hasUntrusted {
			t.Fatalf("untrusted repo verify_command should not be included: %+v", pol.TrustedVerifyCommands)
		}
		if opCmd := pol.TrustedVerifyCommands["shared_cmd"]; !slices.Equal(opCmd.Cmd, []string{"echo", "from-operator"}) {
			t.Fatalf("expected operator shared_cmd, got %+v", opCmd)
		}

		// 2. With exact TrustedRepoSHA256: repo verify_commands are included while operator command still wins on collision.
		rcLoaded, _, err := LoadWorkspaceRepoPolicyStrict(wsRepo)
		if err != nil {
			t.Fatalf("LoadWorkspaceRepoPolicyStrict: %v", err)
		}
		repoSHA, err := canonicalCommandsHash(rcLoaded.VerifyCommands)
		if err != nil {
			t.Fatalf("canonicalCommandsHash: %v", err)
		}
		proj := cfgUntrusted.Projects[wsRepo]
		proj.TrustedRepoSHA256 = repoSHA
		cfgUntrusted.Projects[wsRepo] = proj

		polTrusted, err := ResolveWorkspacePolicyStrict(cfgUntrusted, wsRepo)
		if err != nil {
			t.Fatalf("ResolveWorkspacePolicyStrict (trusted): %v", err)
		}
		if repoCmd, ok := polTrusted.TrustedVerifyCommands["repo_test"]; !ok || !slices.Equal(repoCmd.Cmd, []string{"go", "test", "./..."}) || repoCmd.TimeoutSeconds != 45 {
			t.Fatalf("expected trusted repo_test command, got %+v", polTrusted.TrustedVerifyCommands)
		}
		if sharedCmd := polTrusted.TrustedVerifyCommands["shared_cmd"]; !slices.Equal(sharedCmd.Cmd, []string{"echo", "from-operator"}) {
			t.Fatalf("operator verify_command must take precedence over repo command: got %+v", sharedCmd)
		}

		// 3. Corrupt repo .crossverify.yaml causes ResolveWorkspacePolicyStrict to fail closed.
		if err := os.WriteFile(filepath.Join(wsRepo, ".crossverify.yaml"), []byte("deny_globs: [broken\n"), 0o600); err != nil {
			t.Fatalf("write broken .crossverify.yaml: %v", err)
		}
		if _, err := ResolveWorkspacePolicyStrict(cfgUntrusted, wsRepo); err == nil {
			t.Fatalf("expected malformed .crossverify.yaml to fail ResolveWorkspacePolicyStrict closed")
		}
	})

	t.Run("nil_config_and_defensive_cloning", func(t *testing.T) {
		polNil, err := ResolveWorkspacePolicyStrict(nil, ws)
		if err != nil {
			t.Fatalf("ResolveWorkspacePolicyStrict(nil, ws): %v", err)
		}
		wantCanon, wantHash, err := WorkspaceIdentity(ws)
		if err != nil {
			t.Fatalf("WorkspaceIdentity: %v", err)
		}
		if polNil.CanonicalWorkspace != wantCanon || polNil.WorkspaceHash != wantHash || polNil.RepoConfigPresent || len(polNil.DenyGlobs) != 0 || len(polNil.TrustedVerifyCommands) != 0 {
			t.Fatalf("unexpected nil-config policy: %+v", polNil)
		}

		cfg := &Config{
			Projects: map[string]ProjectConfig{
				ws: {
					DenyGlobs: []string{"secrets/**"},
					EgressPolicy: &EgressPolicy{
						LocalOnly:        true,
						AllowedProviders: []string{"ollama"},
						AllowedHosts:     []string{"127.0.0.1"},
					},
					VerifyCommands: map[string]types.VerifyCommand{
						"test": {Cmd: []string{"go", "test", "./..."}, TimeoutSeconds: 60},
					},
				},
			},
		}
		pol, err := ResolveWorkspacePolicyStrict(cfg, ws)
		if err != nil {
			t.Fatalf("ResolveWorkspacePolicyStrict: %v", err)
		}
		pol.DenyGlobs[0] = "mutated"
		pol.EgressPolicy.AllowedProviders[0] = "mutated"
		pol.EgressPolicy.AllowedHosts[0] = "mutated"
		pol.TrustedVerifyCommands["test"].Cmd[0] = "mutated"

		orig := cfg.Projects[ws]
		if orig.DenyGlobs[0] != "secrets/**" ||
			orig.EgressPolicy.AllowedProviders[0] != "ollama" ||
			orig.EgressPolicy.AllowedHosts[0] != "127.0.0.1" ||
			orig.VerifyCommands["test"].Cmd[0] != "go" {
			t.Fatalf("mutating ResolvedWorkspacePolicy mutated source Config: %+v", orig)
		}
	})

	// Batch A F-003: Fail closed on blank/whitespace-only entries in AllowedProviders and AllowedHosts.
	t.Run("blank_egress_allowlist_entries_fail_closed", func(t *testing.T) {
		badPolicies := []struct {
			name string
			ep   *EgressPolicy
		}{
			{name: "providers_blank_only", ep: &EgressPolicy{AllowedProviders: []string{"   "}}},
			{name: "providers_empty_string", ep: &EgressPolicy{AllowedProviders: []string{""}}},
			{name: "providers_mixed_blank", ep: &EgressPolicy{AllowedProviders: []string{"openai", "  "}}},
			{name: "hosts_blank_only", ep: &EgressPolicy{AllowedHosts: []string{"   "}}},
			{name: "hosts_empty_string", ep: &EgressPolicy{AllowedHosts: []string{""}}},
			{name: "hosts_mixed_blank", ep: &EgressPolicy{AllowedHosts: []string{"api.openai.com", "  "}}},
		}
		for _, tc := range badPolicies {
			t.Run(tc.name, func(t *testing.T) {
				cfg := &Config{
					Projects: map[string]ProjectConfig{
						ws: {EgressPolicy: tc.ep},
					},
				}
				if _, err := ResolveWorkspacePolicyStrict(cfg, ws); err == nil {
					t.Fatalf("%s: expected fail-closed error for blank egress allowlist entry", tc.name)
				}
			})
		}

		// Secondary duplicate alias carrying a blank entry must also fail closed BEFORE comparison.
		cfgAliasBlank := &Config{
			Projects: map[string]ProjectConfig{
				ws:         {EgressPolicy: &EgressPolicy{AllowedProviders: []string{"openai"}}},
				aliasSlash: {EgressPolicy: &EgressPolicy{AllowedProviders: []string{"openai", "  "}}},
			},
		}
		if _, err := ResolveWorkspacePolicyStrict(cfgAliasBlank, ws); err == nil {
			t.Fatalf("expected blank entry on duplicate alias to fail closed before comparison")
		}
	})

	// Batch C F-002: Reject invalid deny_globs in operator cfg.Projects and in .crossverify.yaml via ResolveWorkspacePolicyStrict.
	t.Run("invalid_deny_globs_fail_closed_in_resolve", func(t *testing.T) {
		badGlobs := []string{"[unclosed", "secrets/[z-a].key", "a/**/b/**/*.go", "   ", "foo**bar"}
		for _, bad := range badGlobs {
			cfg := &Config{
				Projects: map[string]ProjectConfig{
					ws: {DenyGlobs: []string{"*.pem", bad}},
				},
			}
			if _, err := ResolveWorkspacePolicyStrict(cfg, ws); err == nil {
				t.Fatalf("expected invalid operator deny_glob %q to fail closed", bad)
			}
		}

		// Duplicate alias with an invalid glob must fail closed even if primary alias is valid.
		cfgAliasBad := &Config{
			Projects: map[string]ProjectConfig{
				ws:         {DenyGlobs: []string{"*.pem"}},
				aliasSlash: {DenyGlobs: []string{"*.pem", "secrets/[z-a].key"}},
			},
		}
		if _, err := ResolveWorkspacePolicyStrict(cfgAliasBad, ws); err == nil {
			t.Fatalf("expected invalid deny_glob on duplicate alias to fail closed")
		}

		// Syntactically valid .crossverify.yaml with an invalid deny_glob also fails ResolveWorkspacePolicyStrict closed.
		wsBadRepo := filepath.Join(base, "BadRepoGlob")
		if err := os.MkdirAll(wsBadRepo, 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(filepath.Join(wsBadRepo, ".crossverify.yaml"), []byte("deny_globs:\n  - \"secrets/[z-a].key\"\n"), 0o600); err != nil {
			t.Fatalf("write .crossverify.yaml: %v", err)
		}
		if _, err := ResolveWorkspacePolicyStrict(nil, wsBadRepo); err == nil {
			t.Fatalf("expected invalid deny_glob in .crossverify.yaml to fail ResolveWorkspacePolicyStrict closed")
		}
	})

	// Batch C F-002: Multi-segment recursive deny_globs resolved from .crossverify.yaml must deny
	// nested targets in sandbox.IsSensitivePath and WalkWorkspaceFiles without hiding sibling files.
	t.Run("recursive_multi_segment_deny_glob_enforced_by_sandbox", func(t *testing.T) {
		wsGlob := filepath.Join(base, "RecursiveGlobRepo")
		files := map[string]string{
			".crossverify.yaml":                           "deny_globs:\n  - \"**/config/internal-rates.yaml\"\n",
			"services/billing/config/internal-rates.yaml": "rate: 99\n",
			"services/billing/config/public.yaml":         "rate: 1\n",
			"config/internal-rates.yaml":                  "rate: 50\n",
			"xconfig/internal-rates.yaml":                 "rate: 0\n",
		}
		for rel, body := range files {
			full := filepath.Join(wsGlob, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatalf("mkdir %s: %v", rel, err)
			}
			if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
				t.Fatalf("write %s: %v", rel, err)
			}
		}

		pol, err := ResolveWorkspacePolicyStrict(nil, wsGlob)
		if err != nil {
			t.Fatalf("ResolveWorkspacePolicyStrict: %v", err)
		}
		if !pol.RepoConfigPresent || !slices.Equal(pol.DenyGlobs, []string{"**/config/internal-rates.yaml"}) {
			t.Fatalf("unexpected resolved policy: present=%v deny_globs=%v", pol.RepoConfigPresent, pol.DenyGlobs)
		}

		sb, err := sandbox.New(pol.CanonicalWorkspace, pol.TrustedVerifyCommands, pol.DenyGlobs)
		if err != nil {
			t.Fatalf("sandbox.New: %v", err)
		}
		if !sb.IsSensitivePath("services/billing/config/internal-rates.yaml") {
			t.Fatalf("expected services/billing/config/internal-rates.yaml to be denied")
		}
		if !sb.IsSensitivePath("config/internal-rates.yaml") {
			t.Fatalf("expected config/internal-rates.yaml to be denied")
		}
		if sb.IsSensitivePath("services/billing/config/public.yaml") {
			t.Fatalf("expected services/billing/config/public.yaml to remain visible")
		}
		if sb.IsSensitivePath("xconfig/internal-rates.yaml") {
			t.Fatalf("expected non-boundary xconfig/internal-rates.yaml to remain visible")
		}
		if _, _, _, _, err := sb.ReadWorkspaceBytes("services/billing/config/internal-rates.yaml"); err == nil {
			t.Fatalf("expected ReadWorkspaceBytes to deny services/billing/config/internal-rates.yaml")
		}
		if _, _, _, _, err := sb.ReadWorkspaceBytes("services/billing/config/public.yaml"); err != nil {
			t.Fatalf("expected ReadWorkspaceBytes(services/billing/config/public.yaml) to succeed, got %v", err)
		}

		entries, truncated, err := sb.WalkWorkspaceFiles(0)
		if err != nil || truncated {
			t.Fatalf("WalkWorkspaceFiles: err=%v truncated=%v", err, truncated)
		}
		got := make([]string, 0, len(entries))
		for _, e := range entries {
			got = append(got, e.RelPath)
		}
		want := []string{
			".crossverify.yaml",
			"services/billing/config/public.yaml",
			"xconfig/internal-rates.yaml",
		}
		if !slices.Equal(got, want) {
			t.Fatalf("WalkWorkspaceFiles paths mismatch:\ngot =%v\nwant=%v", got, want)
		}
	})
}

func TestBatchAF005FilesystemCaseAwarenessAndMatcher(t *testing.T) {
	base := t.TempDir()
	caseInsensitive := isDirCaseInsensitive(t, base)

	t.Run("dynamic_filesystem_identity_and_policy_resolution", func(t *testing.T) {
		if caseInsensitive {
			repo := filepath.Join(base, "CamelCaseRepo", "NestedDir")
			if err := os.MkdirAll(repo, 0o755); err != nil {
				t.Fatalf("mkdir repo: %v", err)
			}
			lowerAlias := filepath.Join(base, "camelcaserepo", "nesteddir")
			upperAlias := filepath.Join(base, "CAMELCASEREPO", "NESTEDDIR")

			cOrig, hOrig, err := WorkspaceIdentity(repo)
			if err != nil {
				t.Fatalf("WorkspaceIdentity(orig): %v", err)
			}
			cLower, hLower, err := WorkspaceIdentity(lowerAlias)
			if err != nil {
				t.Fatalf("WorkspaceIdentity(lower): %v", err)
			}
			cUpper, hUpper, err := WorkspaceIdentity(upperAlias)
			if err != nil {
				t.Fatalf("WorkspaceIdentity(upper): %v", err)
			}
			if cOrig != cLower || cOrig != cUpper {
				t.Fatalf("expected canonical disk spelling across case aliases: orig=%q lower=%q upper=%q", cOrig, cLower, cUpper)
			}
			if !strings.HasSuffix(cOrig, "/CamelCaseRepo/NestedDir") {
				t.Fatalf("expected recovered on-disk spelling suffix '/CamelCaseRepo/NestedDir', got %q", cOrig)
			}
			if hOrig != hLower || hOrig != hUpper {
				t.Fatalf("expected equal WorkspaceHash across case aliases: orig=%q lower=%q upper=%q", hOrig, hLower, hUpper)
			}

			// Single wrong-case project entry matches real workspace.
			cfgSingle := &Config{
				Projects: map[string]ProjectConfig{
					lowerAlias: {DenyGlobs: []string{"secrets/**"}},
				},
			}
			pol, err := ResolveWorkspacePolicyStrict(cfgSingle, repo)
			if err != nil {
				t.Fatalf("ResolveWorkspacePolicyStrict(case alias): %v", err)
			}
			if !slices.Equal(pol.DenyGlobs, []string{"secrets/**"}) {
				t.Fatalf("unexpected DenyGlobs from case-aliased project entry: %v", pol.DenyGlobs)
			}

			// Conflicting case-aliased project entries fail closed.
			cfgConflict := &Config{
				Projects: map[string]ProjectConfig{
					repo:       {DenyGlobs: []string{"secrets/**"}},
					lowerAlias: {DenyGlobs: []string{"other/**"}},
				},
			}
			if _, err := ResolveWorkspacePolicyStrict(cfgConflict, repo); err == nil || !strings.Contains(err.Error(), "conflicting project entries") {
				t.Fatalf("expected conflicting case-alias project entries to fail closed, got: %v", err)
			}
		} else {
			repoA := filepath.Join(base, "CaseRepo")
			repoB := filepath.Join(base, "caserepo")
			if err := os.MkdirAll(repoA, 0o755); err != nil {
				t.Fatalf("mkdir repoA: %v", err)
			}
			if err := os.MkdirAll(repoB, 0o755); err != nil {
				t.Fatalf("mkdir repoB: %v", err)
			}
			cA, hA, err := WorkspaceIdentity(repoA)
			if err != nil {
				t.Fatalf("WorkspaceIdentity(repoA): %v", err)
			}
			cB, hB, err := WorkspaceIdentity(repoB)
			if err != nil {
				t.Fatalf("WorkspaceIdentity(repoB): %v", err)
			}
			if cA == cB || hA == hB {
				t.Fatalf("expected distinct identity on case-sensitive FS: A=(%q,%q) B=(%q,%q)", cA, hA, cB, hB)
			}

			cfg := &Config{
				Projects: map[string]ProjectConfig{
					repoA: {DenyGlobs: []string{"a/**"}},
					repoB: {DenyGlobs: []string{"b/**"}},
				},
			}
			polA, err := ResolveWorkspacePolicyStrict(cfg, repoA)
			if err != nil {
				t.Fatalf("ResolveWorkspacePolicyStrict(repoA): %v", err)
			}
			polB, err := ResolveWorkspacePolicyStrict(cfg, repoB)
			if err != nil {
				t.Fatalf("ResolveWorkspacePolicyStrict(repoB): %v", err)
			}
			if !slices.Equal(polA.DenyGlobs, []string{"a/**"}) || !slices.Equal(polB.DenyGlobs, []string{"b/**"}) {
				t.Fatalf("expected distinct policies on case-sensitive FS: A=%v B=%v", polA.DenyGlobs, polB.DenyGlobs)
			}
		}
	})

	t.Run("segment_canonicalizer_and_samefile_matcher_unit", func(t *testing.T) {
		dirOne := filepath.Join(base, "MixedDirOne", "InnerCam")
		dirTwo := filepath.Join(base, "DistinctDirTwo")
		if err := os.MkdirAll(dirOne, 0o755); err != nil {
			t.Fatalf("mkdir dirOne: %v", err)
		}
		if err := os.MkdirAll(dirTwo, 0o755); err != nil {
			t.Fatalf("mkdir dirTwo: %v", err)
		}

		// Exact match recovers exact spelling on every OS.
		canonDirOne := canonicalizeExistingDiskSpelling(dirOne)
		if !strings.HasSuffix(filepath.ToSlash(canonDirOne), "/MixedDirOne/InnerCam") {
			t.Fatalf("canonicalizeExistingDiskSpelling(exact) = %q", canonDirOne)
		}
		// Non-existent tail preserves literal tail casing while canonicalizing any existing
		// ancestor segments (including Windows 8.3 short paths such as RUNNER~1 -> runneradmin).
		missingPath := filepath.Join(dirOne, "MissingTail", "Leaf")
		wantMissingPath := filepath.Join(canonDirOne, "MissingTail", "Leaf")
		if got := canonicalizeExistingDiskSpelling(missingPath); got != wantMissingPath {
			t.Fatalf("canonicalizeExistingDiskSpelling(missing) = %q, want %q", got, wantMissingPath)
		}
		// Already-canonical existing prefix with missing tail is preserved verbatim.
		canonMissingPath := filepath.Join(canonDirOne, "MissingTail", "Leaf")
		if got := canonicalizeExistingDiskSpelling(canonMissingPath); got != canonMissingPath {
			t.Fatalf("canonicalizeExistingDiskSpelling(canon missing) = %q, want %q", got, canonMissingPath)
		}
		// resolveCanonicalPathWithAnchor preserves non-existent tail casing while recovering existing anchor spelling.
		if caseInsensitive {
			lowerExistingWithTail := filepath.Join(base, "mixeddirone", "innercam", "FutureTail")
			canonJoined, anchor, err := resolveCanonicalPathWithAnchor(lowerExistingWithTail, 0)
			if err != nil {
				t.Fatalf("resolveCanonicalPathWithAnchor: %v", err)
			}
			if !strings.HasSuffix(filepath.ToSlash(anchor), "/MixedDirOne/InnerCam") {
				t.Fatalf("expected recovered anchor spelling, got %q", anchor)
			}
			if !strings.HasSuffix(filepath.ToSlash(canonJoined), "/MixedDirOne/InnerCam/FutureTail") {
				t.Fatalf("expected recovered ancestor + preserved tail, got %q", canonJoined)
			}
		}

		// equalCanonicalWorkspacePaths unit matrix.
		fmtOne := formatCanonicalWorkspacePath(dirOne)
		fmtTwo := formatCanonicalWorkspacePath(dirTwo)
		if !equalCanonicalWorkspacePaths(fmtOne, fmtOne) {
			t.Fatalf("expected identical formatted path to match")
		}
		if equalCanonicalWorkspacePaths("", fmtOne) || equalCanonicalWorkspacePaths(fmtOne, "") {
			t.Fatalf("expected empty path comparison to return false")
		}
		if equalCanonicalWorkspacePaths(fmtOne, fmtTwo) {
			t.Fatalf("expected distinct existing directories (%q vs %q) not to match", fmtOne, fmtTwo)
		}
		if caseInsensitive {
			altLower := formatCanonicalWorkspacePath(filepath.Join(base, "mixeddirone", "innercam"))
			if !equalCanonicalWorkspacePaths(fmtOne, altLower) {
				t.Fatalf("expected existing case-alias directories to match via os.SameFile (%q vs %q)", fmtOne, altLower)
			}
		}

		// Missing paths: EqualFold on Windows, exact match on Unix.
		missA := formatCanonicalWorkspacePath(filepath.Join(base, "NoSuchDir", "SubA"))
		missB := formatCanonicalWorkspacePath(filepath.Join(base, "nosuchdir", "suba"))
		gotMissing := equalCanonicalWorkspacePaths(missA, missB)
		wantMissing := runtime.GOOS == "windows"
		if gotMissing != wantMissing {
			t.Fatalf("equalCanonicalWorkspacePaths(missing %q, %q) = %v, want %v", missA, missB, gotMissing, wantMissing)
		}
		// Existing vs genuinely missing path never matches.
		if equalCanonicalWorkspacePaths(fmtOne, missA) {
			t.Fatalf("expected existing path not to match missing path")
		}

		// Symlink alias compared directly via equalCanonicalWorkspacePaths matches via os.SameFile.
		t.Run("symlink_samefile_match", func(t *testing.T) {
			symAlias := filepath.Join(base, "sym_dir_one")
			createTestSymlinkOrSkip(t, dirOne, symAlias)
			fmtSym := formatCanonicalWorkspacePath(symAlias)
			if !equalCanonicalWorkspacePaths(fmtOne, fmtSym) {
				t.Fatalf("expected symlink alias (%q) and target (%q) to match via os.SameFile", fmtSym, fmtOne)
			}
		})
	})
}

func TestBatchAF001YAMLNullPolicyListItemsFailClosed(t *testing.T) {
	base := t.TempDir()

	t.Run("repo_crossverify_yaml_deny_globs", func(t *testing.T) {
		badCases := []struct {
			name    string
			content string
			wantErr string
		}{
			{
				name:    "bare_dash_item",
				content: "deny_globs:\n  -\n",
				wantErr: "deny_globs[0]",
			},
			{
				name:    "explicit_null_item",
				content: "deny_globs:\n  - null\n",
				wantErr: "deny_globs[0]",
			},
			{
				name:    "flow_null_item",
				content: "deny_globs: [null]\n",
				wantErr: "deny_globs[0]",
			},
			{
				name:    "tilde_null_item",
				content: "deny_globs:\n  - ~\n",
				wantErr: "deny_globs[0]",
			},
			{
				name:    "title_and_upper_null_items",
				content: "deny_globs:\n  - Null\n  - NULL\n",
				wantErr: "deny_globs[0]",
			},
			{
				name:    "mixed_valid_and_bare_dash",
				content: "deny_globs:\n  - \"secrets/**\"\n  -\n",
				wantErr: "deny_globs[1]",
			},
			{
				name:    "explicit_null_tag_on_item",
				content: "deny_globs:\n  - !!null \"secrets/**\"\n",
				wantErr: "deny_globs[0]",
			},
			{
				name:    "explicit_null_tag_on_sequence",
				content: "deny_globs: !!null [\"secrets/**\"]\n",
				wantErr: "deny_globs",
			},
			{
				name:    "non_scalar_mapping_item",
				content: "deny_globs:\n  - {pattern: \"*.key\"}\n",
				wantErr: "deny_globs[0]",
			},
			{
				name:    "non_scalar_sequence_item",
				content: "deny_globs:\n  - [\"*.key\"]\n",
				wantErr: "deny_globs[0]",
			},
			{
				name:    "aliased_null_item",
				content: "x_null: &n null\ndeny_globs:\n  - *n\n",
				wantErr: "deny_globs[0]",
			},
			{
				name:    "aliased_sequence_with_bare_dash",
				content: "x_list: &l\n  -\ndeny_globs: *l\n",
				wantErr: "deny_globs[0]",
			},
			{
				name:    "merge_anchor_with_null_item",
				content: "x_base: &b\n  deny_globs:\n    - null\n<<: *b\n",
				wantErr: "deny_globs[0]",
			},
			{
				name:    "merge_sequence_with_bare_dash",
				content: "x_a: &a\n  verify_commands: {}\nx_b: &b\n  deny_globs:\n    -\n<<: [*a, *b]\n",
				wantErr: "deny_globs[0]",
			},
		}

		for _, tc := range badCases {
			t.Run(tc.name, func(t *testing.T) {
				ws := filepath.Join(base, "repo_bad_"+tc.name)
				if err := os.MkdirAll(ws, 0o755); err != nil {
					t.Fatalf("mkdir: %v", err)
				}
				if err := os.WriteFile(filepath.Join(ws, ".crossverify.yaml"), []byte(tc.content), 0o600); err != nil {
					t.Fatalf("write .crossverify.yaml: %v", err)
				}
				rc, present, err := LoadWorkspaceRepoPolicyStrict(ws)
				if err == nil || !present || rc != nil {
					t.Fatalf("%s: expected fail-closed error (present=true, rc=nil), got rc=%+v present=%v err=%v", tc.name, rc, present, err)
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("%s: expected error containing %q, got: %v", tc.name, tc.wantErr, err)
				}
				if _, rerr := ResolveWorkspacePolicyStrict(nil, ws); rerr == nil {
					t.Fatalf("%s: expected ResolveWorkspacePolicyStrict to fail closed too", tc.name)
				}
			})
		}

		// Valid empty/null-field/aliased/quoted-literal cases still succeed.
		validCases := []struct {
			name      string
			content   string
			wantGlobs []string
		}{
			{name: "empty_sequence", content: "deny_globs: []\n", wantGlobs: nil},
			{name: "null_field_implicit", content: "deny_globs:\n", wantGlobs: nil},
			{name: "null_field_explicit", content: "deny_globs: null\n", wantGlobs: nil},
			{name: "quoted_literal_null", content: "deny_globs:\n  - \"null\"\n", wantGlobs: []string{"null"}},
			{
				name:      "valid_merge_and_alias",
				content:   "x_pat: &p \"secrets/**\"\nx_base: &b\n  deny_globs:\n    - *p\n<<: *b\n",
				wantGlobs: []string{"secrets/**"},
			},
		}
		for _, tc := range validCases {
			t.Run("valid_"+tc.name, func(t *testing.T) {
				ws := filepath.Join(base, "repo_valid_"+tc.name)
				if err := os.MkdirAll(ws, 0o755); err != nil {
					t.Fatalf("mkdir: %v", err)
				}
				if err := os.WriteFile(filepath.Join(ws, ".crossverify.yaml"), []byte(tc.content), 0o600); err != nil {
					t.Fatalf("write .crossverify.yaml: %v", err)
				}
				rc, present, err := LoadWorkspaceRepoPolicyStrict(ws)
				if err != nil || !present || rc == nil {
					t.Fatalf("%s: unexpected error rc=%+v present=%v err=%v", tc.name, rc, present, err)
				}
				if !slices.Equal(rc.DenyGlobs, tc.wantGlobs) {
					t.Fatalf("%s: DenyGlobs = %v, want %v", tc.name, rc.DenyGlobs, tc.wantGlobs)
				}
			})
		}
	})

	t.Run("operator_config_yaml_policy_lists", func(t *testing.T) {
		ws := filepath.Join(base, "OpRepo")
		if err := os.MkdirAll(ws, 0o755); err != nil {
			t.Fatalf("mkdir ws: %v", err)
		}
		wsYAMLKey := filepath.ToSlash(ws)

		badCases := []struct {
			name    string
			content string
			wantErr string
		}{
			// projects.<path>.deny_globs
			{
				name:    "project_deny_globs_bare_dash",
				content: "projects:\n  " + `"` + wsYAMLKey + `"` + ":\n    deny_globs:\n      -\n",
				wantErr: "deny_globs[0]",
			},
			{
				name:    "project_deny_globs_explicit_null",
				content: "projects:\n  " + `"` + wsYAMLKey + `"` + ":\n    deny_globs:\n      - null\n",
				wantErr: "deny_globs[0]",
			},
			{
				name:    "project_deny_globs_flow_null",
				content: "projects:\n  " + `"` + wsYAMLKey + `"` + ":\n    deny_globs: [null]\n",
				wantErr: "deny_globs[0]",
			},
			{
				name:    "project_deny_globs_tilde",
				content: "projects:\n  " + `"` + wsYAMLKey + `"` + ":\n    deny_globs:\n      - ~\n",
				wantErr: "deny_globs[0]",
			},
			{
				name:    "project_deny_globs_blank_string",
				content: "projects:\n  " + `"` + wsYAMLKey + `"` + ":\n    deny_globs:\n      - \"   \"\n",
				wantErr: "deny_globs[0]",
			},
			{
				name:    "project_deny_globs_non_scalar",
				content: "projects:\n  " + `"` + wsYAMLKey + `"` + ":\n    deny_globs:\n      - {glob: \"*.pem\"}\n",
				wantErr: "deny_globs[0]",
			},
			{
				name:    "project_deny_globs_aliased_null",
				content: "x_null: &n null\nprojects:\n  " + `"` + wsYAMLKey + `"` + ":\n    deny_globs:\n      - *n\n",
				wantErr: "deny_globs[0]",
			},
			{
				name:    "project_deny_globs_via_project_merge",
				content: "x_proj: &p\n  deny_globs:\n    -\nprojects:\n  " + `"` + wsYAMLKey + `"` + ":\n    <<: *p\n",
				wantErr: "deny_globs[0]",
			},
			{
				name:    "project_deny_globs_via_projects_merge",
				content: "x_projs: &ps\n  " + `"` + wsYAMLKey + `"` + ":\n    deny_globs: [null]\nprojects:\n  <<: *ps\n",
				wantErr: "deny_globs[0]",
			},

			// projects.<path>.egress_policy.allowed_providers
			{
				name:    "allowed_providers_bare_dash",
				content: "projects:\n  " + `"` + wsYAMLKey + `"` + ":\n    egress_policy:\n      allowed_providers:\n        -\n",
				wantErr: "egress_policy.allowed_providers[0]",
			},
			{
				name:    "allowed_providers_explicit_null",
				content: "projects:\n  " + `"` + wsYAMLKey + `"` + ":\n    egress_policy:\n      allowed_providers:\n        - null\n",
				wantErr: "egress_policy.allowed_providers[0]",
			},
			{
				name:    "allowed_providers_flow_null",
				content: "projects:\n  " + `"` + wsYAMLKey + `"` + ":\n    egress_policy:\n      allowed_providers: [null]\n",
				wantErr: "egress_policy.allowed_providers[0]",
			},
			{
				name:    "allowed_providers_mixed_valid_and_bare_dash",
				content: "projects:\n  " + `"` + wsYAMLKey + `"` + ":\n    egress_policy:\n      allowed_providers:\n        - ollama\n        -\n",
				wantErr: "egress_policy.allowed_providers[1]",
			},
			{
				name:    "allowed_providers_tilde",
				content: "projects:\n  " + `"` + wsYAMLKey + `"` + ":\n    egress_policy:\n      allowed_providers:\n        - ~\n",
				wantErr: "egress_policy.allowed_providers[0]",
			},
			{
				name:    "allowed_providers_blank_string",
				content: "projects:\n  " + `"` + wsYAMLKey + `"` + ":\n    egress_policy:\n      allowed_providers:\n        - \"\"\n",
				wantErr: "egress_policy.allowed_providers[0]",
			},
			{
				name:    "allowed_providers_non_scalar",
				content: "projects:\n  " + `"` + wsYAMLKey + `"` + ":\n    egress_policy:\n      allowed_providers:\n        - {name: ollama}\n",
				wantErr: "egress_policy.allowed_providers[0]",
			},
			{
				name:    "allowed_providers_aliased_null",
				content: "x_null: &n null\nprojects:\n  " + `"` + wsYAMLKey + `"` + ":\n    egress_policy:\n      allowed_providers:\n        - *n\n",
				wantErr: "egress_policy.allowed_providers[0]",
			},
			{
				name:    "allowed_providers_aliased_list",
				content: "x_list: &l\n  -\nprojects:\n  " + `"` + wsYAMLKey + `"` + ":\n    egress_policy:\n      allowed_providers: *l\n",
				wantErr: "egress_policy.allowed_providers[0]",
			},
			{
				name:    "allowed_providers_via_egress_merge",
				content: "x_ep: &ep\n  allowed_providers:\n    - null\nprojects:\n  " + `"` + wsYAMLKey + `"` + ":\n    egress_policy:\n      <<: *ep\n      local_only: true\n",
				wantErr: "egress_policy.allowed_providers[0]",
			},

			// projects.<path>.egress_policy.allowed_hosts
			{
				name:    "allowed_hosts_bare_dash",
				content: "projects:\n  " + `"` + wsYAMLKey + `"` + ":\n    egress_policy:\n      allowed_hosts:\n        -\n",
				wantErr: "egress_policy.allowed_hosts[0]",
			},
			{
				name:    "allowed_hosts_explicit_null",
				content: "projects:\n  " + `"` + wsYAMLKey + `"` + ":\n    egress_policy:\n      allowed_hosts:\n        - null\n",
				wantErr: "egress_policy.allowed_hosts[0]",
			},
			{
				name:    "allowed_hosts_flow_null",
				content: "projects:\n  " + `"` + wsYAMLKey + `"` + ":\n    egress_policy:\n      allowed_hosts: [null]\n",
				wantErr: "egress_policy.allowed_hosts[0]",
			},
			{
				name:    "allowed_hosts_mixed_valid_and_null",
				content: "projects:\n  " + `"` + wsYAMLKey + `"` + ":\n    egress_policy:\n      allowed_hosts:\n        - 127.0.0.1:11434\n        - null\n",
				wantErr: "egress_policy.allowed_hosts[1]",
			},
			{
				name:    "allowed_hosts_tilde",
				content: "projects:\n  " + `"` + wsYAMLKey + `"` + ":\n    egress_policy:\n      allowed_hosts:\n        - ~\n",
				wantErr: "egress_policy.allowed_hosts[0]",
			},
			{
				name:    "allowed_hosts_blank_string",
				content: "projects:\n  " + `"` + wsYAMLKey + `"` + ":\n    egress_policy:\n      allowed_hosts:\n        - \"   \"\n",
				wantErr: "egress_policy.allowed_hosts[0]",
			},
			{
				name:    "allowed_hosts_non_scalar",
				content: "projects:\n  " + `"` + wsYAMLKey + `"` + ":\n    egress_policy:\n      allowed_hosts:\n        - [127.0.0.1]\n",
				wantErr: "egress_policy.allowed_hosts[0]",
			},
			{
				name:    "allowed_hosts_aliased_null",
				content: "x_null: &n null\nprojects:\n  " + `"` + wsYAMLKey + `"` + ":\n    egress_policy:\n      allowed_hosts:\n        - *n\n",
				wantErr: "egress_policy.allowed_hosts[0]",
			},
			{
				name:    "allowed_hosts_via_egress_merge_seq",
				content: "x_ep1: &ep1\n  local_only: true\nx_ep2: &ep2\n  allowed_hosts:\n    -\nprojects:\n  " + `"` + wsYAMLKey + `"` + ":\n    egress_policy:\n      <<: [*ep1, *ep2]\n",
				wantErr: "egress_policy.allowed_hosts[0]",
			},
			{
				name:    "allowed_hosts_via_top_level_merge",
				content: "x_root: &r\n  projects:\n    " + `"` + wsYAMLKey + `"` + ":\n      egress_policy:\n        allowed_hosts:\n          - null\n<<: *r\n",
				wantErr: "egress_policy.allowed_hosts[0]",
			},
		}

		for _, tc := range badCases {
			t.Run(tc.name, func(t *testing.T) {
				cfgPath := filepath.Join(base, "bad-op-"+tc.name+".yaml")
				if err := os.WriteFile(cfgPath, []byte(tc.content), 0o600); err != nil {
					t.Fatalf("write config.yaml: %v", err)
				}
				raw, err := LoadRaw(cfgPath)
				if err == nil {
					// If LoadRaw were ever to let this through, verify Resolve -> ResolveWorkspacePolicyStrict too.
					cfg, _, rerr := raw.Resolve()
					if rerr == nil {
						_, perr := ResolveWorkspacePolicyStrict(cfg, ws)
						t.Fatalf("%s: expected LoadRaw to fail closed, but LoadRaw succeeded and ResolveWorkspacePolicyStrict returned err=%v", tc.name, perr)
					}
					t.Fatalf("%s: expected LoadRaw to fail closed, got Resolve err=%v", tc.name, rerr)
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("%s: LoadRaw error = %v, want error containing %q", tc.name, err, tc.wantErr)
				}
				if _, lerr := Load(cfgPath); lerr == nil || !strings.Contains(lerr.Error(), tc.wantErr) {
					t.Fatalf("%s: Load error = %v, want error containing %q", tc.name, lerr, tc.wantErr)
				}
			})
		}

		// Valid operator config using anchors, merges, empty sequences, and null optional sections
		// succeeds cleanly through LoadRaw -> Resolve -> ResolveWorkspacePolicyStrict.
		t.Run("valid_operator_yaml_roundtrip_to_resolve_strict", func(t *testing.T) {
			otherWS := filepath.ToSlash(filepath.Join(base, "OtherRepo"))
			validOpYAML := `x_base_ep: &base_ep
  local_only: true
  allowed_providers:
    - Ollama
  allowed_hosts:
    - 127.0.0.1:11434
x_base_globs: &base_globs
  - "secrets/**"
projects:
  "` + wsYAMLKey + `":
    deny_globs: *base_globs
    egress_policy:
      <<: *base_ep
  "` + otherWS + `":
    deny_globs: []
    egress_policy: null
models: []
`
			cfgPath := filepath.Join(base, "valid-op.yaml")
			if err := os.WriteFile(cfgPath, []byte(validOpYAML), 0o600); err != nil {
				t.Fatalf("write valid-op.yaml: %v", err)
			}
			raw, err := LoadRaw(cfgPath)
			if err != nil {
				t.Fatalf("LoadRaw(valid): %v", err)
			}
			cfg, _, err := raw.Resolve()
			if err != nil {
				t.Fatalf("Resolve(valid): %v", err)
			}
			pol, err := ResolveWorkspacePolicyStrict(cfg, ws)
			if err != nil {
				t.Fatalf("ResolveWorkspacePolicyStrict(valid): %v", err)
			}
			if !slices.Equal(pol.DenyGlobs, []string{"secrets/**"}) {
				t.Fatalf("DenyGlobs = %v, want [secrets/**]", pol.DenyGlobs)
			}
			if !pol.EgressPolicy.LocalOnly ||
				!slices.Equal(pol.EgressPolicy.AllowedProviders, []string{"ollama"}) ||
				!slices.Equal(pol.EgressPolicy.AllowedHosts, []string{"127.0.0.1:11434"}) {
				t.Fatalf("unexpected EgressPolicy: %+v", pol.EgressPolicy)
			}
		})
	})
}

func TestPhase4ExecutionSafeOperatorOnlyAndRepoRejected(t *testing.T) {
	const wantRepoErr = "repo .crossverify.yaml cannot set execution_safe=true; configure execution_safe in operator global config.yaml"
	base := t.TempDir()

	t.Run("repo_execution_safe_true_fails_closed_strict_and_stripped_in_resolve_trusted", func(t *testing.T) {
		ws := filepath.Join(base, "RepoExecSafeTrue")
		if err := os.MkdirAll(ws, 0o755); err != nil {
			t.Fatalf("mkdir ws: %v", err)
		}
		repoYAML := `verify_commands:
  repo_unit:
    cmd: ["go", "test", "./..."]
    timeout_seconds: 45
    execution_safe: true
`
		if err := os.WriteFile(filepath.Join(ws, ".crossverify.yaml"), []byte(repoYAML), 0o600); err != nil {
			t.Fatalf("write .crossverify.yaml: %v", err)
		}

		// 1. LoadWorkspaceRepoPolicyStrict MUST fail closed with clear validation error.
		rcStrict, present, err := LoadWorkspaceRepoPolicyStrict(ws)
		if err == nil || !present || rcStrict != nil {
			t.Fatalf("LoadWorkspaceRepoPolicyStrict: expected fail-closed error (present=true, rc=nil), got rc=%+v present=%v err=%v", rcStrict, present, err)
		}
		if !strings.Contains(err.Error(), wantRepoErr) {
			t.Fatalf("LoadWorkspaceRepoPolicyStrict error = %v, want substring %q", err, wantRepoErr)
		}

		// 2. Even when the repo config SHA-256 is trusted in operator global config,
		//    ResolveWorkspacePolicyStrict MUST still fail closed.
		rawRepo, exists, err := loadRepoConfig(ws)
		if err != nil || !exists || rawRepo == nil {
			t.Fatalf("loadRepoConfig: rc=%+v exists=%v err=%v", rawRepo, exists, err)
		}
		repoSHA, err := canonicalCommandsHash(rawRepo.VerifyCommands)
		if err != nil {
			t.Fatalf("canonicalCommandsHash: %v", err)
		}
		cfg := &Config{
			Projects: map[string]ProjectConfig{
				ws: {
					TrustedRepoSHA256: repoSHA,
					VerifyCommands: map[string]types.VerifyCommand{
						"op_safe": {
							Cmd:            []string{"go", "test", "./internal/config"},
							TimeoutSeconds: 60,
							ExecutionSafe:  true,
						},
					},
				},
			},
		}

		if pol, serr := ResolveWorkspacePolicyStrict(cfg, ws); serr == nil || !strings.Contains(serr.Error(), wantRepoErr) {
			t.Fatalf("ResolveWorkspacePolicyStrict: expected fail-closed error containing %q, got pol=%+v err=%v", wantRepoErr, pol, serr)
		}

		// 3. Defense-in-depth: ResolveTrustedCommands MUST strip ExecutionSafe to false on trusted
		//    repo commands while preserving ExecutionSafe=true on operator global commands.
		cmds, warns := ResolveTrustedCommands(cfg, ws)
		repoCmd, ok := cmds["repo_unit"]
		if !ok {
			t.Fatalf("expected trusted repo command 'repo_unit' in ResolveTrustedCommands output: %+v (warns=%v)", cmds, warns)
		}
		if repoCmd.ExecutionSafe {
			t.Fatalf("ResolveTrustedCommands MUST strip ExecutionSafe to false on repo command, got %+v", repoCmd)
		}
		if !slices.Equal(repoCmd.Cmd, []string{"go", "test", "./..."}) || repoCmd.TimeoutSeconds != 45 {
			t.Fatalf("unexpected trusted repo command fields: %+v", repoCmd)
		}
		if len(warns) == 0 || !strings.Contains(warns[0], "execution_safe=true") {
			t.Fatalf("expected warning when stripping repo execution_safe=true, got warns=%v", warns)
		}
		opCmd, ok := cmds["op_safe"]
		if !ok || !opCmd.ExecutionSafe {
			t.Fatalf("expected operator global command 'op_safe' to preserve ExecutionSafe=true, got ok=%v cmd=%+v", ok, opCmd)
		}

		// 4. YAML merge/alias attempting to smuggle execution_safe: true in .crossverify.yaml also fails closed.
		wsMerge := filepath.Join(base, "RepoExecSafeMerge")
		if err := os.MkdirAll(wsMerge, 0o755); err != nil {
			t.Fatalf("mkdir wsMerge: %v", err)
		}
		mergeYAML := `x_safe: &s
  execution_safe: true
verify_commands:
  smuggled:
    <<: *s
    cmd: ["go", "vet", "./..."]
`
		if err := os.WriteFile(filepath.Join(wsMerge, ".crossverify.yaml"), []byte(mergeYAML), 0o600); err != nil {
			t.Fatalf("write merge .crossverify.yaml: %v", err)
		}
		if _, _, merr := LoadWorkspaceRepoPolicyStrict(wsMerge); merr == nil || !strings.Contains(merr.Error(), wantRepoErr) {
			t.Fatalf("expected YAML merge smuggling execution_safe=true to fail closed with %q, got %v", wantRepoErr, merr)
		}

		// 5. Explicit execution_safe: false in repo .crossverify.yaml is permitted and remains false.
		wsFalse := filepath.Join(base, "RepoExecSafeFalse")
		if err := os.MkdirAll(wsFalse, 0o755); err != nil {
			t.Fatalf("mkdir wsFalse: %v", err)
		}
		falseYAML := `verify_commands:
  unit:
    cmd: ["go", "test", "./..."]
    execution_safe: false
`
		if err := os.WriteFile(filepath.Join(wsFalse, ".crossverify.yaml"), []byte(falseYAML), 0o600); err != nil {
			t.Fatalf("write false .crossverify.yaml: %v", err)
		}
		rcFalse, presentFalse, ferr := LoadWorkspaceRepoPolicyStrict(wsFalse)
		if ferr != nil || !presentFalse || rcFalse == nil {
			t.Fatalf("expected execution_safe=false in .crossverify.yaml to succeed, got rc=%+v present=%v err=%v", rcFalse, presentFalse, ferr)
		}
		if rcFalse.VerifyCommands["unit"].ExecutionSafe {
			t.Fatalf("expected unit.ExecutionSafe=false, got %+v", rcFalse.VerifyCommands["unit"])
		}
	})

	t.Run("operator_global_execution_safe_preserved", func(t *testing.T) {
		ws := filepath.Join(base, "OperatorGlobalExecSafe")
		if err := os.MkdirAll(ws, 0o755); err != nil {
			t.Fatalf("mkdir ws: %v", err)
		}

		cfg := &Config{
			Projects: map[string]ProjectConfig{
				ws: {
					VerifyCommands: map[string]types.VerifyCommand{
						"test": {
							Cmd:            []string{"go", "test", "./..."},
							TimeoutSeconds: 90,
							ExecutionSafe:  true,
						},
						"vet": {
							Cmd:           []string{"go", "vet", "./..."},
							ExecutionSafe: false,
						},
					},
				},
			},
		}

		cmds, warns := ResolveTrustedCommands(cfg, ws)
		if len(warns) != 0 {
			t.Fatalf("unexpected warnings for operator global commands: %v", warns)
		}
		if got, ok := cmds["test"]; !ok || !got.ExecutionSafe || got.TimeoutSeconds != 90 {
			t.Fatalf("ResolveTrustedCommands did not preserve operator ExecutionSafe=true: ok=%v cmd=%+v", ok, got)
		}
		if got, ok := cmds["vet"]; !ok || got.ExecutionSafe || got.TimeoutSeconds != 120 {
			t.Fatalf("ResolveTrustedCommands unexpected vet command: ok=%v cmd=%+v", ok, got)
		}

		pol, err := ResolveWorkspacePolicyStrict(cfg, ws)
		if err != nil {
			t.Fatalf("ResolveWorkspacePolicyStrict: %v", err)
		}
		if got, ok := pol.TrustedVerifyCommands["test"]; !ok || !got.ExecutionSafe || got.TimeoutSeconds != 90 {
			t.Fatalf("ResolveWorkspacePolicyStrict did not preserve operator ExecutionSafe=true: ok=%v cmd=%+v", ok, got)
		}
		if got, ok := pol.TrustedVerifyCommands["vet"]; !ok || got.ExecutionSafe || got.TimeoutSeconds != 120 {
			t.Fatalf("ResolveWorkspacePolicyStrict unexpected vet command: ok=%v cmd=%+v", ok, got)
		}

		// Verify full on-disk global config.yaml YAML round-trip preserves execution_safe: true.
		wsYAMLKey := filepath.ToSlash(ws)
		opYAML := `projects:
  "` + wsYAMLKey + `":
    verify_commands:
      test:
        cmd: ["go", "test", "./..."]
        timeout_seconds: 75
        execution_safe: true
models: []
`
		cfgPath := filepath.Join(base, "operator-exec-safe.yaml")
		if err := os.WriteFile(cfgPath, []byte(opYAML), 0o600); err != nil {
			t.Fatalf("write config.yaml: %v", err)
		}
		loaded, err := Load(cfgPath)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		loadedCmds, loadedWarns := ResolveTrustedCommands(loaded, ws)
		if len(loadedWarns) != 0 || !loadedCmds["test"].ExecutionSafe {
			t.Fatalf("YAML round-trip ResolveTrustedCommands lost ExecutionSafe=true: cmds=%+v warns=%v", loadedCmds, loadedWarns)
		}
		loadedPol, err := ResolveWorkspacePolicyStrict(loaded, ws)
		if err != nil {
			t.Fatalf("YAML round-trip ResolveWorkspacePolicyStrict: %v", err)
		}
		if !loadedPol.TrustedVerifyCommands["test"].ExecutionSafe {
			t.Fatalf("YAML round-trip ResolveWorkspacePolicyStrict lost ExecutionSafe=true: %+v", loadedPol.TrustedVerifyCommands)
		}
	})

	t.Run("duplicate_aliases_differing_only_in_execution_safe_fail_closed", func(t *testing.T) {
		ws := filepath.Join(base, "AliasExecSafeConflict")
		if err := os.MkdirAll(ws, 0o755); err != nil {
			t.Fatalf("mkdir ws: %v", err)
		}
		aliasSlash := filepath.ToSlash(ws) + "/"

		cfgConflict := &Config{
			Projects: map[string]ProjectConfig{
				ws: {
					VerifyCommands: map[string]types.VerifyCommand{
						"test": {Cmd: []string{"go", "test", "./..."}, TimeoutSeconds: 120, ExecutionSafe: true},
					},
				},
				aliasSlash: {
					VerifyCommands: map[string]types.VerifyCommand{
						"test": {Cmd: []string{"go", "test", "./..."}, TimeoutSeconds: 120, ExecutionSafe: false},
					},
				},
			},
		}
		_, err := ResolveWorkspacePolicyStrict(cfgConflict, ws)
		if err == nil ||
			!strings.Contains(err.Error(), "conflicting project entries in config.yaml map to the same canonical workspace") ||
			!strings.Contains(err.Error(), "execution_safe") {
			t.Fatalf("expected duplicate alias execution_safe conflict error, got: %v", err)
		}

		// Matching ExecutionSafe=true across duplicate aliases succeeds and preserves ExecutionSafe=true.
		cfgMatch := &Config{
			Projects: map[string]ProjectConfig{
				ws: {
					VerifyCommands: map[string]types.VerifyCommand{
						"test": {Cmd: []string{"go", "test", "./..."}, TimeoutSeconds: 0, ExecutionSafe: true},
					},
				},
				aliasSlash: {
					VerifyCommands: map[string]types.VerifyCommand{
						"test": {Cmd: []string{"go", "test", "./..."}, TimeoutSeconds: 120, ExecutionSafe: true},
					},
				},
			},
		}
		polMatch, err := ResolveWorkspacePolicyStrict(cfgMatch, ws)
		if err != nil {
			t.Fatalf("expected identical duplicate aliases with ExecutionSafe=true to succeed, got: %v", err)
		}
		if got, ok := polMatch.TrustedVerifyCommands["test"]; !ok || !got.ExecutionSafe || got.TimeoutSeconds != 120 {
			t.Fatalf("expected matching duplicate alias policy to preserve ExecutionSafe=true, got ok=%v cmd=%+v", ok, got)
		}
	})
}
