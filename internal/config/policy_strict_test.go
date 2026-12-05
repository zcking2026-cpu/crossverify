package config

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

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
}
