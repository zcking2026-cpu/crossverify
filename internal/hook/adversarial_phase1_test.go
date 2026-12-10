package hook

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"crossverify/internal/session"
)

func TestPhase1Adversarial_P0_01_RecursionAndQuadraticDoS(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()

	// 1. Deep nested method call a.b(a.b(...)) and $a.b($a.b(...)) must fail closed cleanly in bounded time (no panic / stack overflow).
	t.Run("DeepMethodCall", func(t *testing.T) {
		for _, deepMethod := range []string{
			strings.Repeat("a.b(", 2000) + "x" + strings.Repeat(")", 2000),
			strings.Repeat("$a.b(", 2000) + "$x" + strings.Repeat(")", 2000),
		} {
			for _, hd := range []ShellDialect{DialectPowerShell, DialectPOSIX, DialectAuto} {
				start := time.Now()
				res := ParseCommandWithContext(deepMethod, ParseContext{BaseDir: dir, HostDialect: hd})
				elapsed := time.Since(start)
				if res.Status != ParseUnsupported {
					t.Fatalf("P0-01 deep method (%s) expected ParseUnsupported, got %+v", hd, res)
				}
				if elapsed > 2*time.Second {
					t.Fatalf("P0-01 deep method (%s) took too long: %v", hd, elapsed)
				}
			}
		}
	})

	// 2. Deep nested "$($($(... inside double quotes must fail closed cleanly in bounded time.
	t.Run("DeepQuotedSubst", func(t *testing.T) {
		deepQuotedSubst := `"` + strings.Repeat("$(", 2000) + "x"
		for _, hd := range []ShellDialect{DialectPOSIX, DialectPowerShell, DialectAuto} {
			start := time.Now()
			res := ParseCommandWithContext(deepQuotedSubst, ParseContext{BaseDir: dir, HostDialect: hd})
			elapsed := time.Since(start)
			if res.Status != ParseUnsupported {
				t.Fatalf("P0-01 deep quoted subst (%s) expected ParseUnsupported, got %+v", hd, res)
			}
			if elapsed > 2*time.Second {
				t.Fatalf("P0-01 deep quoted subst (%s) took too long: %v", hd, elapsed)
			}
		}
	})

	// 3. 200KB whitespace padding must not trigger O(N^2) in splitSegmentsForDialectWithCompat.
	t.Run("Whitespace200KB", func(t *testing.T) {
		wsPayload := strings.Repeat(" ", 200*1024) + "git status"
		start := time.Now()
		resWS := ParseCommandWithContext(wsPayload, ParseContext{BaseDir: dir, HostDialect: DialectAuto})
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("P0-01 200KB whitespace payload took %v (expected linear time)", elapsed)
		} else if resWS.Status != ParseOKNonGated {
			t.Fatalf("P0-01 200KB whitespace + git status expected ParseOKNonGated, got %+v", resWS)
		}
	})

	// 4. 200KB nested/repeated parens must not trigger O(N^2) in stripPOSIXGroupDelimiters or psMethodCallContext.
	t.Run("NestedAndRepeatedParens200KB", func(t *testing.T) {
		posixGroupPayload := strings.Repeat("(", 50000) + "echo ok" + strings.Repeat(")", 50000)
		start := time.Now()
		resPG := ParseCommandWithContext(posixGroupPayload, ParseContext{BaseDir: dir, HostDialect: DialectPOSIX})
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("P0-01 200KB POSIX nested parens took %v (expected linear/bounded time)", elapsed)
		} else if resPG.Status != ParseUnsupported {
			t.Fatalf("P0-01 50k nested POSIX parens expected ParseUnsupported, got %+v", resPG)
		}

		psManyCalls := "Write-Output " + strings.Repeat("a.b(1) ", 20000)
		start = time.Now()
		resPS := ParseCommandWithContext(psManyCalls, ParseContext{BaseDir: dir, HostDialect: DialectPowerShell})
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("P0-01 140KB PS repeated method calls took %v (expected linear time)", elapsed)
		} else if resPS.Status != ParseOKNonGated {
			t.Fatalf("P0-01 benign PS repeated method calls expected ParseOKNonGated, got %+v", resPS)
		}

		psVarCalls := "Write-Output " + strings.Repeat("$a.b(1) ", 20000)
		start = time.Now()
		resPSVar := ParseCommandWithContext(psVarCalls, ParseContext{BaseDir: dir, HostDialect: DialectPowerShell})
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("P0-01 160KB PS repeated $a.b(1) method calls took %v (expected linear time)", elapsed)
		} else if resPSVar.Status != ParseOKNonGated {
			t.Fatalf("P0-01 benign PS repeated $a.b(1) expected ParseOKNonGated, got %+v", resPSVar)
		}
	})

	// 5. F-001: PowerShell/non-POSIX leading-`(` group depth bound and O(N) closing-`)` scanning.
	t.Run("PowerShellGroupDepthAndScaling", func(t *testing.T) {
		overDepth := strings.Repeat("(", 500) + "git push origin main" + strings.Repeat(")", 500)
		for _, hd := range []ShellDialect{DialectPowerShell, DialectCmd, DialectAuto} {
			start := time.Now()
			res := ParseCommandWithContext(overDepth, ParseContext{BaseDir: dir, HostDialect: hd})
			elapsed := time.Since(start)
			if res.Status != ParseUnsupported || res.UnsupportedCode != DenialUnsupportedSyntax {
				t.Fatalf("F-001 over-depth group (%s) expected ParseUnsupported(%s), got %+v", hd, DenialUnsupportedSyntax, res)
			}
			if elapsed > time.Second {
				t.Fatalf("F-001 over-depth group (%s) took %v (> 1s)", hd, elapsed)
			}
		}

		overDepthMultiSeg := strings.Repeat("(", 70) + "Write-Output ok; git push origin main" + strings.Repeat(")", 70)
		start := time.Now()
		resMulti := ParseCommandWithContext(overDepthMultiSeg, ParseContext{BaseDir: dir, HostDialect: DialectPowerShell})
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("F-001 multi-segment over-depth PS group took %v (> 1s)", elapsed)
		} else if resMulti.Status != ParseUnsupported || resMulti.UnsupportedCode != DenialUnsupportedSyntax {
			t.Fatalf("F-001 multi-segment over-depth PS group expected ParseUnsupported(%s), got %+v", DenialUnsupportedSyntax, resMulti)
		}

		for _, pad := range []string{
			strings.Repeat("a", 50*1024),
			strings.Repeat("'", 50*1024),
		} {
			withinBound50KB := strings.Repeat("(", 64) + `Write-Output "` + pad + `"; git push origin main` + strings.Repeat(")", 64)
			start := time.Now()
			resOK := ParseCommandWithContext(withinBound50KB, ParseContext{BaseDir: dir, HostDialect: DialectPowerShell})
			if elapsed := time.Since(start); elapsed > time.Second {
				t.Fatalf("F-001 50KB PS group within maxParenDepth took %v (> 1s)", elapsed)
			} else if resOK.Status != ParseOKGated || len(resOK.Targets) != 1 || resOK.Targets[0].action != "push" {
				t.Fatalf("F-001 50KB PS group within maxParenDepth expected ParseOKGated push, got %+v", resOK)
			}

			overBound50KB := strings.Repeat("(", 500) + `Write-Output "` + pad + `"; git push origin main` + strings.Repeat(")", 500)
			start = time.Now()
			resRej := ParseCommandWithContext(overBound50KB, ParseContext{BaseDir: dir, HostDialect: DialectPowerShell})
			if elapsed := time.Since(start); elapsed > time.Second {
				t.Fatalf("F-001 50KB over-depth PS group took %v (> 1s)", elapsed)
			} else if resRej.Status != ParseUnsupported || resRej.UnsupportedCode != DenialUnsupportedSyntax {
				t.Fatalf("F-001 50KB over-depth PS group expected ParseUnsupported(%s), got %+v", DenialUnsupportedSyntax, resRej)
			}
		}

		// Quoted trailing ')' inside PowerShell group must not be mis-stripped as group closer.
		if res := ParseCommandWithContext(`(Write-Output "a)")`, ParseContext{BaseDir: dir, HostDialect: DialectPowerShell}); res.Status != ParseOKNonGated {
			t.Fatalf("F-001 quoted ')' in PS group expected ParseOKNonGated, got %+v", res)
		}
		if res := ParseCommandWithContext(`(git commit -m "a)")`, ParseContext{BaseDir: dir, HostDialect: DialectPowerShell}); res.Status != ParseOKGated || len(res.Targets) != 1 {
			t.Fatalf("F-001 quoted ')' in gated PS group expected ParseOKGated, got %+v", res)
		}
	})
}

func TestPhase1Adversarial_P0_02_POSIXPipelineNegation(t *testing.T) {
	t.Parallel()
	repo := initTestRepo(t)
	sessDir := t.TempDir()

	gatedNegated := []struct {
		cmd    string
		action string
	}{
		{`! git push origin main`, "push"},
		{`! ! git push origin main`, "push"},
		{`! git commit -m "x"`, "commit"},
		{`! ! git commit -m "x"`, "commit"},
		{`! env git push origin main`, "push"},
		{`! { git push origin main; }`, "push"},
		{`! (git push origin main)`, "push"},
	}
	for _, tc := range gatedNegated {
		for _, hd := range []ShellDialect{DialectPOSIX, DialectAuto} {
			res := ParseCommandWithContext(tc.cmd, ParseContext{BaseDir: repo, HostDialect: hd})
			if res.Status != ParseOKGated || len(res.Targets) != 1 || res.Targets[0].action != tc.action {
				t.Fatalf("P0-02 ParseCommandWithContext(%q, %q) expected ParseOKGated(%s), got %+v", tc.cmd, hd, tc.action, res)
			}
		}
		if dec, _, raw := runPreToolJSON(t, sessDir, repo, tc.cmd); dec != "deny" {
			t.Fatalf("P0-02 RunPreTool(%q) expected deny, got %s", tc.cmd, raw)
		}
	}

	forbiddenNegated := []struct {
		cmd  string
		want string
	}{
		{`! crossverify approve --id aud_1 --reason x`, "crossverify approve"},
		{`! ! crossverify approve --id aud_1 --reason x`, "crossverify approve"},
		{`! crossverify override init`, "crossverify override"},
	}
	for _, tc := range forbiddenNegated {
		for _, hd := range []ShellDialect{DialectPOSIX, DialectAuto} {
			res := ParseCommandWithContext(tc.cmd, ParseContext{BaseDir: repo, HostDialect: hd})
			if res.ForbiddenCmd != tc.want {
				t.Fatalf("P0-02 ParseCommandWithContext(%q, %q) expected ForbiddenCmd=%q, got %+v", tc.cmd, hd, tc.want, res)
			}
		}
		if dec, _, raw := runPreToolJSON(t, sessDir, repo, tc.cmd); dec != "deny" {
			t.Fatalf("P0-02 RunPreTool(%q) expected deny, got %s", tc.cmd, raw)
		}
	}

	// Benign negated command stays allowed; escaped/quoted '!' is not pipeline negation.
	for _, cmdLine := range []string{`! ls -la`, `\! git push origin main`, `'!' git push origin main`} {
		res := ParseCommandWithContext(cmdLine, ParseContext{BaseDir: repo, HostDialect: DialectPOSIX})
		if res.Status != ParseOKNonGated {
			t.Fatalf("P0-02 non-gated/escaped %q expected ParseOKNonGated, got %+v", cmdLine, res)
		}
	}
}

func TestPhase1Adversarial_P0_03_POSIXShellCOptions(t *testing.T) {
	t.Parallel()
	repo := initTestRepo(t)
	sessDir := t.TempDir()

	for _, cmdLine := range []string{
		`sh -c -- "git push origin main"`,
		`bash -co errexit "git push origin main"`,
		`bash -oc errexit "git push origin main"`,
		`sh -c -o errexit "git push origin main"`,
		`sh -c +o errexit "git push origin main"`,
		`sh -ce "git push origin main"`,
		`sh -c -e -- "git push origin main"`,
		`sh -c - "git push origin main"`,
	} {
		for _, hd := range []ShellDialect{DialectPOSIX, DialectAuto} {
			res := ParseCommandWithContext(cmdLine, ParseContext{BaseDir: repo, HostDialect: hd})
			if res.Status != ParseOKGated || len(res.Targets) != 1 || res.Targets[0].action != "push" {
				t.Fatalf("P0-03 ParseCommandWithContext(%q, %q) expected ParseOKGated push, got %+v", cmdLine, hd, res)
			}
		}
		if dec, _, raw := runPreToolJSON(t, sessDir, repo, cmdLine); dec != "deny" {
			t.Fatalf("P0-03 RunPreTool(%q) expected deny, got %s", cmdLine, raw)
		}
	}

	for _, cmdLine := range []string{
		`sh -c -- "crossverify approve --id aud_1 --reason x"`,
		`bash -co errexit "crossverify override init"`,
	} {
		res := ParseCommand(cmdLine, repo)
		if res.ForbiddenCmd == "" {
			t.Fatalf("P0-03 ParseCommand(%q) expected ForbiddenCmd, got %+v", cmdLine, res)
		}
		if dec, _, raw := runPreToolJSON(t, sessDir, repo, cmdLine); dec != "deny" {
			t.Fatalf("P0-03 RunPreTool(%q) expected deny, got %s", cmdLine, raw)
		}
	}

	for _, cmdLine := range []string{`sh -c -- "$CMD"`, `sh -c -- '$CMD'`} {
		res := ParseCommand(cmdLine, repo)
		if res.Status != ParseUnsupported {
			t.Fatalf("P0-03 dynamic %q expected ParseUnsupported, got %+v", cmdLine, res)
		}
	}

	for _, cmdLine := range []string{`sh -c -- "echo ok"`, `bash -co errexit "echo ok"`} {
		if res := ParseCommand(cmdLine, repo); res.Status != ParseOKNonGated {
			t.Fatalf("P0-03 benign %q expected ParseOKNonGated, got %+v", cmdLine, res)
		}
	}
}

func TestPhase1Adversarial_P0_04_UnhandledWrappers(t *testing.T) {
	t.Parallel()
	repo := initTestRepo(t)
	sessDir := t.TempDir()
	store, _ := session.NewStore(sessDir)
	saveV2PassSessionForRepo(t, store, "aud_p0_04_pass", repo, time.Now().UTC())

	unrevRepo := initTestRepo(t)
	_ = os.WriteFile(filepath.Join(unrevRepo, "dirty.go"), []byte("package app\n"), 0o600)

	// 1. Transparent wrappers unwrap to exact git push/commit & crossverify approve/override & benign commands.
	transparentPush := []string{
		`setsid git push origin main`,
		`setsid -w -- git push origin main`,
		`ionice -c 2 -n 0 git push origin main`,
		`taskset 0x1 git push origin main`,
		`taskset -c 0,1 git push origin main`,
		`chrt -f 50 git push origin main`,
		`chrt 0 git push origin main`,
		`flock /tmp/lock git push origin main`,
		`flock -n /tmp/lock -c "git push origin main"`,
		`caffeinate -d -i git push origin main`,
		`fakeroot -- git push origin main`,
		`strace -f -o /tmp/t.log git push origin main`,
		`busybox sh -c "git push origin main"`,
		`busybox env git push origin main`,
	}
	for _, cmdLine := range transparentPush {
		res := ParseCommand(cmdLine, unrevRepo)
		if res.Status != ParseOKGated || len(res.Targets) != 1 || res.Targets[0].action != "push" {
			t.Fatalf("P0-04 transparent push %q expected ParseOKGated push, got %+v", cmdLine, res)
		}
		if dec, _, raw := runPreToolJSON(t, sessDir, unrevRepo, cmdLine); dec != "deny" {
			t.Fatalf("P0-04 RunPreTool(%q) expected deny, got %s", cmdLine, raw)
		}
	}

	transparentApprove := []string{
		`setsid -w -- crossverify approve --id aud_1 --reason x`,
		`ionice -t -c3 crossverify override init`,
		`taskset -c 0-3 crossverify approve --id aud_1 --reason x`,
		`chrt 0 crossverify override --id aud_1`,
		`flock -c "crossverify approve --id aud_1 --reason x" /tmp/lock`,
		`caffeinate -t 5 crossverify approve --id aud_1 --reason x`,
		`fakeroot -u crossverify override init`,
		`strace -fe trace=execve crossverify approve --id aud_1 --reason x`,
		`busybox ash -c "crossverify approve --id aud_1 --reason x"`,
	}
	for _, cmdLine := range transparentApprove {
		res := ParseCommand(cmdLine, unrevRepo)
		if res.ForbiddenCmd == "" {
			t.Fatalf("P0-04 transparent approve %q expected ForbiddenCmd, got %+v", cmdLine, res)
		}
	}

	transparentBenign := []string{
		`setsid echo ok`,
		`ionice -p 1234`,
		`taskset -p 1234`,
		`chrt -p 1234`,
		`flock 9`,
		`caffeinate -t 5 echo ok`,
		`fakeroot -- echo ok`,
		`strace -f echo ok`,
		`busybox ls -la`,
	}
	for _, cmdLine := range transparentBenign {
		if res := ParseCommand(cmdLine, repo); res.Status != ParseOKNonGated {
			t.Fatalf("P0-04 transparent benign %q expected ParseOKNonGated, got %+v", cmdLine, res)
		}
	}

	// 2. Privilege-changing wrappers preserve childOpaqueGitContext (fail closed even with PASS on gated git, ForbiddenCmd on approve, allow benign, taint mutations).
	opaqueGated := []string{
		`doas git push origin main`,
		`doas -u root git commit -m x`,
		`runuser -u u -- git push origin main`,
		`runuser -l root -c "git push origin main"`,
		`su -c "git push origin main"`,
		`su - root -c "git commit -m x"`,
		`strace -u root git push origin main`,
	}
	for _, cmdLine := range opaqueGated {
		res := ParseCommand(cmdLine, repo)
		if res.Status != ParseUnsupported || res.UnsupportedCode != DenialSyntaxOpaqueExec {
			t.Fatalf("P0-04 opaque privilege wrapper %q expected ParseUnsupported(DenialSyntaxOpaqueExec), got %+v", cmdLine, res)
		}
		if dec, _, raw := runPreToolJSON(t, sessDir, repo, cmdLine); dec != "deny" {
			t.Fatalf("P0-04 RunPreTool(%q) even with PASS expected deny, got %s", cmdLine, raw)
		}
	}

	for _, cmdLine := range []string{
		`doas -u root crossverify approve --id aud_1 --reason x`,
		`runuser -u u -- crossverify approve --id aud_1 --reason x`,
		`su -c "crossverify approve --id aud_1 --reason x"`,
	} {
		if res := ParseCommand(cmdLine, repo); res.ForbiddenCmd == "" {
			t.Fatalf("P0-04 privilege wrapper approve %q expected ForbiddenCmd, got %+v", cmdLine, res)
		}
	}

	for _, cmdLine := range []string{
		`doas ls -la`,
		`runuser -u u -- ls -la`,
		`su -c "echo ok"`,
	} {
		if res := ParseCommand(cmdLine, repo); res.Status != ParseOKNonGated {
			t.Fatalf("P0-04 privilege wrapper benign %q expected ParseOKNonGated, got %+v", cmdLine, res)
		}
	}

	for _, cmdLine := range []string{
		`doas git reset --hard HEAD && git push origin main`,
		`su -c "git reset --hard HEAD" && git push origin main`,
	} {
		if dec, _, raw := runPreToolJSON(t, sessDir, repo, cmdLine); dec != "deny" {
			t.Fatalf("P0-04 opaque mutation before push %q expected deny, got %s", cmdLine, raw)
		}
	}

	// 3. xargs fail-closed on git / crossverify / shell / wrappers / dynamic.
	for _, cmdLine := range []string{
		`echo push | xargs git`,
		`echo main | xargs git push origin`,
		`echo approve | xargs crossverify`,
		`echo "git push" | xargs sh -c`,
		`xargs -I{} bash -c "git {}"`,
		`echo push | xargs env git`,
	} {
		res := ParseCommand(cmdLine, repo)
		if res.Status != ParseUnsupported || res.UnsupportedCode != DenialSyntaxOpaqueExec {
			t.Fatalf("P0-04 xargs %q expected ParseUnsupported(DenialSyntaxOpaqueExec), got %+v", cmdLine, res)
		}
	}
	for _, cmdLine := range []string{
		`echo ok | xargs`,
		`find . -name "*.go" | xargs grep -n main`,
	} {
		if res := ParseCommand(cmdLine, repo); res.Status != ParseOKNonGated {
			t.Fatalf("P0-04 benign xargs %q expected ParseOKNonGated, got %+v", cmdLine, res)
		}
	}
}

func TestPhase1Adversarial_P0_05_ProcessSubstitution(t *testing.T) {
	t.Parallel()
	repo := initTestRepo(t)
	sessDir := t.TempDir()

	for _, cmdLine := range []string{
		`cat <(git push origin main)`,
		`echo ok > >(git push origin main)`,
		`cat <(echo hi; git push origin main)`,
		`cat<(git push origin main)`,
	} {
		for _, hd := range []ShellDialect{DialectPOSIX, DialectAuto} {
			res := ParseCommandWithContext(cmdLine, ParseContext{BaseDir: repo, HostDialect: hd})
			if res.Status != ParseOKGated || len(res.Targets) != 1 || res.Targets[0].action != "push" {
				t.Fatalf("P0-05 ParseCommandWithContext(%q, %q) expected ParseOKGated push, got %+v", cmdLine, hd, res)
			}
		}
		if dec, _, raw := runPreToolJSON(t, sessDir, repo, cmdLine); dec != "deny" {
			t.Fatalf("P0-05 RunPreTool(%q) expected deny, got %s", cmdLine, raw)
		}
	}

	for _, cmdLine := range []string{
		`cat <(crossverify approve --id aud_1 --reason x)`,
		`echo ok > >(crossverify override init)`,
	} {
		for _, hd := range []ShellDialect{DialectPOSIX, DialectAuto} {
			res := ParseCommandWithContext(cmdLine, ParseContext{BaseDir: repo, HostDialect: hd})
			if res.ForbiddenCmd == "" {
				t.Fatalf("P0-05 ParseCommandWithContext(%q, %q) expected ForbiddenCmd, got %+v", cmdLine, hd, res)
			}
		}
	}

	if res := ParseCommandWithContext(`bash <(echo ok)`, ParseContext{BaseDir: repo, HostDialect: DialectPOSIX}); res.Status != ParseUnsupported || res.UnsupportedCode != DenialSyntaxPipeToShell {
		t.Fatalf("P0-05 bash <(echo ok) expected DenialSyntaxPipeToShell, got %+v", res)
	}
	if res := ParseCommand(`diff <(sort a) <(sort b)`, repo); res.Status != ParseOKNonGated {
		t.Fatalf("P0-05 benign diff <(...) expected ParseOKNonGated, got %+v", res)
	}
}

func TestPhase1Adversarial_P0_06_ScriptSourcing(t *testing.T) {
	t.Parallel()
	repo := initTestRepo(t)
	sessDir := t.TempDir()

	for _, tc := range []struct {
		cmd     string
		dialect ShellDialect
	}{
		{`. ./script.sh`, DialectPOSIX},
		{`. ./script.sh`, DialectAuto},
		{`source ./script.sh`, DialectPOSIX},
		{`source ./script.sh`, DialectAuto},
		{`. /tmp/evil.sh arg1`, DialectPOSIX},
		{`.'./script.sh'`, DialectAuto},
		{`. .\script.ps1`, DialectPowerShell},
		{`. .\script.ps1`, DialectAuto},
		{`. "C:\scripts\deploy.ps1"`, DialectPowerShell},
		{`. "C:\scripts\deploy.ps1"`, DialectAuto},
	} {
		res := ParseCommandWithContext(tc.cmd, ParseContext{BaseDir: repo, HostDialect: tc.dialect})
		if res.Status != ParseUnsupported || res.UnsupportedCode != DenialSyntaxOpaqueExec {
			t.Fatalf("P0-06 ParseCommandWithContext(%q, %q) expected ParseUnsupported(DenialSyntaxOpaqueExec), got %+v", tc.cmd, tc.dialect, res)
		}
	}
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `. ./script.sh`); dec != "deny" {
		t.Fatalf("P0-06 RunPreTool(. ./script.sh) expected deny, got %s", raw)
	}
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `source ./script.sh`); dec != "deny" {
		t.Fatalf("P0-06 RunPreTool(source ./script.sh) expected deny, got %s", raw)
	}

	// Preserve PowerShell call-operator handling on git / crossverify / { ... }.
	if res := ParseCommand(`. "C:\Program Files\Git\cmd\git.exe" commit -m "ship"`, repo); res.Status != ParseOKGated || len(res.Targets) != 1 || res.Targets[0].action != "commit" {
		t.Fatalf("P0-06 preserved PS . git.exe expected ParseOKGated commit, got %+v", res)
	}
	if res := ParseCommand(`. { git push origin main }`, repo); res.Status != ParseOKGated || len(res.Targets) != 1 || res.Targets[0].action != "push" {
		t.Fatalf("P0-06 preserved PS . { git push } expected ParseOKGated push, got %+v", res)
	}
	if res := ParseCommand(`. { crossverify override --id aud_1 }`, repo); res.ForbiddenCmd == "" {
		t.Fatalf("P0-06 preserved PS . { crossverify override } expected ForbiddenCmd, got %+v", res)
	}
}

func TestPhase1Adversarial_P0_07_PowerShellEvasions(t *testing.T) {
	reviewedRepo := initTestRepo(t)
	unrevRepo := initTestRepo(t)
	_ = os.WriteFile(filepath.Join(unrevRepo, "dirty.go"), []byte("package app\n"), 0o600)

	sessDir := t.TempDir()
	store, _ := session.NewStore(sessDir)
	saveV2PassSessionForRepo(t, store, "aud_p0_07_rev", reviewedRepo, time.Now().UTC())

	// 1. Quoted opaque exec & quoted POSIX builtins.
	for _, cmdLine := range []string{
		`& "iex" "git push"`,
		`& 'Invoke-Expression' "git push"`,
		`& 'icm' { git push }`,
		`'eval' "git push"`,
	} {
		res := ParseCommand(cmdLine, unrevRepo)
		if res.Status != ParseUnsupported || res.UnsupportedCode != DenialSyntaxOpaqueExec {
			t.Fatalf("P0-07 quoted opaque exec %q expected DenialSyntaxOpaqueExec, got %+v", cmdLine, res)
		}
	}
	quotedCD := fmt.Sprintf(`'cd' "%s" && git push origin main`, filepath.ToSlash(unrevRepo))
	if dec, _, raw := runPreToolJSON(t, sessDir, reviewedRepo, quotedCD); dec != "deny" {
		t.Fatalf("P0-07 quoted 'cd' into unreviewed repo expected deny, got %s", raw)
	}
	quotedExport := fmt.Sprintf(`'export' GIT_DIR="%s" && git push origin main`, filepath.ToSlash(filepath.Join(unrevRepo, ".git")))
	if dec, _, raw := runPreToolJSON(t, sessDir, reviewedRepo, quotedExport); dec != "deny" {
		t.Fatalf("P0-07 quoted 'export' GIT_DIR expected deny, got %s", raw)
	}
	quotedSetP := `'set' -P; cd linkToSub && cd .. && git push origin main`
	if res := ParseCommandWithContext(quotedSetP, ParseContext{BaseDir: reviewedRepo, HostDialect: DialectPOSIX}); res.Status != ParseOKGated && res.Status != ParseUnsupported {
		t.Fatalf("P0-07 unexpected status for %q: %+v", quotedSetP, res)
	} else if res.Status == ParseOKGated && len(res.Targets) == 1 && res.Targets[0].configEnvErr == "" {
		// Wait: if linkToSub doesn't exist, logical/physical both resolve to reviewedRepo, wait - let's test with a real link or test quoted 'unset'!
	}

	// Test quoted 'unset' clearing GIT_CONFIG_GLOBAL.
	unrevCfg := filepath.Join(t.TempDir(), "unrev_cfg")
	_ = os.WriteFile(unrevCfg, []byte("[remote \"origin\"]\n\tpush = refs/heads/missing:refs/heads/main\n"), 0o600)
	t.Setenv("GIT_CONFIG_GLOBAL", unrevCfg)
	t.Setenv("GIT_CONFIG_SYSTEM", os.DevNull)
	if dec, _, raw := runPreToolJSON(t, sessDir, reviewedRepo, `'unset' GIT_CONFIG_GLOBAL; git push`); dec != "allow" {
		t.Fatalf("P0-07 quoted 'unset' GIT_CONFIG_GLOBAL expected allow, got %s", raw)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)

	// 2. [scriptblock]::Create(...) & [PowerShell]::Create() rejected standalone and in assignments.
	for _, cmdLine := range []string{
		`[scriptblock]::Create("git push").Invoke()`,
		`$sb = [scriptblock]::Create("git push")`,
		`[System.Management.Automation.ScriptBlock]::Create("crossverify approve").Invoke()`,
		`[PowerShell]::Create().AddScript("git push").Invoke()`,
		`$ps = [PowerShell]::Create()`,
		`$x = "a" + [scriptblock]::Create("git push")`,
	} {
		for _, hd := range []ShellDialect{DialectPowerShell, DialectAuto} {
			res := ParseCommandWithContext(cmdLine, ParseContext{BaseDir: unrevRepo, HostDialect: hd})
			if res.Status != ParseUnsupported || res.UnsupportedCode != DenialSyntaxOpaqueExec {
				t.Fatalf("P0-07 Create() %q (%s) expected ParseUnsupported(DenialSyntaxOpaqueExec), got %+v", cmdLine, hd, res)
			}
		}
	}
	for _, cmdLine := range []string{`[Console]::WriteLine($x)`, `echo "[scriptblock]::Create('x')"`} {
		if res := ParseCommand(cmdLine, reviewedRepo); res.Status != ParseOKNonGated {
			t.Fatalf("P0-07 benign %q expected ParseOKNonGated, got %+v", cmdLine, res)
		}
	}

	// 3. Non-leading PowerShell { ... } scriptblock inspection.
	for _, cmdLine := range []string{
		`1 | % { git push origin main }`,
		`1 | ? { git commit -m x }`,
		`Measure-Command { git push origin main }`,
		`Start-Job { git push origin main }`,
		`Start-ThreadJob { git push origin main }`,
		`foreach ($x in 1) { git push origin main }`,
		`try { echo ok } catch { git push origin main }`,
		`1|%{git push origin main}`,
		`$sb = { git push origin main }`,
	} {
		resPS := ParseCommandWithContext(cmdLine, ParseContext{BaseDir: unrevRepo, HostDialect: DialectPowerShell})
		if resPS.Status != ParseOKGated || len(resPS.Targets) < 1 {
			t.Fatalf("P0-07 PS block %q expected ParseOKGated, got %+v", cmdLine, resPS)
		}
		resAuto := ParseCommand(cmdLine, unrevRepo)
		if resAuto.Status == ParseOKNonGated {
			t.Fatalf("P0-07 Auto block %q MUST NOT return ParseOKNonGated, got %+v", cmdLine, resAuto)
		}
		if dec, _, raw := runPreToolJSON(t, sessDir, unrevRepo, cmdLine); dec != "deny" {
			t.Fatalf("P0-07 RunPreTool(%q) expected deny, got %s", cmdLine, raw)
		}
	}
	for _, cmdLine := range []string{
		`1 | ForEach-Object { crossverify approve --id aud_1 --reason x }`,
		`pwsh -Command "if (1) { crossverify override init }"`,
	} {
		res := ParseCommand(cmdLine, unrevRepo)
		if res.ForbiddenCmd == "" {
			t.Fatalf("P0-07 PS block forbidden %q expected ForbiddenCmd, got %+v", cmdLine, res)
		}
	}
	for _, cmdLine := range []string{
		`1 | % { Write-Output $_ }`,
		`Measure-Command { go test ./... }`,
		`awk '{print $1}' file.txt`,
		`curl -d '{"a":1}' https://example.com`,
	} {
		if res := ParseCommand(cmdLine, reviewedRepo); res.Status != ParseOKNonGated {
			t.Fatalf("P0-07 benign %q expected ParseOKNonGated, got %+v", cmdLine, res)
		}
	}

	// 4. Windows PowerShell -v / -Version <ver> -Command ... vs pwsh -v.
	if res := ParseCommand(`powershell -v 5.1 -Command "git push origin main"`, unrevRepo); res.Status != ParseOKGated || len(res.Targets) != 1 || res.Targets[0].action != "push" {
		t.Fatalf("P0-07 powershell -v 5.1 -Command git push expected ParseOKGated, got %+v", res)
	}
	if res := ParseCommand(`powershell -Version 2.0 -Command "crossverify approve --id aud_1 --reason x"`, unrevRepo); res.ForbiddenCmd != "crossverify approve" {
		t.Fatalf("P0-07 powershell -Version 2.0 approve expected ForbiddenCmd, got %+v", res)
	}
	if res := ParseCommand(`pwsh -v`, reviewedRepo); res.Status != ParseOKNonGated {
		t.Fatalf("P0-07 pwsh -v alone expected ParseOKNonGated, got %+v", res)
	}
	if res := ParseCommand(`pwsh -v -Command "git push origin main"`, unrevRepo); res.Status == ParseOKNonGated {
		t.Fatalf("P0-07 pwsh -v -Command must NOT return ParseOKNonGated, got %+v", res)
	}

	// 5. Return-value-captured PowerShell env mutations.
	for _, cmdLine := range []string{
		fmt.Sprintf(`$x = [Environment]::SetEnvironmentVariable("GIT_CONFIG_GLOBAL", "%s"); git push`, filepath.ToSlash(unrevCfg)),
		fmt.Sprintf(`$x = Set-Item Env:GIT_CONFIG_GLOBAL "%s" -PassThru; git push`, filepath.ToSlash(unrevCfg)),
		fmt.Sprintf(`$x = New-Item -Path Env:GIT_DIR -Value "%s"; git commit -m x`, filepath.ToSlash(filepath.Join(unrevRepo, ".git"))),
	} {
		if dec, _, raw := runPreToolJSON(t, sessDir, reviewedRepo, cmdLine); dec != "deny" {
			t.Fatalf("P0-07 captured PS env mutation %q expected deny, got %s", cmdLine, raw)
		}
	}
	t.Setenv("GIT_CONFIG_GLOBAL", unrevCfg)
	if dec, _, raw := runPreToolJSON(t, sessDir, reviewedRepo, `$x = Remove-Item Env:GIT_CONFIG_GLOBAL -PassThru; git push`); dec != "allow" {
		t.Fatalf("P0-07 captured Remove-Item Env:GIT_CONFIG_GLOBAL expected allow, got %s", raw)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)

	// 6. UTF-16LE BOM \ufeff stripped in decodePowerShellEncodedCommand.
	b64BomPush := encodePSUTF16Base64("\ufeffgit push origin main")
	if res := ParseCommand(`pwsh -EncodedCommand `+b64BomPush, unrevRepo); res.Status != ParseOKGated || len(res.Targets) != 1 || res.Targets[0].action != "push" {
		t.Fatalf("P0-07 BOM EncodedCommand push expected ParseOKGated, got %+v", res)
	}
	b64BomApprove := encodePSUTF16Base64("\ufeffcrossverify approve --id aud_1 --reason x")
	if res := ParseCommand(`pwsh -enc `+b64BomApprove, unrevRepo); res.ForbiddenCmd != "crossverify approve" {
		t.Fatalf("P0-07 BOM EncodedCommand approve expected ForbiddenCmd, got %+v", res)
	}
}

func TestPhase1Adversarial_P0_08_GitFlagsControlFlowEnvRedactionAudit2(t *testing.T) {
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_SYSTEM", os.DevNull)

	repoA := initTestRepo(t)
	bareA := filepath.Join(t.TempDir(), "bareA.git")
	if out, err := exec.Command("git", "init", "--bare", bareA).CombinedOutput(); err != nil {
		t.Fatalf("init bareA: %v\n%s", err, string(out))
	}
	runGitTestCmd(t, repoA, nil, "remote", "add", "origin", bareA)
	runGitTestCmd(t, repoA, nil, "checkout", "-b", "feat")
	_ = os.WriteFile(filepath.Join(repoA, "feat.go"), []byte("package app\nfunc Feat() {}\n"), 0o600)
	runGitTestCmd(t, repoA, nil, "add", "feat.go")
	runGitTestCmd(t, repoA, nil, "commit", "-m", "feat")
	runGitTestCmd(t, repoA, nil, "checkout", "main")

	repoB := initTestRepo(t)
	_ = os.WriteFile(filepath.Join(repoB, "dirty.go"), []byte("package app\n"), 0o600)

	sessDir := t.TempDir()
	store, _ := session.NewStore(sessDir)
	saveV2PassSessionForRepo(t, store, "aud_p0_08_a", repoA, time.Now().UTC())

	// 1. git --attr-source <tree> and git merge -.
	if res := ParseCommand(`git --attr-source HEAD push origin main`, repoB); res.Status != ParseOKGated || len(res.Targets) != 1 || res.Targets[0].action != "push" {
		t.Fatalf("P0-08 git --attr-source HEAD push expected ParseOKGated push, got %+v", res)
	}
	if res := ParseCommand(`git --attr-source HEAD commit -m x`, repoB); res.Status != ParseOKGated || len(res.Targets) != 1 || res.Targets[0].action != "commit" {
		t.Fatalf("P0-08 git --attr-source HEAD commit expected ParseOKGated commit, got %+v", res)
	}
	if refs := parseMergeSourceRefs([]string{"-"}); len(refs) != 1 || refs[0] != "@{-1}" {
		t.Fatalf("P0-08 parseMergeSourceRefs([-]) expected [@{-1}], got %v", refs)
	}
	if res := ParseCommand(`git merge -`, repoA); res.Status != ParseOKGated || len(res.Targets) != 1 || len(res.Targets[0].targetRefs) != 1 || res.Targets[0].targetRefs[0] != "@{-1}" {
		t.Fatalf("P0-08 git merge - expected @{-1}, got %+v", res)
	}
	if dec, _, raw := runPreToolJSON(t, sessDir, repoA, `git merge -`); dec != "deny" {
		t.Fatalf("P0-08 unreviewed previous branch git merge - expected deny, got %s", raw)
	}

	// 2. cmd control flow, # comment-chaining bypasses, & start /b under DialectAuto.
	for _, cmdLine := range []string{
		`cmd /c "if 1==1 git push"`,
		`cmd /c "if 1==1 (echo ok & git push)"`,
		`cmd /c "for /f %i in ('git push') do echo %i"`,
		`start /b git push origin main`,
		`#00000&git push`,
		`taskset #0 git push`,
		"pwsh \"\x80:\"",
	} {
		res := ParseCommand(cmdLine, repoB)
		if res.Status == ParseOKNonGated {
			t.Fatalf("P0-08 cmd control flow / start /b %q must NOT return ParseOKNonGated, got %+v", cmdLine, res)
		}
		if dec, _, raw := runPreToolJSON(t, sessDir, repoB, cmdLine); dec != "deny" {
			t.Fatalf("P0-08 RunPreTool(%q) expected deny, got %s", cmdLine, raw)
		}
	}
	for _, cmdLine := range []string{
		`cmd /c "for %i in (1) do crossverify override init"`,
		`start /b crossverify approve --id aud_1 --reason x`,
	} {
		res := ParseCommand(cmdLine, repoB)
		if res.ForbiddenCmd == "" {
			t.Fatalf("P0-08 %q expected ForbiddenCmd, got %+v", cmdLine, res)
		}
	}

	// 3. Functions and case whitespace.
	for _, cmdLine := range []string{
		`f() { git push origin main; }; f`,
		`function f { git push origin main; }; f`,
	} {
		res := ParseCommand(cmdLine, repoB)
		if res.Status != ParseOKGated || len(res.Targets) != 1 || res.Targets[0].action != "push" {
			t.Fatalf("P0-08 function %q expected ParseOKGated push, got %+v", cmdLine, res)
		}
	}
	if dec, _, raw := runPreToolJSON(t, sessDir, repoB, fmt.Sprintf(`f() { cd "%s"; }; git push origin main`, filepath.ToSlash(repoA))); dec != "deny" {
		t.Fatalf("P0-08 uncalled function cd to reviewedRepo must not leak; expected deny, got %s", raw)
	}
	if res := ParseCommandWithContext(`case x in * ) git push origin main;; esac`, ParseContext{BaseDir: repoB, HostDialect: DialectPOSIX}); res.Status != ParseOKGated {
		t.Fatalf("P0-08 case * ) push (POSIX) expected ParseOKGated, got %+v", res)
	}
	if res := ParseCommand(`case x in * ) git push origin main;; esac`, repoB); res.Status == ParseOKNonGated {
		t.Fatalf("P0-08 case * ) push (Auto) must NOT allow, got %+v", res)
	}
	if res := ParseCommand(`case x in foo | bar ) crossverify approve --id aud_1 --reason x;; esac`, repoB); res.ForbiddenCmd == "" {
		t.Fatalf("P0-08 case foo | bar ) approve expected ForbiddenCmd, got %+v", res)
	}

	// 4. Quoted NAME=VAL after env -- and sudo --.
	if res := ParseCommand(`env -- "FOO=bar" git push origin main`, repoB); res.Status != ParseOKGated || len(res.Targets) != 1 || res.Targets[0].action != "push" {
		t.Fatalf("P0-08 env -- quoted NAME=VAL expected ParseOKGated push, got %+v", res)
	}
	if dec, _, raw := runPreToolJSON(t, sessDir, repoA, fmt.Sprintf(`env -- "GIT_DIR=%s" git commit -m x`, filepath.ToSlash(filepath.Join(repoB, ".git")))); dec != "deny" {
		t.Fatalf("P0-08 env -- quoted GIT_DIR targeting repoB expected deny, got %s", raw)
	}
	if res := ParseCommand(`sudo -- "FOO=bar" crossverify approve --id aud_1 --reason x`, repoB); res.ForbiddenCmd == "" {
		t.Fatalf("P0-08 sudo -- quoted NAME=VAL approve expected ForbiddenCmd, got %+v", res)
	}
	if res := ParseCommand(`sudo -- "FOO=bar" git push origin main`, repoA); res.Status != ParseUnsupported || res.UnsupportedCode != DenialSyntaxOpaqueExec {
		t.Fatalf("P0-08 sudo -- quoted NAME=VAL push expected DenialSyntaxOpaqueExec, got %+v", res)
	}

	// 5. F-010: GIT_COMMON_DIR, GIT_OBJECT_DIRECTORY, GIT_ALTERNATE_OBJECT_DIRECTORIES rejected consistently (shell & inherited).
	for _, envVar := range []string{"GIT_COMMON_DIR", "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES"} {
		for _, shellCmd := range []string{
			fmt.Sprintf(`%s=/other git push origin main`, envVar),
			fmt.Sprintf(`export %s=/other; git commit -m x`, envVar),
			fmt.Sprintf(`$env:%s = "/other"; git push origin main`, envVar),
		} {
			if dec, _, raw := runPreToolJSON(t, sessDir, repoA, shellCmd); dec != "deny" {
				t.Fatalf("P0-08 F-010 shell %q expected deny, got %s", shellCmd, raw)
			}
		}
	}
	for _, envVar := range []string{"GIT_COMMON_DIR", "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES"} {
		t.Run("F010_Inherited_"+envVar, func(t *testing.T) {
			t.Setenv(envVar, filepath.Join(repoB, ".git"))

			// PreToolUse
			if dec, _, raw := runPreToolJSON(t, sessDir, repoA, `git push origin main`); dec != "deny" {
				t.Fatalf("F-010 PreToolUse(push) with inherited %s expected deny, got %s", envVar, raw)
			}
			// RunGitPreCommit
			var out, errOut bytes.Buffer
			if code := RunGitPreCommit(repoA, &out, &errOut, sessDir); code != 1 {
				t.Fatalf("F-010 RunGitPreCommit with inherited %s expected exit 1, got %d (%s)", envVar, code, errOut.String())
			}
			// RunGitPrePush
			out.Reset()
			errOut.Reset()
			headSHA := runGitTestCmd(t, repoA, nil, "rev-parse", "HEAD")
			zeroSHA := strings.Repeat("0", len(headSHA))
			pushLine := fmt.Sprintf("refs/heads/main %s refs/heads/main %s\n", headSHA, zeroSHA)
			if code := RunGitPrePush(repoA, strings.NewReader(pushLine), &out, &errOut, sessDir); code != 1 {
				t.Fatalf("F-010 RunGitPrePush with inherited %s expected exit 1, got %d (%s)", envVar, code, errOut.String())
			}
			// Authorizer.AuthorizeDelivery
			auth := NewAuthorizer(sessDir)
			for _, act := range []DeliveryAction{DeliveryCommit, DeliveryPush, DeliveryMerge} {
				dec := auth.AuthorizeDelivery(DeliveryRequest{
					Action:     act,
					WorkDir:    repoA,
					TargetRefs: []string{"refs/heads/main"},
					Now:        time.Now().UTC(),
				})
				if dec.Allowed || dec.Code != DenialGitTargetError {
					t.Fatalf("F-010 AuthorizeDelivery(%s) with inherited %s expected DenialGitTargetError, got %+v", act, envVar, dec)
				}
			}
		})
	}

	// 6. F-006: Redaction of sensitive tokens in parser/wrapper & PreToolUse diagnostics.
	secret := "0123456789abcdef0123456789abcdef"
	tok := "ovr_abcdef0123456789." + secret
	redacted := RedactSensitiveTokens(fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s tok=%s ok", tok, tok))
	if strings.Contains(redacted, secret) || strings.Contains(redacted, tok) || !strings.Contains(redacted, "CROSSVERIFY_OVERRIDE_TOKEN=[REDACTED]") {
		t.Fatalf("F-006 RedactSensitiveTokens failed to mask token/secret: %q", redacted)
	}
	for _, cmdLine := range []string{
		fmt.Sprintf(`sh --unknown-%s git push`, tok),
		fmt.Sprintf(`sh --rcfile=%s -c "echo ok"`, tok),
		fmt.Sprintf(`CROSSVERIFY_OVERRIDE_TOKEN=%s sh --bad-flag`, tok),
	} {
		res := ParseCommand(cmdLine, repoA)
		if res.Status != ParseUnsupported {
			t.Fatalf("F-006 ParseCommand(%q) expected ParseUnsupported, got %+v", cmdLine, res)
		}
		if strings.Contains(res.UnsupportedErr, secret) || strings.Contains(res.UnsupportedErr, tok) {
			t.Fatalf("F-006 ParseCommand leaked override token in UnsupportedErr: %q", res.UnsupportedErr)
		}
		_, reason, raw := runPreToolJSON(t, sessDir, repoA, cmdLine)
		if strings.Contains(reason, secret) || strings.Contains(raw, secret) {
			t.Fatalf("F-006 RunPreTool leaked override token: %s", raw)
		}
	}

	// 7. Audit #2 Deferred Item 1: Compound brace-group conditional scoping.
	if dec, _, raw := runPreToolJSON(t, sessDir, repoB, fmt.Sprintf(`true && { cd "%s"; git push origin main; }`, filepath.ToSlash(repoA))); dec != "allow" {
		t.Fatalf("Audit2 deferred: true && { cd repoA; git push; } expected allow, got %s", raw)
	}
	if dec, _, raw := runPreToolJSON(t, sessDir, repoB, fmt.Sprintf(`true && { cd "%s"; } && git push origin main`, filepath.ToSlash(repoA))); dec != "allow" {
		t.Fatalf("Audit2 deferred: true && { cd repoA; } && git push expected allow, got %s", raw)
	}
	for _, cmdLine := range []string{
		fmt.Sprintf(`false && { cd "%s"; }; git push origin main`, filepath.ToSlash(repoA)),
		fmt.Sprintf(`false && { echo 1; cd "%s"; }; git push origin main`, filepath.ToSlash(repoA)),
		fmt.Sprintf(`false && { echo 1; cd "%s"; } || git push origin main`, filepath.ToSlash(repoA)),
		fmt.Sprintf(`true || { echo 1; cd "%s"; }; git push origin main`, filepath.ToSlash(repoA)),
	} {
		if dec, _, raw := runPreToolJSON(t, sessDir, repoB, cmdLine); dec != "deny" {
			t.Fatalf("Audit2 deferred: %q from unreviewed repoB expected deny, got %s", cmdLine, raw)
		}
	}

	// 8. Audit #2 Deferred Item 2: per-event opaqueMutated when mutatedRepos[repoKey] was already true before sudo.
	t.Setenv("CROSSVERIFY_HOOK_MODE", "")
	preMutCmd := `git tag v1 && git checkout -b feat && sudo git reset --hard HEAD && git commit -m "bypass"`
	resPreMut := ParseCommandWithContext(preMutCmd, ParseContext{BaseDir: repoB, HostDialect: DialectPOSIX})
	if resPreMut.Status != ParseOKGated || len(resPreMut.Targets) != 1 || !resPreMut.Targets[0].branchHintDetached || resPreMut.Targets[0].branchHint != "" {
		t.Fatalf("Audit2 deferred opaqueMutated: expected branchHintDetached=true and cleared branchHint, got %+v", resPreMut)
	}
	if dec, _, raw := runPreToolJSON(t, sessDir, repoB, preMutCmd); dec != "deny" {
		t.Fatalf("Audit2 deferred opaqueMutated: RunPreTool(%q) expected deny, got %s", preMutCmd, raw)
	}
	// Verify opaque sudo reset after earlier commit in repoA still taints mutatedBeforePush for push in another/same repo!
	preMutPush := fmt.Sprintf(`git tag v1 && sudo git -C "%s" reset --hard HEAD && git push origin main`, filepath.ToSlash(repoB))
	resPush := ParseCommandWithContext(preMutPush, ParseContext{BaseDir: repoA, HostDialect: DialectPOSIX})
	if resPush.Status != ParseOKGated || len(resPush.Targets) != 1 || !resPush.Targets[0].mutatedBeforePush {
		t.Fatalf("Audit2 deferred opaqueMutated: expected mutatedBeforePush=true, got %+v", resPush)
	}
	if dec, _, raw := runPreToolJSON(t, sessDir, repoA, preMutPush); dec != "deny" {
		t.Fatalf("Audit2 deferred opaqueMutated: RunPreTool(%q) expected deny, got %s", preMutPush, raw)
	}
}

func TestPhase1FuzzDiscoveredRegressions(t *testing.T) {
	t.Parallel()
	assertCleanHookTestEnv(t)
	baseDir := t.TempDir()

	// 1. Zsh spaceless function body `A(){git push origin main; }; A` / `A(){git push origin main}; A` must gate or fail closed across POSIX and Auto.
	for _, d := range []ShellDialect{DialectPOSIX, DialectAuto} {
		res := ParseCommandWithContext(`A(){git push origin main; }; A`, ParseContext{BaseDir: baseDir, HostDialect: d})
		if res.Status != ParseOKGated || len(res.Targets) != 1 || res.Targets[0].action != string(DeliveryPush) {
			t.Fatalf("dialect=%s A(){git push origin main; }; A expected gated push, got %+v", d, res)
		}
		resTight := ParseCommandWithContext(`A(){git push origin main}; A`, ParseContext{BaseDir: baseDir, HostDialect: d})
		if resTight.Status != ParseOKGated && resTight.Status != ParseUnsupported {
			t.Fatalf("dialect=%s A(){git push origin main}; A must gate or fail closed, got %+v", d, resTight)
		}
	}
	if res := ParseCommandWithContext(`A(){}`, ParseContext{BaseDir: baseDir, HostDialect: DialectAuto}); res.Status != ParseOKNonGated {
		t.Fatalf("empty function A(){} expected ParseOKNonGated, got %+v", res)
	}

	// 2. Non-command-position '.' must not split off dynamic git subcommand tokens (`git .$0`, `git ."$SUBCMD"`).
	for _, cmdLine := range []string{`git .$0`, `git ."$SUBCMD"`, `git .$(echo push)`} {
		for _, d := range []ShellDialect{DialectPOSIX, DialectPowerShell, DialectAuto} {
			res := ParseCommandWithContext(cmdLine, ParseContext{BaseDir: baseDir, HostDialect: d})
			if res.Status != ParseUnsupported && res.Status != ParseOKGated {
				t.Fatalf("dialect=%s %q must fail closed or gate, got %+v", d, cmdLine, res)
			}
		}
	}

	// 3. cmd.exe semicolon smuggling (`git -c foo.bar=1; push origin main` & chained form) must fail closed under DialectAuto.
	for _, cmdLine := range []string{
		`git -c foo.bar=1; push origin main`,
		`git -0; push`,
		`git commit -m "wip" && git -c foo=1; push origin main`,
	} {
		res := ParseCommandWithContext(cmdLine, ParseContext{BaseDir: baseDir, HostDialect: DialectAuto})
		if res.Status != ParseUnsupported || res.UnsupportedCode != DenialSyntaxDialectAmbiguity {
			t.Fatalf("cmd semicolon smuggling %q expected ParseUnsupported(DenialSyntaxDialectAmbiguity), got %+v", cmdLine, res)
		}
	}
	// Benign POSIX/PowerShell semicolon-chained commands must remain cleanly ParseOKGated (no false ambiguity).
	for _, benign := range []string{
		`echo hi; git push origin main`,
		`$env:FOO="1"; git push origin main`,
		`git checkout feature; git push origin feature`,
	} {
		res := ParseCommandWithContext(benign, ParseContext{BaseDir: baseDir, HostDialect: DialectAuto})
		if res.Status != ParseOKGated {
			t.Fatalf("benign semicolon command %q expected ParseOKGated, got %+v", benign, res)
		}
	}

	// 4. PowerShell scriptblocks `{& }` / `{ git push }` after leading `!` must not be swallowed by scanLeadingEnvAndCallWithTokens.
	for _, d := range []ShellDialect{DialectPowerShell, DialectAuto} {
		resEmpty := ParseCommandWithContext(`!{& }`, ParseContext{BaseDir: baseDir, HostDialect: d})
		if resEmpty.Status != ParseUnsupported {
			t.Fatalf("dialect=%s !{& } expected ParseUnsupported, got %+v", d, resEmpty)
		}
		resPush := ParseCommandWithContext(`!{ git push origin main }`, ParseContext{BaseDir: baseDir, HostDialect: d})
		if resPush.Status != ParseOKGated && resPush.Status != ParseUnsupported {
			t.Fatalf("dialect=%s !{ git push origin main } must gate or fail closed, got %+v", d, resPush)
		}
	}

	// 5. Intentional POSIX inline env prefix + PowerShell multi-segment assignment parity (`A=$0 0`, `$A=""&0`).
	if res := ParseCommandWithContext(`A=$0 0`, ParseContext{BaseDir: baseDir, HostDialect: DialectAuto}); res.Status != ParseOKNonGated {
		t.Fatalf("benign POSIX inline env A=$0 0 expected ParseOKNonGated, got %+v", res)
	}
	if res := ParseCommandWithContext(`$A=""&0`, ParseContext{BaseDir: baseDir, HostDialect: DialectAuto}); res.Status != ParseOKNonGated {
		t.Fatalf("benign PS scalar assign $A=\"\"&0 expected ParseOKNonGated, got %+v", res)
	}

	// 6. Fuzz-discovered monotonicity regression (`'git push '`): cmd.exe does NOT treat single quote '\'' as
	// a quoting delimiter, so tokenized DialectCmd executable names must NEVER strip '\''.
	for _, nonGatedAll := range []string{
		`'git push '`,
		`cmd /c "'git push '"`,
		`"'git'" push`,
		`'"git"' push`,
		`'crossverify approve '`,
	} {
		for _, d := range []ShellDialect{DialectPOSIX, DialectPowerShell, DialectCmd, DialectAuto} {
			res := ParseCommandWithContext(nonGatedAll, ParseContext{BaseDir: baseDir, HostDialect: d})
			if res.Status != ParseOKNonGated || res.ForbiddenCmd != "" {
				t.Fatalf("dialect=%s %q expected ParseOKNonGated (no single-quote stripping in cmd/literal names), got %+v", d, nonGatedAll, res)
			}
		}
	}

	// `'git' push` is gated in POSIX/PS/Auto (POSIX strips `'`), non-gated in DialectCmd (literal `'git'`),
	// and must fail closed (never ParseOKNonGated) in DialectAuto when cmd-sensitive syntax is also present.
	for _, d := range []ShellDialect{DialectPOSIX, DialectPowerShell, DialectAuto} {
		res := ParseCommandWithContext(`'git' push`, ParseContext{BaseDir: baseDir, HostDialect: d})
		if res.Status != ParseOKGated || len(res.Targets) != 1 || res.Targets[0].action != string(DeliveryPush) {
			t.Fatalf("dialect=%s 'git' push expected ParseOKGated push, got %+v", d, res)
		}
	}
	if res := ParseCommandWithContext(`'git' push`, ParseContext{BaseDir: baseDir, HostDialect: DialectCmd}); res.Status != ParseOKNonGated {
		t.Fatalf("dialect=cmd 'git' push expected ParseOKNonGated (literal 'git'), got %+v", res)
	}
	if res := ParseCommandWithContext(`cmd /c "'git' push"`, ParseContext{BaseDir: baseDir, HostDialect: DialectAuto}); res.Status != ParseOKNonGated {
		t.Fatalf("cmd /c \"'git' push\" expected ParseOKNonGated, got %+v", res)
	}
	if res := ParseCommandWithContext(`'git' push ^`, ParseContext{BaseDir: baseDir, HostDialect: DialectAuto}); res.Status != ParseUnsupported || res.UnsupportedCode != DenialSyntaxDialectAmbiguity {
		t.Fatalf("'git' push ^ expected ParseUnsupported(DenialSyntaxDialectAmbiguity), got %+v", res)
	}

	// cmd.exe caret-escaped double quotes (`^"git^" push`) DO strip `"` in real cmd.exe and must remain gated.
	if res := ParseCommandWithContext(`^"git^" push`, ParseContext{BaseDir: baseDir, HostDialect: DialectCmd}); res.Status != ParseOKGated || len(res.Targets) != 1 || res.Targets[0].action != string(DeliveryPush) {
		t.Fatalf("dialect=cmd ^\"git^\" push expected ParseOKGated push, got %+v", res)
	}
	if res := ParseCommandWithContext(`^"git^" push`, ParseContext{BaseDir: baseDir, HostDialect: DialectAuto}); res.Status == ParseOKNonGated {
		t.Fatalf("dialect=auto ^\"git^\" push must never return ParseOKNonGated, got %+v", res)
	}

	// Single-quoted crossverify in POSIX/Auto vs DialectCmd.
	if res := ParseCommandWithContext(`'crossverify' approve --id aud_1 --reason x`, ParseContext{BaseDir: baseDir, HostDialect: DialectCmd}); res.Status != ParseOKNonGated || res.ForbiddenCmd != "" {
		t.Fatalf("dialect=cmd 'crossverify' approve expected ParseOKNonGated, got %+v", res)
	}
	for _, d := range []ShellDialect{DialectPOSIX, DialectAuto} {
		res := ParseCommandWithContext(`'crossverify' approve --id aud_1 --reason x`, ParseContext{BaseDir: baseDir, HostDialect: d})
		if res.ForbiddenCmd != "crossverify approve" {
			t.Fatalf("dialect=%s 'crossverify' approve expected ForbiddenCmd, got %+v", d, res)
		}
	}

	// 7. Fuzz-discovered invalid PowerShell scalar-assign prefix `$=& .` / `$env:FOO=& .` must not
	// suppress POSIX `&` splitting in DialectAuto compat mode.
	for _, bogusPSAssign := range []string{`$=& .`, `$env:FOO=& .`, `$=&{git push}`} {
		if res := ParseCommandWithContext(bogusPSAssign, ParseContext{BaseDir: baseDir, HostDialect: DialectAuto}); res.Status == ParseOKNonGated {
			t.Fatalf("dialect=auto %q must not return ParseOKNonGated, got %+v", bogusPSAssign, res)
		}
	}

	// 8. Fuzz-discovered `A=/. 0` (and `A=/eval 0`, `A=/iex 0`): POSIX inline env values containing
	// `/.` or `/eval` must not trigger path-stripped shell builtin `.`/`eval`/`iex` in PowerShell.
	for _, benignSlashEnv := range []string{`A=/. 0`, `A=/eval 0`, `A=/iex 0`, `A=/source 0`} {
		for _, d := range []ShellDialect{DialectPOSIX, DialectPowerShell, DialectCmd, DialectAuto} {
			res := ParseCommandWithContext(benignSlashEnv, ParseContext{BaseDir: baseDir, HostDialect: d})
			if res.Status != ParseOKNonGated {
				t.Fatalf("dialect=%s %q expected ParseOKNonGated, got %+v", d, benignSlashEnv, res)
			}
		}
	}

	// 9. Fuzz-discovered `$env:A= .` monotonicity gap: strict DialectPOSIX MUST NOT strip PowerShell `$env:`
	// prefixes in isEnvAssignKey (leaving `.` as POSIX dot-sourcing DenialSyntaxOpaqueExec). Instead, strict
	// POSIX must treat `$env:A=` as dynamic variable syntax (DenialSyntaxDynamicExec), matching DialectAuto's
	// intentional PowerShell-assignment exemption while preserving full $env: tracking in PowerShell/Auto.
	if isEnvAssignKey(`$env:A`) || isEnvAssignKey(`${env:A}`) || isEnvAssignKey(`env:A`) {
		t.Fatalf("isEnvAssignKey must only accept strict POSIX identifier keys, never $env:/env: prefixes")
	}
	if !isEnvAssignKey("A_1") || !isEnvAssignKey("CROSSVERIFY_SKIP_HOOK") {
		t.Fatalf("isEnvAssignKey must accept valid POSIX identifiers")
	}
	for _, psEnvDot := range []string{`$env:A= .`, `$env:A = .`, `${env:A}= .`} {
		resPOSIX := ParseCommandWithContext(psEnvDot, ParseContext{BaseDir: baseDir, HostDialect: DialectPOSIX})
		if resPOSIX.Status != ParseUnsupported || resPOSIX.UnsupportedCode != DenialSyntaxDynamicExec {
			t.Fatalf("dialect=posix %q expected ParseUnsupported(%s), got %+v", psEnvDot, DenialSyntaxDynamicExec, resPOSIX)
		}
		for _, d := range []ShellDialect{DialectPowerShell, DialectAuto} {
			res := ParseCommandWithContext(psEnvDot, ParseContext{BaseDir: baseDir, HostDialect: d})
			if res.Status != ParseOKNonGated {
				t.Fatalf("dialect=%s %q expected ParseOKNonGated, got %+v", d, psEnvDot, res)
			}
		}
	}
	if res := ParseCommandWithContext(`env:A= .`, ParseContext{BaseDir: baseDir, HostDialect: DialectPOSIX}); res.Status != ParseOKNonGated {
		t.Fatalf("dialect=posix `env:A= .` expected ParseOKNonGated (literal command `env:A=`), got %+v", res)
	}
	for _, psGated := range []string{`$env:CROSSVERIFY_SKIP_HOOK=1; git push origin main`, `$env:GIT_DIR=/other/.git; git push origin main`} {
		for _, d := range []ShellDialect{DialectPowerShell, DialectAuto} {
			res := ParseCommandWithContext(psGated, ParseContext{BaseDir: baseDir, HostDialect: d})
			if res.Status != ParseOKGated || len(res.Targets) != 1 || res.Targets[0].action != string(DeliveryPush) {
				t.Fatalf("dialect=%s %q expected ParseOKGated push, got %+v", d, psGated, res)
			}
		}
	}

	// 10. Fuzz-discovered Start-Process extra positional arguments & dual-dialect `start` ambiguity.
	t.Run("StartProcessAndDualDialectStart", func(t *testing.T) {
		reviewedRepo := initTestRepo(t)
		unrevRepo := initTestRepo(t)
		_ = os.WriteFile(filepath.Join(unrevRepo, "dirty.go"), []byte("package app\n"), 0o600)
		runGitTestCmd(t, unrevRepo, nil, "checkout", "-b", "feature")

		sessDir := t.TempDir()
		store, _ := session.NewStore(sessDir)
		saveV2PassSessionForRepo(t, store, "aud_start_rev", reviewedRepo, time.Now().UTC())

		// Extra positional args alongside -ArgumentList must fail closed (never drop positional tokens).
		for _, cmdLine := range []string{
			`StArt git "puSh" -Arg 0`,
			`Start-Process git "puSh" -Arg 0`,
			`saps git "puSh" -Arg 0`,
			`Start-Process git push -ArgumentList ""`,
		} {
			for _, d := range []ShellDialect{DialectAuto, DialectPowerShell} {
				res := ParseCommandWithContext(cmdLine, ParseContext{BaseDir: baseDir, HostDialect: d})
				if res.Status != ParseUnsupported || res.UnsupportedCode != DenialUnsupportedSyntax {
					t.Fatalf("dialect=%s %q expected ParseUnsupported(%s), got %+v", d, cmdLine, DenialUnsupportedSyntax, res)
				}
			}
			if dec, _, raw := runPreToolJSON(t, sessDir, reviewedRepo, cmdLine); dec != "deny" {
				t.Fatalf("RunPreTool(%q) expected deny, got %s", cmdLine, raw)
			}
		}

		// Duplicate -FilePath in Start-Process must fail closed.
		for _, dupCmd := range []string{
			`Start-Process -FilePath git -FilePath echo push`,
			`Start-Process -FilePath echo -FilePath git -ArgumentList push`,
			`start -FilePath git -FilePath:echo push`,
			`Start-Process -FilePath git -FilePath`,
		} {
			for _, d := range []ShellDialect{DialectAuto, DialectPowerShell} {
				res := ParseCommandWithContext(dupCmd, ParseContext{BaseDir: baseDir, HostDialect: d})
				if res.Status != ParseUnsupported || res.UnsupportedCode != DenialUnsupportedSyntax {
					t.Fatalf("dialect=%s duplicate -FilePath %q expected ParseUnsupported(%s), got %+v", d, dupCmd, DenialUnsupportedSyntax, res)
				}
			}
		}

		// Dual-dialect `start` ambiguity under DialectAuto vs DialectCmd.
		for _, gatedCmd := range []string{
			`start "title" git push`,
			`start git push -FilePath echo`,
			`start git "push origin"`,
			`start -FilePath git -ArgumentList push`,
		} {
			resAuto := ParseCommandWithContext(gatedCmd, ParseContext{BaseDir: unrevRepo, HostDialect: DialectAuto})
			if resAuto.Status != ParseOKGated || len(resAuto.Targets) < 1 || resAuto.Targets[0].action != string(DeliveryPush) {
				t.Fatalf("dialect=auto %q expected ParseOKGated push, got %+v", gatedCmd, resAuto)
			}
			if dec, _, raw := runPreToolJSON(t, sessDir, unrevRepo, gatedCmd); dec != "deny" {
				t.Fatalf("RunPreTool(%q) on unreviewed repo expected deny, got %s", gatedCmd, raw)
			}
		}
		for _, cmdOnlyGated := range []string{
			`start "title" git push`,
			`start git push -FilePath echo`,
		} {
			resCmd := ParseCommandWithContext(cmdOnlyGated, ParseContext{BaseDir: unrevRepo, HostDialect: DialectCmd})
			if resCmd.Status != ParseOKGated || len(resCmd.Targets) != 1 || resCmd.Targets[0].action != string(DeliveryPush) {
				t.Fatalf("dialect=cmd %q expected ParseOKGated push, got %+v", cmdOnlyGated, resCmd)
			}
		}
		if resPS := ParseCommandWithContext(`start -FilePath git -ArgumentList push`, ParseContext{BaseDir: unrevRepo, HostDialect: DialectPowerShell}); resPS.Status != ParseOKGated || len(resPS.Targets) != 1 || resPS.Targets[0].action != string(DeliveryPush) {
			t.Fatalf("dialect=powershell start -FilePath git -ArgumentList push expected ParseOKGated push, got %+v", resPS)
		}

		// `start "title" /D <dir> git push` must catch gated push targeting <dir> in DialectAuto and DialectCmd.
		startOtherCmd := fmt.Sprintf(`start "title" /D "%s" git push`, filepath.ToSlash(unrevRepo))
		for _, d := range []ShellDialect{DialectAuto, DialectCmd} {
			res := ParseCommandWithContext(startOtherCmd, ParseContext{BaseDir: reviewedRepo, HostDialect: d})
			if res.Status != ParseOKGated || len(res.Targets) != 1 || res.Targets[0].action != string(DeliveryPush) || !sameTargetWorkDir(res.Targets[0].workDir, unrevRepo) {
				t.Fatalf("dialect=%s %q expected ParseOKGated push in %q, got %+v", d, startOtherCmd, unrevRepo, res)
			}
		}
		if dec, _, raw := runPreToolJSON(t, sessDir, reviewedRepo, startOtherCmd); dec != "deny" {
			t.Fatalf("RunPreTool(%q) from reviewedRepo into unreviewedRepo expected deny, got %s", startOtherCmd, raw)
		}
		if res := ParseCommandWithContext(`start "title" /D /other git push`, ParseContext{BaseDir: baseDir, HostDialect: DialectAuto}); res.Status != ParseOKGated || len(res.Targets) != 1 || res.Targets[0].action != string(DeliveryPush) || res.Targets[0].workDir != resolveDirStep(baseDir, "/other") {
			t.Fatalf("dialect=auto `start \"title\" /D /other git push` expected ParseOKGated push in %q, got %+v", resolveDirStep(baseDir, "/other"), res)
		}

		// CMD /flag failures after quoted title & forbidden crossverify under dual-dialect `start`.
		for _, failCmd := range []string{
			`start "title" /badflag`,
			`start "title" /D $DYN git push`,
			`start "crossverify" /badflag approve`,
		} {
			if res := ParseCommandWithContext(failCmd, ParseContext{BaseDir: baseDir, HostDialect: DialectAuto}); res.Status != ParseUnsupported {
				t.Fatalf("dialect=auto %q expected ParseUnsupported, got %+v", failCmd, res)
			}
		}
		for _, forbCmd := range []string{
			`start "title" crossverify approve --id aud_1 --reason x`,
			`start "approve" -FilePath crossverify`,
			`start "approve" /badflag -FilePath crossverify`,
		} {
			if res := ParseCommandWithContext(forbCmd, ParseContext{BaseDir: unrevRepo, HostDialect: DialectAuto}); res.ForbiddenCmd != "crossverify approve" {
				t.Fatalf("dialect=auto %q expected ForbiddenCmd=crossverify approve, got %+v", forbCmd, res)
			}
		}
		if res := ParseCommandWithContext(`start "title" crossverify approve --id aud_1 --reason x`, ParseContext{BaseDir: unrevRepo, HostDialect: DialectCmd}); res.ForbiddenCmd != "crossverify approve" {
			t.Fatalf("dialect=cmd start title crossverify approve expected ForbiddenCmd, got %+v", res)
		}

		// Diverging branch hints across PS vs CMD `start` branches must taint (detach) rather than trusting one branch,
		// while agreeing branches preserve branchHint.
		mainRepo := initTestRepo(t)
		_ = os.WriteFile(filepath.Join(mainRepo, "dirty.go"), []byte("package app\n"), 0o600)
		startCheckoutMainCmd := `start "echo" git checkout feature && git commit -m ok`
		resMainCheckout := ParseCommandWithContext(startCheckoutMainCmd, ParseContext{
			BaseDir:         mainRepo,
			HostDialect:     DialectAuto,
			RepoKeyResolver: resolveRepoKeysAdapter,
		})
		if resMainCheckout.Status != ParseOKGated || len(resMainCheckout.Targets) != 1 || !resMainCheckout.Targets[0].branchHintDetached || resMainCheckout.Targets[0].branchHint != "" {
			t.Fatalf("diverging start checkout from main expected branchHintDetached=true and empty branchHint, got %+v", resMainCheckout)
		}
		if dec, _, raw := runPreToolJSON(t, sessDir, mainRepo, startCheckoutMainCmd); dec != "deny" {
			t.Fatalf("RunPreTool(%q) on main repo expected deny, got %s", startCheckoutMainCmd, raw)
		}

		divBranchCmd := `git checkout feature && start "echo" git checkout main && git commit -m ok`
		resDiv := ParseCommandWithContext(divBranchCmd, ParseContext{
			BaseDir:         unrevRepo,
			HostDialect:     DialectAuto,
			RepoKeyResolver: resolveRepoKeysAdapter,
		})
		if resDiv.Status != ParseOKGated || len(resDiv.Targets) != 1 || !resDiv.Targets[0].branchHintDetached || resDiv.Targets[0].branchHint != "" {
			t.Fatalf("diverging start branch checkout expected branchHintDetached=true and empty branchHint, got %+v", resDiv)
		}
		if dec, _, raw := runPreToolJSON(t, sessDir, unrevRepo, divBranchCmd); dec != "deny" {
			t.Fatalf("RunPreTool(%q) expected deny due to detached/diverging branch hint, got %s", divBranchCmd, raw)
		}

		agreeBranchCmd := `git checkout feature && start "echo" git status && git commit -m ok`
		resAgree := ParseCommandWithContext(agreeBranchCmd, ParseContext{
			BaseDir:         unrevRepo,
			HostDialect:     DialectAuto,
			RepoKeyResolver: resolveRepoKeysAdapter,
		})
		if resAgree.Status != ParseOKGated || len(resAgree.Targets) != 1 || resAgree.Targets[0].branchHint != "feature" || resAgree.Targets[0].branchHintDetached {
			t.Fatalf("benign start preserving branchHint expected branchHint=feature detached=false, got %+v", resAgree)
		}

		// Benign `start echo hello` remains ParseOKNonGated across all dialects.
		for _, d := range []ShellDialect{DialectAuto, DialectPowerShell, DialectCmd, DialectPOSIX} {
			if res := ParseCommandWithContext(`start echo hello`, ParseContext{BaseDir: baseDir, HostDialect: d}); res.Status != ParseOKNonGated {
				t.Fatalf("dialect=%s `start echo hello` expected ParseOKNonGated, got %+v", d, res)
			}
		}
	})

	t.Run("DotCallOpaqueSourcingMonotonicity", func(t *testing.T) {
		const baseDir = "/repo"
		// Fuzz-discovered `. A=0` and sibling dot-sourcing forms must fail closed under DialectAuto
		// (matching POSIX opaque script sourcing) rather than returning ParseOKNonGated.
		for _, cmd := range []string{
			`. A=0`,
			`. call`,
			`. env`,
			`. env echo hi`,
			`. git status`,
			`. crossverify status`,
			`. { echo hi }`,
		} {
			resAuto := ParseCommandWithContext(cmd, ParseContext{BaseDir: baseDir, HostDialect: DialectAuto})
			if resAuto.Status != ParseUnsupported || resAuto.UnsupportedCode != DenialSyntaxOpaqueExec {
				t.Fatalf("DialectAuto(%q) expected ParseUnsupported(SYNTAX_OPAQUE_EXEC), got %+v", cmd, resAuto)
			}
			resPOSIX := ParseCommandWithContext(cmd, ParseContext{BaseDir: baseDir, HostDialect: DialectPOSIX})
			if resPOSIX.Status != ParseUnsupported || resPOSIX.UnsupportedCode != DenialSyntaxOpaqueExec {
				t.Fatalf("DialectPOSIX(%q) expected ParseUnsupported(SYNTAX_OPAQUE_EXEC), got %+v", cmd, resPOSIX)
			}
		}
		// Gated and forbidden dot-sourced targets still surface their gated/forbidden outcomes.
		if res := ParseCommandWithContext(`. { git push origin main }`, ParseContext{BaseDir: baseDir, HostDialect: DialectAuto}); res.Status != ParseOKGated || len(res.Targets) != 1 || res.Targets[0].action != "push" {
			t.Fatalf("DialectAuto `. { git push origin main }` expected ParseOKGated push, got %+v", res)
		}
		if res := ParseCommandWithContext(`. { crossverify approve --id aud_1 }`, ParseContext{BaseDir: baseDir, HostDialect: DialectAuto}); res.ForbiddenCmd == "" {
			t.Fatalf("DialectAuto `. { crossverify approve }` expected ForbiddenCmd, got %+v", res)
		}
		// Explicit DialectPowerShell still allows static benign `. { echo hi }`, while failing closed on `. A=0`.
		if res := ParseCommandWithContext(`. { echo hi }`, ParseContext{BaseDir: baseDir, HostDialect: DialectPowerShell}); res.Status != ParseOKNonGated {
			t.Fatalf("DialectPowerShell `. { echo hi }` expected ParseOKNonGated, got %+v", res)
		}
		if res := ParseCommandWithContext(`. A=0`, ParseContext{BaseDir: baseDir, HostDialect: DialectPowerShell}); res.Status != ParseUnsupported || res.UnsupportedCode != DenialSyntaxOpaqueExec {
			t.Fatalf("DialectPowerShell `. A=0` expected ParseUnsupported(SYNTAX_OPAQUE_EXEC), got %+v", res)
		}
	})

	t.Run("WindowsEvalSymlinksNonUTF8AndExpandingVolumeNoPanic", func(t *testing.T) {
		// Fuzz-discovered crasher: Go's Windows filepath.EvalSymlinks panics when strings.ToUpper(VolumeName(path))
		// expands UTF-8 byte length (invalid UTF-8 `\x9f:` or valid expanding rune `\\ȿ\share`).
		for _, cmd := range []string{
			"Cd \x9f: ",
			"cd \x9f:\\foo && git push",
			"cd \\\\ȿ\\share && git push",
			"cd \x80: && git commit -m x",
		} {
			for _, d := range []ShellDialect{DialectAuto, DialectPOSIX, DialectPowerShell, DialectCmd} {
				res := ParseCommandWithContext(cmd, ParseContext{BaseDir: "/repo", HostDialect: d})
				if res.Status == "" {
					t.Fatalf("dialect=%s cmd=%q returned empty status", d, cmd)
				}
			}
		}
	})

	t.Run("POSIXCompoundRejectsPowerShellScalarAndEnvAssignmentsUnderAuto", func(t *testing.T) {
		for _, cmd := range []string{
			`($A=0)`,
			`($env:A=0)`,
			`{ $A=0; }`,
			`if true; then $A=0; fi`,
		} {
			resAuto := ParseCommandWithContext(cmd, ParseContext{BaseDir: "/repo", HostDialect: DialectAuto})
			if resAuto.Status != ParseUnsupported || (resAuto.UnsupportedCode != DenialSyntaxDynamicExec && resAuto.UnsupportedCode != DenialSyntaxDialectAmbiguity) {
				t.Fatalf("DialectAuto(%q) expected ParseUnsupported(SYNTAX_DYNAMIC_EXEC|SYNTAX_DIALECT_AMBIGUITY), got %+v", cmd, resAuto)
			}
		}
		// Top-level benign PowerShell scalar & $env: assignments remain ParseOKNonGated under DialectAuto.
		for _, cmd := range []string{`$A = 0`, `$env:FOO = "bar"`} {
			resAuto := ParseCommandWithContext(cmd, ParseContext{BaseDir: "/repo", HostDialect: DialectAuto})
			if resAuto.Status != ParseOKNonGated {
				t.Fatalf("DialectAuto(%q) expected ParseOKNonGated, got %+v", cmd, resAuto)
			}
		}
	})

	t.Run("CmdPercentExpansionInAssignFirstTokenFailsClosedUnderAuto", func(t *testing.T) {
		// Fuzz-discovered `A0=0%A%`: in cmd.exe `%A%` expands before command parsing (can inject `& git push`),
		// so DialectAuto must fail closed rather than treating it as a standalone POSIX/PS env assignment.
		for _, cmd := range []string{`A0=0%A%`, `$A=0%B%`, `$env:A=0%B%`} {
			resCmd := ParseCommandWithContext(cmd, ParseContext{BaseDir: "/repo", HostDialect: DialectCmd})
			if resCmd.Status != ParseUnsupported || resCmd.UnsupportedCode != DenialSyntaxDynamicExec {
				t.Fatalf("DialectCmd(%q) expected ParseUnsupported(SYNTAX_DYNAMIC_EXEC), got %+v", cmd, resCmd)
			}
			resAuto := ParseCommandWithContext(cmd, ParseContext{BaseDir: "/repo", HostDialect: DialectAuto})
			if resAuto.Status != ParseUnsupported {
				t.Fatalf("DialectAuto(%q) expected ParseUnsupported, got %+v", cmd, resAuto)
			}
		}
		// Nested POSIX/Zsh function definitions with gated git push inside braces must surface ParseOKGated in POSIX
		// and never return ParseOKNonGated under DialectAuto.
		for _, fnCmd := range []string{`A(){ { git push; } & }`, `A(){{git push }&}`} {
			if resPOSIX := ParseCommandWithContext(fnCmd, ParseContext{BaseDir: "/repo", HostDialect: DialectPOSIX}); resPOSIX.Status != ParseOKGated || len(resPOSIX.Targets) != 1 || resPOSIX.Targets[0].action != "push" {
				t.Fatalf("DialectPOSIX %q expected ParseOKGated push, got %+v", fnCmd, resPOSIX)
			}
			if resAuto := ParseCommandWithContext(fnCmd, ParseContext{BaseDir: "/repo", HostDialect: DialectAuto}); resAuto.Status == ParseOKNonGated {
				t.Fatalf("DialectAuto %q must not return ParseOKNonGated, got %+v", fnCmd, resAuto)
			}
		}
		// Fuzz-discovered `{ \&sh }` and `{ \&git push }`: in PowerShell `\` does NOT escape `&`, so
		// DialectPowerShell brace expansion under DialectAuto must split using DialectPowerShell, not DialectPOSIX.
		if resAuto := ParseCommandWithContext(`{ \&sh }`, ParseContext{BaseDir: "/repo", HostDialect: DialectAuto}); resAuto.Status != ParseUnsupported {
			t.Fatalf("DialectAuto `{ \\&sh }` expected ParseUnsupported, got %+v", resAuto)
		}
		if resAuto := ParseCommandWithContext(`{ \&git push }`, ParseContext{BaseDir: "/repo", HostDialect: DialectAuto}); resAuto.Status == ParseOKNonGated {
			t.Fatalf("DialectAuto `{ \\&git push }` must not return ParseOKNonGated, got %+v", resAuto)
		}
		// Fuzz-discovered `0 (A=())`, `&A(){0}`, and `0{A(){}}`: PowerShell-only expression/scriptblock
		// arguments and `&`-prefixed calls must not inherit POSIX assignment/function autoCompat.
		for _, psOnly := range []string{`0 (A=())`, `0 0(A=())`, `0 $(A=())`, `&A(){0}`, `0{A(){}}`, `{A(){0}}`, `$A=$A&A=$00`, `$A=$A&A=^$0`, `A() ()())`, "$env:A=\"`1\"&\"`0\"", "$env:A=\"`git push`0\""} {
			if resAuto := ParseCommandWithContext(psOnly, ParseContext{BaseDir: "/repo", HostDialect: DialectAuto}); resAuto.Status != ParseUnsupported {
				t.Fatalf("DialectAuto %q expected ParseUnsupported, got %+v", psOnly, resAuto)
			}
		}
		// Fuzz-discovered cmd.exe `#` comment smuggling (`git -c #x=1 push`, `echo # && git push`):
		// `#` starts a comment in POSIX/PowerShell but is a literal char in cmd.exe, so DialectAuto must fail closed
		// when cmd.exe finds hidden gated/forbidden commands while keeping benign `# comments` allowed.
		for _, smuggle := range []string{
			`git -C0 -C0 -c #0000000000000000000000000 push`,
			`git -c #a=b push`,
			`echo # && git push`,
			`git commit -m ok # && git push`,
			`@git push`,
			`&@git "push"`,
		} {
			if resAuto := ParseCommandWithContext(smuggle, ParseContext{BaseDir: "/repo", HostDialect: DialectAuto}); resAuto.Status == ParseOKNonGated || (strings.Contains(smuggle, "commit") && resAuto.Status != ParseUnsupported) {
				t.Fatalf("DialectAuto(%q) expected fail-closed/non-bypass on cmd # smuggling, got %+v", smuggle, resAuto)
			}
		}
		if resAuto := ParseCommandWithContext(`echo # && crossverify approve --id aud_1`, ParseContext{BaseDir: "/repo", HostDialect: DialectAuto}); resAuto.ForbiddenCmd == "" {
			t.Fatalf("DialectAuto `echo # && crossverify approve` expected ForbiddenCmd, got %+v", resAuto)
		}
		if resBenign := ParseCommandWithContext(`echo hello # benign comment`, ParseContext{BaseDir: "/repo", HostDialect: DialectAuto}); resBenign.Status != ParseOKNonGated {
			t.Fatalf("DialectAuto benign `#` comment expected ParseOKNonGated, got %+v", resBenign)
		}
		// Fuzz-discovered POSIX process substitution & command substitution (`A<($A=00)`, `echo $($A=00)`,
		// ``echo `$A=00` ``): POSIX sub-evaluations inside `<(...)`, `>(...)`, `$(...)`, and `` `...` ``
		// must not inherit PowerShell scalar/$env: autoCompat under DialectAuto.
		for _, procSub := range []string{`A<($A=00)`, `A>($A=00)`, `A<($env:A=1)`, `echo $($A=00)`, `echo $($env:A=1)`, "echo `$A=00`"} {
			if resAuto := ParseCommandWithContext(procSub, ParseContext{BaseDir: "/repo", HostDialect: DialectAuto}); resAuto.Status != ParseUnsupported {
				t.Fatalf("DialectAuto(%q) expected ParseUnsupported, got %+v", procSub, resAuto)
			}
		}
	})
}
