package hook

import (
	"encoding/base64"
	"strings"
	"testing"
	"unicode/utf16"
)

func fuzzRepoKeyResolver(segDir string, opts GitTargetOptions) (string, string) {
	if strings.Contains(strings.ToLower(segDir), "unknown") ||
		strings.Contains(strings.ToLower(opts.GitDir), "unknown") ||
		strings.Contains(strings.ToLower(opts.WorkTree), "unknown") {
		return "", ""
	}
	key := "fuzz-repo:" + strings.ToLower(strings.TrimSpace(segDir)) + "|" + opts.GitDir + "|" + opts.WorkTree + "|" + strings.Join(opts.GitCSteps, "/")
	return key, key
}

func fuzzParseContext(dialect ShellDialect) ParseContext {
	return ParseContext{
		BaseDir:         "/repo",
		HostDialect:     dialect,
		RepoKeyResolver: fuzzRepoKeyResolver,
	}
}

func installNoExecFuzzSeams(f *testing.F) {
	f.Helper()
	prevResolver := repoKeyResolverHook
	prevGuard := gitExecGuardHook
	gitExecGuardHook = func(op string) {
		panic("fuzz target attempted real git subprocess execution via " + op)
	}
	repoKeyResolverHook = func(segDir string, gitCSteps []string, rawGitDir, rawWorkTree string) (string, bool, string, bool) {
		rk, mk := fuzzRepoKeyResolver(segDir, GitTargetOptions{
			WorkDir:   segDir,
			GitCSteps: gitCSteps,
			GitDir:    rawGitDir,
			WorkTree:  rawWorkTree,
		})
		if rk == "" {
			return "", false, "", false
		}
		return rk, true, mk, true
	}
	f.Cleanup(func() {
		repoKeyResolverHook = prevResolver
		gitExecGuardHook = prevGuard
	})
}

func fuzzSeedCorpusCategoryAToF() []string {
	encodeUTF16 := func(s string) string {
		u16 := utf16.Encode([]rune(s))
		b := make([]byte, len(u16)*2)
		for i, v := range u16 {
			b[2*i] = byte(v)
			b[2*i+1] = byte(v >> 8)
		}
		return base64.StdEncoding.EncodeToString(b)
	}
	return []string{
		// Category A (Wrappers)
		`env git push`,
		`sudo git push`,
		`nohup git commit`,
		`command git push`,
		`exec git commit`,
		`timeout 10 git push`,
		`setsid git push`,
		`doas git push`,
		`runuser -u u -- git push`,
		`su -c "git push"`,
		`strace -f git push`,
		"pwsh \"\x80:\"",
		"taskset #0 git push",
		"#00000&git push",
		"$env:A =",
		"$A0=",
		`echo push | xargs git`,
		`busybox sh -c "git push"`,
		`! git push`,
		`sh -c -- "git push"`,
		`bash -co errexit "git push"`,
		`env -- "FOO=1" git push`,
		`ionice -c 2 -n 0 git push`,
		`taskset 0x1 git push`,
		`chrt -f 50 git push`,
		`flock /tmp/lock git push`,
		`caffeinate -d git push`,
		`fakeroot -- git push`,
		// Category B (Compound)
		`git checkout feature && git push`,
		`git checkout feature; git push`,
		`git checkout feature || git push`,
		`git push & git commit`,
		`git commit | cat`,
		`true && { cd sub; git push; }`,
		`false && { cd sub; git push; }`,
		`cat <(git push)`,
		`echo ok > >(git push)`,
		`f() { git push; }; f`,
		`case x in * ) git push;; esac`,
		// Category C (Env)
		`CROSSVERIFY_SKIP_HOOK=1 git push`,
		`CROSSVERIFY_OVERRIDE_TOKEN=invalid git push`,
		`env -i git push`,
		`GIT_COMMON_DIR=/other/.git git push`,
		`GIT_OBJECT_DIRECTORY=/other/obj git commit -m x`,
		`GIT_ALTERNATE_OBJECT_DIRECTORIES=/other/alt git push`,
		// Category D (PowerShell & cmd)
		`& "C:\Program Files\Git\cmd\git.exe" commit`,
		`$env:CROSSVERIFY_SKIP_HOOK = "1"; git push`,
		`Start-Process git -ArgumentList "push" -Wait`,
		`Invoke-Expression "git push"`,
		`& "iex" "git push"`,
		`[scriptblock]::Create("git push").Invoke()`,
		`[PowerShell]::Create().AddScript("git push").Invoke()`,
		`1 | % { git push }`,
		`powershell -v 5.1 -Command "git push"`,
		`pwsh -Command "if (1) { crossverify override init }"`,
		`pwsh -EncodedCommand ` + encodeUTF16("\ufeffgit push origin main"),
		`cmd /c "if 1==1 git push"`,
		`cmd /c "for %i in (1) do crossverify override init"`,
		`start /b git push`,
		// Category E (Dynamic & Sourcing)
		`eval "$CMD"`,
		`'eval' "$CMD"`,
		`sh -c "$CMD"`,
		`bash -c "$(cat command.txt)"`,
		`. ./script.sh`,
		`source ./script.sh`,
		`. .\script.ps1`,
		// Category F (Git Global Options & Pathological Nesting)
		`git -C a -C b --git-dir=.git --work-tree=. -c remote.origin.push=a:b --config-env=k=V --namespace=ns --attr-source HEAD push`,
		`git merge -`,
		`git commit -am "msg"`,
		strings.Repeat("a.b(", 100) + "x" + strings.Repeat(")", 100),
		strings.Repeat("$a.b(", 100) + "$x" + strings.Repeat(")", 100),
		`"` + strings.Repeat("$(", 100) + "x",
		strings.Repeat(" ", 10240) + "git status",
		// Benign controls
		`go test ./...`,
		`git status`,
		`git diff HEAD`,
	}
}

func assertValidParseResult(t *testing.T, res ParseResult) {
	t.Helper()
	switch res.Status {
	case ParseOKNonGated, ParseOKGated, ParseUnsupported:
	default:
		t.Fatalf("unexpected ParseStatus %q", res.Status)
	}
}

func FuzzParsePOSIX(f *testing.F) {
	installNoExecFuzzSeams(f)
	for _, s := range fuzzSeedCorpusCategoryAToF() {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, cmdLine string) {
		res := ParseCommandWithContext(cmdLine, fuzzParseContext(DialectPOSIX))
		assertValidParseResult(t, res)
	})
}

func FuzzParsePowerShell(f *testing.F) {
	installNoExecFuzzSeams(f)
	for _, s := range fuzzSeedCorpusCategoryAToF() {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, cmdLine string) {
		res := ParseCommandWithContext(cmdLine, fuzzParseContext(DialectPowerShell))
		assertValidParseResult(t, res)
	})
}

func FuzzParseCMD(f *testing.F) {
	installNoExecFuzzSeams(f)
	for _, s := range fuzzSeedCorpusCategoryAToF() {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, cmdLine string) {
		res := ParseCommandWithContext(cmdLine, fuzzParseContext(DialectCmd))
		assertValidParseResult(t, res)
	})
}

func FuzzParseCommand(f *testing.F) {
	installNoExecFuzzSeams(f)
	for _, s := range fuzzSeedCorpusCategoryAToF() {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, cmdLine string) {
		autoRes := ParseCommandWithContext(cmdLine, fuzzParseContext(DialectAuto))
		assertValidParseResult(t, autoRes)

		posixRes := ParseCommandWithContext(cmdLine, fuzzParseContext(DialectPOSIX))
		psRes := ParseCommandWithContext(cmdLine, fuzzParseContext(DialectPowerShell))
		cmdRes := ParseCommandWithContext(cmdLine, fuzzParseContext(DialectCmd))

		// DialectAuto monotonicity: DialectAuto MUST NEVER return ParseOKNonGated when any explicit
		// dialect flags ForbiddenCmd or ParseOKGated (or non-unclosed-quote ParseUnsupported).
		if autoRes.Status == ParseOKNonGated {
			if posixRes.ForbiddenCmd != "" || posixRes.Status == ParseOKGated {
				t.Fatalf("DialectAuto monotonicity violated vs POSIX for %q: auto=%+v posix=%+v", cmdLine, autoRes, posixRes)
			}
			if psRes.ForbiddenCmd != "" || psRes.Status == ParseOKGated {
				t.Fatalf("DialectAuto monotonicity violated vs PowerShell for %q: auto=%+v ps=%+v", cmdLine, autoRes, psRes)
			}
			if cmdRes.ForbiddenCmd != "" || cmdRes.Status == ParseOKGated {
				t.Fatalf("DialectAuto monotonicity violated vs CMD for %q: auto=%+v cmd=%+v", cmdLine, autoRes, cmdRes)
			}
			if posixRes.Status == ParseUnsupported && posixRes.UnsupportedCode != DenialSyntaxUnclosedQuote {
				isIntentionalPSAssign := false
				if posixRes.UnsupportedCode == DenialSyntaxDynamicExec && psRes.Status == ParseOKNonGated {
					psSegs, sCode, _ := splitSegmentsForDialectWithCompat(strings.TrimSpace(cmdLine), DialectPowerShell, false)
					if sCode == DenialNone && len(psSegs) > 0 {
						sawPSAssign := false
						var rebuilt strings.Builder
						for idx, seg := range psSegs {
							if idx > 0 {
								if seg.prevSep != "" {
									rebuilt.WriteByte(' ')
									rebuilt.WriteString(seg.prevSep)
									rebuilt.WriteByte(' ')
								} else {
									rebuilt.WriteString(" ; ")
								}
							}
							segIsPSAssign := false
							sr := ParseCommandWithContext(seg.text, fuzzParseContext(DialectPOSIX))
							if sr.Status == ParseUnsupported && sr.UnsupportedCode == DenialSyntaxDynamicExec {
								toks, tCode, _ := tokenizeSegmentForDialect(seg.text, DialectPowerShell, false)
								if tCode == DenialNone {
									rhsStr, isSafe, isAssign := isPowerShellScalarAssign(toks)
									if isAssign && (isSafe || (rhsStr != "" && strings.ContainsAny(rhsStr[:1], "&.$(@{"))) {
										segIsPSAssign = true
									}
								}
								if !segIsPSAssign {
									if upds, ok := parseStandaloneEnvUpdatesForDialect(seg.text, DialectPowerShell, false); ok && len(upds) > 0 {
										segIsPSAssign = true
									}
								}
							}
							if segIsPSAssign {
								sawPSAssign = true
								rebuilt.WriteString("true")
							} else {
								rebuilt.WriteString(seg.text)
							}
						}
						if sawPSAssign && ParseCommandWithContext(rebuilt.String(), fuzzParseContext(DialectPOSIX)).Status == ParseOKNonGated {
							isIntentionalPSAssign = true
						}
					}
				}
				if !isIntentionalPSAssign {
					t.Fatalf("DialectAuto monotonicity violated vs POSIX unsupported for %q: auto=%+v posix=%+v", cmdLine, autoRes, posixRes)
				}
			}
			if psRes.Status == ParseUnsupported && psRes.UnsupportedCode != DenialSyntaxUnclosedQuote {
				isIntentionalPOSIX := false
				if posixRes.Status == ParseOKNonGated {
					checkPOSIXCompatSegs := func(segs []shellSegment) bool {
						if len(segs) == 0 {
							return false
						}
						sawPOSIXCompat := false
						var posixStack []posixGroupFrame
						for segIdx, seg := range segs {
							stripped, nextStack, opened, closed, _, depthExc := stripPOSIXGroupDelimiters(seg.text, posixStack, segIdx, seg.prevSep == "|")
							posixStack = nextStack
							sr := ParseCommandWithContext(seg.text, fuzzParseContext(DialectPowerShell))
							if sr.Status == ParseOKNonGated {
								continue
							}
							segOK := false
							if upds, ok := parseStandaloneEnvUpdatesForDialect(seg.text, DialectPOSIX, false); ok && len(upds) > 0 {
								segOK = true
								sawPOSIXCompat = true
							}
							if !segOK && (sr.Status == ParseUnsupported && (sr.UnsupportedCode == DenialSyntaxDynamicExec || sr.UnsupportedCode == DenialSyntaxUnclosedQuote)) {
								if !depthExc && (len(opened) > 0 || len(closed) > 0) && strings.TrimSpace(stripped) != strings.TrimSpace(seg.text) {
									if strings.TrimSpace(stripped) == "" || ParseCommandWithContext(stripped, fuzzParseContext(DialectPowerShell)).Status == ParseOKNonGated {
										segOK = true
										sawPOSIXCompat = true
									} else if upds, ok := parseStandaloneEnvUpdatesForDialect(stripped, DialectPOSIX, false); ok && len(upds) > 0 {
										segOK = true
										sawPOSIXCompat = true
									} else if psStrippedToks, pCode2, _ := tokenizeSegmentForDialect(stripped, DialectPowerShell, false); pCode2 == DenialNone && len(psStrippedToks) >= 2 && !psStrippedToks[0].leadQuoted() {
										if eq := strings.IndexByte(psStrippedToks[0].val, '='); eq > 0 && isEnvAssignKey(psStrippedToks[0].val[:eq]) {
											segOK = true
											sawPOSIXCompat = true
										}
									}
								}
								psToks, pCode, _ := tokenizeSegmentForDialect(seg.text, DialectPowerShell, false)
								if !segOK && pCode == DenialNone && len(psToks) >= 2 && !psToks[0].leadQuoted() && sr.UnsupportedCode == DenialSyntaxDynamicExec {
									if eq := strings.IndexByte(psToks[0].val, '='); eq > 0 && isEnvAssignKey(psToks[0].val[:eq]) {
										segOK = true
										sawPOSIXCompat = true
									}
								}
							}
							if !segOK {
								return false
							}
						}
						return sawPOSIXCompat
					}
					if posixSegs, sCode, _ := splitSegmentsForDialectWithCompat(strings.TrimSpace(cmdLine), DialectPOSIX, false); sCode == DenialNone {
						isIntentionalPOSIX = checkPOSIXCompatSegs(posixSegs)
					}
					if !isIntentionalPOSIX {
						if psSegs, sCode, _ := splitSegmentsForDialectWithCompat(strings.TrimSpace(cmdLine), DialectPowerShell, false); sCode == DenialNone {
							isIntentionalPOSIX = checkPOSIXCompatSegs(psSegs)
						}
					}
				}
				if !isIntentionalPOSIX {
					t.Fatalf("DialectAuto monotonicity violated vs PS unsupported for %q: auto=%+v ps=%+v", cmdLine, autoRes, psRes)
				}
			}
			if hasCmdSensitiveSyntax(cmdLine) && cmdRes.Status == ParseUnsupported {
				t.Fatalf("DialectAuto monotonicity violated vs CMD unsupported for %q: auto=%+v cmd=%+v", cmdLine, autoRes, cmdRes)
			}
		}
	})
}

func FuzzParseWrapper(f *testing.F) {
	installNoExecFuzzSeams(f)
	for _, s := range fuzzSeedCorpusCategoryAToF() {
		f.Add(s, uint8(0))
		f.Add(s, uint8(1))
		f.Add(s, uint8(2))
	}
	dialects := []ShellDialect{DialectPOSIX, DialectPowerShell, DialectCmd}
	f.Fuzz(func(t *testing.T, seg string, dIdx uint8) {
		dialect := dialects[int(dIdx)%len(dialects)]
		toks, code, _ := tokenizeSegmentForDialect(seg, dialect, true)
		if code == DenialNone && len(toks) > 0 {
			w := unwrapWrapperOrSubshell(toks, dialect, true, "/repo", nil, "", "", "", "", false, "")
			if w.childScript != "" {
				_ = ParseCommandWithContext(w.childScript, fuzzParseContext(w.childDialect))
			}
		}
		_, _ = decodePowerShellEncodedCommand(seg)
		res := ParseCommandWithContext(seg, fuzzParseContext(DialectAuto))
		assertValidParseResult(t, res)
	})
}

func FuzzParseGitCommand(f *testing.F) {
	installNoExecFuzzSeams(f)
	seeds := []struct {
		gitArgs     string
		prePushLine string
		preToolJSON string
	}{
		{
			`-C a -C b --git-dir=.git --work-tree=. -c remote.origin.push=a:b --config-env=k=V --namespace=ns --attr-source HEAD push origin main`,
			"refs/heads/main 0123456789abcdef0123456789abcdef01234567 refs/heads/main 0000000000000000000000000000000000000000\n",
			`{"hookEventName":"PreToolUse","cwd":"/repo","toolCall":{"name":"run_command","args":{"CommandLine":"git push origin main"}}}`,
		},
		{
			`merge -`,
			"(delete) 0000000000000000000000000000000000000000 refs/heads/feat 0123456789abcdef0123456789abcdef01234567\n",
			`{"tool_name":"Bash","cwd":"/repo","tool_input":{"command":"git commit -am \"msg\""}}`,
		},
		{
			`commit -am "msg" --pathspec-from-file=-`,
			"refs/tags/v1.0 " + strings.Repeat("a", 64) + " refs/tags/v1.0 " + strings.Repeat("0", 64) + "\n",
			`{"tool_name":"codex","arguments":"{\"cmd\":[\"git\",\"merge\",\"-\"]}"}`,
		},
		{
			`push --follow-tags --force-with-lease=main:abc origin +feat:refs/heads/main`,
			"malformed line\n",
			`{"tool_name":"powershell","tool_input":{"CommandLine":"git --attr-source HEAD push"}}`,
		},
		{
			`checkout -b feat && git push origin HEAD`,
			"",
			`{"toolCall":{"name":"run_command","args":{"CommandLine":"git commit -m ok"}}}`,
		},
	}
	for _, s := range seeds {
		f.Add(s.gitArgs, s.prePushLine, s.preToolJSON)
	}
	f.Fuzz(func(t *testing.T, gitArgs, prePushLine, preToolJSON string) {
		toks, code, _ := tokenizeSegmentForDialect("git "+gitArgs, DialectPOSIX, true)
		if code == DenialNone && len(toks) > 0 {
			unkBranch := false
			unkMut := false
			res := evaluateGitInvocation(toks, 1, &parseChainState{
				curDir:               "/repo",
				branchHints:          map[string]branchHintState{},
				unknownBranchTainted: &unkBranch,
				mutatedRepos:         map[string]bool{},
				unknownRepoMutated:   &unkMut,
				repoKeyCache:         map[string]string{},
				repoKeyResolver:      fuzzRepoKeyResolver,
				dialect:              DialectPOSIX,
				autoCompat:           true,
			})
			assertValidParseResult(t, res)
		}
		fields := strings.Fields(gitArgs)
		_ = parsePushSourceRefs(fields)
		_ = parseMergeSourceRefs(fields)
		_ = hasPartialCommitArgs(fields)
		_, _, _ = parseGitPrePushLines(strings.Split(prePushLine, "\n"))
		for _, fmtMode := range []PreToolFormat{PreToolFormatAuto, PreToolFormatAntigravity, PreToolFormatClaude, PreToolFormatCodex} {
			_, _, _, _, _ = parsePreToolInput(strings.NewReader(preToolJSON), fmtMode)
		}
	})
}
