package hook

import "testing"

var benchParseResultSink ParseResult

func BenchmarkParseCommand(b *testing.B) {
	prevGuard := gitExecGuardHook
	gitExecGuardHook = func(op string) {
		b.Fatalf("BenchmarkParseCommand must not spawn git (%s)", op)
	}
	b.Cleanup(func() {
		gitExecGuardHook = prevGuard
	})

	resolver := func(dir string, opts GitTargetOptions) (string, string) {
		key := "bench:" + dir + "|" + opts.GitDir + "|" + opts.WorkTree
		return key, key
	}

	cases := []struct {
		name string
		cmd  string
		ctx  ParseContext
	}{
		{
			name: "POSIX",
			cmd:  `cd sub && git -c user.name=ci -c push.default=current commit -m "bench commit" && git push origin HEAD`,
			ctx: ParseContext{
				BaseDir:         "/workspace/repo",
				HostDialect:     DialectPOSIX,
				RepoKeyResolver: resolver,
			},
		},
		{
			name: "PowerShell",
			cmd:  `Set-Location sub; $env:GIT_CONFIG_PARAMETERS="'push.default=simple'"; git push origin feat`,
			ctx: ParseContext{
				BaseDir:         "/workspace/repo",
				HostDialect:     DialectPowerShell,
				RepoKeyResolver: resolver,
			},
		},
		{
			name: "CMD",
			cmd:  `pushd sub & set GIT_DIR=.git & git commit -am "cmd bench"`,
			ctx: ParseContext{
				BaseDir:         `C:\workspace\repo`,
				HostDialect:     DialectCmd,
				RepoKeyResolver: resolver,
			},
		},
		{
			name: "WrapperAuto",
			cmd:  `env GIT_AUTHOR_NAME=bot timeout 30 bash -lc "git -C sub checkout feat && git push origin HEAD"`,
			ctx: ParseContext{
				BaseDir:         "/workspace/repo",
				HostDialect:     DialectAuto,
				RepoKeyResolver: resolver,
			},
		},
	}

	for _, tc := range cases {
		tc := tc
		b.Run(tc.name, func(b *testing.B) {
			probe := ParseCommandWithContext(tc.cmd, tc.ctx)
			if probe.Status != ParseOKGated && probe.Status != ParseUnsupported {
				b.Fatalf("%s: unexpected parse status %s (%+v)", tc.name, probe.Status, probe)
			}
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				benchParseResultSink = ParseCommandWithContext(tc.cmd, tc.ctx)
			}
		})
	}
}
