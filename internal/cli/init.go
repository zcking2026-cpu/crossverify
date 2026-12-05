package cli

import (
	"errors"
	"flag"
	"io"
	"os"
	"strings"

	"crossverify/internal/config"
	"crossverify/internal/types"
)

func defaultPassTTLForMode(mode string) int {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case config.GitPolicyModeProtected, config.GitPolicyModeAdvisory:
		return config.DefaultProtectedPassTTLMinutes
	default:
		return config.DefaultLegacyPassTTLMinutes
	}
}

func buildFreshRawConfig(mode, autonomyMode string) *config.RawConfig {
	fresh := config.DefaultFreshConfig()
	gp := config.DefaultFreshGitPolicy()
	gp.Mode = mode
	gp.PassTTLMinutes = defaultPassTTLForMode(mode)
	gp.HumanApprovalTTLMinutes = config.DefaultHumanApprovalTTLMinutes

	ac := config.DefaultAutonomyConfig()
	ac.Mode = autonomyMode
	ac.AllowWrites = false

	return &config.RawConfig{
		Magpie:    fresh.Magpie,
		Providers: fresh.Providers,
		Defaults:  fresh.Defaults,
		GitPolicy: gp,
		Autonomy:  ac,
		Models:    []types.ModelConfig{},
	}
}

func runInit(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	cfgPathFlag := fs.String("config", "", "Path to config.yaml (defaults to CROSSVERIFY_CONFIG or standard path)")
	modeFlag := fs.String("mode", config.GitPolicyModeProtected, "Git policy mode (protected|legacy|advisory|strict)")
	autonomyFlag := fs.String("autonomy", config.AutonomyModeCollaborative, "Autonomy mode (advisory|collaborative|autonomous)")
	forceFlag := fs.Bool("force", false, "Overwrite existing config.yaml if it already exists")
	if err := parseFlagSetRedacted(fs, args, stderr); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		writeRedactedErrf(stderr, "init error: unexpected positional arguments (%d argument(s))\n", fs.NArg())
		return 2
	}

	mode, err := config.ValidateGitPolicyMode(*modeFlag)
	if err != nil {
		writeRedactedErrf(stderr, "init error: %v\n", err)
		return 2
	}
	if mode == "" {
		writeRedactedErrf(stderr, "init error: --mode must not be empty (allowed: %s, %s, %s, %s)\n",
			config.GitPolicyModeProtected, config.GitPolicyModeLegacy, config.GitPolicyModeAdvisory, config.GitPolicyModeStrict)
		return 2
	}

	autonomyMode, err := config.ValidateAutonomyMode(*autonomyFlag)
	if err != nil {
		writeRedactedErrf(stderr, "init error: %v\n", err)
		return 2
	}
	if autonomyMode == "" {
		writeRedactedErrf(stderr, "init error: --autonomy must not be empty (allowed: %s, %s, %s)\n",
			config.AutonomyModeAdvisory, config.AutonomyModeCollaborative, config.AutonomyModeAutonomous)
		return 2
	}

	cfgPath := strings.TrimSpace(*cfgPathFlag)
	if cfgPath == "" {
		cfgPath = config.DefaultConfigPath()
	}

	if linfo, lerr := os.Lstat(cfgPath); lerr == nil {
		if linfo.IsDir() {
			writeRedactedErrf(stderr, "init error: target config path %s is a directory\n", cfgPath)
			return 1
		}
		if sinfo, serr := os.Stat(cfgPath); serr == nil && sinfo.IsDir() {
			writeRedactedErrf(stderr, "init error: target config path %s is a directory\n", cfgPath)
			return 1
		}
		if !*forceFlag {
			writeRedactedErrf(stderr, "init error: config already exists at %s (re-run with --force to overwrite)\n", cfgPath)
			return 1
		}
	} else if !errors.Is(lerr, os.ErrNotExist) {
		writeRedactedErrf(stderr, "init error: inspect %s: %v\n", cfgPath, lerr)
		return 1
	}

	raw := buildFreshRawConfig(mode, autonomyMode)
	if err := config.Save(cfgPath, raw); err != nil {
		writeRedactedErrf(stderr, "init error: save config %s: %v\n", cfgPath, err)
		return 1
	}

	writeRedactedf(stdout, "Initialized CrossVerify config: %s\n", cfgPath)
	writeRedactedf(stdout, "  Git policy: mode=%s, protected_branches=%s, pass_ttl=%dm, human_approval_ttl=%dm\n",
		raw.GitPolicy.Mode,
		strings.Join(raw.GitPolicy.ProtectedBranches, ","),
		raw.GitPolicy.PassTTLMinutes,
		raw.GitPolicy.HumanApprovalTTLMinutes,
	)
	writeRedactedf(stdout, "  Autonomy:   mode=%s, allow_writes=%t\n", raw.Autonomy.Mode, raw.Autonomy.AllowWrites)
	writeRedactedf(stdout, "Next steps:\n  1. Add reviewer models under `models:` in %s (use ${ENV_VAR} placeholders for API keys).\n  2. Run `crossverify doctor` to verify provider connectivity and model availability.\n", cfgPath)
	return 0
}
