package types

import (
	"bytes"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
)

func TestPackageDataArchitectureBoundaries(t *testing.T) {
	requireStdlibPackages(t)
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	if _, err := os.Stat(filepath.Join(repoRoot, "go.mod")); err != nil {
		t.Fatalf("expected go.mod at repo root %s: %v", repoRoot, err)
	}

	const modulePrefix = "crossverify/"
	requiredPackages := []string{
		"cmd/crossverify",
		"internal/types",
		"internal/persistence",
		"internal/transport",
		"internal/config",
		"internal/sandbox",
		"internal/gate",
		"internal/prompts",
		"internal/engine",
		"internal/roles",
		"internal/collab",
		"internal/eval",
		"internal/intel",
		"internal/session",
		"internal/hook",
		"internal/mcp",
		"internal/orchestrator",
		"internal/cli",
	}

	prodCountByPkg := map[string]int{}
	fset := token.NewFileSet()

	for _, topDir := range []string{"cmd", "internal"} {
		rootDir := filepath.Join(repoRoot, topDir)
		err := filepath.WalkDir(rootDir, func(path string, d os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				if strings.HasPrefix(d.Name(), ".") {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(d.Name(), ".go") {
				return nil
			}

			rel, err := filepath.Rel(repoRoot, path)
			if err != nil {
				return err
			}
			relSlash := filepath.ToSlash(rel)
			pkgDir := filepath.ToSlash(filepath.Dir(rel))
			isTest := strings.HasSuffix(d.Name(), "_test.go")
			if !isTest {
				prodCountByPkg[pkgDir]++
			}

			mode := parser.ImportsOnly
			if pkgDir == "internal/types" && !isTest {
				mode = 0
			}
			f, perr := parser.ParseFile(fset, path, nil, mode)
			if perr != nil {
				t.Errorf("parse %s: %v", relSlash, perr)
				return nil
			}

			var allImports []string
			var internalImports []string
			for _, imp := range f.Imports {
				impPath, uerr := strconv.Unquote(imp.Path.Value)
				if uerr != nil {
					t.Errorf("%s: unquote import %s: %v", relSlash, imp.Path.Value, uerr)
					continue
				}
				allImports = append(allImports, impPath)
				if strings.HasPrefix(impPath, modulePrefix) {
					internalImports = append(internalImports, impPath)
				}
			}

			for _, msg := range validateRestrictedImports(pkgDir, isTest, relSlash, allImports) {
				t.Errorf("%s", msg)
			}

			switch pkgDir {
			case "internal/types":
				if !isTest {
					checkNoDisplacedSymbolsInTypes(t, relSlash, f)
				}

			case "internal/config", "internal/sandbox", "internal/gate", "internal/prompts", "internal/engine":
				if !isTest {
					for _, imp := range internalImports {
						if imp == "crossverify/internal/persistence" || imp == "crossverify/internal/transport" || imp == "crossverify/internal/session" {
							t.Errorf("%s: %s must never import %q", relSlash, pkgDir, imp)
						}
					}
				}
				if pkgDir == "internal/engine" {
					for _, imp := range internalImports {
						if imp == "crossverify/internal/gate" || imp == "crossverify/internal/collab" {
							t.Errorf("%s: internal/engine must never import %q", relSlash, imp)
						}
					}
				}
				if pkgDir == "internal/gate" && !isTest {
					for _, imp := range internalImports {
						if imp == "crossverify/internal/collab" || imp == "crossverify/internal/roles" || imp == "crossverify/internal/eval" {
							t.Errorf("%s: internal/gate must never import %q", relSlash, imp)
						}
					}
				}

			case "internal/roles":
				if !isTest {
					for _, imp := range internalImports {
						if imp != "crossverify/internal/types" {
							t.Errorf("%s: internal/roles may only import crossverify/internal/types, forbidden %q", relSlash, imp)
						}
					}
				}

			case "internal/collab":
				if !isTest {
					for _, imp := range internalImports {
						if imp == "crossverify/internal/persistence" || imp == "crossverify/internal/transport" || imp == "crossverify/internal/session" || imp == "crossverify/internal/gate" || imp == "crossverify/internal/hook" {
							t.Errorf("%s: internal/collab must never import %q", relSlash, imp)
						}
					}
				}

			case "internal/eval":
				if !isTest {
					for _, imp := range internalImports {
						if imp == "crossverify/internal/gate" || imp == "crossverify/internal/hook" || imp == "crossverify/internal/persistence" {
							t.Errorf("%s: internal/eval must never import %q", relSlash, imp)
						}
					}
				}

			case "internal/session":
				if !isTest {
					for _, imp := range internalImports {
						if imp == "crossverify/internal/transport" {
							t.Errorf("%s: internal/session must never import %q", relSlash, imp)
						}
					}
				}

			case "internal/mcp":
				if !isTest {
					for _, imp := range internalImports {
						if imp == "crossverify/internal/persistence" || imp == "crossverify/internal/session" {
							t.Errorf("%s: internal/mcp must never import %q", relSlash, imp)
						}
					}
				}

			case "internal/hook":
				if !isTest {
					for _, imp := range internalImports {
						if imp == "crossverify/internal/transport" || imp == "crossverify/internal/collab" || imp == "crossverify/internal/roles" || imp == "crossverify/internal/eval" {
							t.Errorf("%s: internal/hook must never import %q", relSlash, imp)
						}
						if imp == "crossverify/internal/persistence" && filepath.Base(path) != "auth.go" {
							t.Errorf("%s: internal/hook may only import %q in auth.go", relSlash, imp)
						}
					}
				}

			case "cmd/crossverify":
				if !isTest {
					for _, imp := range internalImports {
						if imp == "crossverify/internal/persistence" || imp == "crossverify/internal/transport" {
							t.Errorf("%s: cmd/crossverify must never import %q", relSlash, imp)
						}
					}
				}
			}

			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", topDir, err)
		}
	}

	for _, pkg := range requiredPackages {
		if prodCountByPkg[pkg] == 0 {
			t.Errorf("required package %q has 0 production .go files", pkg)
		}
	}
}

func checkNoDisplacedSymbolsInTypes(t *testing.T, relSlash string, f *ast.File) {
	t.Helper()
	forbidden := map[string]string{
		"CurrentSessionSchemaVersion":        "internal/persistence",
		"PersistedAuditSpec":                 "internal/persistence",
		"ActiveAttempt":                      "internal/persistence",
		"AttemptRecord":                      "internal/persistence",
		"ReviewerState":                      "internal/persistence",
		"RoundHistoryEntry":                  "internal/persistence",
		"HumanApproval":                      "internal/persistence",
		"Session":                            "internal/persistence",
		"CurrentOverrideSchemaVersion":       "internal/persistence",
		"CurrentOverrideAuthSchemaVersion":   "internal/persistence",
		"CurrentOverrideRecordSchemaVersion": "internal/persistence",
		"AuthorizedRefSnapshot":              "internal/persistence",
		"HumanOverrideAuth":                  "internal/persistence",
		"HumanOverride":                      "internal/persistence",
		"StartAuditRequest":                  "internal/transport",
		"ReverifyRequest":                    "internal/transport",
		"StatusRequest":                      "internal/transport",
		"CancelRequest":                      "internal/transport",
		"ModelsRequest":                      "internal/transport",
		"CompactAuditSummary":                "internal/transport",
		"ApprovalSummary":                    "internal/transport",
		"AuditResponse":                      "internal/transport",
		"ModelStatusInfo":                    "internal/transport",
		"ModelsResponse":                     "internal/transport",
	}

	for _, decl := range f.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok {
			continue
		}
		for _, spec := range gd.Specs {
			switch s := spec.(type) {
			case *ast.TypeSpec:
				if owner, bad := forbidden[s.Name.Name]; bad {
					t.Errorf("%s: type %s belongs in %s, not internal/types", relSlash, s.Name.Name, owner)
				}
			case *ast.ValueSpec:
				for _, ident := range s.Names {
					if owner, bad := forbidden[ident.Name]; bad {
						t.Errorf("%s: const/var %s belongs in %s, not internal/types", relSlash, ident.Name, owner)
					}
				}
			}
		}
	}
}

var (
	stdlibPackagesOnce sync.Once
	stdlibPackagesSet  map[string]struct{}
	stdlibPackagesErr  error
)

func runGoListStd() ([]byte, error) {
	cmd := exec.Command("go", "list", "std")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("go list std failed: %w (%s)", err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

func fetchStdlibPackages(runner func() ([]byte, error)) (map[string]struct{}, error) {
	if runner == nil {
		return nil, errors.New("go list std runner is nil")
	}
	out, err := runner()
	if err != nil {
		return nil, err
	}
	pkgs := make(map[string]struct{})
	for _, pkg := range strings.Fields(string(out)) {
		// Exclude GOROOT-vendored packages (e.g. vendor/golang.org/x/...) from public stdlib.
		if strings.HasPrefix(pkg, "vendor/") {
			continue
		}
		pkgs[pkg] = struct{}{}
	}
	if len(pkgs) == 0 {
		return nil, errors.New("go list std returned an empty package set")
	}
	return pkgs, nil
}

func loadStdlibPackages() (map[string]struct{}, error) {
	stdlibPackagesOnce.Do(func() {
		stdlibPackagesSet, stdlibPackagesErr = fetchStdlibPackages(runGoListStd)
	})
	return stdlibPackagesSet, stdlibPackagesErr
}

func requireStdlibPackages(t *testing.T) {
	t.Helper()
	if _, err := loadStdlibPackages(); err != nil {
		t.Fatalf("failed to load Go standard library packages via `go list std`: %v", err)
	}
}

func isStdlibImport(impPath string) bool {
	if impPath == "" || impPath == "C" || strings.HasPrefix(impPath, ".") {
		return false
	}
	pkgs, err := loadStdlibPackages()
	if err != nil {
		// Fail loudly rather than silently falling back to an unsafe heuristic.
		panic(fmt.Sprintf("isStdlibImport(%q): %v", impPath, err))
	}
	_, ok := pkgs[impPath]
	return ok
}

func validateRestrictedImports(pkgDir string, isTest bool, relSlash string, allImports []string) []string {
	var errs []string
	switch pkgDir {
	case "internal/types":
		// Pure domain core (including its unit tests) MUST import stdlib ONLY.
		for _, imp := range allImports {
			if !isStdlibImport(imp) {
				errs = append(errs, relSlash+": internal/types must import stdlib only, forbidden import "+strconv.Quote(imp))
			}
		}
	case "internal/persistence":
		if !isTest {
			for _, imp := range allImports {
				if !isStdlibImport(imp) && imp != "crossverify/internal/types" {
					errs = append(errs, relSlash+": internal/persistence may only import stdlib or crossverify/internal/types, forbidden import "+strconv.Quote(imp))
				}
			}
		}
	case "internal/transport":
		if !isTest {
			for _, imp := range allImports {
				if !isStdlibImport(imp) && imp != "crossverify/internal/types" {
					errs = append(errs, relSlash+": internal/transport may only import stdlib or crossverify/internal/types, forbidden import "+strconv.Quote(imp))
				}
			}
		}
	case "internal/intel":
		if !isTest {
			for _, imp := range allImports {
				if !isStdlibImport(imp) &&
					imp != "crossverify/internal/types" &&
					imp != "crossverify/internal/sandbox" &&
					imp != "crossverify/internal/roles" &&
					imp != "crossverify/internal/pathutil" {
					errs = append(errs, relSlash+": internal/intel may only import stdlib or crossverify/internal/{types,sandbox,roles,pathutil}, forbidden import "+strconv.Quote(imp))
				}
			}
		}
	}
	return errs
}

func TestIsStdlibImport(t *testing.T) {
	requireStdlibPackages(t)
	cases := []struct {
		imp  string
		want bool
	}{
		{imp: "encoding/json", want: true},
		{imp: "fmt", want: true},
		{imp: "crypto/sha256", want: true},
		{imp: "nonstdpkg", want: false},
		{imp: "nonstdpkg/sub", want: false},
		{imp: "vendor/golang.org/x/crypto/hkdf", want: false},
		{imp: "internal/types", want: false},
		{imp: "gopkg.in/yaml.v3", want: false},
		{imp: "github.com/example/pkg", want: false},
		{imp: "crossverify/internal/types", want: false},
		{imp: "crossverify", want: false},
		{imp: "", want: false},
		{imp: "C", want: false},
		{imp: "./local", want: false},
	}
	for _, tc := range cases {
		if got := isStdlibImport(tc.imp); got != tc.want {
			t.Errorf("isStdlibImport(%q) = %v, want %v", tc.imp, got, tc.want)
		}
	}
}

func TestFetchStdlibPackagesFailsLoudlyOnError(t *testing.T) {
	if _, err := fetchStdlibPackages(func() ([]byte, error) {
		return nil, errors.New("simulated go list std failure")
	}); err == nil {
		t.Fatalf("expected error when go list std fails, got nil")
	}
	if _, err := fetchStdlibPackages(func() ([]byte, error) {
		return []byte("   \n\t"), nil
	}); err == nil {
		t.Fatalf("expected error when go list std returns empty output, got nil")
	}
}

func TestBoundaryValidationRejectsThirdPartyImports(t *testing.T) {
	requireStdlibPackages(t)
	if errs := validateRestrictedImports("internal/types", false, "internal/types/x.go", []string{"encoding/json", "errors"}); len(errs) != 0 {
		t.Fatalf("unexpected violations for stdlib-only types prod: %v", errs)
	}
	if errs := validateRestrictedImports("internal/types", false, "internal/types/x.go", []string{"nonstdpkg"}); len(errs) == 0 {
		t.Fatalf("expected violation for dotless non-stdlib import in internal/types prod")
	}
	if errs := validateRestrictedImports("internal/types", true, "internal/types/x_test.go", []string{"nonstdpkg/sub"}); len(errs) == 0 {
		t.Fatalf("expected violation for dotless non-stdlib subpackage import in internal/types test")
	}
	if errs := validateRestrictedImports("internal/types", false, "internal/types/x.go", []string{"gopkg.in/yaml.v3"}); len(errs) == 0 {
		t.Fatalf("expected violation for third-party import in internal/types prod")
	}
	if errs := validateRestrictedImports("internal/types", true, "internal/types/x_test.go", []string{"gopkg.in/yaml.v3"}); len(errs) == 0 {
		t.Fatalf("expected violation for third-party import in internal/types test")
	}
	if errs := validateRestrictedImports("internal/persistence", false, "internal/persistence/x.go", []string{"encoding/json", "crossverify/internal/types"}); len(errs) != 0 {
		t.Fatalf("unexpected violations for valid persistence imports: %v", errs)
	}
	if errs := validateRestrictedImports("internal/persistence", false, "internal/persistence/x.go", []string{"gopkg.in/yaml.v3"}); len(errs) == 0 {
		t.Fatalf("expected violation for third-party import in internal/persistence prod")
	}
	if errs := validateRestrictedImports("internal/transport", false, "internal/transport/x.go", []string{"time", "crossverify/internal/types"}); len(errs) != 0 {
		t.Fatalf("unexpected violations for valid transport imports: %v", errs)
	}
	if errs := validateRestrictedImports("internal/transport", false, "internal/transport/x.go", []string{"gopkg.in/yaml.v3"}); len(errs) == 0 {
		t.Fatalf("expected violation for third-party import in internal/transport prod")
	}
	if errs := validateRestrictedImports("internal/intel", false, "internal/intel/x.go", []string{
		"encoding/json",
		"go/ast",
		"crossverify/internal/types",
		"crossverify/internal/sandbox",
		"crossverify/internal/roles",
		"crossverify/internal/pathutil",
	}); len(errs) != 0 {
		t.Fatalf("unexpected violations for valid intel imports: %v", errs)
	}
	if errs := validateRestrictedImports("internal/intel", false, "internal/intel/x.go", []string{"crossverify/internal/persistence"}); len(errs) == 0 {
		t.Fatalf("expected violation for disallowed internal import in internal/intel prod")
	}
	if errs := validateRestrictedImports("internal/intel", false, "internal/intel/x.go", []string{"crossverify/internal/gate"}); len(errs) == 0 {
		t.Fatalf("expected violation for gate import in internal/intel prod")
	}
	if errs := validateRestrictedImports("internal/intel", false, "internal/intel/x.go", []string{"gopkg.in/yaml.v3"}); len(errs) == 0 {
		t.Fatalf("expected violation for third-party import in internal/intel prod")
	}
}
