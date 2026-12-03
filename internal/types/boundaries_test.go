package types

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestPackageDataArchitectureBoundaries(t *testing.T) {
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

			var internalImports []string
			for _, imp := range f.Imports {
				impPath, uerr := strconv.Unquote(imp.Path.Value)
				if uerr != nil {
					t.Errorf("%s: unquote import %s: %v", relSlash, imp.Path.Value, uerr)
					continue
				}
				if strings.HasPrefix(impPath, modulePrefix) {
					internalImports = append(internalImports, impPath)
				}
			}

			switch pkgDir {
			case "internal/types":
				// Pure domain core (including its unit tests) MUST import stdlib ONLY.
				for _, imp := range internalImports {
					t.Errorf("%s: internal/types must import stdlib only, forbidden import %q", relSlash, imp)
				}
				if !isTest {
					checkNoDisplacedSymbolsInTypes(t, relSlash, f)
				}

			case "internal/persistence":
				if !isTest {
					for _, imp := range internalImports {
						if imp != "crossverify/internal/types" {
							t.Errorf("%s: internal/persistence may only import crossverify/internal/types among repo packages, forbidden import %q", relSlash, imp)
						}
					}
				}

			case "internal/transport":
				if !isTest {
					for _, imp := range internalImports {
						if imp != "crossverify/internal/types" {
							t.Errorf("%s: internal/transport may only import crossverify/internal/types among repo packages, forbidden import %q", relSlash, imp)
						}
					}
				}

			case "internal/config", "internal/sandbox", "internal/gate", "internal/prompts", "internal/engine":
				if !isTest {
					for _, imp := range internalImports {
						if imp == "crossverify/internal/persistence" || imp == "crossverify/internal/transport" || imp == "crossverify/internal/session" {
							t.Errorf("%s: %s must never import %q", relSlash, pkgDir, imp)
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
						if imp == "crossverify/internal/transport" {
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
