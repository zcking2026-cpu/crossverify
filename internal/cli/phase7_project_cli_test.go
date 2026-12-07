package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"crossverify/internal/transport"
	"crossverify/internal/types"
)

func TestPhase7CLIProjectFlagsRedactionAndRendering(t *testing.T) {
	isolateCLIGCOperatorEnv(t)

	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "go.mod"), []byte("module example.com/clidemo\n\ngo 1.24\n"), 0o600); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o600); err != nil {
		t.Fatalf("write main.go: %v", err)
	}
	sessDir := t.TempDir()

	// 1. --adaptive=true without configured providers degrades gracefully to static_only_degraded
	//    and renders DeveloperSummary + ModelReasoning in human output.
	var out, errBuf bytes.Buffer
	code := runProject(context.Background(), []string{
		"discover",
		"-w", ws,
		"--sessions-dir", sessDir,
		"--task-type", "FEATURE_IMPLEMENTATION",
		"--objective", "Check missing workflows",
		"--adaptive=true",
		"--max-model-calls", "2",
	}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected adaptive discover exit 0, got %d stderr=%s", code, errBuf.String())
	}
	humanOut := out.String()
	if !strings.Contains(humanOut, "Model Reasoning: mode=static_only_degraded") {
		t.Fatalf("expected degraded Model Reasoning line in CLI output, got:\n%s", humanOut)
	}
	if !strings.Contains(humanOut, "Developer Summary:") {
		t.Fatalf("expected Developer Summary section in CLI output, got:\n%s", humanOut)
	}

	// 2. Explicit --use-model=false overrides --adaptive=true -> strictly static (no ModelReasoning).
	out.Reset()
	errBuf.Reset()
	code = runProject(context.Background(), []string{
		"discover",
		"-w", ws,
		"--sessions-dir", sessDir,
		"--task-type", "ARCHITECTURE_REVIEW",
		"--adaptive=true",
		"--use-model=false",
		"--json",
	}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected --use-model=false exit 0, got %d stderr=%s", code, errBuf.String())
	}
	var resp transport.ProjectResponse
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("decode json response: %v\nraw=%s", err, out.String())
	}
	if resp.ModelReasoning != nil {
		t.Fatalf("explicit --use-model=false must disable model reasoning even with --adaptive=true, got %+v", resp.ModelReasoning)
	}
	if len(resp.ReasoningTrace) < 2 || resp.ReasoningTrace[1].Reason != "disabled_by_caller" {
		t.Fatalf("expected disabled_by_caller trace, got %+v", resp.ReasoningTrace)
	}

	// 3. Contradictory --use-model=true and --disable-model fails validation with exit 2.
	out.Reset()
	errBuf.Reset()
	code = runProject(context.Background(), []string{
		"discover",
		"-w", ws,
		"--use-model=true",
		"--disable-model",
	}, &out, &errBuf)
	if code != 2 {
		t.Fatalf("expected validation error exit 2 for contradictory flags, got %d stderr=%s", code, errBuf.String())
	}

	// 4. Secret redaction covers ModelReasoning, ReasoningTrace, and DeveloperSummary.
	secretToken := "sk-proj-secret1234567890abcdef1234567890"
	redacted := redactProjectResponseForCLI(&transport.ProjectResponse{
		Action: "discover",
		ModelReasoning: &types.ModelReasoningSummary{
			Mode:              "single_model",
			DegradedReason:    "token " + secretToken,
			SynthesisGuidance: "guidance with " + secretToken,
			Rebuttals: []types.ModelRebuttalNote{{
				ReviewerAlias: "gpt",
				TargetID:      "m1",
				Stance:        "REFINE",
				Rationale:     "leaked " + secretToken,
			}},
		},
		ReasoningTrace: []types.ReasoningLayerRecord{{
			Layer:  "model_reasoning",
			Status: "degraded",
			Reason: "bearer " + secretToken,
		}},
		DeveloperSummary: &types.EngineeringSummary{
			Understood: "summary " + secretToken,
			Recommendations: []types.ActionableRecommendation{{
				Title: "rec " + secretToken,
				Why:   "why " + secretToken,
			}},
			Uncertainties: []string{"uncertain " + secretToken},
		},
	})
	rawRedacted, _ := json.Marshal(redacted)
	if strings.Contains(string(rawRedacted), secretToken) {
		t.Fatalf("secret leaked in redacted ProjectResponse: %s", string(rawRedacted))
	}

	// 5. `project improve` runs read-only continuous improvement scan and prints DeveloperSummary + KnowledgeQuality.
	out.Reset()
	errBuf.Reset()
	code = runProject(context.Background(), []string{
		"improve",
		"-w", ws,
		"--sessions-dir", sessDir,
	}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("project improve failed (code=%d): stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Improvement Scan: read_only=true | advisory_only=true") {
		t.Fatalf("expected read_only/advisory_only Improvement Scan summary, got:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "Knowledge Quality:") {
		t.Fatalf("expected Knowledge Quality line in project improve output, got:\n%s", out.String())
	}
}
