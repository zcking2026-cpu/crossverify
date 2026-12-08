package transport

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"
)

func TestProjectRequestUseModelMarshalRoundTrip(t *testing.T) {
	t.Run("explicit_false_preserved_across_marshal_and_unmarshal", func(t *testing.T) {
		input := []byte(`{"action":"discover","workspace_path":".","use_model":false}`)
		var req ProjectRequest
		if err := json.Unmarshal(input, &req); err != nil {
			t.Fatalf("unmarshal explicit false: %v", err)
		}
		if req.UseModel || !req.IsUseModelExplicitFalse() {
			t.Fatalf("after initial unmarshal: UseModel=%v IsUseModelExplicitFalse=%v, want false/true", req.UseModel, req.IsUseModelExplicitFalse())
		}

		// Both value and pointer marshaling must emit `"use_model":false` identically.
		rawVal, err := json.Marshal(req)
		if err != nil {
			t.Fatalf("marshal value ProjectRequest: %v", err)
		}
		rawPtr, err := json.Marshal(&req)
		if err != nil {
			t.Fatalf("marshal pointer *ProjectRequest: %v", err)
		}
		if !bytes.Equal(rawVal, rawPtr) {
			t.Fatalf("value vs pointer marshal mismatch:\n val: %s\n ptr: %s", rawVal, rawPtr)
		}
		if bytes.Count(rawVal, []byte(`"use_model"`)) != 1 {
			t.Fatalf("expected exactly one use_model key in %s", rawVal)
		}
		if !bytes.Contains(rawVal, []byte(`"use_model":false`)) {
			t.Fatalf("expected %q in marshaled JSON, got %s", `"use_model":false`, rawVal)
		}
		m := assertExactObjectKeys(t, "ProjectRequest(explicit_false)", rawVal, []string{
			"action", "workspace_path", "use_model",
		})
		if v, ok := m["use_model"].(bool); !ok || v != false {
			t.Fatalf("marshaled use_model = %#v (ok=%v), want false", m["use_model"], ok)
		}

		var roundTrip ProjectRequest
		if err := json.Unmarshal(rawVal, &roundTrip); err != nil {
			t.Fatalf("re-unmarshal explicit false: %v", err)
		}
		if roundTrip.UseModel || !roundTrip.IsUseModelExplicitFalse() {
			t.Fatalf("after round-trip: UseModel=%v IsUseModelExplicitFalse=%v, want false/true", roundTrip.UseModel, roundTrip.IsUseModelExplicitFalse())
		}
		if !reflect.DeepEqual(roundTrip, req) {
			t.Fatalf("explicit false round-trip mismatch:\n got:  %+v\n want: %+v", roundTrip, req)
		}
	})

	t.Run("set_explicit_false_helper_preserved_across_marshal", func(t *testing.T) {
		req := ProjectRequest{
			Action:            ProjectActionDiscover,
			WorkspacePath:     ".",
			AdaptiveReasoning: boolPtr(true),
		}
		req.SetUseModelExplicitFalse()

		raw, err := json.Marshal(req)
		if err != nil {
			t.Fatalf("marshal after SetUseModelExplicitFalse: %v", err)
		}
		if !bytes.Contains(raw, []byte(`"use_model":false`)) {
			t.Fatalf("expected use_model:false in %s", raw)
		}

		var roundTrip ProjectRequest
		if err := json.Unmarshal(raw, &roundTrip); err != nil {
			t.Fatalf("re-unmarshal after SetUseModelExplicitFalse: %v", err)
		}
		if !roundTrip.IsUseModelExplicitFalse() || !reflect.DeepEqual(roundTrip, req) {
			t.Fatalf("round-trip mismatch:\n got:  %+v\n want: %+v", roundTrip, req)
		}
	})

	t.Run("omitted_use_model_stays_omitted_across_round_trip", func(t *testing.T) {
		input := []byte(`{"action":"discover","workspace_path":"."}`)
		var req ProjectRequest
		if err := json.Unmarshal(input, &req); err != nil {
			t.Fatalf("unmarshal omitted: %v", err)
		}
		if req.UseModel || req.IsUseModelExplicitFalse() {
			t.Fatalf("after initial unmarshal: UseModel=%v IsUseModelExplicitFalse=%v, want false/false", req.UseModel, req.IsUseModelExplicitFalse())
		}

		rawVal, err := json.Marshal(req)
		if err != nil {
			t.Fatalf("marshal value omitted ProjectRequest: %v", err)
		}
		rawPtr, err := json.Marshal(&req)
		if err != nil {
			t.Fatalf("marshal pointer omitted *ProjectRequest: %v", err)
		}
		if !bytes.Equal(rawVal, rawPtr) {
			t.Fatalf("value vs pointer marshal mismatch:\n val: %s\n ptr: %s", rawVal, rawPtr)
		}
		assertExactObjectKeys(t, "ProjectRequest(omitted)", rawVal, []string{
			"action", "workspace_path",
		})
		if bytes.Contains(rawVal, []byte(`"use_model"`)) {
			t.Fatalf("expected use_model omitted, got %s", rawVal)
		}

		var roundTrip ProjectRequest
		if err := json.Unmarshal(rawVal, &roundTrip); err != nil {
			t.Fatalf("re-unmarshal omitted: %v", err)
		}
		if roundTrip.UseModel || roundTrip.IsUseModelExplicitFalse() {
			t.Fatalf("after round-trip: UseModel=%v IsUseModelExplicitFalse=%v, want false/false", roundTrip.UseModel, roundTrip.IsUseModelExplicitFalse())
		}
		if !reflect.DeepEqual(roundTrip, req) {
			t.Fatalf("omitted round-trip mismatch:\n got:  %+v\n want: %+v", roundTrip, req)
		}
	})

	t.Run("explicit_true_emits_true_and_clears_explicit_false", func(t *testing.T) {
		req := ProjectRequest{
			Action:        ProjectActionDiscover,
			WorkspacePath: ".",
			UseModel:      true,
		}
		rawVal, err := json.Marshal(req)
		if err != nil {
			t.Fatalf("marshal true value ProjectRequest: %v", err)
		}
		rawPtr, err := json.Marshal(&req)
		if err != nil {
			t.Fatalf("marshal true pointer *ProjectRequest: %v", err)
		}
		if !bytes.Equal(rawVal, rawPtr) {
			t.Fatalf("value vs pointer marshal mismatch:\n val: %s\n ptr: %s", rawVal, rawPtr)
		}
		if !bytes.Contains(rawVal, []byte(`"use_model":true`)) {
			t.Fatalf("expected %q in marshaled JSON, got %s", `"use_model":true`, rawVal)
		}
		m := assertExactObjectKeys(t, "ProjectRequest(true)", rawVal, []string{
			"action", "workspace_path", "use_model",
		})
		if v, ok := m["use_model"].(bool); !ok || v != true {
			t.Fatalf("marshaled use_model = %#v (ok=%v), want true", m["use_model"], ok)
		}

		var roundTrip ProjectRequest
		if err := json.Unmarshal(rawVal, &roundTrip); err != nil {
			t.Fatalf("re-unmarshal true: %v", err)
		}
		if !roundTrip.UseModel || roundTrip.IsUseModelExplicitFalse() {
			t.Fatalf("after round-trip: UseModel=%v IsUseModelExplicitFalse=%v, want true/false", roundTrip.UseModel, roundTrip.IsUseModelExplicitFalse())
		}
		if !reflect.DeepEqual(roundTrip, req) {
			t.Fatalf("true round-trip mismatch:\n got:  %+v\n want: %+v", roundTrip, req)
		}
	})

	t.Run("null_use_model_treated_as_omitted_and_nil_pointer_marshals_null", func(t *testing.T) {
		var req ProjectRequest
		if err := json.Unmarshal([]byte(`{"action":"discover","workspace_path":".","use_model":null}`), &req); err != nil {
			t.Fatalf("unmarshal null use_model: %v", err)
		}
		if req.UseModel || req.IsUseModelExplicitFalse() {
			t.Fatalf("null use_model should not set explicit false: UseModel=%v IsUseModelExplicitFalse=%v", req.UseModel, req.IsUseModelExplicitFalse())
		}

		var nilReq *ProjectRequest
		rawNil, err := json.Marshal(nilReq)
		if err != nil {
			t.Fatalf("marshal nil *ProjectRequest: %v", err)
		}
		if string(rawNil) != "null" {
			t.Fatalf("expected null for nil *ProjectRequest, got %s", rawNil)
		}
	})
}

func TestNormalizeAndValidateProjectRequestImproveAndDeepMode(t *testing.T) {
	for _, tc := range []struct {
		action string
		want   bool
	}{
		{action: ProjectActionSync, want: true},
		{action: ProjectActionInvalidate, want: true},
		{action: ProjectActionQuery, want: true},
		{action: ProjectActionImprove, want: false},
		{action: "  IMPROVE ", want: false},
		{action: ProjectActionUnderstand, want: false},
		{action: ProjectActionDiscover, want: false},
		{action: ProjectActionImpact, want: false},
		{action: "", want: false},
		{action: "bogus", want: false},
	} {
		if got := IsStaticOnlyProjectAction(tc.action); got != tc.want {
			t.Fatalf("IsStaticOnlyProjectAction(%q) = %v, want %v", tc.action, got, tc.want)
		}
	}

	const wantDeepModeActionErr = `deep_mode is only supported for action="improve" (use reasoning_depth="deep" for understand/discover/impact)`

	rejectCases := []struct {
		name    string
		req     ProjectRequest
		wantErr string
	}{
		{
			name: "rejects_improve_disable_model_and_use_model",
			req: ProjectRequest{
				Action:        ProjectActionImprove,
				WorkspacePath: "/repo/demo",
				UseModel:      true,
				DisableModel:  true,
			},
			wantErr: "use_model=true and disable_model=true cannot both be set",
		},
		{
			name: "rejects_improve_disable_model_and_deep_mode",
			req: ProjectRequest{
				Action:        ProjectActionImprove,
				WorkspacePath: "/repo/demo",
				DeepMode:      true,
				DisableModel:  true,
			},
			wantErr: "deep_mode=true and disable_model=true cannot both be set",
		},
		{
			name: "rejects_deep_mode_on_sync",
			req: ProjectRequest{
				Action:        ProjectActionSync,
				WorkspacePath: "/repo/demo",
				DeepMode:      true,
			},
			wantErr: wantDeepModeActionErr,
		},
		{
			name: "rejects_deep_mode_on_invalidate",
			req: ProjectRequest{
				Action:        ProjectActionInvalidate,
				WorkspacePath: "/repo/demo",
				DeepMode:      true,
			},
			wantErr: wantDeepModeActionErr,
		},
		{
			name: "rejects_deep_mode_on_query",
			req: ProjectRequest{
				Action:        ProjectActionQuery,
				WorkspacePath: "/repo/demo",
				QueryKind:     "blast_radius",
				Target:        "x",
				DeepMode:      true,
			},
			wantErr: wantDeepModeActionErr,
		},
		{
			name: "rejects_deep_mode_on_understand",
			req: ProjectRequest{
				Action:        ProjectActionUnderstand,
				WorkspacePath: "/repo/demo",
				DeepMode:      true,
			},
			wantErr: wantDeepModeActionErr,
		},
		{
			name: "rejects_deep_mode_on_discover",
			req: ProjectRequest{
				Action:        ProjectActionDiscover,
				WorkspacePath: "/repo/demo",
				DeepMode:      true,
			},
			wantErr: wantDeepModeActionErr,
		},
		{
			name: "rejects_deep_mode_on_impact",
			req: ProjectRequest{
				Action:        ProjectActionImpact,
				WorkspacePath: "/repo/demo",
				TargetPaths:   []string{"a.go"},
				DeepMode:      true,
			},
			wantErr: wantDeepModeActionErr,
		},
	}

	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NormalizeAndValidateProjectRequest(tc.req)
			if err == nil || err.Error() != tc.wantErr {
				t.Fatalf("NormalizeAndValidateProjectRequest(%+v) err = %v, want %q", tc.req, err, tc.wantErr)
			}
		})
	}

	t.Run("accepts_improve_with_deep_mode_and_model_options", func(t *testing.T) {
		got, err := NormalizeAndValidateProjectRequest(ProjectRequest{
			Action:            "  IMPROVE ",
			WorkspacePath:     " /repo/demo ",
			DeepMode:          true,
			UseModel:          true,
			AdaptiveReasoning: boolPtr(true),
			MaxModelCalls:     4,
		})
		if err != nil {
			t.Fatalf("unexpected error for improve with deep_mode/model options: %v", err)
		}
		if got.Action != ProjectActionImprove || !got.DeepMode || !got.UseModel || got.AdaptiveReasoning == nil || !*got.AdaptiveReasoning || got.MaxModelCalls != 4 {
			t.Fatalf("unexpected normalized improve deep_mode request: %+v", got)
		}
	})

	t.Run("accepts_omitted_model_options", func(t *testing.T) {
		got, err := NormalizeAndValidateProjectRequest(ProjectRequest{
			Action:        ProjectActionImprove,
			WorkspacePath: " /repo/demo ",
		})
		if err != nil {
			t.Fatalf("unexpected error for omitted model options: %v", err)
		}
		if got.Action != ProjectActionImprove || got.WorkspacePath != "/repo/demo" || got.UseModel || got.DeepMode {
			t.Fatalf("unexpected normalized improve request: %+v", got)
		}
	})

	t.Run("accepts_explicit_use_model_false", func(t *testing.T) {
		req := ProjectRequest{
			Action:        ProjectActionImprove,
			WorkspacePath: "/repo/demo",
			UseModel:      false,
		}
		req.SetUseModelExplicitFalse()
		got, err := NormalizeAndValidateProjectRequest(req)
		if err != nil {
			t.Fatalf("unexpected error for explicit use_model=false: %v", err)
		}
		if got.UseModel || !got.IsUseModelExplicitFalse() {
			t.Fatalf("expected UseModel=false and IsUseModelExplicitFalse=true, got %+v", got)
		}
	})

	t.Run("accepts_disable_model_true_and_adaptive_false", func(t *testing.T) {
		got, err := NormalizeAndValidateProjectRequest(ProjectRequest{
			Action:            ProjectActionImprove,
			WorkspacePath:     "/repo/demo",
			DisableModel:      true,
			AdaptiveReasoning: boolPtr(false),
		})
		if err != nil {
			t.Fatalf("unexpected error for disable_model=true / adaptive_reasoning=false: %v", err)
		}
		if !got.DisableModel || got.AdaptiveReasoning == nil || *got.AdaptiveReasoning {
			t.Fatalf("unexpected normalized improve opt-out request: %+v", got)
		}
	})
}

func TestProjectRequestReasoningPrecedenceTruthTable(t *testing.T) {
	// Pin every strictly static-only action rejection rule (sync, invalidate, query).
	for _, action := range []string{ProjectActionSync, ProjectActionInvalidate, ProjectActionQuery} {
		for _, tc := range []struct {
			suffix  string
			payload string
		}{
			{"use_model_true", `{"action":"` + action + `","workspace_path":".","query_kind":"blast_radius","target":"x","use_model":true}`},
			{"deep_mode_true", `{"action":"` + action + `","workspace_path":".","query_kind":"blast_radius","target":"x","deep_mode":true}`},
			{"adaptive_true", `{"action":"` + action + `","workspace_path":".","query_kind":"blast_radius","target":"x","adaptive_reasoning":true}`},
			{"max_model_calls_pos", `{"action":"` + action + `","workspace_path":".","query_kind":"blast_radius","target":"x","max_model_calls":1}`},
		} {
			var req ProjectRequest
			if err := json.Unmarshal([]byte(tc.payload), &req); err != nil {
				t.Fatalf("%s/%s unmarshal: %v", action, tc.suffix, err)
			}
			if _, err := NormalizeAndValidateProjectRequest(req); err == nil {
				t.Fatalf("expected rejection for static action %s with %s", action, tc.suffix)
			}
		}
	}

	// Pin all reasoning precedence combinations on discover.
	t.Run("disable_model_and_use_model_true_rejected", func(t *testing.T) {
		var req ProjectRequest
		if err := json.Unmarshal([]byte(`{"action":"discover","workspace_path":".","use_model":true,"disable_model":true}`), &req); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if _, err := NormalizeAndValidateProjectRequest(req); err == nil {
			t.Fatalf("expected error when both use_model=true and disable_model=true")
		}
	})

	t.Run("disable_model_true_with_adaptive_true_allowed_and_preserved", func(t *testing.T) {
		var req ProjectRequest
		if err := json.Unmarshal([]byte(`{"action":"discover","workspace_path":".","disable_model":true,"adaptive_reasoning":true}`), &req); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		got, err := NormalizeAndValidateProjectRequest(req)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !got.DisableModel || got.UseModel || got.AdaptiveReasoning == nil || !*got.AdaptiveReasoning {
			t.Fatalf("unexpected normalized DTO: %+v", got)
		}
	})

	t.Run("explicit_use_model_false_with_adaptive_true_preserved", func(t *testing.T) {
		var req ProjectRequest
		if err := json.Unmarshal([]byte(`{"action":"discover","workspace_path":".","use_model":false,"adaptive_reasoning":true}`), &req); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		got, err := NormalizeAndValidateProjectRequest(req)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if got.UseModel || !got.IsUseModelExplicitFalse() || got.AdaptiveReasoning == nil || !*got.AdaptiveReasoning {
			t.Fatalf("explicit use_model=false not preserved: %+v", got)
		}
	})

	t.Run("explicit_use_model_true_with_adaptive_false_preserved", func(t *testing.T) {
		var req ProjectRequest
		if err := json.Unmarshal([]byte(`{"action":"discover","workspace_path":".","use_model":true,"adaptive_reasoning":false}`), &req); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		got, err := NormalizeAndValidateProjectRequest(req)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if !got.UseModel || got.IsUseModelExplicitFalse() || got.AdaptiveReasoning == nil || *got.AdaptiveReasoning {
			t.Fatalf("unexpected normalized DTO: %+v", got)
		}
	})

	t.Run("adaptive_false_alone_and_all_omitted_distinguished", func(t *testing.T) {
		var reqFalse, reqOmitted ProjectRequest
		if err := json.Unmarshal([]byte(`{"action":"discover","workspace_path":".","adaptive_reasoning":false}`), &reqFalse); err != nil {
			t.Fatalf("unmarshal adaptive false: %v", err)
		}
		if err := json.Unmarshal([]byte(`{"action":"discover","workspace_path":"."}`), &reqOmitted); err != nil {
			t.Fatalf("unmarshal omitted: %v", err)
		}
		gotFalse, err := NormalizeAndValidateProjectRequest(reqFalse)
		if err != nil {
			t.Fatalf("normalize adaptive false: %v", err)
		}
		gotOmitted, err := NormalizeAndValidateProjectRequest(reqOmitted)
		if err != nil {
			t.Fatalf("normalize omitted: %v", err)
		}
		if gotFalse.AdaptiveReasoning == nil || *gotFalse.AdaptiveReasoning || gotFalse.IsUseModelExplicitFalse() {
			t.Fatalf("expected explicit adaptive=false without explicit use_model=false, got %+v", gotFalse)
		}
		if gotOmitted.AdaptiveReasoning != nil || gotOmitted.UseModel || gotOmitted.IsUseModelExplicitFalse() {
			t.Fatalf("expected nil AdaptiveReasoning when omitted, got %+v", gotOmitted)
		}
	})
}
