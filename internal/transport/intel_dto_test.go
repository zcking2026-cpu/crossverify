package transport

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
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

func TestProjectRequestPhase9DeepModeSetAndFocusPresence(t *testing.T) {
	t.Run("deep_mode_omitted_vs_null_vs_explicit_false_vs_explicit_true", func(t *testing.T) {
		var reqOmitted, reqNull, reqFalse, reqTrue ProjectRequest
		if err := json.Unmarshal([]byte(`{"action":"improve","workspace_path":"."}`), &reqOmitted); err != nil {
			t.Fatalf("unmarshal omitted: %v", err)
		}
		if reqOmitted.DeepMode || reqOmitted.DeepModeSet || reqOmitted.IsDeepModeExplicitFalse() {
			t.Fatalf("omitted deep_mode unexpected: %+v", reqOmitted)
		}

		if err := json.Unmarshal([]byte(`{"action":"improve","workspace_path":".","deep_mode":null}`), &reqNull); err != nil {
			t.Fatalf("unmarshal null: %v", err)
		}
		if reqNull.DeepMode || reqNull.DeepModeSet || reqNull.IsDeepModeExplicitFalse() {
			t.Fatalf("null deep_mode unexpected: %+v", reqNull)
		}

		if err := json.Unmarshal([]byte(`{"action":"improve","workspace_path":".","deep_mode":false}`), &reqFalse); err != nil {
			t.Fatalf("unmarshal explicit false: %v", err)
		}
		if reqFalse.DeepMode || !reqFalse.DeepModeSet || !reqFalse.IsDeepModeExplicitFalse() {
			t.Fatalf("explicit deep_mode=false unexpected: %+v", reqFalse)
		}
		rawFalse, err := json.Marshal(reqFalse)
		if err != nil {
			t.Fatalf("marshal explicit deep_mode=false: %v", err)
		}
		m := assertExactObjectKeys(t, "ProjectRequest(deep_mode=false)", rawFalse, []string{
			"action", "workspace_path", "deep_mode",
		})
		if v, ok := m["deep_mode"].(bool); !ok || v != false {
			t.Fatalf("marshaled deep_mode = %#v (ok=%v), want false", m["deep_mode"], ok)
		}
		var roundTripFalse ProjectRequest
		if err := json.Unmarshal(rawFalse, &roundTripFalse); err != nil {
			t.Fatalf("re-unmarshal explicit deep_mode=false: %v", err)
		}
		if !reflect.DeepEqual(roundTripFalse, reqFalse) {
			t.Fatalf("explicit deep_mode=false round-trip mismatch:\n got:  %+v\n want: %+v", roundTripFalse, reqFalse)
		}

		normFalse, err := NormalizeAndValidateProjectRequest(reqFalse)
		if err != nil {
			t.Fatalf("normalize explicit deep_mode=false: %v", err)
		}
		if normFalse.DeepMode || !normFalse.DeepModeSet || !normFalse.IsDeepModeExplicitFalse() {
			t.Fatalf("normalize lost explicit deep_mode=false: %+v", normFalse)
		}

		if err := json.Unmarshal([]byte(`{"action":"improve","workspace_path":".","deep_mode":true}`), &reqTrue); err != nil {
			t.Fatalf("unmarshal explicit true: %v", err)
		}
		if !reqTrue.DeepMode || !reqTrue.DeepModeSet || reqTrue.IsDeepModeExplicitFalse() {
			t.Fatalf("explicit deep_mode=true unexpected: %+v", reqTrue)
		}
		rawTrue, err := json.Marshal(reqTrue)
		if err != nil {
			t.Fatalf("marshal explicit deep_mode=true: %v", err)
		}
		var roundTripTrue ProjectRequest
		if err := json.Unmarshal(rawTrue, &roundTripTrue); err != nil {
			t.Fatalf("re-unmarshal explicit deep_mode=true: %v", err)
		}
		if !reflect.DeepEqual(roundTripTrue, reqTrue) {
			t.Fatalf("explicit deep_mode=true round-trip mismatch:\n got:  %+v\n want: %+v", roundTripTrue, reqTrue)
		}

		// SetDeepMode helper mirrors JSON presence semantics.
		helperReq := ProjectRequest{Action: ProjectActionImprove, WorkspacePath: "."}
		helperReq.SetDeepMode(false)
		if helperReq.DeepMode || !helperReq.DeepModeSet || !helperReq.IsDeepModeExplicitFalse() {
			t.Fatalf("SetDeepMode(false) unexpected: %+v", helperReq)
		}
		helperReq.SetDeepMode(true)
		if !helperReq.DeepMode || !helperReq.DeepModeSet || helperReq.IsDeepModeExplicitFalse() {
			t.Fatalf("SetDeepMode(true) unexpected: %+v", helperReq)
		}
	})

	t.Run("focus_paths_omitted_and_null_vs_explicit_empty_and_blank_entries", func(t *testing.T) {
		// Omitted and JSON null -> FocusSpecified=false, ExplicitEmptyFocus=false, FocusPaths=nil.
		for _, tc := range []struct {
			name    string
			payload string
		}{
			{"omitted", `{"action":"understand","workspace_path":"."}`},
			{"json_null", `{"action":"understand","workspace_path":".","focus_paths":null}`},
		} {
			var req ProjectRequest
			if err := json.Unmarshal([]byte(tc.payload), &req); err != nil {
				t.Fatalf("%s unmarshal: %v", tc.name, err)
			}
			if req.FocusSpecified || req.ExplicitEmptyFocus || req.FocusPaths != nil {
				t.Fatalf("%s after unmarshal: FocusSpecified=%v ExplicitEmptyFocus=%v FocusPaths=%#v, want false/false/nil",
					tc.name, req.FocusSpecified, req.ExplicitEmptyFocus, req.FocusPaths)
			}
			norm, err := NormalizeAndValidateProjectRequest(req)
			if err != nil {
				t.Fatalf("%s normalize: %v", tc.name, err)
			}
			if norm.FocusSpecified || norm.ExplicitEmptyFocus || norm.FocusPaths != nil {
				t.Fatalf("%s after normalize: FocusSpecified=%v ExplicitEmptyFocus=%v FocusPaths=%#v, want false/false/nil",
					tc.name, norm.FocusSpecified, norm.ExplicitEmptyFocus, norm.FocusPaths)
			}
		}

		// Explicit [], [""], ["   ", "\t"] -> FocusSpecified=true, ExplicitEmptyFocus=true, FocusPaths non-nil empty slice.
		for _, tc := range []struct {
			name    string
			payload string
		}{
			{"empty_array", `{"action":"understand","workspace_path":".","focus_paths":[]}`},
			{"single_empty_string", `{"action":"understand","workspace_path":".","focus_paths":[""]}`},
			{"whitespace_only_entries", `{"action":"understand","workspace_path":".","focus_paths":["  ", "\t"]}`},
		} {
			var req ProjectRequest
			if err := json.Unmarshal([]byte(tc.payload), &req); err != nil {
				t.Fatalf("%s unmarshal: %v", tc.name, err)
			}
			if !req.FocusSpecified || !req.ExplicitEmptyFocus || req.FocusPaths == nil || len(req.FocusPaths) != 0 {
				t.Fatalf("%s after unmarshal: FocusSpecified=%v ExplicitEmptyFocus=%v FocusPaths=%#v, want true/true/[]string{}",
					tc.name, req.FocusSpecified, req.ExplicitEmptyFocus, req.FocusPaths)
			}

			raw, err := json.Marshal(req)
			if err != nil {
				t.Fatalf("%s marshal: %v", tc.name, err)
			}
			assertExactObjectKeys(t, "ProjectRequest("+tc.name+")", raw, []string{
				"action", "workspace_path", "focus_paths",
			})
			if !bytes.Contains(raw, []byte(`"focus_paths":[]`)) {
				t.Fatalf("%s expected \"focus_paths\":[] in %s", tc.name, raw)
			}
			var roundTrip ProjectRequest
			if err := json.Unmarshal(raw, &roundTrip); err != nil {
				t.Fatalf("%s re-unmarshal: %v", tc.name, err)
			}
			if !reflect.DeepEqual(roundTrip, req) {
				t.Fatalf("%s round-trip mismatch:\n got:  %+v\n want: %+v", tc.name, roundTrip, req)
			}

			norm, err := NormalizeAndValidateProjectRequest(req)
			if err != nil {
				t.Fatalf("%s normalize: %v", tc.name, err)
			}
			if !norm.FocusSpecified || !norm.ExplicitEmptyFocus || norm.FocusPaths == nil || len(norm.FocusPaths) != 0 {
				t.Fatalf("%s after normalize: FocusSpecified=%v ExplicitEmptyFocus=%v FocusPaths=%#v, want true/true/[]string{}",
					tc.name, norm.FocusSpecified, norm.ExplicitEmptyFocus, norm.FocusPaths)
			}
		}

		// Non-empty focus_paths with surrounding whitespace & blank item -> FocusSpecified=true, ExplicitEmptyFocus=false.
		var reqNonEmpty ProjectRequest
		if err := json.Unmarshal([]byte(`{"action":"understand","workspace_path":".","focus_paths":[" internal/types ", ""]}`), &reqNonEmpty); err != nil {
			t.Fatalf("unmarshal non-empty focus_paths: %v", err)
		}
		if !reqNonEmpty.FocusSpecified || reqNonEmpty.ExplicitEmptyFocus {
			t.Fatalf("non-empty focus_paths after unmarshal: FocusSpecified=%v ExplicitEmptyFocus=%v, want true/false",
				reqNonEmpty.FocusSpecified, reqNonEmpty.ExplicitEmptyFocus)
		}
		normNonEmpty, err := NormalizeAndValidateProjectRequest(reqNonEmpty)
		if err != nil {
			t.Fatalf("normalize non-empty focus_paths: %v", err)
		}
		if !normNonEmpty.FocusSpecified || normNonEmpty.ExplicitEmptyFocus || !reflect.DeepEqual(normNonEmpty.FocusPaths, []string{"internal/types"}) {
			t.Fatalf("non-empty focus_paths after normalize unexpected: %+v", normNonEmpty)
		}

		// Go-constructed non-nil empty slice and blank-only slice preserve ExplicitEmptyFocus in NormalizeAndValidateProjectRequest.
		for _, rawSlice := range [][]string{{}, {"", "   "}} {
			got, err := NormalizeAndValidateProjectRequest(ProjectRequest{
				Action:        ProjectActionDiscover,
				WorkspacePath: ".",
				FocusPaths:    rawSlice,
			})
			if err != nil {
				t.Fatalf("normalize Go slice %#v: %v", rawSlice, err)
			}
			if !got.FocusSpecified || !got.ExplicitEmptyFocus || got.FocusPaths == nil || len(got.FocusPaths) != 0 {
				t.Fatalf("Go slice %#v -> FocusSpecified=%v ExplicitEmptyFocus=%v FocusPaths=%#v, want true/true/[]string{}",
					rawSlice, got.FocusSpecified, got.ExplicitEmptyFocus, got.FocusPaths)
			}
		}

		// Go-constructed explicit empty slice with default flags (FocusSpecified=false, ExplicitEmptyFocus=false)
		// must emit "focus_paths":[] on MarshalJSON and round-trip cleanly through UnmarshalJSON.
		goEmptyReq := ProjectRequest{
			Action:     ProjectActionUnderstand,
			FocusPaths: []string{},
		}
		rawGoVal, err := json.Marshal(goEmptyReq)
		if err != nil {
			t.Fatalf("marshal Go struct empty FocusPaths (value): %v", err)
		}
		rawGoPtr, err := json.Marshal(&goEmptyReq)
		if err != nil {
			t.Fatalf("marshal Go struct empty FocusPaths (ptr): %v", err)
		}
		if !bytes.Equal(rawGoVal, rawGoPtr) {
			t.Fatalf("value vs pointer marshal mismatch for Go empty FocusPaths:\n val: %s\n ptr: %s", rawGoVal, rawGoPtr)
		}
		assertExactObjectKeys(t, "ProjectRequest(go_struct_empty_focus)", rawGoVal, []string{
			"action", "workspace_path", "focus_paths",
		})
		if !bytes.Contains(rawGoVal, []byte(`"focus_paths":[]`)) {
			t.Fatalf("expected \"focus_paths\":[] in %s", rawGoVal)
		}
		var goRoundTrip ProjectRequest
		if err := json.Unmarshal(rawGoVal, &goRoundTrip); err != nil {
			t.Fatalf("unmarshal Go struct empty FocusPaths round-trip: %v", err)
		}
		if !goRoundTrip.FocusSpecified || !goRoundTrip.ExplicitEmptyFocus || goRoundTrip.FocusPaths == nil || len(goRoundTrip.FocusPaths) != 0 {
			t.Fatalf("Go struct empty FocusPaths round-trip: FocusSpecified=%v ExplicitEmptyFocus=%v FocusPaths=%#v, want true/true/[]string{}",
				goRoundTrip.FocusSpecified, goRoundTrip.ExplicitEmptyFocus, goRoundTrip.FocusPaths)
		}

		// Go-constructed nil FocusPaths with default flags must still omit "focus_paths".
		goNilReq := ProjectRequest{
			Action: ProjectActionUnderstand,
		}
		rawGoNil, err := json.Marshal(goNilReq)
		if err != nil {
			t.Fatalf("marshal Go struct nil FocusPaths: %v", err)
		}
		assertExactObjectKeys(t, "ProjectRequest(go_struct_nil_focus)", rawGoNil, []string{
			"action", "workspace_path",
		})
		if bytes.Contains(rawGoNil, []byte(`"focus_paths"`)) {
			t.Fatalf("expected focus_paths omitted for nil slice with default flags, got %s", rawGoNil)
		}
		var goNilRoundTrip ProjectRequest
		if err := json.Unmarshal(rawGoNil, &goNilRoundTrip); err != nil {
			t.Fatalf("unmarshal Go struct nil FocusPaths round-trip: %v", err)
		}
		if goNilRoundTrip.FocusSpecified || goNilRoundTrip.ExplicitEmptyFocus || goNilRoundTrip.FocusPaths != nil {
			t.Fatalf("Go struct nil FocusPaths round-trip: FocusSpecified=%v ExplicitEmptyFocus=%v FocusPaths=%#v, want false/false/nil",
				goNilRoundTrip.FocusSpecified, goNilRoundTrip.ExplicitEmptyFocus, goNilRoundTrip.FocusPaths)
		}
	})

	t.Run("combined_explicit_false_and_empty_focus_round_trip_and_reuse_reset", func(t *testing.T) {
		input := []byte(`{"action":"improve","workspace_path":".","use_model":false,"deep_mode":false,"focus_paths":[]}`)
		var req ProjectRequest
		if err := json.Unmarshal(input, &req); err != nil {
			t.Fatalf("unmarshal combined: %v", err)
		}
		if !req.IsUseModelExplicitFalse() || !req.IsDeepModeExplicitFalse() || !req.FocusSpecified || !req.ExplicitEmptyFocus {
			t.Fatalf("combined flags not set: %+v", req)
		}
		raw, err := json.Marshal(req)
		if err != nil {
			t.Fatalf("marshal combined: %v", err)
		}
		assertExactObjectKeys(t, "ProjectRequest(combined)", raw, []string{
			"action", "workspace_path", "use_model", "deep_mode", "focus_paths",
		})
		var rt ProjectRequest
		if err := json.Unmarshal(raw, &rt); err != nil {
			t.Fatalf("re-unmarshal combined: %v", err)
		}
		if !reflect.DeepEqual(rt, req) {
			t.Fatalf("combined round-trip mismatch:\n got:  %+v\n want: %+v", rt, req)
		}

		// Re-unmarshaling a minimal payload into the same variable must reset all presence flags.
		if err := json.Unmarshal([]byte(`{"action":"improve","workspace_path":"."}`), &req); err != nil {
			t.Fatalf("re-unmarshal minimal into reused var: %v", err)
		}
		if req.IsUseModelExplicitFalse() || req.DeepModeSet || req.FocusSpecified || req.ExplicitEmptyFocus || req.FocusPaths != nil {
			t.Fatalf("re-unmarshal did not reset stale presence flags: %+v", req)
		}
	})
}

func TestNormalizeAndValidateProjectRequestPhase10ObservationalActions(t *testing.T) {
	// 1. Both review and workflow_status are strictly static/observational actions.
	for _, action := range []string{ProjectActionReview, " REVIEW ", ProjectActionWorkflowStatus, " WORKFLOW_STATUS "} {
		if !IsStaticOnlyProjectAction(action) {
			t.Fatalf("IsStaticOnlyProjectAction(%q) = false, want true", action)
		}
	}

	// 2. Both actions normalize cleanly when called observationally.
	for _, tc := range []struct {
		rawAction  string
		wantAction string
	}{
		{"  REVIEW ", ProjectActionReview},
		{"  WORKFLOW_STATUS ", ProjectActionWorkflowStatus},
	} {
		got, err := NormalizeAndValidateProjectRequest(ProjectRequest{
			Action:        tc.rawAction,
			WorkspacePath: " /repo/demo ",
			Detail:        " COMPACT ",
		})
		if err != nil {
			t.Fatalf("NormalizeAndValidateProjectRequest(%s): %v", tc.rawAction, err)
		}
		if got.Action != tc.wantAction || got.WorkspacePath != "/repo/demo" || got.Detail != "compact" {
			t.Fatalf("unexpected normalized %s request: %+v", tc.wantAction, got)
		}
	}

	// 3. action="review" with use_model=true is rejected with explicit observational explanation.
	_, err := NormalizeAndValidateProjectRequest(ProjectRequest{
		Action:        ProjectActionReview,
		WorkspacePath: "/repo/demo",
		UseModel:      true,
	})
	if err == nil || !strings.Contains(err.Error(), "strictly observational") || !strings.Contains(err.Error(), "crossverify review") {
		t.Fatalf("expected explicit observational error for review use_model=true, got %v", err)
	}

	// 4. action="workflow_status" with use_model=true is rejected with explicit observational explanation.
	_, err = NormalizeAndValidateProjectRequest(ProjectRequest{
		Action:        ProjectActionWorkflowStatus,
		WorkspacePath: "/repo/demo",
		UseModel:      true,
	})
	if err == nil || !strings.Contains(err.Error(), "strictly observational") {
		t.Fatalf("expected explicit observational error for workflow_status use_model=true, got %v", err)
	}

	// 5. Both observational actions reject deep_mode, adaptive_reasoning=true, and max_model_calls>0.
	for _, action := range []string{ProjectActionReview, ProjectActionWorkflowStatus} {
		for _, tc := range []struct {
			name string
			req  ProjectRequest
		}{
			{"deep_mode", ProjectRequest{Action: action, WorkspacePath: "/repo/demo", DeepMode: true}},
			{"adaptive_true", ProjectRequest{Action: action, WorkspacePath: "/repo/demo", AdaptiveReasoning: boolPtr(true)}},
			{"max_model_calls", ProjectRequest{Action: action, WorkspacePath: "/repo/demo", MaxModelCalls: 1}},
		} {
			if _, err := NormalizeAndValidateProjectRequest(tc.req); err == nil {
				t.Fatalf("expected rejection for %s with %s", action, tc.name)
			}
		}
	}
}
