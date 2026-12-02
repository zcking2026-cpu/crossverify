package sandbox

import (
	"strings"
	"testing"
)

func TestExtractDiffStagedDigestsCapturesTailSectionsAfterTruncation(t *testing.T) {
	makeTruncated := func(tailLine string) string {
		return strings.Join([]string{
			"diff --git a/a_head.go b/a_head.go",
			"index 111..222 100644",
			"--- a/a_head.go",
			"+++ b/a_head.go",
			"@@ -1 +1 @@",
			"-old",
			"+head",
			"... [truncated; pass specific paths to git_diff] ...",
			"+orphaned_middle_line_of_a_head",
			"diff --git a/z_tail.go b/z_tail.go",
			"index 333..444 100644",
			"--- a/z_tail.go",
			"+++ b/z_tail.go",
			"@@ -1 +1 @@",
			"-old_tail",
			"+" + tailLine,
			"",
		}, "\n")
	}

	diff1 := makeTruncated("tail_v1")
	diff2 := makeTruncated("tail_v2")

	// ExtractDiffStagedPaths must keep pre-splice Rule 2 semantics intact (head only).
	paths := ExtractDiffStagedPaths(diff1, "")
	if len(paths) != 1 || paths[0] != "a_head.go" {
		t.Fatalf("ExtractDiffStagedPaths must retain pre-splice credit behavior, got %v", paths)
	}

	d1 := ExtractDiffStagedDigests(diff1, "")
	d2 := ExtractDiffStagedDigests(diff2, "")
	if len(d1) != 2 || len(d2) != 2 {
		t.Fatalf("expected 2 staged digests (a_head.go + z_tail.go), got %+v and %+v", d1, d2)
	}
	if d1[0].Path != "a_head.go" || d1[1].Path != "z_tail.go" {
		t.Fatalf("unexpected digest paths: %+v", d1)
	}
	if d1[0].DiffSHA256 != d2[0].DiffSHA256 {
		t.Fatalf("a_head.go digest should remain identical, got %q vs %q", d1[0].DiffSHA256, d2[0].DiffSHA256)
	}
	if d1[1].DiffSHA256 == d2[1].DiffSHA256 {
		t.Fatalf("z_tail.go digest in retained tail MUST change when tail diff changes, both %q", d1[1].DiffSHA256)
	}
}
