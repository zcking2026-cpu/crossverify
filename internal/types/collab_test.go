package types

import "testing"

func TestFindingRemainsValueComparable(t *testing.T) {
	a := Finding{ID: "F-001", Stage: 2, Severity: SeverityHigh, Status: StatusOpen, Location: "a.go:10"}
	b := Finding{ID: "F-001", Stage: 2, Severity: SeverityHigh, Status: StatusOpen, Location: "a.go:10"}
	if a != b {
		t.Fatalf("Finding equality failed")
	}
}

func TestNormalizeEndpointURLAndRecipientIdentity(t *testing.T) {
	got := NormalizeEndpointURL("HTTPS://User:Pass@API.OpenAI.COM/v1/?foo=bar#frag")
	want := "https://api.openai.com:443/v1"
	if got != want {
		t.Fatalf("NormalizeEndpointURL = %q, want %q", got, want)
	}
	gotHTTP := NormalizeEndpointURL("http://127.0.0.1:3425/v1/")
	if gotHTTP != "http://127.0.0.1:3425/v1" {
		t.Fatalf("NormalizeEndpointURL http = %q", gotHTTP)
	}

	id1 := RecipientIdentity{
		ProviderName:       "openai_compat",
		NormalizedEndpoint: want,
		RoutingIdentity:    "org-1",
		CanonicalModelID:   "gpt-5",
		Dialect:            "openai_responses",
	}
	id2 := id1
	if !id1.IsComplete() || !id1.Equals(id2) {
		t.Fatalf("expected complete equal RecipientIdentity")
	}
	id2.NormalizedEndpoint = "https://other-host.example:443/v1"
	if id1.Equals(id2) {
		t.Fatalf("endpoint change must break RecipientIdentity equality")
	}
}
