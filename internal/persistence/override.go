package persistence

import (
	"time"

	"crossverify/internal/types"
)

const (
	CurrentOverrideSchemaVersion       = 1
	CurrentOverrideAuthSchemaVersion   = 1
	CurrentOverrideRecordSchemaVersion = 2
)

type AuthorizedRefSnapshot struct {
	Ref               string `json:"ref,omitempty"`                 // canonical symbolic source ref (e.g. "refs/heads/feat", "refs/tags/v1.0")
	RemoteRef         string `json:"remote_ref,omitempty"`          // canonical remote destination ref (e.g. "refs/heads/feat", "refs/heads/main")
	CommitSHA         string `json:"commit_sha,omitempty"`          // source commit SHA for updates (empty for explicit delete authorizations)
	TreeSHA           string `json:"tree_sha,omitempty"`            // source tree SHA for updates (empty for explicit delete authorizations)
	IsDelete          bool   `json:"is_delete,omitempty"`           // true ONLY for explicit human-authorized remote ref deletions
	ExpectedRemoteOID string `json:"expected_remote_oid,omitempty"` // expected current remote OID bound to an explicit delete authorization
}

type HumanOverrideAuth struct {
	SchemaVersion int       `json:"schema_version"`
	Algorithm     string    `json:"algorithm"`  // "pbkdf2-sha256"
	Iterations    int       `json:"iterations"` // 600000
	SaltHex       string    `json:"salt_hex"`
	HashHex       string    `json:"hash_hex"`
	UpdatedAt     time.Time `json:"updated_at"`
}

type HumanOverride struct {
	SchemaVersion       int                     `json:"schema_version"`
	OverrideID          string                  `json:"override_id"`
	WorkspacePath       string                  `json:"workspace_path"`
	GitDir              string                  `json:"git_dir"`
	Action              string                  `json:"action"` // strictly "commit" | "push" | "merge" (NO wildcard "all")
	Reason              string                  `json:"reason"`
	TokenSHA256         string                  `json:"token_sha256"`
	AuthFingerprint     string                  `json:"auth_fingerprint"` // sha256(SaltHex + ":" + HashHex)
	CreatedByTTY        bool                    `json:"created_by_tty"`
	HumanSecretVerified bool                    `json:"human_secret_verified"`
	CreatedAt           time.Time               `json:"created_at"`
	ExpiresAt           time.Time               `json:"expires_at"`
	RevokedAt           *time.Time              `json:"revoked_at,omitempty"`
	CommitBinding       *types.PassBinding      `json:"commit_binding,omitempty"`
	AuthorizedRefs      []AuthorizedRefSnapshot `json:"authorized_refs,omitempty"`
	TargetBranch        string                  `json:"target_branch,omitempty"` // canonical destination branch ("refs/heads/...") for v2 merge overrides
}
