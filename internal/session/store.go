package session

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"

	"crossverify/internal/config"
	"crossverify/internal/types"
)

var validAuditID = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,128}$`)

type Store struct {
	dir   string
	mu    sync.Mutex
	locks map[string]*sync.Mutex
}

func DefaultSessionsDir() string {
	return filepath.Join(config.DefaultConfigDir(), "sessions")
}

func NewStore(dir string) (*Store, error) {
	if strings.TrimSpace(dir) == "" {
		dir = DefaultSessionsDir()
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, fmt.Errorf("create sessions dir %s: %w", dir, err)
	}
	return &Store{
		dir:   dir,
		locks: map[string]*sync.Mutex{},
	}, nil
}

func (s *Store) lockFor(auditID string) *sync.Mutex {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, ok := s.locks[auditID]
	if !ok {
		m = &sync.Mutex{}
		s.locks[auditID] = m
	}
	return m
}

func validateID(auditID string) error {
	if !validAuditID.MatchString(auditID) {
		return fmt.Errorf("invalid audit_id %q", auditID)
	}
	return nil
}

func (s *Store) sessionPath(auditID string) string {
	return filepath.Join(s.dir, auditID+".json")
}

// SessionPath returns the absolute on-disk JSON file path for auditID (when valid).
func (s *Store) SessionPath(auditID string) string {
	if err := validateID(auditID); err != nil {
		return ""
	}
	return s.sessionPath(auditID)
}

func (s *Store) cancelPath(auditID string) string {
	return filepath.Join(s.dir, auditID+".cancel")
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func NewAuditID() string {
	return "aud_" + randomHex(8)
}

func NewAttemptID() string {
	return "att_" + randomHex(6)
}

func (s *Store) Save(sess *types.Session) error {
	if sess == nil {
		return errors.New("session is nil")
	}
	if err := validateID(sess.AuditID); err != nil {
		return err
	}
	l := s.lockFor(sess.AuditID)
	l.Lock()
	defer l.Unlock()

	data, err := json.MarshalIndent(sess, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal session: %w", err)
	}
	target := s.sessionPath(sess.AuditID)
	tmp := target + ".tmp." + randomHex(4)
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("create temp session file: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("write temp session file: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("sync temp session file: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("close temp session file: %w", err)
	}

	if err := os.Rename(tmp, target); err != nil {
		// On Windows, Rename over existing file can occasionally fail if briefly read; retry replace cleanly.
		_ = os.Remove(target)
		if err2 := os.Rename(tmp, target); err2 != nil {
			_ = os.Remove(tmp)
			return fmt.Errorf("rename session file: %w", err2)
		}
	}
	return nil
}

func (s *Store) Load(auditID string) (*types.Session, error) {
	if err := validateID(auditID); err != nil {
		return nil, err
	}
	l := s.lockFor(auditID)
	l.Lock()
	defer l.Unlock()

	data, err := os.ReadFile(s.sessionPath(auditID))
	if err != nil {
		return nil, err
	}
	var sess types.Session
	if err := json.Unmarshal(data, &sess); err != nil {
		return nil, fmt.Errorf("parse session %s: %w", auditID, err)
	}
	if sess.Reviewers == nil {
		sess.Reviewers = map[string]*types.ReviewerState{}
	}
	// Detect stale in-flight jobs whose owning MCP process died.
	if sess.Status == types.JobRunning && sess.OwnerPID > 0 && sess.OwnerPID != os.Getpid() && !isProcessAlive(sess.OwnerPID) {
		sess.Status = types.JobInterrupted
		sess.LastError = fmt.Sprintf("previous process (pid %d) exited before round completed", sess.OwnerPID)
	}
	return &sess, nil
}

func (s *Store) WriteCancelMarker(auditID string) error {
	return s.WriteCancelMarkerForAttempt(auditID, "")
}

// WriteCancelMarkerForAttempt writes a cancel marker scoped to attemptID (when non-empty) so a
// cancellation targeting Attempt A can never cancel a newer concurrent Attempt B (F-003).
func (s *Store) WriteCancelMarkerForAttempt(auditID, attemptID string) error {
	if err := validateID(auditID); err != nil {
		return err
	}
	l := s.lockFor(auditID)
	l.Lock()
	defer l.Unlock()

	content := "cancel\n"
	if strings.TrimSpace(attemptID) != "" {
		content = strings.TrimSpace(attemptID) + "\n"
	}
	target := s.cancelPath(auditID)
	tmp := target + ".tmp." + randomHex(4)
	if err := os.WriteFile(tmp, []byte(content), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, target); err != nil {
		_ = os.Remove(target)
		if err2 := os.Rename(tmp, target); err2 != nil {
			_ = os.Remove(tmp)
			return err2
		}
	}
	return nil
}

func (s *Store) IsCancelRequested(auditID string) bool {
	return s.IsCancelRequestedForAttempt(auditID, "")
}

// IsCancelRequestedForAttempt reports whether a cancel marker exists that applies to attemptID.
// A marker scoped to a different attemptID returns false so Attempt B is immune to Attempt A's marker (F-003).
func (s *Store) IsCancelRequestedForAttempt(auditID, attemptID string) bool {
	if err := validateID(auditID); err != nil {
		return false
	}
	raw, err := os.ReadFile(s.cancelPath(auditID))
	if err != nil {
		return false
	}
	marker := strings.TrimSpace(string(raw))
	if marker == "" || marker == "cancel" {
		return true
	}
	if strings.TrimSpace(attemptID) == "" {
		return true
	}
	return marker == strings.TrimSpace(attemptID)
}

func (s *Store) ClearCancelMarker(auditID string) error {
	if err := validateID(auditID); err != nil {
		return nil
	}
	err := os.Remove(s.cancelPath(auditID))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

func ComputeInlineRev(round int, prevText, newText string) types.InlineArtifactRev {
	normNew := strings.ReplaceAll(newText, "\r\n", "\n")
	normPrev := strings.ReplaceAll(prevText, "\r\n", "\n")
	sumNew := sha256.Sum256([]byte(normNew))
	hexNew := hex.EncodeToString(sumNew[:])

	if prevText == "" {
		return types.InlineArtifactRev{
			Round:   round,
			SHA256:  hexNew,
			Changed: true,
			Text:    normNew,
		}
	}
	sumPrev := sha256.Sum256([]byte(normPrev))
	hexPrev := hex.EncodeToString(sumPrev[:])
	if hexNew == hexPrev {
		return types.InlineArtifactRev{
			Round:   round,
			SHA256:  hexNew,
			Changed: false,
			Text:    normNew,
		}
	}
	return types.InlineArtifactRev{
		Round:   round,
		SHA256:  hexNew,
		Changed: true,
		Diff:    simpleLineDiff(normPrev, normNew),
		Text:    normNew,
	}
}

func simpleLineDiff(oldText, newText string) string {
	oldLines := strings.Split(oldText, "\n")
	newLines := strings.Split(newText, "\n")

	// LCS-based compact line diff capped at 16 KB.
	m, n := len(oldLines), len(newLines)
	if m*n > 2000*2000 {
		return fmt.Sprintf("[diff omitted: artifact too large (%d -> %d lines); inspect revised artifact directly]", m, n)
	}
	dp := make([][]int, m+1)
	for i := range dp {
		dp[i] = make([]int, n+1)
	}
	for i := m - 1; i >= 0; i-- {
		for j := n - 1; j >= 0; j-- {
			if oldLines[i] == newLines[j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}

	var b strings.Builder
	i, j := 0, 0
	for i < m || j < n {
		if i < m && j < n && oldLines[i] == newLines[j] {
			i++
			j++
		} else if j < n && (i == m || dp[i][j+1] >= dp[i+1][j]) {
			b.WriteString("+" + newLines[j] + "\n")
			j++
		} else {
			b.WriteString("-" + oldLines[i] + "\n")
			i++
		}
		if b.Len() > 16*1024 {
			b.WriteString("... [diff truncated]\n")
			break
		}
	}
	return b.String()
}
