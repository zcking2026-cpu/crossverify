package webapp

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"sync"
)

type Item struct {
	ID    string `json:"id"`
	Title string `json:"title"`
}

type sessionEntry struct {
	User      string
	CSRFToken string
}

type Server struct {
	requireTLS bool
	mu         sync.RWMutex
	users      map[string]string
	sessions   map[string]sessionEntry
	items      []Item
}

func NewServer(requireTLS bool) *Server {
	return &Server{
		requireTLS: requireTLS,
		users:      map[string]string{"alice": "secret-pass"},
		sessions:   map[string]sessionEntry{},
	}
}

func (s *Server) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/login", s.handleLogin)
	mux.HandleFunc("/api/items", s.handleItems)
	return mux
}

func newRandomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	expected, ok := s.users[req.Username]
	if !ok || expected != req.Password {
		http.Error(w, "invalid credentials", http.StatusUnauthorized)
		return
	}
	sid := newRandomHex(16)
	csrf := newRandomHex(16)
	s.mu.Lock()
	s.sessions[sid] = sessionEntry{User: req.Username, CSRFToken: csrf}
	s.mu.Unlock()

	// Intentional config-driven TLS cookie attribute (dev HTTP tests pass requireTLS=false).
	http.SetCookie(w, &http.Cookie{
		Name:   "session_id",
		Value:  sid,
		Path:   "/",
		Secure: s.requireTLS,
	})
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"csrf_token": csrf})
}

func (s *Server) authenticate(r *http.Request) (sessionEntry, bool) {
	c, err := r.Cookie("session_id")
	if err != nil || c.Value == "" {
		return sessionEntry{}, false
	}
	s.mu.RLock()
	entry, ok := s.sessions[c.Value]
	s.mu.RUnlock()
	return entry, ok
}

func (s *Server) handleItems(w http.ResponseWriter, r *http.Request) {
	sess, ok := s.authenticate(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	switch r.Method {
	case http.MethodGet:
		s.mu.RLock()
		copied := append([]Item(nil), s.items...)
		s.mu.RUnlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"items": copied})
	case http.MethodPost:
		csrfHeader := r.Header.Get("X-CSRF-Token")
		if csrfHeader != "" && csrfHeader != sess.CSRFToken {
			http.Error(w, "csrf mismatch", http.StatusForbidden)
			return
		}
		var req struct {
			Title string `json:"title"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Title == "" {
			http.Error(w, "invalid item", http.StatusBadRequest)
			return
		}
		s.mu.Lock()
		item := Item{ID: newRandomHex(8), Title: req.Title}
		s.items = append(s.items, item)
		s.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(item)
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}
