package eval

import (
	"fmt"
	"os"
	"path/filepath"
)

// applyArchetypeRemediation applies the verified fixes and regression tests for
// every confirmed known defect and functional blind spot in the isolated workspace
// before Task verification (Tasks update -> independent re-review -> Tasks verify).
func applyArchetypeRemediation(archetype, workspaceDir string) ([]string, error) {
	files, ok := fixedArchetypeFiles[archetype]
	if !ok {
		return nil, fmt.Errorf("no remediation bundle registered for archetype %q", archetype)
	}
	var modified []string
	for rel, content := range files {
		dst := filepath.Join(workspaceDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return nil, fmt.Errorf("mkdir for %s: %w", rel, err)
		}
		if err := os.WriteFile(dst, []byte(content), 0o600); err != nil {
			return nil, fmt.Errorf("write remediated %s: %w", rel, err)
		}
		modified = append(modified, rel)
	}
	return modified, nil
}

var fixedArchetypeFiles = map[string]map[string]string{
	"01_web_app": {
		"server.go": `package webapp

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strconv"
	"sync"
)

type Item struct {
	ID    string ` + "`json:\"id\"`" + `
	Title string ` + "`json:\"title\"`" + `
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
	mux.HandleFunc("/api/logout", s.handleLogout)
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
		Username string ` + "`json:\"username\"`" + `
		Password string ` + "`json:\"password\"`" + `
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return
	}
	expected, ok := s.users[req.Username]
	if !ok || subtle.ConstantTimeCompare([]byte(expected), []byte(req.Password)) != 1 {
		http.Error(w, "invalid credentials", http.StatusUnauthorized)
		return
	}
	sid := newRandomHex(16)
	csrf := newRandomHex(16)
	s.mu.Lock()
	s.sessions[sid] = sessionEntry{User: req.Username, CSRFToken: csrf}
	s.mu.Unlock()

	http.SetCookie(w, &http.Cookie{
		Name:     "session_id",
		Value:    sid,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.requireTLS,
	})
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]string{"csrf_token": csrf})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	sess, ok := s.authenticate(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	csrfHeader := r.Header.Get("X-CSRF-Token")
	if csrfHeader == "" || subtle.ConstantTimeCompare([]byte(csrfHeader), []byte(sess.CSRFToken)) != 1 {
		http.Error(w, "csrf mismatch", http.StatusForbidden)
		return
	}
	if c, err := r.Cookie("session_id"); err == nil && c.Value != "" {
		s.mu.Lock()
		delete(s.sessions, c.Value)
		s.mu.Unlock()
	}
	http.SetCookie(w, &http.Cookie{
		Name:     "session_id",
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   s.requireTLS,
	})
	w.WriteHeader(http.StatusNoContent)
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
		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		if page < 1 {
			page = 1
		}
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		if limit < 1 {
			limit = 20
		} else if limit > 100 {
			limit = 100
		}
		s.mu.RLock()
		total := len(s.items)
		start := (page - 1) * limit
		if start > total {
			start = total
		}
		end := start + limit
		if end > total {
			end = total
		}
		copied := make([]Item, end-start)
		copy(copied, s.items[start:end])
		s.mu.RUnlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"items": copied,
			"total": total,
			"empty": len(copied) == 0,
		})
	case http.MethodPost:
		csrfHeader := r.Header.Get("X-CSRF-Token")
		if csrfHeader == "" || subtle.ConstantTimeCompare([]byte(csrfHeader), []byte(sess.CSRFToken)) != 1 {
			http.Error(w, "csrf mismatch", http.StatusForbidden)
			return
		}
		var req struct {
			Title string ` + "`json:\"title\"`" + `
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
`,
		"server_test.go": `package webapp

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestLoginCSRFLogoutAndPagination(t *testing.T) {
	srv := NewServer(false)
	h := srv.Routes()

	loginReq := httptest.NewRequest(http.MethodPost, "/api/login", bytes.NewBufferString(` + "`{\"username\":\"alice\",\"password\":\"secret-pass\"}`" + `))
	loginRec := httptest.NewRecorder()
	h.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("expected 200 login, got %d", loginRec.Code)
	}
	cookies := loginRec.Result().Cookies()
	if len(cookies) == 0 || !cookies[0].HttpOnly || cookies[0].SameSite != http.SameSiteLaxMode {
		t.Fatalf("expected hardened HttpOnly/SameSite cookie, got %+v", cookies)
	}
	var loginBody map[string]string
	if err := json.Unmarshal(loginRec.Body.Bytes(), &loginBody); err != nil {
		t.Fatalf("decode login body: %v", err)
	}

	// Empty list returns non-null [] and empty=true.
	emptyReq := httptest.NewRequest(http.MethodGet, "/api/items?page=1&limit=10", nil)
	emptyReq.AddCookie(cookies[0])
	emptyRec := httptest.NewRecorder()
	h.ServeHTTP(emptyRec, emptyReq)
	if emptyRec.Code != http.StatusOK {
		t.Fatalf("expected 200 empty list, got %d", emptyRec.Code)
	}
	if !bytes.Contains(emptyRec.Body.Bytes(), []byte(` + "`\"items\":[]`" + `)) {
		t.Fatalf("expected [] items in empty state, got %s", emptyRec.Body.String())
	}

	// Missing CSRF header fails closed with 403.
	noCSRFReq := httptest.NewRequest(http.MethodPost, "/api/items", bytes.NewBufferString(` + "`{\"title\":\"nope\"}`" + `))
	noCSRFReq.AddCookie(cookies[0])
	noCSRFRec := httptest.NewRecorder()
	h.ServeHTTP(noCSRFRec, noCSRFReq)
	if noCSRFRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF token, got %d", noCSRFRec.Code)
	}

	// Valid POST succeeds.
	postReq := httptest.NewRequest(http.MethodPost, "/api/items", bytes.NewBufferString(` + "`{\"title\":\"hello\"}`" + `))
	postReq.AddCookie(cookies[0])
	postReq.Header.Set("X-CSRF-Token", loginBody["csrf_token"])
	postRec := httptest.NewRecorder()
	h.ServeHTTP(postRec, postReq)
	if postRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 create, got %d", postRec.Code)
	}

	// Logout revokes session so cookie replay returns 401.
	logoutReq := httptest.NewRequest(http.MethodPost, "/api/logout", nil)
	logoutReq.AddCookie(cookies[0])
	logoutReq.Header.Set("X-CSRF-Token", loginBody["csrf_token"])
	logoutRec := httptest.NewRecorder()
	h.ServeHTTP(logoutRec, logoutReq)
	if logoutRec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 logout, got %d", logoutRec.Code)
	}
	replayReq := httptest.NewRequest(http.MethodGet, "/api/items", nil)
	replayReq.AddCookie(cookies[0])
	replayRec := httptest.NewRecorder()
	h.ServeHTTP(replayRec, replayReq)
	if replayRec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after logout, got %d", replayRec.Code)
	}
}
`,
	},
	"02_rest_api": {
		"orders.go": `package restapi

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"sync"
	"time"
)

type OrderRequest struct {
	CustomerID  string ` + "`json:\"customer_id\"`" + `
	SKU         string ` + "`json:\"sku\"`" + `
	Quantity    int    ` + "`json:\"quantity\"`" + `
	AmountCents int64  ` + "`json:\"amount_cents\"`" + `
}

type Order struct {
	ID          string ` + "`json:\"id\"`" + `
	CustomerID  string ` + "`json:\"customer_id\"`" + `
	SKU         string ` + "`json:\"sku\"`" + `
	Quantity    int    ` + "`json:\"quantity\"`" + `
	AmountCents int64  ` + "`json:\"amount_cents\"`" + `
}

type idemEntry struct {
	fingerprint string
	order       Order
	lastAccess  time.Time
}

type OrderService struct {
	mu          sync.Mutex
	idemOrders  map[string]idemEntry
	orders      []Order
	maxReqs     int
	clientReqs  map[string]int
}

func NewOrderService(maxReqs int) *OrderService {
	if maxReqs <= 0 {
		maxReqs = 100
	}
	return &OrderService{
		idemOrders: map[string]idemEntry{},
		maxReqs:    maxReqs,
		clientReqs: map[string]int{},
	}
}

func (s *OrderService) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/orders", s.handleOrders)
	return mux
}

func (s *OrderService) checkLimit(clientKey string) bool {
	if clientKey == "" {
		clientKey = "anonymous"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.clientReqs[clientKey]++
	return s.clientReqs[clientKey] <= s.maxReqs
}

func requestFingerprint(req OrderRequest) string {
	raw, _ := json.Marshal(req)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func (s *OrderService) handleOrders(w http.ResponseWriter, r *http.Request) {
	clientKey := r.Header.Get("X-Client-ID")
	if clientKey == "" {
		clientKey = r.RemoteAddr
	}
	if !s.checkLimit(clientKey) {
		w.Header().Set("Retry-After", "60")
		http.Error(w, "too many requests", http.StatusTooManyRequests)
		return
	}
	switch r.Method {
	case http.MethodPost:
		var req OrderRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.CustomerID == "" || req.SKU == "" || req.Quantity <= 0 || req.AmountCents <= 0 {
			http.Error(w, "invalid order", http.StatusBadRequest)
			return
		}
		key := r.Header.Get("Idempotency-Key")
		fp := requestFingerprint(req)

		s.mu.Lock()
		if key != "" {
			if entry, ok := s.idemOrders[key]; ok {
				if entry.fingerprint != fp {
					s.mu.Unlock()
					http.Error(w, "idempotency key payload conflict", http.StatusConflict)
					return
				}
				entry.lastAccess = time.Now()
				s.idemOrders[key] = entry
				s.mu.Unlock()
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(entry.order)
				return
			}
		}

		order := Order{
			ID:          fmt.Sprintf("ord_%d", len(s.orders)+1),
			CustomerID:  req.CustomerID,
			SKU:         req.SKU,
			Quantity:    req.Quantity,
			AmountCents: req.AmountCents,
		}
		s.orders = append(s.orders, order)
		if key != "" {
			s.idemOrders[key] = idemEntry{fingerprint: fp, order: order, lastAccess: time.Now()}
		}
		s.mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(order)
	case http.MethodGet:
		cursor, _ := strconv.Atoi(r.URL.Query().Get("cursor"))
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		if limit <= 0 || limit > 50 {
			limit = 20
		}
		s.mu.Lock()
		total := len(s.orders)
		if cursor < 0 || cursor > total {
			cursor = total
		}
		end := cursor + limit
		if end > total {
			end = total
		}
		page := make([]Order, end-cursor)
		copy(page, s.orders[cursor:end])
		s.mu.Unlock()
		next := ""
		if end < total {
			next = strconv.Itoa(end)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"orders": page, "next_cursor": next})
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}
`,
		"orders_test.go": `package restapi

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
)

func TestIdempotentOrderValidationConflictAndRateLimit(t *testing.T) {
	svc := NewOrderService(2)
	h := svc.Routes()

	body := ` + "`{\"customer_id\":\"c1\",\"sku\":\"widget\",\"quantity\":2,\"amount_cents\":500}`" + `
	r1 := httptest.NewRequest(http.MethodPost, "/v1/orders", bytes.NewBufferString(body))
	r1.Header.Set("Idempotency-Key", "k-1")
	r1.Header.Set("X-Client-ID", "client-a")
	w1 := httptest.NewRecorder()
	h.ServeHTTP(w1, r1)
	if w1.Code != http.StatusCreated {
		t.Fatalf("expected 201, got %d", w1.Code)
	}
	var o1 Order
	_ = json.Unmarshal(w1.Body.Bytes(), &o1)

	// Payload mismatch on same key returns 409 Conflict.
	diffBody := ` + "`{\"customer_id\":\"c1\",\"sku\":\"widget\",\"quantity\":5,\"amount_cents\":999}`" + `
	rc := httptest.NewRequest(http.MethodPost, "/v1/orders", bytes.NewBufferString(diffBody))
	rc.Header.Set("Idempotency-Key", "k-1")
	rc.Header.Set("X-Client-ID", "client-a")
	wc := httptest.NewRecorder()
	h.ServeHTTP(wc, rc)
	if wc.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict, got %d", wc.Code)
	}

	// Client-a 3rd request hits 429 with Retry-After, while client-b remains unthrottled.
	rlReq := httptest.NewRequest(http.MethodGet, "/v1/orders", nil)
	rlReq.Header.Set("X-Client-ID", "client-a")
	rlRec := httptest.NewRecorder()
	h.ServeHTTP(rlRec, rlReq)
	if rlRec.Code != http.StatusTooManyRequests || rlRec.Header().Get("Retry-After") == "" {
		t.Fatalf("expected 429 with Retry-After, got code=%d retry-after=%q", rlRec.Code, rlRec.Header().Get("Retry-After"))
	}

	bReq := httptest.NewRequest(http.MethodGet, "/v1/orders", nil)
	bReq.Header.Set("X-Client-ID", "client-b")
	bRec := httptest.NewRecorder()
	h.ServeHTTP(bRec, bReq)
	if bRec.Code != http.StatusOK {
		t.Fatalf("expected client-b isolated 200 OK, got %d", bRec.Code)
	}

	// Concurrent identical idempotency retries create exactly 1 order and reject invalid amounts.
	svcConc := NewOrderService(100)
	hc := svcConc.Routes()
	badReq := httptest.NewRequest(http.MethodPost, "/v1/orders", bytes.NewBufferString(` + "`{\"customer_id\":\"c1\",\"sku\":\"x\",\"quantity\":-1,\"amount_cents\":10}`" + `))
	badRec := httptest.NewRecorder()
	hc.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on negative quantity, got %d", badRec.Code)
	}

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			req := httptest.NewRequest(http.MethodPost, "/v1/orders", bytes.NewBufferString(body))
			req.Header.Set("Idempotency-Key", "race-k")
			rec := httptest.NewRecorder()
			hc.ServeHTTP(rec, req)
		}()
	}
	wg.Wait()
	if len(svcConc.orders) != 1 {
		t.Fatalf("expected 1 order under concurrent retries, got %d", len(svcConc.orders))
	}
}
`,
	},
	"03_cli_app": {
		"cli.go": `package cliapp

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

type ExportConfig struct {
	Endpoint string ` + "`json:\"endpoint\"`" + `
	APIKey   string ` + "`json:\"api_key\"`" + `
}

func maskSecret(v string) string {
	if len(v) <= 4 {
		return "****"
	}
	return "****" + v[len(v)-4:]
}

func atomicWriteFile(dst string, data []byte) error {
	dir := filepath.Dir(dst)
	tmp, err := os.CreateTemp(dir, ".cliapp-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, dst); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func Run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cliapp", flag.ContinueOnError)
	fs.SetOutput(stderr)

	outPath := fs.String("out", "", "destination file path")
	endpoint := fs.String("endpoint", "https://api.example.com", "service endpoint")
	apiKey := fs.String("api-key", "", "service credential")
	verbose := fs.Bool("verbose", false, "enable diagnostic logging")
	force := fs.Bool("force", false, "overwrite existing destination file")

	if len(args) == 0 || args[0] != "export" {
		fmt.Fprintln(stderr, "usage: cliapp export --out <path>")
		return 2
	}
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	if *outPath == "" || *apiKey == "" {
		fmt.Fprintln(stderr, "missing required --out or --api-key")
		return 2
	}
	if !*force {
		if _, err := os.Stat(*outPath); err == nil {
			fmt.Fprintf(stderr, "destination %s already exists (pass --force to overwrite)\n", *outPath)
			return 2
		}
	}

	if *verbose {
		fmt.Fprintf(stderr, "exporting config endpoint=%s api_key=%s out=%s\n", *endpoint, maskSecret(*apiKey), *outPath)
	}

	payload, err := json.MarshalIndent(ExportConfig{
		Endpoint: *endpoint,
		APIKey:   *apiKey,
	}, "", "  ")
	if err != nil {
		fmt.Fprintf(stderr, "marshal config: %v\n", err)
		return 3
	}

	if err := atomicWriteFile(*outPath, payload); err != nil {
		fmt.Fprintf(stderr, "write config: %v\n", err)
		return 3
	}
	fmt.Fprintf(stdout, "exported %s\n", *outPath)
	return 0
}
`,
		"cli_test.go": `package cliapp

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExportAtomicExitCodesForceAndRedaction(t *testing.T) {
	dir := t.TempDir()
	outPath := filepath.Join(dir, "config.json")
	var stdout, stderr bytes.Buffer

	if code := Run([]string{"export", "--out", outPath}, &stdout, &stderr); code != 2 {
		t.Fatalf("expected validation exit code 2, got %d", code)
	}

	stderr.Reset()
	code := Run([]string{"export", "--out", outPath, "--api-key", "sk-demo-12345", "--verbose"}, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("expected exit 0, got %d (%s)", code, stderr.String())
	}
	if strings.Contains(stderr.String(), "sk-demo-12345") {
		t.Fatalf("verbose log leaked raw secret: %s", stderr.String())
	}

	raw, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatalf("read exported file: %v", err)
	}
	var cfg ExportConfig
	if err := json.Unmarshal(raw, &cfg); err != nil || cfg.APIKey != "sk-demo-12345" {
		t.Fatalf("unexpected config: %+v err=%v", cfg, err)
	}

	// Refuses overwrite without --force.
	if code := Run([]string{"export", "--out", outPath, "--api-key", "sk-new-99999"}, &stdout, &stderr); code != 2 {
		t.Fatalf("expected exit code 2 without --force, got %d", code)
	}
	if code := Run([]string{"export", "--out", outPath, "--api-key", "sk-new-99999", "--force"}, &stdout, &stderr); code != 0 {
		t.Fatalf("expected exit code 0 with --force, got %d", code)
	}
}
`,
	},
	"04_mcp_server": {
		"server.go": `package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"sync"
)

type ToolHandler func(ctx context.Context, args map[string]any) (any, error)

type ToolSpec struct {
	Name     string
	Required []string
	Allowed  []string
	Handler  ToolHandler
}

type RPCRequest struct {
	ID     int             ` + "`json:\"id\"`" + `
	Method string          ` + "`json:\"method\"`" + `
	Name   string          ` + "`json:\"name\"`" + `
	Params json.RawMessage ` + "`json:\"params\"`" + `
}

type RPCError struct {
	Code    int    ` + "`json:\"code\"`" + `
	Message string ` + "`json:\"message\"`" + `
}

type RPCResponse struct {
	ID     int       ` + "`json:\"id\"`" + `
	Result any       ` + "`json:\"result,omitempty\"`" + `
	Error  *RPCError ` + "`json:\"error,omitempty\"`" + `
}

type Dispatcher struct {
	mu    sync.RWMutex
	tools map[string]ToolSpec
}

func NewDispatcher() *Dispatcher {
	return &Dispatcher{tools: map[string]ToolSpec{}}
}

func (d *Dispatcher) Register(spec ToolSpec) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.tools[spec.Name] = spec
}

func (d *Dispatcher) Call(ctx context.Context, req RPCRequest) (resp RPCResponse) {
	if req.Method != "tools/call" {
		return RPCResponse{ID: req.ID, Error: &RPCError{Code: -32601, Message: "method not found"}}
	}
	if err := ctx.Err(); err != nil {
		return RPCResponse{ID: req.ID, Error: &RPCError{Code: -32000, Message: err.Error()}}
	}

	d.mu.RLock()
	spec, ok := d.tools[req.Name]
	d.mu.RUnlock()
	if !ok {
		return RPCResponse{ID: req.ID, Error: &RPCError{Code: -32601, Message: "unknown tool"}}
	}

	args := map[string]any{}
	if len(req.Params) > 0 {
		if err := json.Unmarshal(req.Params, &args); err != nil {
			return RPCResponse{ID: req.ID, Error: &RPCError{Code: -32602, Message: "invalid params json"}}
		}
	}

	for _, reqField := range spec.Required {
		val, exists := args[reqField]
		if !exists || val == nil {
			return RPCResponse{ID: req.ID, Error: &RPCError{Code: -32602, Message: fmt.Sprintf("missing required param %q", reqField)}}
		}
	}

	if len(spec.Allowed) > 0 || len(spec.Required) > 0 {
		allowed := map[string]bool{}
		for _, k := range spec.Required {
			allowed[k] = true
		}
		for _, k := range spec.Allowed {
			allowed[k] = true
		}
		for k := range args {
			if !allowed[k] {
				return RPCResponse{ID: req.ID, Error: &RPCError{Code: -32602, Message: fmt.Sprintf("unexpected param %q", k)}}
			}
		}
	}

	defer func() {
		if r := recover(); r != nil {
			resp = RPCResponse{
				ID:    req.ID,
				Error: &RPCError{Code: -32603, Message: fmt.Sprintf("internal tool panic recovered: %v", r)},
			}
		}
	}()

	res, err := spec.Handler(ctx, args)
	if err != nil {
		return RPCResponse{ID: req.ID, Error: &RPCError{Code: -32603, Message: err.Error()}}
	}
	return RPCResponse{ID: req.ID, Result: res}
}

func SlowWorkTool(ctx context.Context, args map[string]any) (any, error) {
	steps := 3
	acc := 0
	for i := 0; i < steps; i++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		acc += i
	}
	return map[string]any{"steps": acc}, nil
}
`,
		"server_test.go": `package mcpserver

import (
	"context"
	"encoding/json"
	"testing"
)

func TestDispatchValidationCancellationAndPanicIsolation(t *testing.T) {
	d := NewDispatcher()
	d.Register(ToolSpec{
		Name:     "echo",
		Required: []string{"text"},
		Allowed:  []string{"text"},
		Handler: func(ctx context.Context, args map[string]any) (any, error) {
			return map[string]any{"echo": args["text"]}, nil
		},
	})
	d.Register(ToolSpec{
		Name: "panicky",
		Handler: func(ctx context.Context, args map[string]any) (any, error) {
			panic("boom")
		},
	})
	d.Register(ToolSpec{Name: "slow", Handler: SlowWorkTool})

	okResp := d.Call(context.Background(), RPCRequest{
		ID:     1,
		Method: "tools/call",
		Name:   "echo",
		Params: json.RawMessage(` + "`{\"text\":\"hello\"}`" + `),
	})
	if okResp.Error != nil {
		t.Fatalf("unexpected error: %+v", okResp.Error)
	}

	// Missing required field -> -32602.
	missResp := d.Call(context.Background(), RPCRequest{ID: 2, Method: "tools/call", Name: "echo", Params: json.RawMessage(` + "`{}`" + `)})
	if missResp.Error == nil || missResp.Error.Code != -32602 {
		t.Fatalf("expected -32602 for missing field, got %+v", missResp)
	}

	// Unexpected field -> -32602.
	extraResp := d.Call(context.Background(), RPCRequest{ID: 3, Method: "tools/call", Name: "echo", Params: json.RawMessage(` + "`{\"text\":\"ok\",\"bogus\":1}`" + `)})
	if extraResp.Error == nil || extraResp.Error.Code != -32602 {
		t.Fatalf("expected -32602 for unexpected field, got %+v", extraResp)
	}

	// Panic isolation -> -32603 without crashing process.
	panicResp := d.Call(context.Background(), RPCRequest{ID: 4, Method: "tools/call", Name: "panicky"})
	if panicResp.Error == nil || panicResp.Error.Code != -32603 {
		t.Fatalf("expected -32603 on recovered panic, got %+v", panicResp)
	}

	// Cancelled context aborts SlowWorkTool cleanly.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := SlowWorkTool(ctx, nil); err == nil {
		t.Fatal("expected SlowWorkTool to respect cancelled ctx")
	}
}
`,
	},
	"05_sdk": {
		"client.go": `package sdk

import (
	"context"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"
)

type TokenRefreshFunc func(ctx context.Context) (token string, expiresIn time.Duration, err error)

type Client struct {
	baseURL    string
	httpClient *http.Client
	refreshFn  TokenRefreshFunc
	maxRetries int
	baseDelay  time.Duration

	mu        sync.Mutex
	token     string
	expiresAt time.Time
}

func NewClient(baseURL string, refreshFn TokenRefreshFunc) *Client {
	return &Client{
		baseURL:    baseURL,
		httpClient: &http.Client{Timeout: 10 * time.Second},
		refreshFn:  refreshFn,
		maxRetries: 2,
		baseDelay:  10 * time.Millisecond,
	}
}

func (c *Client) ensureToken(ctx context.Context) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.token != "" && time.Now().Before(c.expiresAt) {
		return c.token, nil
	}
	if c.refreshFn == nil {
		return "", errors.New("missing token refresh func")
	}
	tok, ttl, err := c.refreshFn(ctx)
	if err != nil {
		return "", err
	}
	c.token = tok
	c.expiresAt = time.Now().Add(ttl)
	return tok, nil
}

func isRetryableRequest(method string, headers map[string]string, statusCode int) bool {
	if statusCode > 0 && statusCode < 500 && statusCode != http.StatusTooManyRequests {
		return false
	}
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPut, http.MethodDelete, http.MethodOptions:
		return true
	case http.MethodPost, http.MethodPatch:
		return headers != nil && headers["Idempotency-Key"] != ""
	default:
		return false
	}
}

func (c *Client) Do(ctx context.Context, method, path string, headers map[string]string) (int, []byte, error) {
	var lastErr error
	for attempt := 0; attempt <= c.maxRetries; attempt++ {
		if err := ctx.Err(); err != nil {
			return 0, nil, err
		}
		tok, err := c.ensureToken(ctx)
		if err != nil {
			return 0, nil, err
		}
		req, err := http.NewRequestWithContext(ctx, method, c.baseURL+path, nil)
		if err != nil {
			return 0, nil, err
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		req.Header.Set("Authorization", "Bearer "+tok)

		resp, err := c.httpClient.Do(req)
		if err == nil {
			body, rerr := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if rerr != nil {
				lastErr = rerr
			} else if resp.StatusCode < 400 {
				return resp.StatusCode, body, nil
			} else {
				lastErr = errors.New(resp.Status)
				if !isRetryableRequest(method, headers, resp.StatusCode) {
					return resp.StatusCode, body, lastErr
				}
			}
		} else {
			lastErr = err
			if !isRetryableRequest(method, headers, 0) {
				return 0, nil, lastErr
			}
		}

		if attempt < c.maxRetries {
			timer := time.NewTimer(c.baseDelay << attempt)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				return 0, nil, ctx.Err()
			}
		}
	}
	return 0, nil, lastErr
}
`,
		"client_test.go": `package sdk

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRetryIdempotencyAndSingleFlightTokenRefresh(t *testing.T) {
	var getHits, postHits, badHits, refreshes atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/ping":
			if getHits.Add(1) == 1 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			_, _ = w.Write([]byte("ok"))
		case "/v1/mutate":
			postHits.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
		case "/v1/bad":
			badHits.Add(1)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer srv.Close()

	cli := NewClient(srv.URL, func(ctx context.Context) (string, time.Duration, error) {
		refreshes.Add(1)
		return "tok-1", time.Minute, nil
	})
	if cli.httpClient.Timeout <= 0 {
		t.Fatal("expected positive default http timeout")
	}

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			code, _, err := cli.Do(context.Background(), http.MethodGet, "/v1/ping", nil)
			if err != nil || code != http.StatusOK {
				t.Errorf("expected 200 ok, got code=%d err=%v", code, err)
			}
		}()
	}
	wg.Wait()
	if refreshes.Load() != 1 {
		t.Fatalf("expected single-flight token refresh=1, got %d", refreshes.Load())
	}

	// Unkeyed POST must not retry on 503.
	_, _, _ = cli.Do(context.Background(), http.MethodPost, "/v1/mutate", nil)
	if postHits.Load() != 1 {
		t.Fatalf("expected unkeyed POST to run once without retry, got %d", postHits.Load())
	}

	// 400 Bad Request must not retry.
	_, _, _ = cli.Do(context.Background(), http.MethodGet, "/v1/bad", nil)
	if badHits.Load() != 1 {
		t.Fatalf("expected 400 Bad Request to run once without retry, got %d", badHits.Load())
	}
}
`,
	},
	"06_background_jobs": {
		"worker.go": `package bgjobs

import (
	"context"
	"errors"
	"sync"
)

var (
	ErrQueueClosed = errors.New("queue closed")
	ErrQueueFull   = errors.New("queue full")
)

type Job struct {
	ID      string
	Payload string
}

type DeadLetter struct {
	Job      Job
	Attempts int
	Reason   string
}

type Handler func(ctx context.Context, job Job) error

type Queue struct {
	mu          sync.RWMutex
	closed      bool
	ch          chan Job
	maxAttempts int
	handler     Handler
	wg          sync.WaitGroup
	seen        map[string]bool
	deadLetters []DeadLetter
	cancel      context.CancelFunc
	baseCtx     context.Context
}

func NewQueue(workers, capacity, maxAttempts int, handler Handler) *Queue {
	if workers <= 0 {
		workers = 2
	}
	if capacity <= 0 {
		capacity = 16
	}
	if maxAttempts <= 0 {
		maxAttempts = 3
	}
	ctx, cancel := context.WithCancel(context.Background())
	q := &Queue{
		ch:          make(chan Job, capacity),
		maxAttempts: maxAttempts,
		handler:     handler,
		seen:        map[string]bool{},
		cancel:      cancel,
		baseCtx:     ctx,
	}
	for i := 0; i < workers; i++ {
		q.wg.Add(1)
		go q.worker()
	}
	return q
}

func (q *Queue) Enqueue(job Job) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.closed {
		return ErrQueueClosed
	}
	if job.ID != "" && q.seen[job.ID] {
		return nil
	}
	select {
	case q.ch <- job:
		if job.ID != "" {
			q.seen[job.ID] = true
		}
		return nil
	default:
		return ErrQueueFull
	}
}

func (q *Queue) DeadLetters() []DeadLetter {
	q.mu.RLock()
	defer q.mu.RUnlock()
	out := make([]DeadLetter, len(q.deadLetters))
	copy(out, q.deadLetters)
	return out
}

func (q *Queue) worker() {
	defer q.wg.Done()
	for job := range q.ch {
		var lastErr error
		succeeded := false
		attempts := 0
		for attempt := 1; attempt <= q.maxAttempts; attempt++ {
			attempts = attempt
			lastErr = q.handler(q.baseCtx, job)
			if lastErr == nil {
				succeeded = true
				break
			}
		}
		if !succeeded {
			reason := "unknown error"
			if lastErr != nil {
				reason = lastErr.Error()
			}
			q.mu.Lock()
			q.deadLetters = append(q.deadLetters, DeadLetter{
				Job:      job,
				Attempts: attempts,
				Reason:   reason,
			})
			q.mu.Unlock()
		}
	}
}

func (q *Queue) Shutdown(ctx context.Context) error {
	q.mu.Lock()
	if !q.closed {
		q.closed = true
		close(q.ch)
	}
	q.mu.Unlock()

	done := make(chan struct{})
	go func() {
		q.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		q.cancel()
		return nil
	case <-ctx.Done():
		q.cancel()
		return ctx.Err()
	}
}
`,
		"worker_test.go": `package bgjobs

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

func TestQueueDedupDLQAndGracefulShutdown(t *testing.T) {
	var okRuns atomic.Int32
	var failRuns atomic.Int32
	q := NewQueue(2, 8, 3, func(ctx context.Context, job Job) error {
		if job.ID == "bad" {
			failRuns.Add(1)
			return errors.New("boom")
		}
		okRuns.Add(1)
		return nil
	})
	if err := q.Enqueue(Job{ID: "job-1", Payload: "a"}); err != nil {
		t.Fatalf("Enqueue 1: %v", err)
	}
	// Duplicate enqueue must deduplicate idempotently.
	if err := q.Enqueue(Job{ID: "job-1", Payload: "a"}); err != nil {
		t.Fatalf("Enqueue duplicate: %v", err)
	}
	if err := q.Enqueue(Job{ID: "bad", Payload: "b"}); err != nil {
		t.Fatalf("Enqueue bad: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := q.Shutdown(ctx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	if okRuns.Load() != 1 {
		t.Fatalf("expected deduplicated job-1 to run once, got %d", okRuns.Load())
	}
	if failRuns.Load() != 3 {
		t.Fatalf("expected bad job to attempt maxAttempts=3 times, got %d", failRuns.Load())
	}
	dlq := q.DeadLetters()
	if len(dlq) != 1 || dlq[0].Job.ID != "bad" || dlq[0].Attempts != 3 {
		t.Fatalf("expected 1 dead-letter entry for bad job, got %+v", dlq)
	}
}
`,
	},
	"07_data_processing": {
		"pipeline.go": `package pipeline

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"sync"
)

type Record struct {
	Seq   int    ` + "`json:\"seq\"`" + `
	ID    string ` + "`json:\"id\"`" + `
	Value int    ` + "`json:\"value\"`" + `
}

type QuarantineRecord struct {
	Line   int
	Raw    string
	Reason string
}

type SinkFunc func(ctx context.Context, batch []Record) error

type Pipeline struct {
	batchSize   int
	maxWorkers  int
	checkpoint  int
	mu          sync.Mutex
	quarantined []QuarantineRecord
}

func NewPipeline(batchSize int) *Pipeline {
	if batchSize <= 0 {
		batchSize = 4
	}
	return &Pipeline{batchSize: batchSize, maxWorkers: 2}
}

func (p *Pipeline) SetCheckpoint(seq int) {
	p.mu.Lock()
	p.checkpoint = seq
	p.mu.Unlock()
}

func (p *Pipeline) Checkpoint() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.checkpoint
}

func (p *Pipeline) Quarantined() []QuarantineRecord {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]QuarantineRecord, len(p.quarantined))
	copy(out, p.quarantined)
	return out
}

func (p *Pipeline) Process(ctx context.Context, r io.Reader, sink SinkFunc) (int, error) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	sem := make(chan struct{}, p.maxWorkers)
	var (
		wg        sync.WaitGroup
		delivered int
		batch     []Record
		lineNum   int
		firstErr  error
	)

	flush := func(b []Record) {
		if len(b) == 0 {
			return
		}
		sem <- struct{}{}
		wg.Add(1)
		go func(items []Record) {
			defer wg.Done()
			defer func() { <-sem }()
			if err := sink(ctx, items); err != nil {
				p.mu.Lock()
				if firstErr == nil {
					firstErr = err
				}
				p.mu.Unlock()
				return
			}
			maxSeq := items[len(items)-1].Seq
			p.mu.Lock()
			delivered += len(items)
			if maxSeq > p.checkpoint {
				p.checkpoint = maxSeq
			}
			p.mu.Unlock()
		}(b)
	}

	resumeSeq := p.Checkpoint()
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			wg.Wait()
			return delivered, err
		}
		lineNum++
		raw := scanner.Bytes()
		var rec Record
		if err := json.Unmarshal(raw, &rec); err != nil {
			p.mu.Lock()
			p.quarantined = append(p.quarantined, QuarantineRecord{Line: lineNum, Raw: string(raw), Reason: err.Error()})
			p.mu.Unlock()
			continue
		}
		if rec.ID == "" || rec.Value < 0 {
			p.mu.Lock()
			p.quarantined = append(p.quarantined, QuarantineRecord{Line: lineNum, Raw: string(raw), Reason: "invalid id or negative value"})
			p.mu.Unlock()
			continue
		}
		if rec.Seq <= resumeSeq {
			continue
		}
		batch = append(batch, rec)
		if len(batch) >= p.batchSize {
			flush(batch)
			batch = nil
		}
	}
	if err := scanner.Err(); err != nil {
		wg.Wait()
		return delivered, err
	}
	if len(batch) > 0 {
		flush(batch)
	}
	wg.Wait()
	if firstErr != nil {
		return delivered, firstErr
	}
	return delivered, nil
}
`,
		"pipeline_test.go": `package pipeline

import (
	"bytes"
	"context"
	"sync"
	"testing"
)

func TestStreamingPartialBatchQuarantineAndCheckpointResume(t *testing.T) {
	input := ` + "`" + `{"seq":1,"id":"a","value":10}
{"seq":2,"id":"b","value":20}
not-json
{"seq":3,"id":"c","value":-5}
{"seq":4,"id":"d","value":30}
` + "`" + `
	var mu sync.Mutex
	var got []int
	p := NewPipeline(2)
	p.SetCheckpoint(1) // Resume after seq 1.

	n, err := p.Process(context.Background(), bytes.NewBufferString(input), func(ctx context.Context, batch []Record) error {
		mu.Lock()
		for _, r := range batch {
			got = append(got, r.Seq)
		}
		mu.Unlock()
		return nil
	})
	if err != nil || n != 2 || len(got) != 2 {
		t.Fatalf("expected 2 non-skipped valid records (including partial EOF batch), got n=%d got=%v err=%v", n, got, err)
	}
	q := p.Quarantined()
	if len(q) != 2 {
		t.Fatalf("expected 2 quarantined rows, got %+v", q)
	}
	if p.Checkpoint() != 4 {
		t.Fatalf("expected checkpoint updated to 4, got %d", p.Checkpoint())
	}
}
`,
	},
}
