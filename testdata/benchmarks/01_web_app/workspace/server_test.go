package webapp

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestLoginAndCreateItem(t *testing.T) {
	srv := NewServer(false)
	h := srv.Routes()

	loginReq := httptest.NewRequest(http.MethodPost, "/api/login", bytes.NewBufferString(`{"username":"alice","password":"secret-pass"}`))
	loginRec := httptest.NewRecorder()
	h.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusOK {
		t.Fatalf("expected 200 login, got %d", loginRec.Code)
	}
	cookies := loginRec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("expected session_id cookie")
	}
	var loginBody map[string]string
	if err := json.Unmarshal(loginRec.Body.Bytes(), &loginBody); err != nil {
		t.Fatalf("decode login body: %v", err)
	}

	postReq := httptest.NewRequest(http.MethodPost, "/api/items", bytes.NewBufferString(`{"title":"hello"}`))
	postReq.AddCookie(cookies[0])
	postReq.Header.Set("X-CSRF-Token", loginBody["csrf_token"])
	postRec := httptest.NewRecorder()
	h.ServeHTTP(postRec, postReq)
	if postRec.Code != http.StatusCreated {
		t.Fatalf("expected 201 create, got %d", postRec.Code)
	}

	getReq := httptest.NewRequest(http.MethodGet, "/api/items", nil)
	getReq.AddCookie(cookies[0])
	getRec := httptest.NewRecorder()
	h.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("expected 200 list, got %d", getRec.Code)
	}
}
