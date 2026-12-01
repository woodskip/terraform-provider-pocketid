package pocketid

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestNewRefusesUnsafeBaseURL(t *testing.T) {
	for _, u := range []string{"", "http://auth.example.com", "https://auth.example.com/api", "https://u:p@auth.example.com", "ftp://x", "https://h?x=1"} {
		if _, err := New(u, "key-0123456789abcdef", "t", 0); err == nil {
			t.Errorf("%q: want error", u)
		}
	}
	for _, u := range []string{"https://auth.example.com", "https://auth.example.com/", "http://localhost:1411", "http://127.0.0.1:1411"} {
		if _, err := New(u, "key-0123456789abcdef", "t", 0); err != nil {
			t.Errorf("%q: %v", u, err)
		}
	}
	if _, err := New("https://auth.example.com", "", "t", 0); err == nil {
		t.Error("empty key accepted")
	}
}

func TestSendsKeyAndClassifiesNotFound(t *testing.T) {
	var gotKey, gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotKey, gotPath = r.Header.Get("X-API-Key"), r.URL.EscapedPath()
		w.WriteHeader(404)
		_, _ = w.Write([]byte(`{"error":"OIDC client not found","code":"not_found"}`))
	}))
	defer srv.Close()
	c, _ := New("http://127.0.0.1:"+strings.Split(srv.URL, ":")[2], "k-0123456789abcdef", "t", 0)
	_, err := c.GetClient(context.Background(), "a/b")
	if !IsNotFound(err) {
		t.Fatalf("want not found, got %v", err)
	}
	if gotKey != "k-0123456789abcdef" || gotPath != "/api/oidc/clients/a%2Fb" {
		t.Fatalf("key %q path %q", gotKey, gotPath)
	}
	if strings.Contains(err.Error(), "k-0123456789abcdef") {
		t.Fatal("API key leaked into error")
	}
	if err := c.DeleteClient(context.Background(), "x"); err != nil {
		t.Fatalf("delete of missing client must succeed: %v", err)
	}
	if err := c.DeleteSecret(context.Background(), "x", "y"); err != nil {
		t.Fatalf("delete of missing secret must succeed: %v", err)
	}
}

func TestRefusesRedirect(t *testing.T) {
	srv := httptest.NewServer(http.RedirectHandler("https://elsewhere.example/", http.StatusFound))
	defer srv.Close()
	c, _ := New("http://127.0.0.1:"+strings.Split(srv.URL, ":")[2], "k-0123456789abcdef", "t", 0)
	if _, err := c.GetClient(context.Background(), "x"); err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("want redirect refusal, got %v", err)
	}
}

func TestUpdateNeverSendsSecrets(t *testing.T) {
	b := updateBody(OIDCClient{ID: "x", Name: "X", Credentials: &Creds{Secrets: []Secret{{ID: "s", Value: "leak-me-0123456789"}}}})
	if _, ok := b["credentials"].(map[string]any); !ok || len(b["credentials"].(map[string]any)) != 0 {
		t.Fatalf("credentials must be an empty object, got %#v", b["credentials"])
	}
	if b["callbackURLs"] == nil || b["logoutCallbackURLs"] == nil {
		t.Fatal("nil URL lists must be sent as []")
	}
}
