// Package pocketid is a minimal client for the Pocket ID admin API.
//
// It covers only what the provider manages: OIDC clients and their secrets.
// Only the Go standard library is used. Behaviour was checked against Pocket
// ID v2.19.3 (backend/internal/controller/oidc_controller.go):
//
//   - The API key is sent in the X-API-Key header.
//   - A missing client or secret answers 404 with code "not_found".
//   - A secret's value is returned only once, when it is created.
package pocketid

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	DefaultTimeout   = 30 * time.Second
	maxResponseBytes = 4 << 20
	maxDetailBytes   = 256
)

// errRedirect: Go copies X-API-Key onto redirected requests, even across hosts.
var errRedirect = errors.New("Pocket ID redirected the request; refusing to follow (set base_url to the final URL)")

// Client talks to one Pocket ID instance.
type Client struct {
	base      string
	key       string
	userAgent string
	http      *http.Client
}

// APIError is a non-2xx answer.
type APIError struct {
	Status  int
	Code    string
	Message string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("Pocket ID API error (HTTP %d, %s): %s", e.Status, e.Code, e.Message)
}

// IsNotFound reports whether err is Pocket ID's 404.
func IsNotFound(err error) bool {
	var a *APIError
	return errors.As(err, &a) && a.Status == http.StatusNotFound
}

// New returns a client. baseURL must be https, except for loopback hosts.
func New(baseURL, apiKey, version string, timeout time.Duration) (*Client, error) {
	baseURL = strings.TrimRight(baseURL, "/")
	u, err := url.Parse(baseURL)
	if err != nil || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.User != nil ||
		(u.Scheme != "https" && (u.Scheme != "http" || !loopback(u.Hostname()))) {
		return nil, errors.New("base_url must be an https:// origin with no path; http:// is allowed only for loopback hosts")
	}
	if apiKey == "" {
		return nil, errors.New("api_token is required")
	}
	if timeout <= 0 {
		timeout = DefaultTimeout
	}
	if version == "" {
		version = "dev"
	}
	return &Client{
		base: baseURL, key: apiKey, userAgent: "tofu-provider-pocketid/" + version,
		http: &http.Client{Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return errRedirect }},
	}, nil
}

func loopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (c *Client) do(ctx context.Context, method, p string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return fmt.Errorf("encode request: %w", err)
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+p, body)
	if err != nil {
		return err
	}
	req.Header.Set("X-API-Key", c.key)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.userAgent)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return err
	}
	if len(raw) > maxResponseBytes {
		return errors.New("Pocket ID response too large")
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		var e struct {
			Error string `json:"error"`
			Code  string `json:"code"`
		}
		_ = json.Unmarshal(raw, &e)
		return &APIError{Status: resp.StatusCode, Code: clip(e.Code), Message: clip(e.Error)}
	}
	if out == nil || len(raw) == 0 {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("decode Pocket ID response: %w", err)
	}
	return nil
}

func clip(s string) string {
	if len(s) > maxDetailBytes {
		return s[:maxDetailBytes] + "…"
	}
	return s
}

// OIDCClient is the subset of Pocket ID's client the provider manages.
type OIDCClient struct {
	ID                       string   `json:"id,omitempty"`
	Name                     string   `json:"name"`
	CallbackURLs             []string `json:"callbackURLs"`
	LogoutCallbackURLs       []string `json:"logoutCallbackURLs"`
	IsPublic                 bool     `json:"isPublic"`
	PkceEnabled              bool     `json:"pkceEnabled"`
	RequiresReauthentication bool     `json:"requiresReauthentication"`
	LaunchURL                *string  `json:"launchURL"`
	IsGroupRestricted        bool     `json:"isGroupRestricted"`
	AllowedUserGroups        []Group  `json:"allowedUserGroups,omitempty"`
	Credentials              *Creds   `json:"credentials,omitempty"`
	CreatedSecret            *Secret  `json:"createdSecret,omitempty"`
}

// Group is an allowed user group reference.
type Group struct {
	ID string `json:"id"`
}

// Creds holds secret metadata. Pocket ID never returns values here.
type Creds struct {
	Secrets []Secret `json:"secrets"`
}

// Secret is a client secret. Value is set only in a create response.
type Secret struct {
	ID       string `json:"id"`
	Prefix   string `json:"prefix"`
	IsActive bool   `json:"isActive"`
	Value    string `json:"secret,omitempty"`
}

// updateBody is the PUT payload. Pocket ID replaces federated identities with
// the submitted list and ignores submitted secrets, so an empty credentials
// object leaves secrets alone.
func updateBody(c OIDCClient) map[string]any {
	cb := c.CallbackURLs
	if cb == nil {
		cb = []string{}
	}
	lcb := c.LogoutCallbackURLs
	if lcb == nil {
		lcb = []string{}
	}
	return map[string]any{
		"name": c.Name, "callbackURLs": cb, "logoutCallbackURLs": lcb,
		"isPublic": c.IsPublic, "pkceEnabled": c.PkceEnabled,
		"requiresReauthentication": c.RequiresReauthentication, "launchURL": c.LaunchURL,
		"isGroupRestricted": c.IsGroupRestricted, "credentials": map[string]any{},
	}
}

// CreateClient creates a client. On a confidential client Pocket ID may
// auto-create a secret (app setting); the provider revokes it and manages
// secrets explicitly, so the returned CreatedSecret is not kept.
func (c *Client) CreateClient(ctx context.Context, in OIDCClient) (OIDCClient, error) {
	body := updateBody(in)
	body["id"] = in.ID
	var out OIDCClient
	err := c.do(ctx, http.MethodPost, "/api/oidc/clients", body, &out)
	return out, err
}

// GetClient reads a client.
func (c *Client) GetClient(ctx context.Context, id string) (OIDCClient, error) {
	var out OIDCClient
	err := c.do(ctx, http.MethodGet, "/api/oidc/clients/"+url.PathEscape(id), nil, &out)
	return out, err
}

// UpdateClient replaces a client's managed fields.
func (c *Client) UpdateClient(ctx context.Context, in OIDCClient) (OIDCClient, error) {
	var out OIDCClient
	err := c.do(ctx, http.MethodPut, "/api/oidc/clients/"+url.PathEscape(in.ID), updateBody(in), &out)
	return out, err
}

// SetAllowedGroups replaces the allowed user groups.
func (c *Client) SetAllowedGroups(ctx context.Context, id string, groups []string) error {
	if groups == nil {
		groups = []string{}
	}
	return c.do(ctx, http.MethodPut, "/api/oidc/clients/"+url.PathEscape(id)+"/allowed-user-groups", map[string]any{"userGroupIds": groups}, nil)
}

// DeleteClient deletes a client. Already gone counts as deleted.
func (c *Client) DeleteClient(ctx context.Context, id string) error {
	err := c.do(ctx, http.MethodDelete, "/api/oidc/clients/"+url.PathEscape(id), nil, nil)
	if IsNotFound(err) {
		return nil
	}
	return err
}

// CreateSecret adds a secret. An empty value lets Pocket ID generate one.
func (c *Client) CreateSecret(ctx context.Context, clientID, value string) (Secret, error) {
	body := map[string]any{}
	if value != "" {
		body["secret"] = value
	}
	var out Secret
	err := c.do(ctx, http.MethodPost, "/api/oidc/clients/"+url.PathEscape(clientID)+"/secrets", body, &out)
	return out, err
}

// ListSecrets returns secret metadata (never values).
func (c *Client) ListSecrets(ctx context.Context, clientID string) ([]Secret, error) {
	var out []Secret
	err := c.do(ctx, http.MethodGet, "/api/oidc/clients/"+url.PathEscape(clientID)+"/secrets", nil, &out)
	return out, err
}

// DeleteSecret revokes a secret. Already gone counts as revoked.
func (c *Client) DeleteSecret(ctx context.Context, clientID, secretID string) error {
	err := c.do(ctx, http.MethodDelete, "/api/oidc/clients/"+url.PathEscape(clientID)+"/secrets/"+url.PathEscape(secretID), nil, nil)
	if IsNotFound(err) {
		return nil
	}
	return err
}
