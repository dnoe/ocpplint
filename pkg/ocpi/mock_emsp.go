package ocpi

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// CapturedEvent records an inbound OCPI push or callback received by MockEMSP.
type CapturedEvent struct {
	Timestamp time.Time       `json:"timestamp"`
	Method    string          `json:"method"`
	Path      string          `json:"path"`
	Module    string          `json:"module"`
	Valid     bool            `json:"valid"`
	Report    Report          `json:"report"`
	Payload   json.RawMessage `json:"payload,omitempty"`
}

// MockEMSPConfig configures a reusable OCPI 2.2.1 mock eMSP HTTP server/client.
type MockEMSPConfig struct {
	PublicURL     string
	CountryCode   string
	PartyID       string
	BusinessName  string
	AllowedTokens map[string]bool
	HTTPClient    *http.Client
	MaxCaptures   int
	OnEvent       func(CapturedEvent)
}

// MockEMSP implements OCPI 2.2.1 eMSP receiver endpoints and CPO handshake/command client helpers.
type MockEMSP struct {
	cfg MockEMSPConfig

	mu             sync.Mutex
	inboundToken   string // token expected from CPO (TOKEN_B)
	outboundToken  string // token used when calling CPO (TOKEN_C)
	cpoEndpoints   map[string]string
	captures       []CapturedEvent
	commandResults []CommandResult
}

// NewMockEMSP initializes a MockEMSP with safe defaults.
func NewMockEMSP(cfg MockEMSPConfig) *MockEMSP {
	cfg.PublicURL = strings.TrimRight(strings.TrimSpace(cfg.PublicURL), "/")
	if cfg.PublicURL == "" {
		cfg.PublicURL = "http://127.0.0.1:9090"
	}
	if strings.TrimSpace(cfg.CountryCode) == "" {
		cfg.CountryCode = "US"
	} else {
		cfg.CountryCode = strings.ToUpper(strings.TrimSpace(cfg.CountryCode))
	}
	if strings.TrimSpace(cfg.PartyID) == "" {
		cfg.PartyID = "EMS"
	} else {
		cfg.PartyID = strings.ToUpper(strings.TrimSpace(cfg.PartyID))
	}
	if strings.TrimSpace(cfg.BusinessName) == "" {
		cfg.BusinessName = "ocpplint Mock eMSP"
	}
	if cfg.MaxCaptures <= 0 {
		cfg.MaxCaptures = 256
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	return &MockEMSP{
		cfg:          cfg,
		inboundToken: randomToken("emsp_b_"),
		cpoEndpoints: make(map[string]string),
	}
}

func randomToken(prefix string) string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return prefix + hex.EncodeToString(b[:])
}

// InboundToken returns the TOKEN_B that MockEMSP expects the CPO to send.
func (m *MockEMSP) InboundToken() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.inboundToken
}

// OutboundToken returns the TOKEN_C received from the CPO during registration.
func (m *MockEMSP) OutboundToken() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.outboundToken
}

// Captures returns a copy of captured events.
func (m *MockEMSP) Captures() []CapturedEvent {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]CapturedEvent, len(m.captures))
	copy(out, m.captures)
	return out
}

// CommandResults returns a copy of async CommandResult callbacks received.
func (m *MockEMSP) CommandResults() []CommandResult {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]CommandResult, len(m.commandResults))
	copy(out, m.commandResults)
	return out
}

// EndpointURL returns a discovered CPO endpoint URL for the given identifier.
func (m *MockEMSP) EndpointURL(identifier string) string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cpoEndpoints[strings.ToLower(identifier)]
}

func (m *MockEMSP) record(ev CapturedEvent) {
	m.mu.Lock()
	if len(m.captures) >= m.cfg.MaxCaptures {
		copy(m.captures, m.captures[1:])
		m.captures[len(m.captures)-1] = ev
	} else {
		m.captures = append(m.captures, ev)
	}
	cb := m.cfg.OnEvent
	m.mu.Unlock()
	if cb != nil {
		cb(ev)
	}
}

func (m *MockEMSP) checkAuth(r *http.Request) bool {
	tok, err := ParseAuthTokenHeader(r.Header.Get("Authorization"))
	if err != nil {
		return false
	}
	m.mu.Lock()
	expected := m.inboundToken
	m.mu.Unlock()
	return expected != "" && subtle.ConstantTimeCompare([]byte(tok), []byte(expected)) == 1
}

func writeEnvelope(w http.ResponseWriter, httpStatus, ocpiStatus int, msg string, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(httpStatus)
	env := map[string]any{
		"status_code":    ocpiStatus,
		"status_message": msg,
		"timestamp":      time.Now().UTC().Format(time.RFC3339),
	}
	if data != nil {
		env["data"] = data
	}
	_ = json.NewEncoder(w).Encode(env)
}

func (m *MockEMSP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	switch {
	case path == "/versions" && r.Method == http.MethodGet:
		if !m.checkAuth(r) {
			writeEnvelope(w, http.StatusUnauthorized, 2000, "invalid OCPI token", nil)
			return
		}
		writeEnvelope(w, http.StatusOK, 1000, "Success", []VersionInfo{
			{Version: "2.2.1", URL: m.cfg.PublicURL + "/2.2.1/details"},
		})
		return

	case path == "/2.2.1/details" && r.Method == http.MethodGet:
		if !m.checkAuth(r) {
			writeEnvelope(w, http.StatusUnauthorized, 2000, "invalid OCPI token", nil)
			return
		}
		base := m.cfg.PublicURL + "/2.2.1"
		writeEnvelope(w, http.StatusOK, 1000, "Success", VersionDetails{
			Version: "2.2.1",
			Endpoints: []Endpoint{
				{Identifier: "credentials", Role: "RECEIVER", URL: base + "/credentials"},
				{Identifier: "locations", Role: "RECEIVER", URL: base + "/emsp/locations"},
				{Identifier: "tariffs", Role: "RECEIVER", URL: base + "/emsp/tariffs"},
				{Identifier: "sessions", Role: "RECEIVER", URL: base + "/emsp/sessions"},
				{Identifier: "cdrs", Role: "RECEIVER", URL: base + "/emsp/cdrs"},
				{Identifier: "tokens", Role: "SENDER", URL: base + "/emsp/tokens"},
			},
		})
		return

	case strings.HasPrefix(path, "/2.2.1/emsp/locations"):
		if !m.checkAuth(r) {
			writeEnvelope(w, http.StatusUnauthorized, 2000, "invalid OCPI token", nil)
			return
		}
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		var rep Report
		if r.Method == http.MethodPatch {
			var patch map[string]any
			if err := json.Unmarshal(body, &patch); err != nil {
				rep = Report{OK: false, Module: "location_patch", Diagnostics: []Diagnostic{{Code: "ERR_INVALID_JSON", Message: err.Error()}}}
			} else {
				rep = Report{OK: true, Module: "location_patch"}
			}
		} else {
			rep = Validate(body, "location")
		}
		m.record(CapturedEvent{Timestamp: time.Now().UTC(), Method: r.Method, Path: path, Module: "locations", Valid: rep.OK, Report: rep, Payload: body})
		writeEnvelope(w, http.StatusOK, 1000, "Success", nil)
		return

	case strings.HasPrefix(path, "/2.2.1/emsp/tariffs"):
		if !m.checkAuth(r) {
			writeEnvelope(w, http.StatusUnauthorized, 2000, "invalid OCPI token", nil)
			return
		}
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		rep := Validate(body, "tariff")
		m.record(CapturedEvent{Timestamp: time.Now().UTC(), Method: r.Method, Path: path, Module: "tariffs", Valid: rep.OK, Report: rep, Payload: body})
		writeEnvelope(w, http.StatusOK, 1000, "Success", nil)
		return

	case strings.HasPrefix(path, "/2.2.1/emsp/sessions"):
		if !m.checkAuth(r) {
			writeEnvelope(w, http.StatusUnauthorized, 2000, "invalid OCPI token", nil)
			return
		}
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		var rep Report
		if r.Method == http.MethodPatch {
			var patch map[string]any
			if err := json.Unmarshal(body, &patch); err != nil {
				rep = Report{OK: false, Module: "session_patch", Diagnostics: []Diagnostic{{Code: "ERR_INVALID_JSON", Message: err.Error()}}}
			} else {
				rep = Report{OK: true, Module: "session_patch"}
			}
		} else {
			rep = Validate(body, "session")
		}
		m.record(CapturedEvent{Timestamp: time.Now().UTC(), Method: r.Method, Path: path, Module: "sessions", Valid: rep.OK, Report: rep, Payload: body})
		writeEnvelope(w, http.StatusOK, 1000, "Success", nil)
		return

	case path == "/2.2.1/emsp/cdrs" && r.Method == http.MethodPost:
		if !m.checkAuth(r) {
			writeEnvelope(w, http.StatusUnauthorized, 2000, "invalid OCPI token", nil)
			return
		}
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		rep := Validate(body, "cdr")
		m.record(CapturedEvent{Timestamp: time.Now().UTC(), Method: r.Method, Path: path, Module: "cdrs", Valid: rep.OK, Report: rep, Payload: body})
		w.Header().Set("Location", m.cfg.PublicURL+"/2.2.1/emsp/cdrs/cdr-ack")
		writeEnvelope(w, http.StatusOK, 1000, "Success", nil)
		return

	case strings.HasPrefix(path, "/2.2.1/emsp/tokens/") && strings.HasSuffix(path, "/authorize") && r.Method == http.MethodPost:
		if !m.checkAuth(r) {
			writeEnvelope(w, http.StatusUnauthorized, 2000, "invalid OCPI token", nil)
			return
		}
		trimmed := strings.TrimPrefix(path, "/2.2.1/emsp/tokens/")
		uid := strings.TrimSuffix(trimmed, "/authorize")
		allowed := "NOT_ALLOWED"
		if m.cfg.AllowedTokens == nil || m.cfg.AllowedTokens[uid] {
			allowed = "ALLOWED"
		}
		body, _ := io.ReadAll(io.LimitReader(r.Body, 64*1024))
		m.record(CapturedEvent{Timestamp: time.Now().UTC(), Method: r.Method, Path: path, Module: "tokens", Valid: true, Report: Report{OK: true, Module: "tokens"}, Payload: body})
		writeEnvelope(w, http.StatusOK, 1000, "Success", AuthorizationInfo{
			Allowed:                allowed,
			AuthorizationReference: "authref-" + uid,
		})
		return

	case strings.HasPrefix(path, "/2.2.1/emsp/commands/") && r.Method == http.MethodPost:
		if !m.checkAuth(r) {
			writeEnvelope(w, http.StatusUnauthorized, 2000, "invalid OCPI token", nil)
			return
		}
		body, _ := io.ReadAll(io.LimitReader(r.Body, 64*1024))
		var cr CommandResult
		ok := json.Unmarshal(body, &cr) == nil && cr.Result != ""
		if ok {
			m.mu.Lock()
			m.commandResults = append(m.commandResults, cr)
			m.mu.Unlock()
		}
		m.record(CapturedEvent{Timestamp: time.Now().UTC(), Method: r.Method, Path: path, Module: "commands", Valid: ok, Report: Report{OK: ok, Module: "command_result"}, Payload: body})
		writeEnvelope(w, http.StatusOK, 1000, "Success", nil)
		return

	default:
		writeEnvelope(w, http.StatusNotFound, 2003, "not found", nil)
	}
}

func (m *MockEMSP) doJSON(ctx context.Context, method, targetURL, rawToken string, body any) (*Envelope, error) {
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, err
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, targetURL, rdr)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", EncodeAuthTokenHeader(rawToken))
	req.Header.Set("X-Request-ID", randomToken("req_"))
	req.Header.Set("X-Correlation-ID", randomToken("cor_"))
	req.Header.Set("OCPI-from-country-code", m.cfg.CountryCode)
	req.Header.Set("OCPI-from-party-id", m.cfg.PartyID)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := m.cfg.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, err
	}
	var env Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("HTTP %d non-OCPI response: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || env.StatusCode < 1000 || env.StatusCode >= 2000 {
		return &env, fmt.Errorf("HTTP %d OCPI %d: %s", resp.StatusCode, env.StatusCode, env.StatusMessage)
	}
	return &env, nil
}

// RegisterWithCPO performs the OCPI 2.2.1 credentials handshake using TOKEN_A.
func (m *MockEMSP) RegisterWithCPO(ctx context.Context, versionsURL, tokenA string) (*Credentials, error) {
	vEnv, err := m.doJSON(ctx, http.MethodGet, versionsURL, tokenA, nil)
	if err != nil {
		return nil, fmt.Errorf("fetch versions: %w", err)
	}
	var versions []VersionInfo
	if err := json.Unmarshal(vEnv.Data, &versions); err != nil {
		return nil, fmt.Errorf("decode versions: %w", err)
	}
	var detURL string
	for _, v := range versions {
		if v.Version == "2.2.1" {
			detURL = v.URL
			break
		}
	}
	if detURL == "" {
		return nil, errors.New("CPO does not advertise OCPI 2.2.1")
	}
	dEnv, err := m.doJSON(ctx, http.MethodGet, detURL, tokenA, nil)
	if err != nil {
		return nil, fmt.Errorf("fetch details: %w", err)
	}
	var details VersionDetails
	if err := json.Unmarshal(dEnv.Data, &details); err != nil {
		return nil, fmt.Errorf("decode details: %w", err)
	}
	epMap := make(map[string]string, len(details.Endpoints))
	for _, ep := range details.Endpoints {
		epMap[strings.ToLower(ep.Identifier)] = strings.TrimRight(ep.URL, "/")
	}
	credURL := epMap["credentials"]
	if credURL == "" {
		return nil, errors.New("CPO details missing credentials endpoint")
	}
	reqCred := Credentials{
		Token: m.InboundToken(),
		URL:   m.cfg.PublicURL + "/versions",
		Roles: []CredentialsRole{
			{
				Role:            "EMSP",
				PartyID:         m.cfg.PartyID,
				CountryCode:     m.cfg.CountryCode,
				BusinessDetails: BusinessDetails{Name: m.cfg.BusinessName},
			},
		},
	}
	cEnv, err := m.doJSON(ctx, http.MethodPost, credURL, tokenA, reqCred)
	if err != nil {
		return nil, fmt.Errorf("register credentials: %w", err)
	}
	var cpoCred Credentials
	if err := json.Unmarshal(cEnv.Data, &cpoCred); err != nil {
		return nil, fmt.Errorf("decode CPO credentials: %w", err)
	}
	if strings.TrimSpace(cpoCred.Token) == "" {
		return nil, errors.New("CPO returned empty TOKEN_C")
	}
	m.mu.Lock()
	m.outboundToken = cpoCred.Token
	m.cpoEndpoints = epMap
	m.mu.Unlock()
	return &cpoCred, nil
}

// SendCommand sends an OCPI 2.2.1 command (e.g., START_SESSION, STOP_SESSION, UNLOCK_CONNECTOR) to the registered CPO.
func (m *MockEMSP) SendCommand(ctx context.Context, commandName string, payload any) (*CommandResponse, error) {
	m.mu.Lock()
	base := m.cpoEndpoints["commands"]
	tok := m.outboundToken
	m.mu.Unlock()
	if base == "" || tok == "" {
		return nil, errors.New("not registered with a CPO exposing commands")
	}
	env, err := m.doJSON(ctx, http.MethodPost, base+"/"+strings.ToUpper(strings.TrimSpace(commandName)), tok, payload)
	if err != nil {
		return nil, err
	}
	var cr CommandResponse
	if err := json.Unmarshal(env.Data, &cr); err != nil {
		return nil, fmt.Errorf("decode command response: %w", err)
	}
	return &cr, nil
}

// GetCPO fetches a GET endpoint from the registered CPO using TOKEN_C.
func (m *MockEMSP) GetCPO(ctx context.Context, fullURL string) (*Envelope, http.Header, error) {
	m.mu.Lock()
	tok := m.outboundToken
	m.mu.Unlock()
	if tok == "" {
		return nil, nil, errors.New("not registered with a CPO")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fullURL, nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Authorization", EncodeAuthTokenHeader(tok))
	req.Header.Set("X-Request-ID", randomToken("req_"))
	req.Header.Set("X-Correlation-ID", randomToken("cor_"))
	req.Header.Set("OCPI-from-country-code", m.cfg.CountryCode)
	req.Header.Set("OCPI-from-party-id", m.cfg.PartyID)
	resp, err := m.cfg.HTTPClient.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, resp.Header, err
	}
	var env Envelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, resp.Header, fmt.Errorf("HTTP %d non-OCPI response: %s", resp.StatusCode, strings.TrimSpace(string(raw)))
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 || env.StatusCode < 1000 || env.StatusCode >= 2000 {
		return &env, resp.Header, fmt.Errorf("HTTP %d OCPI %d: %s", resp.StatusCode, env.StatusCode, env.StatusMessage)
	}
	return &env, resp.Header, nil
}
