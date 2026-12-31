package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"sync"
	"time"
)

const (
	maxMessage   = 10 * 1024 * 1024
	scanBudget   = 2500 * time.Millisecond
	avAttempt    = 700 * time.Millisecond
	avModeHeader = "X-NS8-AV-Mode"
)

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

type policy struct {
	MaxBytes int      `json:"max_bytes"`
	AVMode   string   `json:"av_mode"`
	AVUUIDs  []string `json:"av_uuids"`
	TLSName  string   `json:"tls_name"`
}

type endpoint struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	TLSName  string `json:"tls_name"`
	MaxBytes int    `json:"max_bytes"`
}

type discovery struct {
	Expires   time.Time           `json:"expires"`
	Endpoints map[string]endpoint `json:"endpoints"`
}

type grant struct {
	Verifier string `json:"verifier"`
}

type result struct {
	Action  string   `json:"action"`
	Score   *float64 `json:"score"`
	Skipped *bool    `json:"is_skipped"`
}

type scanner struct {
	state  string
	worker *http.Client
	bayes  func(context.Context) bool
	slots  chan struct{}
	mu     sync.Mutex
	retry  map[string]time.Time
	stats  statistics
}

func readJSON(path string, max int64, dest any) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	return decodeJSON(file, max, dest)
}

func decodeJSON(source io.Reader, max int64, dest any) error {
	data, err := io.ReadAll(io.LimitReader(source, max+1))
	if err != nil || int64(len(data)) > max {
		return errors.New("invalid response size")
	}
	return json.Unmarshal(data, dest)
}

func (s *scanner) loadPolicy() (policy, error) {
	var p policy
	err := readJSON(filepath.Join(s.state, "policy.json"), 4096, &p)
	if err != nil || p.MaxBytes < 1 || p.MaxBytes > maxMessage ||
		(p.AVMode != "off" && p.AVMode != "required") || len(p.AVUUIDs) > 8 {
		return policy{}, errors.New("invalid policy")
	}
	return p, nil
}

func validToken(token string) bool {
	if len(token) != 43 {
		return false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(token)
	return err == nil && len(raw) == 32
}

func (s *scanner) authorized(password []string) bool {
	if len(password) != 1 || !validToken(password[0]) {
		return false
	}
	grants := map[string]grant{}
	if readJSON(filepath.Join(s.state, "grants.json"), 64<<10, &grants) != nil {
		return false
	}
	digest := sha256.Sum256([]byte(password[0]))
	match := 0
	for _, g := range grants {
		if verifier, err := hex.DecodeString(g.Verifier); err == nil {
			match |= subtle.ConstantTimeCompare(digest[:], verifier)
		}
	}
	return match == 1
}

func (s *scanner) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// A scan is one request per connection. Reject before accepting an
	// unauthenticated body, including clients using Expect: 100-continue.
	w.Header().Set("Connection", "close")
	if r.URL.EscapedPath() != "/checkv2" || r.URL.RawQuery != "" || r.URL.ForceQuery {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !s.authorized(r.Header.Values("Password")) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		s.stats.record("busy", 0)
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	started := time.Now()
	acceptedAt, ok := r.Context().Value(acceptedAtKey{}).(time.Time)
	if !ok {
		acceptedAt = started
	}
	deadline := acceptedAt.Add(scanBudget)
	ctx, cancel := context.WithDeadline(r.Context(), deadline)
	defer cancel()
	if ctx.Err() != nil {
		s.respond(w, started, "timeout", http.StatusServiceUnavailable, nil)
		return
	}
	// Keep the HTTP connection's read deadline within the same scan budget.
	_ = http.NewResponseController(w).SetReadDeadline(deadline)
	p, err := s.loadPolicy()
	if err != nil {
		s.respond(w, started, "policy", http.StatusServiceUnavailable, nil)
		return
	}
	mediaType, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/octet-stream" || len(params) != 0 ||
		len(r.Header.Values("Content-Type")) != 1 || len(r.Header.Values("Content-Encoding")) != 0 {
		s.respond(w, started, "format", http.StatusUnsupportedMediaType, nil)
		return
	}
	if r.ContentLength > int64(p.MaxBytes) {
		s.respond(w, started, "size", http.StatusRequestEntityTooLarge, nil)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, int64(p.MaxBytes)))
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(err, &tooLarge):
		s.respond(w, started, "size", http.StatusRequestEntityTooLarge, nil)
		return
	case err != nil || len(body) == 0:
		s.respond(w, started, "body", http.StatusBadRequest, nil)
		return
	}
	var avClean bool
	if p.AVMode == "required" {
		switch av := s.antivirus(ctx, p, body); av {
		case "infected":
			score, skipped := 0.0, false
			w.Header().Set(avModeHeader, "required")
			s.respond(w, started, av, http.StatusOK, &result{"reject", &score, &skipped})
			return
		case "clean":
			avClean = true
		default:
			s.respond(w, started, av, http.StatusServiceUnavailable, nil)
			return
		}
	}
	if !s.bayes(ctx) {
		s.respond(w, started, "bayes", http.StatusServiceUnavailable, nil)
		return
	}
	res, err := s.spamScan(ctx, body, r.Header)
	if err != nil {
		s.respond(w, started, "worker", http.StatusServiceUnavailable, nil)
		return
	}
	verdict := "pass"
	if res.Action != "no action" && res.Action != "accept" {
		verdict = "spam"
	}
	if avClean {
		w.Header().Set(avModeHeader, "required")
	}
	s.respond(w, started, verdict, http.StatusOK, &res)
}

func bayesPing(ctx context.Context, socket string) bool {
	ctx, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", socket)
	if err != nil {
		return false
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if conn.SetDeadline(deadline) != nil {
		return false
	}
	if _, err := io.WriteString(conn, "*1\r\n$4\r\nPING\r\n"); err != nil {
		return false
	}
	answer := make([]byte, len("+PONG\r\n"))
	_, err = io.ReadFull(conn, answer)
	return err == nil && string(answer) == "+PONG\r\n"
}

func (s *scanner) respond(w http.ResponseWriter, started time.Time, reason string, code int, res *result) {
	s.stats.record(reason, time.Since(started))
	if res == nil {
		w.WriteHeader(code)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(res)
}

func (s *scanner) spamScan(ctx context.Context, body []byte, headers http.Header) (result, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://rspamd/checkv2", bytes.NewReader(body))
	if err != nil {
		return result{}, err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	for _, name := range []string{"From", "Rcpt", "Helo", "Hostname", "IP"} {
		for _, value := range headers.Values(name) {
			req.Header.Add(name, value)
		}
	}
	res, err := s.worker.Do(req)
	if err != nil {
		return result{}, err
	}
	defer res.Body.Close()
	var decoded result
	if res.StatusCode != http.StatusOK || decodeJSON(res.Body, 128<<10, &decoded) != nil ||
		decoded.Score == nil || decoded.Skipped == nil || *decoded.Skipped {
		return result{}, errors.New("incomplete worker response")
	}
	switch decoded.Action {
	case "no action", "accept", "reject", "soft reject", "greylist", "add header", "rewrite subject":
		return decoded, nil
	default:
		return result{}, errors.New("unknown worker action")
	}
}

func (s *scanner) antivirus(ctx context.Context, p policy, body []byte) string {
	var d discovery
	if readJSON(filepath.Join(s.state, "discovery.json"), 64<<10, &d) != nil ||
		time.Now().After(d.Expires) {
		return "av_unavailable"
	}
	attempts := 0
	for _, uuid := range p.AVUUIDs {
		if !uuidPattern.MatchString(uuid) {
			return "av_configuration"
		}
		endpoint, found := d.Endpoints[uuid]
		if !found || s.inBackoff(uuid) {
			continue
		}
		if attempts == 2 {
			break
		}
		if len(body) > endpoint.MaxBytes {
			return "av_incomplete"
		}
		if ctx.Err() != nil {
			break
		}
		if attempts > 0 || uuid != p.AVUUIDs[0] {
			s.stats.failover()
		}
		attempts++
		attempt, cancel := context.WithTimeout(ctx, avAttempt)
		answer := s.callAV(attempt, uuid, endpoint, body)
		cancel()
		switch answer {
		case "retry":
			s.backoff(uuid)
		case "clean", "infected":
			s.stats.avSuccess(uuid)
			return answer
		default:
			return answer
		}
	}
	return "av_unavailable"
}

func (s *scanner) inBackoff(uuid string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	for id, until := range s.retry {
		if now.After(until) {
			delete(s.retry, id)
		}
	}
	return now.Before(s.retry[uuid])
}

func (s *scanner) backoff(uuid string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.retry[uuid] = time.Now().Add(5 * time.Second)
}

func (s *scanner) callAV(ctx context.Context, uuid string, e endpoint, body []byte) string {
	var binding struct {
		Token   string  `json:"token"`
		TLSName string  `json:"tls_name"`
		CA      *string `json:"ca"`
	}
	if readJSON(filepath.Join(s.state, "av", uuid+".json"), 128<<10, &binding) != nil ||
		!validToken(binding.Token) || binding.TLSName != e.TLSName ||
		net.ParseIP(e.Host) == nil || e.Port < 1 || e.Port > 65535 {
		return "av_configuration"
	}
	host := net.JoinHostPort(e.Host, strconv.Itoa(e.Port))
	// Pre-V1 follow-up installations may still have a separate CA file.
	// New credentials include the trust bundle in the atomic binding.
	if binding.CA == nil {
		path := filepath.Join(s.state, "av", uuid+".pem")
		pem, err := os.ReadFile(path)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return "av_configuration"
		}
		legacy := string(pem)
		binding.CA = &legacy
	}
	var roots *x509.CertPool
	if *binding.CA != "" {
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM([]byte(*binding.CA)) {
			return "av_configuration"
		}
	}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", host)
		},
		TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12, ServerName: binding.TLSName, RootCAs: roots},
		DisableKeepAlives:      true,
		DisableCompression:     true,
		MaxResponseHeaderBytes: 8192,
	}
	client := &http.Client{Transport: transport, CheckRedirect: noRedirect}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+net.JoinHostPort(e.TLSName, strconv.Itoa(e.Port))+"/v1/scan", bytes.NewReader(body))
	if err != nil {
		return "av_configuration"
	}
	req.Header.Set("Authorization", "Bearer "+binding.Token)
	req.Header.Set("Content-Type", "application/octet-stream")
	res, err := client.Do(req)
	if err != nil {
		var certificateError *tls.CertificateVerificationError
		if errors.As(err, &certificateError) {
			return "av_tls"
		}
		return "retry"
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusTooManyRequests, http.StatusServiceUnavailable:
		return "retry"
	case http.StatusRequestEntityTooLarge, http.StatusUnprocessableEntity:
		return "av_incomplete"
	case http.StatusUnauthorized, http.StatusForbidden:
		return "av_auth"
	case http.StatusOK:
		var answer struct {
			Verdict string `json:"verdict"`
		}
		mimeType, _, _ := mime.ParseMediaType(res.Header.Get("Content-Type"))
		if mimeType == "application/json" && decodeJSON(res.Body, 4096, &answer) == nil {
			switch answer.Verdict {
			case "clean", "infected":
				return answer.Verdict
			}
		}
	}
	return "av_protocol"
}

func noRedirect(_ *http.Request, _ []*http.Request) error {
	return http.ErrUseLastResponse
}
