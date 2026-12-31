package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const firstUUID = "b27426f3-c257-4212-93bb-dece31f6ad2b"
const secondUUID = "c27426f3-c257-4212-93bb-dece31f6ad2b"

const fixture = "From: a@example.org\r\nTo: b@example.net\r\n\r\nhello\r\n"
const testAVModeHeader = "X-NS8-AV-Mode"

func token(value byte) string {
	return base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{value}, 32))
}

func verifier(wire string) string {
	d := sha256.Sum256([]byte(wire))
	return hex.EncodeToString(d[:])
}

func saveJSON(t *testing.T, filename string, value any) {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filename, raw, 0600); err != nil {
		t.Fatal(err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

func setup(t *testing.T, reply func(*http.Request) string) *scanner {
	t.Helper()
	dir := t.TempDir()
	if err := os.Mkdir(filepath.Join(dir, "av"), 0700); err != nil {
		t.Fatal(err)
	}
	saveJSON(t, filepath.Join(dir, "policy.json"), policy{MaxBytes: 1024, AVMode: "off"})
	saveJSON(t, filepath.Join(dir, "grants.json"), map[string]grant{
		firstUUID: {Verifier: verifier(token(1))}, secondUUID: {Verifier: verifier(token(2))},
	})
	return &scanner{
		state: dir,
		slots: make(chan struct{}, 1),
		retry: make(map[string]time.Time),
		bayes: func(context.Context) bool { return true },
		stats: statistics{status: status{Counts: make(map[string]uint64)}},
		worker: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if err := r.Context().Err(); err != nil {
				return nil, err
			}
			return &http.Response{
				StatusCode: 200,
				Header:     http.Header{http.CanonicalHeaderKey(testAVModeHeader): {"required", "spoofed"}},
				Body:       io.NopCloser(strings.NewReader(reply(r))),
			}, nil
		})},
	}
}

func submit(s *scanner, wire string, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", "/checkv2", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Password", wire)
	req.Header.Set("Settings", "untrusted")
	req.Header.Set("File", "/ignored")
	req.Header.Add(testAVModeHeader, "required")
	req.Header.Add(testAVModeHeader, "spoofed")
	req.Header.Add("Rcpt", "a@example.org")
	req.Header.Add("Rcpt", "b@example.net")
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	return rec
}

func assertAVMode(t *testing.T, rec *httptest.ResponseRecorder, wantRequired bool) {
	t.Helper()
	got := rec.Result().Header.Values(testAVModeHeader)
	if wantRequired {
		if len(got) != 1 || got[0] != "required" {
			t.Errorf("%s = %q, want exactly one required value", testAVModeHeader, got)
		}
		return
	}
	if len(got) != 0 {
		t.Errorf("%s = %q, want absent", testAVModeHeader, got)
	}
}

func TestScanAdmissionAndRotation(t *testing.T) {
	scans := 0
	s := setup(t, func(r *http.Request) string {
		scans++
		if r.Header.Get("Password") != "" || r.Header.Get("File") != "" || r.Header.Get("Settings") != "" {
			t.Error("gateway forwarded a forbidden header")
		}
		if len(r.Header.Values(testAVModeHeader)) != 0 {
			t.Error("gateway forwarded caller's AV mode header to worker")
		}
		if values := r.Header.Values("Rcpt"); len(values) != 2 || values[1] != "b@example.net" {
			t.Errorf("repeated recipients lost: %v", values)
		}
		return `{"action":"no action","score":0,"is_skipped":false}`
	})
	expect := func(wire, data string, status int) {
		t.Helper()
		rec := submit(s, wire, data)
		if rec.Code != status {
			t.Fatalf("got %d, want %d", rec.Code, status)
		}
		assertAVMode(t, rec, false)
	}
	expect("", fixture, 401)
	expect(token(3), fixture, 401)
	expect(token(1), strings.Repeat("x", 1024), 200)
	expect(token(1), strings.Repeat("x", 1025), 413)
	req := httptest.NewRequest("POST", "/checkv2", strings.NewReader(strings.Repeat("x", 1025)))
	req.ContentLength = -1
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Password", token(1))
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != 413 {
		t.Fatalf("unbounded body got %d", rec.Code)
	}
	saveJSON(t, filepath.Join(s.state, "grants.json"), map[string]grant{
		firstUUID: {Verifier: verifier(token(3))}, secondUUID: {Verifier: verifier(token(2))},
	})
	expect(token(1), fixture, 401)
	expect(token(3), fixture, 200)
	expect(token(2), fixture, 200)
	saveJSON(t, filepath.Join(s.state, "grants.json"), map[string]grant{secondUUID: {Verifier: verifier(token(2))}})
	expect(token(3), fixture, 401)
	expect(token(2), fixture, 200)
	if scans != 4 {
		t.Fatalf("got %d worker requests", scans)
	}
}

func TestInvalidWorkerReplies(t *testing.T) {
	for _, reply := range []string{
		`{`, `{"action":"no action","is_skipped":false}`, `{"action":"no action","score":0}`,
		`{"action":"no action","score":0,"is_skipped":true}`,
		`{"action":"unknown","score":0,"is_skipped":false}`,
		`{"action":"no action","score":1e999,"is_skipped":false}`,
	} {
		s := setup(t, func(*http.Request) string { return reply })
		if got := submit(s, token(1), fixture).Code; got != 503 {
			t.Fatalf("invalid worker response %s returned %d", reply, got)
		}
	}
}

func serveAV(t *testing.T, s *scanner, uuid string, response func(http.ResponseWriter), trusted bool) (endpoint, *atomic.Int64) {
	t.Helper()
	calls := new(atomic.Int64)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		body, _ := io.ReadAll(r.Body)
		if r.URL.Path != "/v1/scan" || r.Method != "POST" || string(body) != fixture ||
			r.Header.Get("Authorization") != "Bearer "+token(4) ||
			r.Header.Get("Content-Type") != "application/octet-stream" {
			t.Error("unexpected AV request")
		}
		w.Header().Set("Content-Type", "application/json")
		response(w)
	}))
	t.Cleanup(server.Close)
	host, port, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	portNum, _ := strconv.Atoi(port)
	ca := ""
	if trusted {
		ca = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
	}
	saveJSON(t, filepath.Join(s.state, "av", uuid+".json"),
		map[string]string{"tls_name": "example.com", "token": token(4), "ca": ca})
	return endpoint{Host: host, Port: portNum, TLSName: "example.com", MaxBytes: 1024}, calls
}

func TestMandatoryAV(t *testing.T) {
	cases := []struct {
		name     string
		reply    int
		body     string
		trusted  bool
		want     int
		standby  bool
		wantScan bool
	}{
		{"clean", 200, `{"verdict":"clean"}`, true, 200, false, true},
		{"infected", 200, `{"verdict":"infected"}`, true, 200, false, false},
		{"busy", 429, "", true, 200, true, true},
		{"unavailable", 503, "", true, 200, true, true},
		{"auth", 401, "", true, 503, false, false},
		{"oversize", 413, "", true, 503, false, false},
		{"incomplete", 422, "", true, 503, false, false},
		{"redirect", 302, "", true, 503, false, false},
		{"invalid", 200, `{"verdict":"unknown"}`, true, 503, false, false},
		{"untrusted", 200, `{"verdict":"clean"}`, false, 503, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			worker := false
			s := setup(t, func(*http.Request) string {
				worker = true
				return `{"action":"no action","score":0,"is_skipped":false}`
			})
			first, calls := serveAV(t, s, firstUUID, func(w http.ResponseWriter) {
				w.Header().Set("Location", "https://example.net")
				w.Header().Set(testAVModeHeader, "spoofed")
				w.WriteHeader(tc.reply)
				_, _ = io.WriteString(w, tc.body)
			}, tc.trusted)
			second, standby := serveAV(t, s, secondUUID, func(w http.ResponseWriter) {
				_, _ = io.WriteString(w, `{"verdict":"clean"}`)
			}, true)
			saveJSON(t, filepath.Join(s.state, "policy.json"), policy{
				MaxBytes: 1024, AVMode: "required", AVUUIDs: []string{firstUUID, secondUUID},
			})
			saveJSON(t, filepath.Join(s.state, "discovery.json"), discovery{
				Expires: time.Now().Add(time.Minute), Endpoints: map[string]endpoint{firstUUID: first, secondUUID: second},
			})
			rec := submit(s, token(1), fixture)
			if rec.Code != tc.want || worker != tc.wantScan || (standby.Load() == 1) != tc.standby {
				t.Fatalf("got status=%d worker=%t standby=%d", rec.Code, worker, standby.Load())
			}
			assertAVMode(t, rec, tc.want == http.StatusOK)
			if !tc.trusted && calls.Load() != 0 {
				t.Fatal("credentials reached server with invalid certificate")
			}
			if tc.name == "infected" && !strings.Contains(rec.Body.String(), `"action":"reject"`) {
				t.Fatal("malware was not rejected")
			}
		})
	}
}

func TestAVModeAfterCleanScanFailure(t *testing.T) {
	for _, name := range []string{"bayes unavailable", "worker skipped"} {
		t.Run(name, func(t *testing.T) {
			s := setup(t, func(*http.Request) string {
				return `{"action":"no action","score":0,"is_skipped":true}`
			})
			if name == "bayes unavailable" {
				s.bayes = func(context.Context) bool { return false }
			}
			first, calls := serveAV(t, s, firstUUID, func(w http.ResponseWriter) {
				_, _ = io.WriteString(w, `{"verdict":"clean"}`)
			}, true)
			saveJSON(t, filepath.Join(s.state, "policy.json"), policy{
				MaxBytes: 1024, AVMode: "required", AVUUIDs: []string{firstUUID},
			})
			saveJSON(t, filepath.Join(s.state, "discovery.json"), discovery{
				Expires: time.Now().Add(time.Minute), Endpoints: map[string]endpoint{firstUUID: first},
			})
			rec := submit(s, token(1), fixture)
			if rec.Code != http.StatusServiceUnavailable || calls.Load() != 1 {
				t.Fatalf("got status=%d AV calls=%d, want status=503 and one AV call", rec.Code, calls.Load())
			}
			assertAVMode(t, rec, false)
		})
	}
}

func TestAVModeUsesRequestPolicySnapshot(t *testing.T) {
	for _, modes := range [][2]string{{"required", "off"}, {"off", "required"}} {
		t.Run(modes[0]+" to "+modes[1], func(t *testing.T) {
			var scans int
			s := setup(t, func(*http.Request) string {
				scans++
				return `{"action":"no action","score":0,"is_skipped":false}`
			})
			first, calls := serveAV(t, s, firstUUID, func(w http.ResponseWriter) {
				_, _ = io.WriteString(w, `{"verdict":"clean"}`)
			}, true)
			saveJSON(t, filepath.Join(s.state, "discovery.json"), discovery{
				Expires: time.Now().Add(time.Minute), Endpoints: map[string]endpoint{firstUUID: first},
			})
			policyPath := filepath.Join(s.state, "policy.json")
			saveJSON(t, policyPath, policy{MaxBytes: 1024, AVMode: modes[0], AVUUIDs: []string{firstUUID}})
			nextPolicy := filepath.Join(s.state, "policy.new")
			saveJSON(t, nextPolicy, policy{MaxBytes: 1024, AVMode: modes[1], AVUUIDs: []string{firstUUID}})
			s.bayes = func(context.Context) bool {
				// Update the policy during the first request, before the worker replies.
				if scans == 0 {
					if err := os.Rename(nextPolicy, policyPath); err != nil {
						t.Fatal(err)
					}
				}
				return true
			}
			for _, mode := range modes {
				rec := submit(s, token(1), fixture)
				if rec.Code != http.StatusOK {
					t.Fatalf("got status=%d for %s, want 200", rec.Code, mode)
				}
				assertAVMode(t, rec, mode == "required")
			}
			if calls.Load() != 1 || scans != 2 {
				t.Fatalf("got AV calls=%d worker calls=%d, want 1 and 2", calls.Load(), scans)
			}
		})
	}
}

func TestExpiredConnectionAndSaturation(t *testing.T) {
	s := setup(t, func(*http.Request) string {
		t.Error("worker handling expired or saturated connection")
		return ""
	})
	req := httptest.NewRequest("POST", "/checkv2", strings.NewReader(fixture))
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Password", token(1))
	req = req.WithContext(context.WithValue(req.Context(), acceptedAtKey{}, time.Now().Add(-3*time.Second)))
	rec := httptest.NewRecorder()
	s.ServeHTTP(rec, req)
	if rec.Code != 503 {
		t.Fatalf("expired connection got %d", rec.Code)
	}
	s.slots <- struct{}{}
	if got := submit(s, token(1), fixture).Code; got != 429 {
		t.Fatalf("saturated gateway got %d", got)
	}
}

func TestUnavailableAVStopsAfterOneStandby(t *testing.T) {
	thirdUUID := "d27426f3-c257-4212-93bb-dece31f6ad2b"
	t.Run("two unavailable providers", func(t *testing.T) {
		s := setup(t, func(*http.Request) string {
			t.Error("worker called after both AV attempts failed")
			return ""
		})
		unavailable := func(w http.ResponseWriter) { w.WriteHeader(http.StatusServiceUnavailable) }
		first, firstCalls := serveAV(t, s, firstUUID, unavailable, true)
		second, secondCalls := serveAV(t, s, secondUUID, unavailable, true)
		third, thirdCalls := serveAV(t, s, thirdUUID, func(w http.ResponseWriter) {
			_, _ = io.WriteString(w, `{"verdict":"clean"}`)
		}, true)
		saveJSON(t, filepath.Join(s.state, "policy.json"), policy{
			MaxBytes: 1024, AVMode: "required", AVUUIDs: []string{firstUUID, secondUUID, thirdUUID},
		})
		saveJSON(t, filepath.Join(s.state, "discovery.json"), discovery{
			Expires:   time.Now().Add(time.Minute),
			Endpoints: map[string]endpoint{firstUUID: first, secondUUID: second, thirdUUID: third},
		})
		rec := submit(s, token(1), fixture)
		if rec.Code != 503 {
			t.Fatalf("expected deferral without a healthy standby, got %d", rec.Code)
		}
		assertAVMode(t, rec, false)
		if firstCalls.Load() != 1 || secondCalls.Load() != 1 || thirdCalls.Load() != 0 {
			t.Fatalf("wanted exactly two attempts, got %d/%d/%d", firstCalls.Load(), secondCalls.Load(), thirdCalls.Load())
		}
	})
	t.Run("standby shares parent's deadline", func(t *testing.T) {
		s := setup(t, func(*http.Request) string {
			t.Error("worker called despite the scan deadline")
			return ""
		})
		first, firstCalls := serveAV(t, s, firstUUID, func(w http.ResponseWriter) {
			time.Sleep(100 * time.Millisecond)
			w.WriteHeader(http.StatusServiceUnavailable)
		}, true)
		second, secondCalls := serveAV(t, s, secondUUID, func(w http.ResponseWriter) {
			time.Sleep(400 * time.Millisecond)
			_, _ = io.WriteString(w, `{"verdict":"clean"}`)
		}, true)
		policy := policy{MaxBytes: 1024, AVMode: "required", AVUUIDs: []string{firstUUID, secondUUID}}
		saveJSON(t, filepath.Join(s.state, "discovery.json"), discovery{
			Expires:   time.Now().Add(time.Minute),
			Endpoints: map[string]endpoint{firstUUID: first, secondUUID: second},
		})
		ctx, cancel := context.WithTimeout(context.Background(), 400*time.Millisecond)
		defer cancel()
		if result := s.antivirus(ctx, policy, []byte(fixture)); result != "av_unavailable" {
			t.Fatalf("standby got a new deadline: %s", result)
		}
		if firstCalls.Load() != 1 || secondCalls.Load() != 1 {
			t.Fatalf("expected both attempts within one deadline: %d/%d", firstCalls.Load(), secondCalls.Load())
		}
	})
}
