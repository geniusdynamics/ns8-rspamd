package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"
)

const probe = "From: probe@example.org\r\nTo: probe@example.net\r\nSubject: Scanner health probe\r\n\r\nScanner health probe.\r\n"

type acceptedAtKey struct{}

type status struct {
	Ready         bool              `json:"ready"`
	WorkerReady   bool              `json:"worker_ready"`
	BayesReady    bool              `json:"bayes_ready"`
	AVStatus      string            `json:"av_status"`
	LastProvider  string            `json:"last_provider"`
	Time          time.Time         `json:"time"`
	Counts        map[string]uint64 `json:"counts"`
	SecondsTotal  float64           `json:"seconds_total"`
	FailoverCount uint64            `json:"failover_count"`
}

type statistics struct {
	sync.Mutex
	status
}

func (s *statistics) record(reason string, duration time.Duration) {
	s.Lock()
	defer s.Unlock()
	s.Counts[reason]++
	s.SecondsTotal += duration.Seconds()
}

func (s *statistics) failover() {
	s.Lock()
	defer s.Unlock()
	s.FailoverCount++
}

func (s *statistics) avSuccess(uuid string) {
	s.Lock()
	defer s.Unlock()
	s.LastProvider = uuid
}

func (s *scanner) health(ctx context.Context) {
	p, policyErr := s.loadPolicy()
	_, workerErr := s.spamScan(ctx, []byte(probe), nil)
	bayesReady := s.bayes(ctx)
	avStatus := "off"
	if p.AVMode == "required" {
		avStatus = s.antivirus(ctx, p, []byte(probe))
	}
	s.stats.Lock()
	defer s.stats.Unlock()
	s.stats.WorkerReady = workerErr == nil
	s.stats.BayesReady = bayesReady
	s.stats.AVStatus = avStatus
	s.stats.Time = time.Now()
	s.stats.Ready = policyErr == nil && workerErr == nil && bayesReady && (avStatus == "off" || avStatus == "clean")
	data, err := json.Marshal(s.stats.status)
	if err != nil {
		return
	}
	target := filepath.Join(s.state, "status.json")
	if os.WriteFile(target+".new", data, 0600) == nil {
		_ = os.Rename(target+".new", target)
	}
}

type limitedListener struct {
	net.Listener
	slots chan struct{}
}

type countedConn struct {
	net.Conn
	release func()
	once    sync.Once
}

func (c *countedConn) Close() error {
	c.once.Do(c.release)
	return c.Conn.Close()
}

func (l limitedListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.slots <- struct{}{}:
			return &countedConn{Conn: conn, release: func() { <-l.slots }}, nil
		default:
			_ = conn.Close()
		}
	}
}

func main() {
	if len(os.Args) != 4 {
		log.Fatal("expected a state directory, listen address and runtime directory")
	}
	state, addr := os.Args[1], os.Args[2]
	runtime := os.Args[3]
	host, port, err := net.SplitHostPort(addr)
	portNumber, portErr := strconv.Atoi(port)
	if address := net.ParseIP(host); err != nil || address == nil || address.IsUnspecified() ||
		portErr != nil || portNumber < 1 || portNumber > 65535 {
		log.Fatal("an explicit mesh IP and allocated port are required")
	}
	socket := filepath.Join(runtime, "scan.sock")
	s := &scanner{
		state: state,
		slots: make(chan struct{}, 8),
		retry: make(map[string]time.Time),
		stats: statistics{status: status{Counts: make(map[string]uint64)}},
		worker: &http.Client{
			CheckRedirect: noRedirect,
			Transport: &http.Transport{
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, "unix", socket)
				},
				DisableCompression:     true,
				DisableKeepAlives:      true,
				MaxResponseHeaderBytes: 8192,
			},
		},
	}
	s.bayes = func(ctx context.Context) bool { return bayesPing(ctx, filepath.Join(runtime, "bayes.sock")) }
	certificate := filepath.Join(state, "server.pem")
	server := &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 600 * time.Millisecond,
		ReadTimeout:       scanBudget,
		WriteTimeout:      2800 * time.Millisecond,
		MaxHeaderBytes:    8192,
		Protocols:         new(http.Protocols),
		ErrorLog:          log.New(io.Discard, "", 0),
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12},
		ConnContext: func(ctx context.Context, _ net.Conn) context.Context {
			return context.WithValue(ctx, acceptedAtKey{}, time.Now())
		},
	}
	server.Protocols.SetHTTP1(true)
	server.SetKeepAlivesEnabled(false)
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatal("cannot bind to mesh endpoint")
	}
	cert, err := tls.LoadX509KeyPair(certificate, certificate)
	if err != nil {
		log.Fatal("cannot load server credentials")
	}
	server.TLSConfig.Certificates = []tls.Certificate{cert}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	healthDone := make(chan struct{})
	go func() {
		defer close(healthDone)
		tick := time.NewTicker(5 * time.Second)
		defer tick.Stop()
		for {
			probeCtx, cancel := context.WithTimeout(ctx, scanBudget)
			s.health(probeCtx)
			cancel()
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
		}
	}()
	serverDone := make(chan error, 1)
	go func() {
		serverDone <- server.ServeTLS(limitedListener{listener, make(chan struct{}, 32)}, "", "")
	}()
	select {
	case <-ctx.Done():
		drainCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = server.Shutdown(drainCtx)
		<-serverDone
	case err := <-serverDone:
		if !errors.Is(err, http.ErrServerClosed) {
			log.Print("mesh listener stopped")
		}
		stop()
	}
	<-healthDone
	_ = os.Remove(filepath.Join(state, "status.json"))
}
