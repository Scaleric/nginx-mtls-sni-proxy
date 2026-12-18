// Package proxy is the shared core of the mtls-client SOCKS5 proxy:
// it wraps each app connection in an outer TLS 1.3 connection to the
// cover domain (client certificate presented), and Nginx routes by
// device-certificate fingerprint and inner SNI. Used by the
// zero-dependency command-line client (../main.go) and by the
// Windows tray client (../tray), so both behave identically.
//
// Use socks5h in apps (remote DNS): the hostname must reach this
// client and, more importantly, the app must put it in the inner
// SNI. UDP ASSOCIATE is refused on purpose so browsers fall back
// from QUIC to TCP. Only CONNECT to port 443 is accepted, because
// stage 2 routes by inner SNI to port 443.
package proxy

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Config mirrors the command-line flags of mtls-client.
type Config struct {
	Listen                   string // SOCKS5 listen address host:port
	Server                   string // cover host:port to dial (required)
	SNI                      string // outer SNI (default: server host)
	CertFile                 string // device client certificate (required)
	KeyFile                  string // device client private key (required)
	CAFile                   string // CA bundle for the cover cert (default: system roots)
	PoolSize                 int    // pre-established outer connections
	PoolIdleTimeout          time.Duration
	AnswerConnectivityChecks bool

	tlsConfig *tls.Config
}

// Server is a running SOCKS5 listener. Start and Stop may be called
// to toggle listening (the tray client does this); a stopped Server
// is not restarted, create a new one instead.
type Server struct {
	cfg    *Config
	pool   *outerPool
	ln     net.Listener
	active atomic.Int64
}

// New validates cfg and loads the device certificate.
func New(cfg *Config) (*Server, error) {
	host, _, err := net.SplitHostPort(cfg.Server)
	if err != nil {
		return nil, fmt.Errorf("expected host:port for server, got %q: %w",
			cfg.Server, err)
	}
	if cfg.SNI == "" {
		cfg.SNI = host
	}
	if _, _, err := net.SplitHostPort(cfg.Listen); err != nil {
		return nil, fmt.Errorf("expected host:port for listen, got %q: %w",
			cfg.Listen, err)
	}
	if err := cfg.loadTLS(); err != nil {
		return nil, err
	}
	return &Server{cfg: cfg}, nil
}

// Start begins listening and accepting in the background.
func (s *Server) Start() error {
	if s.cfg.PoolSize > 0 {
		s.pool = newOuterPool(s.cfg)
		go s.pool.maintain()
	}
	ln, err := net.Listen("tcp", s.cfg.Listen)
	if err != nil {
		if s.pool != nil {
			s.pool.stop()
		}
		return err
	}
	s.ln = ln
	log.Printf("socks5 on %s, outer %s sni=%s pool=%d",
		ln.Addr(), s.cfg.Server, s.cfg.SNI, s.cfg.PoolSize)
	go s.acceptLoop()
	return nil
}

// Stop closes the listener and discards pooled connections.
// Already-established app connections are left to finish.
func (s *Server) Stop() {
	if s.ln != nil {
		s.ln.Close()
	}
	if s.pool != nil {
		s.pool.stop()
	}
}

// Addr returns the listen address, or "" before Start.
func (s *Server) Addr() string {
	if s.ln == nil {
		return ""
	}
	return s.ln.Addr().String()
}

// ActiveConns returns the number of app connections being handled.
func (s *Server) ActiveConns() int64 { return s.active.Load() }

func (s *Server) acceptLoop() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			log.Printf("accept failed: %v", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		s.active.Add(1)
		go func() {
			defer s.active.Add(-1)
			s.handle(conn)
		}()
	}
}

func (cfg *Config) loadTLS() error {
	cert, err := tls.LoadX509KeyPair(cfg.CertFile, cfg.KeyFile)
	if err != nil {
		return fmt.Errorf("load client certificate: %w", err)
	}
	var roots *x509.CertPool
	if cfg.CAFile != "" {
		pem, err := os.ReadFile(cfg.CAFile)
		if err != nil {
			return fmt.Errorf("read -ca-file: %w", err)
		}
		roots = x509.NewCertPool()
		if !roots.AppendCertsFromPEM(pem) {
			return fmt.Errorf("no certificates found in -ca-file %s",
				cfg.CAFile)
		}
	}
	cfg.tlsConfig = &tls.Config{
		MinVersion: tls.VersionTLS13,
		MaxVersion: tls.VersionTLS13,
		ServerName: cfg.SNI,
		RootCAs:    roots, // nil = system roots
		// Offer like a browser; Nginx ssl_alpn http/1.1 still
		// selects http/1.1, which is what stage 1 forwards to
		// the cover backend.
		NextProtos: []string{"h2", "http/1.1"},
		// Always present the device certificate when the server
		// asks, even though the acceptable-CA list in its
		// CertificateRequest names the cover site's public CA
		// chain (ssl_client_certificate points at the cover
		// fullchain as a decoy; the private device CA lives only
		// in ssl_trusted_certificate and is never advertised).
		// Go's default selection would skip a certificate whose
		// issuer is not in that list, which would silently route
		// us to the cover website instead of stage 2.
		GetClientCertificate: func(
			*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			return &cert, nil
		},
	}
	return nil
}

// openOuter dials the cover domain and completes the outer TLS 1.3
// handshake, presenting the device certificate.
func (cfg *Config) openOuter() (*tls.Conn, error) {
	dialer := &net.Dialer{Timeout: 15 * time.Second}
	raw, err := dialer.Dial("tcp", cfg.Server)
	if err != nil {
		return nil, err
	}
	conn := tls.Client(raw, cfg.tlsConfig)
	ctx, cancel := context.WithTimeout(context.Background(),
		15*time.Second)
	defer cancel()
	if err := conn.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, err
	}
	return conn, nil
}

// --- connection pool -------------------------------------------------

// outerPool keeps pre-established outer TLS connections ready. A
// pooled connection has already been routed by Nginx stage 1 into
// stage 2, where ssl_preread waits for the inner ClientHello. That
// means Nginx preread_timeout / proxy_timeout must exceed the pool
// idle timeout, or pooled connections die in stage 2.
type outerPool struct {
	cfg  *Config
	size int
	idle time.Duration

	ch       chan *pooledConn
	done     chan struct{}
	stopOnce sync.Once
	mu       sync.Mutex
	inflight int
}

type pooledConn struct {
	conn    *tls.Conn
	created time.Time
}

func newOuterPool(cfg *Config) *outerPool {
	return &outerPool{
		cfg:  cfg,
		size: cfg.PoolSize,
		idle: cfg.PoolIdleTimeout,
		ch:   make(chan *pooledConn, cfg.PoolSize),
		done: make(chan struct{}),
	}
}

func (p *outerPool) stop() {
	p.stopOnce.Do(func() { close(p.done) })
	for {
		select {
		case pc := <-p.ch:
			pc.conn.Close()
		default:
			return
		}
	}
}

func (p *outerPool) maintain() {
	lastSweep := time.Now()
	for {
		select {
		case <-p.done:
			return
		default:
		}
		if time.Since(lastSweep) > 5*time.Second {
			p.evictExpired()
			lastSweep = time.Now()
		}
		p.mu.Lock()
		need := p.size - len(p.ch) - p.inflight
		if need > 0 {
			p.inflight += need
		}
		p.mu.Unlock()
		for i := 0; i < need; i++ {
			go p.refill()
		}
		time.Sleep(200 * time.Millisecond)
	}
}

func (p *outerPool) refill() {
	defer func() {
		p.mu.Lock()
		p.inflight--
		p.mu.Unlock()
	}()
	conn, err := p.cfg.openOuter()
	if err != nil {
		log.Printf("pool refill failed: %T: %v", err, err)
		time.Sleep(2 * time.Second)
		return
	}
	select {
	case p.ch <- &pooledConn{conn: conn, created: time.Now()}:
	case <-p.done:
		conn.Close()
	default:
		conn.Close()
	}
}

func (p *outerPool) evictExpired() {
	now := time.Now()
	var kept []*pooledConn
drain:
	for {
		select {
		case pc := <-p.ch:
			if now.Sub(pc.created) > p.idle || looksDead(pc.conn) {
				pc.conn.Close()
			} else {
				kept = append(kept, pc)
			}
		default:
			break drain
		}
	}
	for _, pc := range kept {
		p.ch <- pc
	}
}

// checkout returns a pooled connection, or nil if the pool is empty.
func (p *outerPool) checkout() *tls.Conn {
	for {
		select {
		case pc := <-p.ch:
			if time.Since(pc.created) > p.idle ||
				looksDead(pc.conn) {
				pc.conn.Close()
				continue
			}
			return pc.conn
		default:
			return nil
		}
	}
}

// looksDead reports whether an idle pooled connection is unusable.
// No application data is expected before checkout: the only legal
// inbound traffic is TLS 1.3 post-handshake messages (session
// tickets), which crypto/tls consumes internally during Read. So a
// 1-byte Read with a short deadline distinguishes the cases:
//   - timeout: nothing (or only tickets) arrived; connection alive,
//     and any partially received record stays buffered inside
//     crypto/tls for the next Read.
//   - EOF / alert / other error: peer closed or reset; dead.
//   - a data byte: unexpected application data; discard the
//     connection rather than risk desynchronising the inner stream.
func looksDead(conn *tls.Conn) bool {
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Millisecond))
	var buf [1]byte
	_, err := conn.Read(buf[:])
	_ = conn.SetReadDeadline(time.Time{})
	if err == nil {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return false
	}
	return true
}

// --- SOCKS5 ----------------------------------------------------------

var (
	socksSuccess  = []byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	socksNotAllow = []byte{5, 2, 0, 1, 0, 0, 0, 0, 0, 0}
	socksFailure  = []byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0}
	socksCmdBad   = []byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0}
)

// readSocksRequest reads the greeting and CONNECT request, returning
// the target host and port. replied reports whether a SOCKS reply
// was already sent (so the caller must not send another one).
func readSocksRequest(conn net.Conn) (host string, port int,
	replied bool, err error) {
	head := make([]byte, 2)
	if _, err := io.ReadFull(conn, head); err != nil {
		return "", 0, false, err
	}
	if head[0] != 5 {
		return "", 0, false, fmt.Errorf("not socks5")
	}
	if _, err := io.ReadFull(conn, make([]byte, int(head[1]))); err != nil {
		return "", 0, false, err
	}
	// No auth; bind loopback only.
	if _, err := conn.Write([]byte{5, 0}); err != nil {
		return "", 0, false, err
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(conn, req); err != nil {
		return "", 0, false, err
	}
	if req[0] != 5 || req[1] != 1 { // CONNECT only; UDP refused
		_, _ = conn.Write(socksCmdBad)
		return "", 0, true, fmt.Errorf("unsupported cmd %d", req[1])
	}
	switch req[3] {
	case 1: // IPv4
		addr := make([]byte, 4)
		if _, err := io.ReadFull(conn, addr); err != nil {
			return "", 0, false, err
		}
		host = net.IP(addr).String()
	case 3: // domain
		var lenByte [1]byte
		if _, err := io.ReadFull(conn, lenByte[:]); err != nil {
			return "", 0, false, err
		}
		name := make([]byte, int(lenByte[0]))
		if _, err := io.ReadFull(conn, name); err != nil {
			return "", 0, false, err
		}
		host = string(name)
	case 4: // IPv6
		addr := make([]byte, 16)
		if _, err := io.ReadFull(conn, addr); err != nil {
			return "", 0, false, err
		}
		host = net.IP(addr).String()
	default:
		return "", 0, false, fmt.Errorf("bad atyp %d", req[3])
	}
	var portBytes [2]byte
	if _, err := io.ReadFull(conn, portBytes[:]); err != nil {
		return "", 0, false, err
	}
	port = int(portBytes[0])<<8 | int(portBytes[1])
	return host, port, false, nil
}

// OS captive-portal / connectivity probes use plain HTTP on port 80,
// which this tunnel cannot carry (stage 2 routes by inner TLS SNI).
// With -answer-connectivity-checks these known probe hosts are
// answered locally so the OS does not mark the network as offline.
// Trade-off: the OS then reports "online" even if the tunnel is down.
var probeResponses = map[string]string{
	"connectivitycheck.gstatic.com": "HTTP/1.1 204 No Content\r\n" +
		"Content-Length: 0\r\nConnection: close\r\n\r\n",
	"clients3.google.com": "HTTP/1.1 204 No Content\r\n" +
		"Content-Length: 0\r\nConnection: close\r\n\r\n",
	"captive.apple.com": "HTTP/1.1 200 OK\r\n" +
		"Content-Type: text/html\r\nContent-Length: 68\r\n" +
		"Connection: close\r\n\r\n" +
		"<HTML><HEAD><TITLE>Success</TITLE></HEAD>" +
		"<BODY>Success</BODY></HTML>",
	"www.msftconnecttest.com": "HTTP/1.1 200 OK\r\n" +
		"Content-Type: text/plain\r\nContent-Length: 22\r\n" +
		"Connection: close\r\n\r\nMicrosoft Connect Test",
	"detectportal.firefox.com": "HTTP/1.1 200 OK\r\n" +
		"Content-Type: text/plain\r\nContent-Length: 8\r\n" +
		"Connection: close\r\n\r\nsuccess\n",
}

func answerProbe(conn net.Conn, host string) error {
	if _, err := conn.Write(socksSuccess); err != nil {
		return err
	}
	var data []byte
	buf := make([]byte, 4096)
	for !bytes.Contains(data, []byte("\r\n\r\n")) && len(data) < 8192 {
		n, err := conn.Read(buf)
		if n > 0 {
			data = append(data, buf[:n]...)
		}
		if err != nil {
			return nil // peer went away; nothing to answer
		}
	}
	if _, err := io.WriteString(conn, probeResponses[host]); err != nil {
		return err
	}
	log.Printf("answered connectivity check %s locally", host)
	return nil
}

func (s *Server) handle(conn net.Conn) {
	defer conn.Close()
	replied := false
	err := func() error {
		_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
		host, port, rep, err := readSocksRequest(conn)
		replied = rep
		if err != nil {
			return err
		}
		lowerHost := strings.ToLower(host)
		if port == 80 && s.cfg.AnswerConnectivityChecks {
			if _, ok := probeResponses[lowerHost]; ok {
				replied = true
				return answerProbe(conn, lowerHost)
			}
		}
		if port != 443 {
			_, _ = conn.Write(socksNotAllow)
			replied = true
			log.Printf("rejected %s:%d (only port 443 supported)",
				host, port)
			return nil
		}
		var outer *tls.Conn
		if s.pool != nil {
			outer = s.pool.checkout()
		}
		if outer == nil {
			var err error
			outer, err = s.cfg.openOuter()
			if err != nil {
				return err
			}
		}
		defer outer.Close()
		// Only now tell the app the connection is up: its inner
		// ClientHello cannot race ahead of the outer tunnel.
		if _, err := conn.Write(socksSuccess); err != nil {
			return err
		}
		replied = true
		_ = conn.SetDeadline(time.Time{})
		relay(conn, outer)
		return nil
	}()
	if err != nil {
		log.Printf("conn failed: %T: %v", err, err)
		if !replied {
			_, _ = conn.Write(socksFailure)
		}
	}
}

// --- relay -----------------------------------------------------------

var bufPool = sync.Pool{
	New: func() any {
		buf := make([]byte, 64*1024)
		return &buf
	},
}

type closeWriter interface{ CloseWrite() error }

// relay copies bidirectionally with half-close propagation. When the
// server->app direction ends, the app->server direction gets a short
// grace period (mirroring the Python client); when app->server ends
// first, server->app may continue indefinitely (long downloads
// after a half-close).
func relay(app net.Conn, outer net.Conn) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		copyAndHalfClose(outer, app)
	}()
	copyAndHalfClose(app, outer)
	select {
	case <-done:
	case <-time.After(5 * time.Second):
	}
}

func copyAndHalfClose(dst, src net.Conn) {
	buf := bufPool.Get().(*[]byte)
	_, _ = io.CopyBuffer(dst, src, *buf)
	bufPool.Put(buf)
	if cw, ok := dst.(closeWriter); ok {
		_ = cw.CloseWrite()
	}
}
