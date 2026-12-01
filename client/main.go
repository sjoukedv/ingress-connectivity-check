// ingress-connectivity-check client.
//
// Talks to the server (see ../server) over HTTP, HTTPS, gRPC, WebSocket, TCP
// and UDP, each with a fresh connection per probe and with one reused
// long-lived connection, both at a fast and at a slow interval. Every probe
// result is logged as a single line containing the server's info line, which
// identifies the server pod and the ingress controller pod (peer=).
//
// Only the Go standard library is used.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

var (
	flagHost    = flag.String("host", "", "probe all HTTP based protocols on this one hostname via ports 80/443 (sets defaults for -http, -https, -https-backend, -grpc and -ws)")
	flagHTTP    = flag.String("http", "", "HTTP URL, e.g. http://cic.example.com/")
	flagHTTPS   = flag.String("https", "", "HTTPS URL, e.g. https://cic.example.com/")
	flagHTTPSBE = flag.String("https-backend", "", "HTTPS URL routed to the TLS backend port (re-encrypt), e.g. https://cic.example.com/backend-tls")
	flagGRPC    = flag.String("grpc", "", "gRPC target, grpc://host:port (h2c) or grpcs://host:port (TLS)")
	flagWS      = flag.String("ws", "", "WebSocket URL, ws://host/ws or wss://host/ws")
	flagTCP     = flag.String("tcp", "", "TCP target host:port")
	flagUDP     = flag.String("udp", "", "UDP target host:port")
	flagFast    = flag.Duration("fast", time.Second, "interval of the frequent probes (0 disables them)")
	flagSlow    = flag.Duration("slow", 10*time.Minute, "interval of the infrequent probes (0 disables them)")
	flagModes   = flag.String("modes", "fresh,reuse", "connection modes: fresh (new connection per probe) and/or reuse (one long-lived connection)")
	flagTimeout = flag.Duration("timeout", 5*time.Second, "timeout per probe")
	flagConnect = flag.String("connect", "", "connect to this IP for every hostname in the targets (Host header / SNI are kept)")
	flagInsec   = flag.Bool("insecure", false, "skip TLS certificate verification")
	flagHeaders = flag.String("show-headers", "X-Ingress-Pod", "comma separated HTTP/gRPC response headers to include in the output")
	flagQuiet   = flag.Bool("only-changes", false, "only log failures, recoveries and pod changes")
)

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

var dialer = &net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}

// pinned maps every target hostname to a fixed IP. It is filled once at
// startup (from -resolve, -connect or a single DNS lookup) and never changes,
// so DNS (failures, TTLs, round robin) never influences the probes.
var (
	pinned       = map[string]string{}
	resolveFlags = map[string]string{}
)

func init() {
	flag.Func("resolve", "pin a hostname to an IP: host=ip (repeatable). Hostnames without -resolve or -connect are resolved once at startup",
		func(v string) error {
			host, ip, ok := strings.Cut(v, "=")
			if !ok || net.ParseIP(ip) == nil {
				return fmt.Errorf("expected host=ip, got %q", v)
			}
			resolveFlags[strings.ToLower(host)] = ip
			return nil
		})
}

// pinHost determines the fixed IP for host. Called only at startup.
func pinHost(host string) error {
	host = strings.ToLower(host)
	if _, done := pinned[host]; done || net.ParseIP(host) != nil {
		return nil
	}
	if ip, ok := resolveFlags[host]; ok {
		pinned[host] = ip
		fmt.Printf("# pinned %s -> %s (-resolve)\n", host, ip)
		return nil
	}
	if *flagConnect != "" {
		pinned[host] = *flagConnect
		fmt.Printf("# pinned %s -> %s (-connect)\n", host, *flagConnect)
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return fmt.Errorf("resolving %s: %w", host, err)
	}
	if len(addrs) == 0 {
		return fmt.Errorf("resolving %s: no addresses", host)
	}
	ip := addrs[0].IP.String()
	for _, a := range addrs { // prefer IPv4
		if a.IP.To4() != nil {
			ip = a.IP.String()
			break
		}
	}
	pinned[host] = ip
	all := make([]string, len(addrs))
	for i, a := range addrs {
		all[i] = a.IP.String()
	}
	fmt.Printf("# pinned %s -> %s (resolved once at startup, DNS returned %s)\n", host, ip, strings.Join(all, ","))
	return nil
}

// dial connects to the pinned IP of the hostname in addr. It never uses DNS.
func dial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if net.ParseIP(host) == nil {
		ip, ok := pinned[strings.ToLower(host)]
		if !ok {
			return nil, fmt.Errorf("no pinned IP for %q (refusing to use DNS)", host)
		}
		addr = net.JoinHostPort(ip, port)
	}
	return dialer.DialContext(ctx, network, addr)
}

func tlsConfig(serverName string, alpn ...string) *tls.Config {
	return &tls.Config{ServerName: serverName, InsecureSkipVerify: *flagInsec, NextProtos: alpn}
}

func showHeaders(h http.Header) string {
	var b strings.Builder
	for _, name := range strings.Split(*flagHeaders, ",") {
		name = strings.TrimSpace(name)
		if v := h.Get(name); name != "" && v != "" {
			fmt.Fprintf(&b, " hdr_%s=%q", strings.ToLower(name), v)
		}
	}
	return b.String()
}

func connNote(reused bool, idle time.Duration) string {
	if !reused {
		return "conn=new"
	}
	return fmt.Sprintf("conn=reused idle=%s", idle.Round(time.Millisecond))
}

func snippet(b []byte) string {
	s := strings.Join(strings.Fields(string(b)), " ")
	if len(s) > 200 {
		s = s[:200] + "..."
	}
	return s
}

// prober performs one probe. It returns the server info line and a note
// about the connection that was used.
type prober interface {
	probe(ctx context.Context, seq int) (info, note string, err error)
	close()
}

// ---------------------------------------------------------------------------
// HTTP / HTTPS
// ---------------------------------------------------------------------------

type httpProber struct {
	url    string
	client *http.Client
}

func newHTTPProber(rawURL string, fresh bool) (*httpProber, error) {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, fmt.Errorf("invalid http(s) url %q", rawURL)
	}
	tr := &http.Transport{
		DialContext:         dial,
		TLSClientConfig:     tlsConfig(u.Hostname()),
		DisableKeepAlives:   fresh,
		MaxIdleConnsPerHost: 1,
	}
	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse // show redirects (e.g. http -> https) as they are
		},
	}
	return &httpProber{url: rawURL, client: client}, nil
}

func (p *httpProber) probe(ctx context.Context, _ int) (string, string, error) {
	var note string
	trace := &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) {
		note = connNote(i.Reused, i.IdleTime)
	}}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodGet, p.url, nil)
	if err != nil {
		return "", note, err
	}
	resp, err := p.client.Do(req)
	if err != nil {
		return "", note, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return "", note, fmt.Errorf("reading body: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return "", note, fmt.Errorf("status %d: %s%s", resp.StatusCode, snippet(body), showHeaders(resp.Header))
	}
	return strings.TrimSpace(string(body)) + showHeaders(resp.Header), note, nil
}

func (p *httpProber) close() { p.client.CloseIdleConnections() }

// ---------------------------------------------------------------------------
// gRPC: grpc.health.v1.Health/Check over HTTP/2, hand-encoded.
// ---------------------------------------------------------------------------

type grpcProber struct {
	url   string
	tls   bool
	host  string
	fresh bool
	tr    *http.Transport
}

func newGRPCProber(target string, fresh bool) (*grpcProber, error) {
	u, err := url.Parse(target)
	if err != nil || (u.Scheme != "grpc" && u.Scheme != "grpcs") || u.Host == "" {
		return nil, fmt.Errorf("invalid grpc target %q (use grpc://host:port or grpcs://host:port)", target)
	}
	p := &grpcProber{tls: u.Scheme == "grpcs", host: u.Hostname(), fresh: fresh}
	scheme := "http"
	if p.tls {
		scheme = "https"
	}
	p.url = scheme + "://" + u.Host + "/grpc.health.v1.Health/Check"
	p.tr = p.newTransport()
	return p, nil
}

func (p *grpcProber) newTransport() *http.Transport {
	var protos http.Protocols
	if p.tls {
		protos.SetHTTP2(true)
	} else {
		protos.SetUnencryptedHTTP2(true)
	}
	return &http.Transport{
		DialContext:     dial,
		TLSClientConfig: tlsConfig(p.host, "h2"),
		Protocols:       &protos,
	}
}

func (p *grpcProber) probe(ctx context.Context, _ int) (string, string, error) {
	tr := p.tr
	if p.fresh {
		tr = p.newTransport()
		defer tr.CloseIdleConnections()
	}
	var note string
	trace := &httptrace.ClientTrace{GotConn: func(i httptrace.GotConnInfo) {
		note = connNote(i.Reused, i.IdleTime)
	}}
	// Empty HealthCheckRequest: uncompressed flag + zero length.
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodPost, p.url,
		bytes.NewReader([]byte{0, 0, 0, 0, 0}))
	if err != nil {
		return "", note, err
	}
	req.Header.Set("Content-Type", "application/grpc")
	req.Header.Set("TE", "trailers")
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return "", note, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return "", note, fmt.Errorf("reading body: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return "", note, fmt.Errorf("http status %d: %s%s", resp.StatusCode, snippet(body), showHeaders(resp.Header))
	}
	status := resp.Trailer.Get("grpc-status")
	msg := resp.Trailer.Get("grpc-message")
	if status == "" { // trailers-only response
		status, msg = resp.Header.Get("grpc-status"), resp.Header.Get("grpc-message")
	}
	if status != "0" {
		return "", note, fmt.Errorf("grpc-status=%q grpc-message=%q", status, msg)
	}
	// Frame: flag(1) + length(4) + HealthCheckResponse{status(1): SERVING(1)} = 08 01
	if len(body) < 5 || !bytes.Equal(body[5:], []byte{0x08, 0x01}) {
		return "", note, fmt.Errorf("unexpected health response % x", body)
	}
	info := resp.Header.Get("X-Server-Info")
	if info == "" {
		info = "(no x-server-info metadata)"
	}
	return info + " health=SERVING" + showHeaders(resp.Header), note, nil
}

func (p *grpcProber) close() { p.tr.CloseIdleConnections() }

// ---------------------------------------------------------------------------
// WebSocket (RFC 6455), minimal client.
// ---------------------------------------------------------------------------

type wsProber struct {
	u      *url.URL
	fresh  bool
	conn   net.Conn
	br     *bufio.Reader
	since  time.Time
	lastIO time.Time
}

func newWSProber(rawURL string, fresh bool) (*wsProber, error) {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "ws" && u.Scheme != "wss") {
		return nil, fmt.Errorf("invalid websocket url %q", rawURL)
	}
	return &wsProber{u: u, fresh: fresh}, nil
}

func (p *wsProber) connect(ctx context.Context) error {
	host := p.u.Host
	if p.u.Port() == "" {
		if p.u.Scheme == "wss" {
			host = net.JoinHostPort(p.u.Hostname(), "443")
		} else {
			host = net.JoinHostPort(p.u.Hostname(), "80")
		}
	}
	conn, err := dial(ctx, "tcp", host)
	if err != nil {
		return err
	}
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}
	if p.u.Scheme == "wss" {
		tc := tls.Client(conn, tlsConfig(p.u.Hostname(), "http/1.1"))
		if err := tc.HandshakeContext(ctx); err != nil {
			conn.Close()
			return err
		}
		conn = tc
	}

	keyBytes := make([]byte, 16)
	rand.Read(keyBytes)
	key := base64.StdEncoding.EncodeToString(keyBytes)
	path := p.u.RequestURI()
	fmt.Fprintf(conn, "GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"+
		"Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n", path, p.u.Host, key)

	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		conn.Close()
		return fmt.Errorf("handshake: %w", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		conn.Close()
		return fmt.Errorf("handshake status %d: %s%s", resp.StatusCode, snippet(body), showHeaders(resp.Header))
	}
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	if resp.Header.Get("Sec-WebSocket-Accept") != base64.StdEncoding.EncodeToString(sum[:]) {
		conn.Close()
		return errors.New("handshake: invalid Sec-WebSocket-Accept")
	}
	p.conn, p.br, p.since = conn, br, time.Now()
	return nil
}

func (p *wsProber) writeFrame(opcode byte, payload []byte) error {
	// Client frames must be masked. Payloads used here are always < 126 bytes.
	if len(payload) > 125 {
		return errors.New("payload too large")
	}
	frame := []byte{0x80 | opcode, 0x80 | byte(len(payload)), 0, 0, 0, 0}
	rand.Read(frame[2:6])
	for i, b := range payload {
		frame = append(frame, b^frame[2+i%4])
	}
	_, err := p.conn.Write(frame)
	return err
}

func (p *wsProber) readFrame() (byte, []byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(p.br, hdr[:]); err != nil {
		return 0, nil, err
	}
	n := uint64(hdr[1] & 0x7f)
	switch n {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(p.br, ext[:]); err != nil {
			return 0, nil, err
		}
		n = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(p.br, ext[:]); err != nil {
			return 0, nil, err
		}
		n = binary.BigEndian.Uint64(ext[:])
	}
	if n > 1<<20 {
		return 0, nil, fmt.Errorf("frame too large (%d bytes)", n)
	}
	var mask [4]byte
	if hdr[1]&0x80 != 0 {
		if _, err := io.ReadFull(p.br, mask[:]); err != nil {
			return 0, nil, err
		}
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(p.br, payload); err != nil {
		return 0, nil, err
	}
	if hdr[1]&0x80 != 0 {
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
	}
	return hdr[0] & 0x0f, payload, nil
}

func (p *wsProber) probe(ctx context.Context, seq int) (info, note string, err error) {
	if p.conn == nil {
		if err := p.connect(ctx); err != nil {
			return "", "conn=new", err
		}
		note = "conn=new"
	} else {
		note = fmt.Sprintf("conn=reused idle=%s age=%s", time.Since(p.lastIO).Round(time.Millisecond),
			time.Since(p.since).Round(time.Second))
	}
	defer func() {
		p.lastIO = time.Now()
		if err != nil || p.fresh {
			p.close()
		}
	}()
	if dl, ok := ctx.Deadline(); ok {
		p.conn.SetDeadline(dl)
	}
	if err := p.writeFrame(0x1, []byte(fmt.Sprintf("seq=%d", seq))); err != nil {
		return "", note, err
	}
	for {
		opcode, payload, err := p.readFrame()
		if err != nil {
			return "", note, err
		}
		switch opcode {
		case 0x1, 0x2:
			return string(payload), note, nil
		case 0x8:
			code := 0
			if len(payload) >= 2 {
				code = int(binary.BigEndian.Uint16(payload))
			}
			return "", note, fmt.Errorf("server sent close frame (code %d %q)", code, payload[min(2, len(payload)):])
		case 0x9:
			if err := p.writeFrame(0xa, payload); err != nil {
				return "", note, err
			}
		}
	}
}

func (p *wsProber) close() {
	if p.conn == nil {
		return
	}
	p.conn.SetDeadline(time.Now().Add(time.Second))
	p.writeFrame(0x8, []byte{0x03, 0xe8}) // 1000 normal closure
	p.conn.Close()
	p.conn = nil
}

// ---------------------------------------------------------------------------
// TCP / UDP
// ---------------------------------------------------------------------------

type streamProber struct {
	network string
	addr    string
	fresh   bool
	conn    net.Conn
	br      *bufio.Reader
	since   time.Time
	lastIO  time.Time
}

func newStreamProber(network, addr string, fresh bool) (*streamProber, error) {
	if _, _, err := net.SplitHostPort(addr); err != nil {
		return nil, fmt.Errorf("invalid %s target %q: %w", network, addr, err)
	}
	return &streamProber{network: network, addr: addr, fresh: fresh}, nil
}

func (p *streamProber) probe(ctx context.Context, seq int) (info, note string, err error) {
	if p.conn == nil {
		conn, err := dial(ctx, p.network, p.addr)
		if err != nil {
			return "", "conn=new", err
		}
		p.conn, p.br, p.since = conn, bufio.NewReader(conn), time.Now()
		note = "conn=new"
	} else {
		note = fmt.Sprintf("conn=reused idle=%s age=%s", time.Since(p.lastIO).Round(time.Millisecond),
			time.Since(p.since).Round(time.Second))
	}
	defer func() {
		p.lastIO = time.Now()
		if err != nil || p.fresh {
			p.close()
		}
	}()
	if dl, ok := ctx.Deadline(); ok {
		p.conn.SetDeadline(dl)
	}
	if _, err := fmt.Fprintf(p.conn, "seq=%d\n", seq); err != nil {
		return "", note, err
	}
	if p.network == "udp" {
		buf := make([]byte, 2048)
		n, err := p.conn.Read(buf)
		if err != nil {
			return "", note, err
		}
		return strings.TrimSpace(string(buf[:n])), note, nil
	}
	line, err := p.br.ReadString('\n')
	if err != nil {
		if errors.Is(err, io.EOF) {
			err = errors.New("connection closed by remote (EOF)")
		}
		return "", note, err
	}
	return strings.TrimSpace(line), note, nil
}

func (p *streamProber) close() {
	if p.conn != nil {
		p.conn.Close()
		p.conn = nil
	}
}

// ---------------------------------------------------------------------------
// Runner: executes one prober at a fixed interval and keeps statistics.
// ---------------------------------------------------------------------------

var (
	podRe = regexp.MustCompile(`(?:^|\s)pod=(\S+)`)
	outMu sync.Mutex
)

type runner struct {
	proto, mode, speed string
	interval           time.Duration
	p                  prober

	mu          sync.Mutex
	ok, failed  int
	pods        map[string]int
	lastPod     string
	failStreak  int
	failingFrom time.Time
}

func (r *runner) name() string { return fmt.Sprintf("%-6s %-5s %-4s", r.proto, r.mode, r.speed) }

func (r *runner) run(ctx context.Context, wg *sync.WaitGroup) {
	defer wg.Done()
	defer r.p.close()
	t := time.NewTicker(r.interval)
	defer t.Stop()
	for seq := 1; ; seq++ {
		r.once(ctx, seq)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (r *runner) once(ctx context.Context, seq int) {
	pctx, cancel := context.WithTimeout(ctx, *flagTimeout)
	defer cancel()
	start := time.Now()
	info, note, err := r.p.probe(pctx, seq)
	dur := time.Since(start)
	if ctx.Err() != nil {
		return // shutting down
	}

	r.mu.Lock()
	var markers []string
	status := "OK  "
	if err != nil {
		status = "FAIL"
		r.failed++
		if r.failStreak == 0 {
			r.failingFrom = start
		}
		r.failStreak++
		info = err.Error()
	} else {
		r.ok++
		if r.failStreak > 0 {
			markers = append(markers, fmt.Sprintf("RECOVERED(after %d failures, %s)", r.failStreak,
				time.Since(r.failingFrom).Round(time.Millisecond)))
			r.failStreak = 0
		}
		pod := "?"
		if m := podRe.FindStringSubmatch(info); m != nil {
			pod = m[1]
		}
		if r.lastPod != "" && pod != r.lastPod {
			markers = append(markers, fmt.Sprintf("POD_CHANGED(from %s)", r.lastPod))
		}
		r.lastPod = pod
		r.pods[pod]++
	}
	r.mu.Unlock()

	if *flagQuiet && err == nil && len(markers) == 0 && seq > 1 {
		return
	}
	line := fmt.Sprintf("%s %s #%-5d %s %8s %-38s %s", start.Format("2006-01-02T15:04:05.000Z07:00"),
		r.name(), seq, status, dur.Round(100*time.Microsecond), note, info)
	if len(markers) > 0 {
		line += "  <<< " + strings.Join(markers, " ")
	}
	outMu.Lock()
	fmt.Println(line)
	outMu.Unlock()
}

func (r *runner) summary() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	pods := make([]string, 0, len(r.pods))
	for pod, n := range r.pods {
		pods = append(pods, fmt.Sprintf("%s:%d", pod, n))
	}
	sort.Strings(pods)
	return fmt.Sprintf("%s ok=%-6d failed=%-6d pods=%s", r.name(), r.ok, r.failed, strings.Join(pods, ","))
}

// ---------------------------------------------------------------------------

// applyHostDefaults fills the HTTP based targets that were not set explicitly
// with URLs on the -host hostname. Everything goes through the standard ports
// (80 and 443) and is told apart by path only, matching the example
// Ingress / Gateway API routing in ../server/examples:
//
//	/                       -> HTTP backend
//	/backend-tls            -> HTTPS backend (re-encrypt)
//	/grpc.health.v1.Health  -> gRPC backend
//	/ws                     -> WebSocket backend
func applyHostDefaults() {
	h := *flagHost
	if h == "" {
		return
	}
	set := func(f *string, v string) {
		if *f == "" {
			*f = v
		}
	}
	set(flagHTTP, "http://"+h+"/")
	set(flagHTTPS, "https://"+h+"/")
	set(flagHTTPSBE, "https://"+h+"/backend-tls")
	set(flagGRPC, "grpcs://"+net.JoinHostPort(h, "443"))
	set(flagWS, "wss://"+h+"/ws")
}

func main() {
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: %s [flags]\n\nAt least -host or one target flag (-http, -https, -https-backend, -grpc, -ws, -tcp, -udp) is required.\n\n", os.Args[0])
		flag.PrintDefaults()
	}
	flag.Parse()
	applyHostDefaults()

	type target struct {
		proto, value string
		mk           func(fresh bool) (prober, error)
	}
	targets := []target{
		{"http", *flagHTTP, func(f bool) (prober, error) { return newHTTPProber(*flagHTTP, f) }},
		{"https", *flagHTTPS, func(f bool) (prober, error) { return newHTTPProber(*flagHTTPS, f) }},
		{"tls-be", *flagHTTPSBE, func(f bool) (prober, error) { return newHTTPProber(*flagHTTPSBE, f) }},
		{"grpc", *flagGRPC, func(f bool) (prober, error) { return newGRPCProber(*flagGRPC, f) }},
		{"ws", *flagWS, func(f bool) (prober, error) { return newWSProber(*flagWS, f) }},
		{"tcp", *flagTCP, func(f bool) (prober, error) { return newStreamProber("tcp", *flagTCP, f) }},
		{"udp", *flagUDP, func(f bool) (prober, error) { return newStreamProber("udp", *flagUDP, f) }},
	}
	speeds := []struct {
		name     string
		interval time.Duration
	}{{"fast", *flagFast}, {"slow", *flagSlow}}

	var modes []string
	for _, m := range strings.Split(*flagModes, ",") {
		m = strings.TrimSpace(m)
		if m != "fresh" && m != "reuse" {
			fmt.Fprintf(os.Stderr, "invalid mode %q (use fresh and/or reuse)\n", m)
			os.Exit(2)
		}
		modes = append(modes, m)
	}

	var runners []*runner
	for _, t := range targets {
		if t.value == "" {
			continue
		}
		for _, mode := range modes {
			for _, s := range speeds {
				if s.interval <= 0 {
					continue
				}
				p, err := t.mk(mode == "fresh")
				if err != nil {
					fmt.Fprintln(os.Stderr, err)
					os.Exit(2)
				}
				runners = append(runners, &runner{proto: t.proto, mode: mode, speed: s.name,
					interval: s.interval, p: p, pods: map[string]int{}})
			}
		}
	}
	if len(runners) == 0 {
		flag.Usage()
		os.Exit(2)
	}

	// Pin every hostname to a fixed IP once, before probing starts.
	if *flagConnect != "" && net.ParseIP(*flagConnect) == nil {
		fmt.Fprintf(os.Stderr, "-connect must be an IP address, got %q\n", *flagConnect)
		os.Exit(2)
	}
	for _, t := range targets {
		if t.value == "" {
			continue
		}
		var host string
		if t.proto == "tcp" || t.proto == "udp" {
			host, _, _ = net.SplitHostPort(t.value)
		} else if u, err := url.Parse(t.value); err == nil {
			host = u.Hostname()
		}
		if err := pinHost(host); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}

	fmt.Printf("# %d probes, fast=%s slow=%s timeout=%s modes=%s\n", len(runners), *flagFast, *flagSlow, *flagTimeout, *flagModes)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var wg sync.WaitGroup
	for _, r := range runners {
		wg.Add(1)
		go r.run(ctx, &wg)
	}
	<-ctx.Done()
	wg.Wait()

	fmt.Println("\n# summary")
	for _, r := range runners {
		fmt.Println(r.summary())
	}
}
