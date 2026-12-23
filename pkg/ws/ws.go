// Package ws implements a zero-dependency RFC 6455 WebSocket client and server
// tailored for OCPP 1.6-J and OCPP 2.0.1 JSON-RPC connections.
package ws

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

const (
	// DefaultMaxFrameBytes caps individual frames and reassembled fragmented messages at 256 KiB.
	DefaultMaxFrameBytes = 256 << 10

	// RFC 6455 opcodes.
	OpContinuation byte = 0x0
	OpText         byte = 0x1
	OpBinary       byte = 0x2
	OpClose        byte = 0x8
	OpPing         byte = 0x9
	OpPong         byte = 0xA

	// RFC 6455 close status codes.
	CloseNormalClosure   uint16 = 1000
	CloseGoingAway       uint16 = 1001
	CloseProtocolError   uint16 = 1002
	CloseUnsupportedData uint16 = 1003
	CloseInvalidPayload  uint16 = 1007
	ClosePolicyViolation uint16 = 1008
	CloseMessageTooBig   uint16 = 1009

	wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
)

var (
	ErrFrameTooLarge     = errors.New("ws: frame exceeds max size")
	ErrProtocolViolation = errors.New("ws: RFC 6455 protocol violation")
	ErrClosed            = errors.New("ws: connection closed")
	ErrBadHandshake      = errors.New("ws: invalid websocket handshake")
)

// CloseError represents an RFC 6455 close frame received from the peer.
type CloseError struct {
	Code   uint16
	Reason string
}

func (e *CloseError) Error() string {
	if e.Reason == "" {
		return fmt.Sprintf("ws: close %d", e.Code)
	}
	return fmt.Sprintf("ws: close %d (%s)", e.Code, e.Reason)
}

var readerPool = sync.Pool{
	New: func() any {
		return bufio.NewReaderSize(nil, 4096)
	},
}

var writeBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 4096)
		return &b
	},
}

const maxFragDuration = 15 * time.Second

// Conn represents an RFC 6455 WebSocket connection (server or client).
type Conn struct {
	conn         net.Conn
	br           *bufio.Reader
	brRef        atomic.Int32
	pooledReader bool
	isServer     bool
	subprotocol  string
	maxFrame     atomic.Int64
	fragTimeout  time.Duration

	deadlineMu    sync.Mutex
	readDeadline  time.Time
	writeDeadline time.Time

	dataWriteMu sync.Mutex
	writeMu     sync.Mutex
	closed      atomic.Bool

	cbMu           sync.RWMutex
	onPing         func([]byte)
	onPong         func([]byte)
	frameRateCheck func() bool
}

// DialOptions configures a WebSocket client connection.
type DialOptions struct {
	Username     string
	Password     string
	Subprotocols []string
	Headers      http.Header
	TLSConfig    *tls.Config
	MaxFrameSize int
	DialTimeout  time.Duration
}

// ComputeAccept calculates the RFC 6455 Sec-WebSocket-Accept header for a Sec-WebSocket-Key.
func ComputeAccept(key string) string {
	h := sha1.New()
	_, _ = io.WriteString(h, strings.TrimSpace(key))
	_, _ = io.WriteString(h, wsGUID)
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

// NegotiateSubprotocol selects the best matching subprotocol from the client's
// Sec-WebSocket-Protocol header, preferring serverPreferred order (e.g. ocpp2.0.1, ocpp1.6).
func NegotiateSubprotocol(headerVals []string, serverPreferred []string) string {
	if len(serverPreferred) == 0 {
		serverPreferred = []string{"ocpp2.0.1", "ocpp1.6"}
	}
	offered := make(map[string]string)
	for _, raw := range headerVals {
		for _, part := range strings.Split(raw, ",") {
			p := strings.TrimSpace(part)
			if p != "" {
				offered[strings.ToLower(p)] = p
			}
		}
	}
	if len(offered) == 0 {
		return ""
	}
	for _, pref := range serverPreferred {
		canonical := strings.TrimSpace(pref)
		if _, ok := offered[strings.ToLower(canonical)]; ok {
			return canonical
		}
	}
	return ""
}

// Upgrade upgrades an incoming HTTP/1.1 request to an RFC 6455 WebSocket connection.
func Upgrade(w http.ResponseWriter, r *http.Request, subprotocols []string) (*Conn, error) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return nil, ErrBadHandshake
	}
	if !r.ProtoAtLeast(1, 1) {
		http.Error(w, "Bad Request: HTTP/1.1 required", http.StatusBadRequest)
		return nil, ErrBadHandshake
	}
	if !headerContainsToken(r.Header, "Connection", "upgrade") ||
		!headerContainsToken(r.Header, "Upgrade", "websocket") {
		http.Error(w, "Bad Request: Upgrade required", http.StatusBadRequest)
		return nil, ErrBadHandshake
	}
	if strings.TrimSpace(r.Header.Get("Sec-WebSocket-Version")) != "13" {
		w.Header().Set("Sec-WebSocket-Version", "13")
		http.Error(w, "Upgrade Required: Sec-WebSocket-Version 13", http.StatusUpgradeRequired)
		return nil, ErrBadHandshake
	}
	wsKey := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if len(wsKey) != 24 {
		http.Error(w, "Bad Request: invalid Sec-WebSocket-Key", http.StatusBadRequest)
		return nil, ErrBadHandshake
	}
	if decoded, err := base64.StdEncoding.DecodeString(wsKey); err != nil || len(decoded) != 16 {
		http.Error(w, "Bad Request: invalid Sec-WebSocket-Key", http.StatusBadRequest)
		return nil, ErrBadHandshake
	}

	proto := NegotiateSubprotocol(r.Header.Values("Sec-WebSocket-Protocol"), subprotocols)
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "WebSocket hijacking unsupported", http.StatusInternalServerError)
		return nil, errors.New("ws: http.ResponseWriter does not implement http.Hijacker")
	}

	netConn, bufrw, err := hj.Hijack()
	if err != nil {
		return nil, fmt.Errorf("ws: hijack: %w", err)
	}

	accept := ComputeAccept(wsKey)
	var sb strings.Builder
	sb.WriteString("HTTP/1.1 101 Switching Protocols\r\n")
	sb.WriteString("Upgrade: websocket\r\n")
	sb.WriteString("Connection: Upgrade\r\n")
	sb.WriteString("Sec-WebSocket-Accept: ")
	sb.WriteString(accept)
	sb.WriteString("\r\n")
	if proto != "" {
		sb.WriteString("Sec-WebSocket-Protocol: ")
		sb.WriteString(proto)
		sb.WriteString("\r\n")
	}
	sb.WriteString("\r\n")

	_ = netConn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(netConn, sb.String()); err != nil {
		_ = netConn.Close()
		return nil, fmt.Errorf("ws: write 101 response: %w", err)
	}
	_ = netConn.SetDeadline(time.Time{})

	var br *bufio.Reader
	pooled := false
	if bufrw != nil && bufrw.Reader != nil && bufrw.Reader.Buffered() > 0 {
		br = bufrw.Reader
	} else {
		br = readerPool.Get().(*bufio.Reader)
		br.Reset(netConn)
		pooled = true
	}

	c := &Conn{
		conn:         netConn,
		br:           br,
		pooledReader: pooled,
		isServer:     true,
		subprotocol:  proto,
	}
	c.maxFrame.Store(DefaultMaxFrameBytes)
	c.brRef.Store(1)
	return c, nil
}

// Dial connects to a ws:// or wss:// endpoint and performs an RFC 6455 client handshake.
func Dial(ctx context.Context, rawURL string, opts DialOptions) (*Conn, error) {
	if strings.ContainsAny(rawURL, "\r\n") {
		return nil, fmt.Errorf("%w: invalid CR/LF in URL", ErrBadHandshake)
	}
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return nil, fmt.Errorf("ws: parse url: %w", err)
	}
	if strings.ContainsAny(u.Host, "\r\n") {
		return nil, fmt.Errorf("%w: invalid CR/LF in host", ErrBadHandshake)
	}
	reqPath := u.EscapedPath()
	if reqPath == "" {
		reqPath = "/"
	}
	if u.RawQuery != "" {
		reqPath += "?" + u.RawQuery
	}
	if strings.ContainsAny(reqPath, "\r\n") {
		return nil, fmt.Errorf("%w: invalid CR/LF in path", ErrBadHandshake)
	}
	for _, sp := range opts.Subprotocols {
		if strings.ContainsAny(sp, "\r\n") {
			return nil, fmt.Errorf("%w: invalid CR/LF in subprotocol", ErrBadHandshake)
		}
	}
	for k, vals := range opts.Headers {
		if strings.ContainsAny(k, "\r\n:") {
			return nil, fmt.Errorf("%w: invalid header name", ErrBadHandshake)
		}
		for _, v := range vals {
			if strings.ContainsAny(v, "\r\n") {
				return nil, fmt.Errorf("%w: invalid CR/LF in header value", ErrBadHandshake)
			}
		}
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "ws" && scheme != "wss" {
		return nil, fmt.Errorf("ws: unsupported scheme %q", u.Scheme)
	}
	if u.Hostname() == "" {
		return nil, fmt.Errorf("%w: empty hostname in URL", ErrBadHandshake)
	}
	host := u.Host
	if u.Port() == "" {
		defaultPort := "80"
		if scheme == "wss" {
			defaultPort = "443"
		}
		host = net.JoinHostPort(u.Hostname(), defaultPort)
	}

	timeout := opts.DialTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	dialer := &net.Dialer{Timeout: timeout}
	var netConn net.Conn
	if scheme == "wss" {
		tlsCfg := opts.TLSConfig
		if tlsCfg == nil {
			tlsCfg = &tls.Config{MinVersion: tls.VersionTLS12}
		} else {
			tlsCfg = tlsCfg.Clone()
		}
		if tlsCfg.ServerName == "" {
			tlsCfg.ServerName = u.Hostname()
		}
		td := tls.Dialer{NetDialer: dialer, Config: tlsCfg}
		netConn, err = td.DialContext(ctx, "tcp", host)
	} else {
		netConn, err = dialer.DialContext(ctx, "tcp", host)
	}
	if err != nil {
		return nil, fmt.Errorf("ws: dial %s: %w", host, err)
	}

	hsDeadline := time.Now().Add(timeout)
	if deadline, ok := ctx.Deadline(); ok && deadline.Before(hsDeadline) {
		hsDeadline = deadline
	}
	_ = netConn.SetDeadline(hsDeadline)

	hsDone := make(chan struct{})
	var hsCloseOnce sync.Once
	closeHS := func() { hsCloseOnce.Do(func() { close(hsDone) }) }
	defer closeHS()
	if ctx.Done() != nil {
		go func() {
			select {
			case <-ctx.Done():
				_ = netConn.Close()
			case <-hsDone:
			}
		}()
	}

	var keyRaw [16]byte
	if _, err := rand.Read(keyRaw[:]); err != nil {
		_ = netConn.Close()
		return nil, err
	}
	wsKey := base64.StdEncoding.EncodeToString(keyRaw[:])

	user := opts.Username
	pass := opts.Password
	if user == "" && pass == "" && u.User != nil {
		user = u.User.Username()
		pass, _ = u.User.Password()
	}
	if strings.Contains(user, ":") {
		_ = netConn.Close()
		return nil, fmt.Errorf("%w: Basic Auth username must not contain ':'", ErrBadHandshake)
	}

	var reqBuf strings.Builder
	reqBuf.WriteString("GET ")
	reqBuf.WriteString(reqPath)
	reqBuf.WriteString(" HTTP/1.1\r\n")
	reqBuf.WriteString("Host: ")
	reqBuf.WriteString(u.Host)
	reqBuf.WriteString("\r\n")
	reqBuf.WriteString("Upgrade: websocket\r\n")
	reqBuf.WriteString("Connection: Upgrade\r\n")
	reqBuf.WriteString("Sec-WebSocket-Key: ")
	reqBuf.WriteString(wsKey)
	reqBuf.WriteString("\r\n")
	reqBuf.WriteString("Sec-WebSocket-Version: 13\r\n")
	if len(opts.Subprotocols) > 0 {
		reqBuf.WriteString("Sec-WebSocket-Protocol: ")
		reqBuf.WriteString(strings.Join(opts.Subprotocols, ", "))
		reqBuf.WriteString("\r\n")
	}
	if user != "" || pass != "" {
		cred := base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
		reqBuf.WriteString("Authorization: Basic ")
		reqBuf.WriteString(cred)
		reqBuf.WriteString("\r\n")
	}
	for k, vals := range opts.Headers {
		ck := textproto.CanonicalMIMEHeaderKey(k)
		switch ck {
		case "Host", "Upgrade", "Connection", "Sec-Websocket-Key", "Sec-Websocket-Version", "Sec-Websocket-Protocol", "Authorization":
			continue
		}
		for _, v := range vals {
			reqBuf.WriteString(ck)
			reqBuf.WriteString(": ")
			reqBuf.WriteString(v)
			reqBuf.WriteString("\r\n")
		}
	}
	reqBuf.WriteString("\r\n")

	if _, err := io.WriteString(netConn, reqBuf.String()); err != nil {
		_ = netConn.Close()
		return nil, fmt.Errorf("ws: write handshake: %w", err)
	}

	const maxHandshakeHeaderBytes = 64 << 10
	hlr := &handshakeLimitReader{r: netConn, remaining: maxHandshakeHeaderBytes}
	br := readerPool.Get().(*bufio.Reader)
	br.Reset(hlr)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
	if err != nil {
		br.Reset(nil)
		readerPool.Put(br)
		_ = netConn.Close()
		return nil, fmt.Errorf("ws: read handshake response: %w", err)
	}
	hlr.done.Store(true)
	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = resp.Body.Close()
		br.Reset(nil)
		readerPool.Put(br)
		_ = netConn.Close()
		return nil, fmt.Errorf("%w: HTTP %d", ErrBadHandshake, resp.StatusCode)
	}
	if !headerContainsToken(resp.Header, "Upgrade", "websocket") ||
		!headerContainsToken(resp.Header, "Connection", "upgrade") {
		br.Reset(nil)
		readerPool.Put(br)
		_ = netConn.Close()
		return nil, fmt.Errorf("%w: missing Upgrade headers", ErrBadHandshake)
	}
	expectedAccept := ComputeAccept(wsKey)
	if strings.TrimSpace(resp.Header.Get("Sec-WebSocket-Accept")) != expectedAccept {
		br.Reset(nil)
		readerPool.Put(br)
		_ = netConn.Close()
		return nil, fmt.Errorf("%w: Sec-WebSocket-Accept mismatch", ErrBadHandshake)
	}
	if len(resp.Header.Values("Sec-WebSocket-Extensions")) > 0 {
		_ = resp.Body.Close()
		br.Reset(nil)
		readerPool.Put(br)
		_ = netConn.Close()
		return nil, fmt.Errorf("%w: unsolicited Sec-WebSocket-Extensions header", ErrBadHandshake)
	}
	spVals := resp.Header.Values("Sec-WebSocket-Protocol")
	var subproto string
	if len(spVals) > 1 {
		_ = resp.Body.Close()
		br.Reset(nil)
		readerPool.Put(br)
		_ = netConn.Close()
		return nil, fmt.Errorf("%w: duplicate Sec-WebSocket-Protocol headers", ErrBadHandshake)
	}
	if len(spVals) == 1 {
		subproto = strings.TrimSpace(spVals[0])
		if strings.Contains(subproto, ",") {
			_ = resp.Body.Close()
			br.Reset(nil)
			readerPool.Put(br)
			_ = netConn.Close()
			return nil, fmt.Errorf("%w: multiple Sec-WebSocket-Protocol values", ErrBadHandshake)
		}
	}
	if len(opts.Subprotocols) == 0 {
		if subproto != "" {
			_ = resp.Body.Close()
			br.Reset(nil)
			readerPool.Put(br)
			_ = netConn.Close()
			return nil, fmt.Errorf("%w: unsolicited Sec-WebSocket-Protocol %q", ErrBadHandshake, subproto)
		}
	} else {
		matched := false
		for _, sp := range opts.Subprotocols {
			if subproto != "" && strings.EqualFold(strings.TrimSpace(sp), subproto) {
				matched = true
				break
			}
		}
		if !matched {
			_ = resp.Body.Close()
			br.Reset(nil)
			readerPool.Put(br)
			_ = netConn.Close()
			return nil, fmt.Errorf("%w: Sec-WebSocket-Protocol %q not in requested %v", ErrBadHandshake, subproto, opts.Subprotocols)
		}
	}

	closeHS()
	if err := ctx.Err(); err != nil {
		_ = resp.Body.Close()
		br.Reset(nil)
		readerPool.Put(br)
		_ = netConn.Close()
		return nil, err
	}

	// Clear dial deadline so subsequent reads/writes use connection deadlines explicitly.
	_ = netConn.SetDeadline(time.Time{})

	maxFrame := opts.MaxFrameSize
	if maxFrame <= 0 {
		maxFrame = DefaultMaxFrameBytes
	}
	c := &Conn{
		conn:         netConn,
		br:           br,
		pooledReader: true,
		isServer:     false,
		subprotocol:  subproto,
	}
	c.maxFrame.Store(int64(maxFrame))
	c.brRef.Store(1)
	return c, nil
}

// Subprotocol returns the negotiated WebSocket subprotocol (e.g. "ocpp2.0.1" or "ocpp1.6").
func (c *Conn) Subprotocol() string {
	if c == nil {
		return ""
	}
	return c.subprotocol
}

// RemoteAddr returns the remote network address.
func (c *Conn) RemoteAddr() net.Addr {
	if c == nil || c.conn == nil {
		return nil
	}
	return c.conn.RemoteAddr()
}

// LocalAddr returns the local network address.
func (c *Conn) LocalAddr() net.Addr {
	if c == nil || c.conn == nil {
		return nil
	}
	return c.conn.LocalAddr()
}

func (c *Conn) getMaxFrame() int {
	n := int(c.maxFrame.Load())
	if n <= 0 {
		return DefaultMaxFrameBytes
	}
	return n
}

// SetMaxFrameSize overrides the maximum accepted frame and reassembled message size.
func (c *Conn) SetMaxFrameSize(n int) {
	if n > 0 {
		c.maxFrame.Store(int64(n))
	}
}

// SetReadDeadline sets the read deadline on the underlying connection.
func (c *Conn) SetReadDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	c.readDeadline = t
	c.deadlineMu.Unlock()
	return c.conn.SetReadDeadline(t)
}

// SetWriteDeadline sets the write deadline on the underlying connection.
func (c *Conn) SetWriteDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	c.writeDeadline = t
	c.deadlineMu.Unlock()
	return c.conn.SetWriteDeadline(t)
}

// SetDeadline sets both read and write deadlines on the underlying connection.
func (c *Conn) SetDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	c.readDeadline = t
	c.writeDeadline = t
	c.deadlineMu.Unlock()
	return c.conn.SetDeadline(t)
}

// SetPingHandler registers an optional callback invoked whenever a Ping frame arrives.
func (c *Conn) SetPingHandler(fn func([]byte)) {
	c.cbMu.Lock()
	c.onPing = fn
	c.cbMu.Unlock()
}

// SetPongHandler registers an optional callback invoked whenever a Pong frame arrives.
func (c *Conn) SetPongHandler(fn func([]byte)) {
	c.cbMu.Lock()
	c.onPong = fn
	c.cbMu.Unlock()
}

// SetFrameRateChecker registers an optional per-frame rate-limit check invoked
// inside readFrame on every incoming wire frame (including Ping, Pong, and Continuation).
// Returning false closes the connection with ClosePolicyViolation (1008).
func (c *Conn) SetFrameRateChecker(fn func() bool) {
	c.cbMu.Lock()
	c.frameRateCheck = fn
	c.cbMu.Unlock()
}

// ReadText reads the next complete text message (handling fragmented continuation frames,
// pings, pongs, and close frames automatically). Binary frames are rejected with 1003.
func (c *Conn) ReadText() ([]byte, error) {
	for {
		op, data, err := c.ReadMessage()
		if err != nil {
			return nil, err
		}
		if op == OpText {
			return data, nil
		}
		if op == OpBinary {
			_ = c.CloseWithCode(CloseUnsupportedData, "OCPP-J requires UTF-8 text frames")
			return nil, ErrProtocolViolation
		}
	}
}

// ReadMessage reads one complete data message (OpText or OpBinary), automatically handling
// control frames (Ping, Pong, Close) even when interleaved inside fragmented messages.
func (c *Conn) ReadMessage() (byte, []byte, error) {
	var msgOp byte
	var assembled []byte
	inFrag := false
	fragDeadlineApplied := false
	defer func() {
		if fragDeadlineApplied {
			c.deadlineMu.Lock()
			rd := c.readDeadline
			c.deadlineMu.Unlock()
			_ = c.conn.SetReadDeadline(rd)
		}
	}()
	var fragStart time.Time
	fragLimit := c.fragTimeout
	if fragLimit <= 0 {
		fragLimit = maxFragDuration
	}

	for {
		if inFrag {
			rem := fragLimit - time.Since(fragStart)
			if rem <= 0 {
				_ = c.CloseWithCode(CloseProtocolError, "fragmented message timeout")
				return 0, nil, ErrProtocolViolation
			}
			dl := fragStart.Add(fragLimit)
			c.deadlineMu.Lock()
			callerRD := c.readDeadline
			c.deadlineMu.Unlock()
			if !callerRD.IsZero() && callerRD.Before(dl) {
				dl = callerRD
			}
			_ = c.conn.SetReadDeadline(dl)
			fragDeadlineApplied = true
		}
		fin, rsv, op, payload, err := c.readFrame()
		if err != nil {
			if inFrag && time.Since(fragStart) >= fragLimit {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() {
					_ = c.CloseWithCode(CloseProtocolError, "fragmented message timeout")
					return 0, nil, ErrProtocolViolation
				}
			}
			return 0, nil, err
		}
		if inFrag && time.Since(fragStart) > fragLimit {
			_ = c.CloseWithCode(CloseProtocolError, "fragmented message timeout")
			return 0, nil, ErrProtocolViolation
		}
		if rsv != 0 {
			_ = c.CloseWithCode(CloseProtocolError, "reserved bits unsupported")
			return 0, nil, ErrProtocolViolation
		}

		// Control frames (bit 3 set): must not be fragmented and <= 125 bytes.
		if op&0x08 != 0 {
			if !fin || len(payload) > 125 {
				_ = c.CloseWithCode(CloseProtocolError, "invalid control frame")
				return 0, nil, ErrProtocolViolation
			}
			switch op {
			case OpPing:
				_ = c.WritePong(payload)
				c.cbMu.RLock()
				fn := c.onPing
				c.cbMu.RUnlock()
				if fn != nil {
					fn(payload)
				}
			case OpPong:
				c.cbMu.RLock()
				fn := c.onPong
				c.cbMu.RUnlock()
				if fn != nil {
					fn(payload)
				}
			case OpClose:
				code := CloseNormalClosure
				var reason string
				if len(payload) == 1 {
					_ = c.CloseWithCode(CloseProtocolError, "invalid close payload")
					return 0, nil, ErrProtocolViolation
				}
				if len(payload) >= 2 {
					code = binary.BigEndian.Uint16(payload[:2])
					if !isValidWireCloseCode(code) {
						_ = c.CloseWithCode(CloseProtocolError, "invalid close status code")
						return 0, nil, ErrProtocolViolation
					}
					if !utf8.Valid(payload[2:]) {
						_ = c.CloseWithCode(CloseInvalidPayload, "invalid UTF-8 in close reason")
						return 0, nil, ErrProtocolViolation
					}
					reason = string(payload[2:])
				}
				_ = c.writeCloseFrame(code, reason)
				_ = c.Close()
				return 0, nil, &CloseError{Code: code, Reason: reason}
			default:
				_ = c.CloseWithCode(CloseProtocolError, "unknown control opcode")
				return 0, nil, ErrProtocolViolation
			}
			continue
		}

		switch op {
		case OpText, OpBinary:
			if inFrag {
				_ = c.CloseWithCode(CloseProtocolError, "unexpected data frame during fragmentation")
				return 0, nil, ErrProtocolViolation
			}
			if fin {
				if op == OpText && !utf8.Valid(payload) {
					_ = c.CloseWithCode(CloseInvalidPayload, "invalid UTF-8 in text frame")
					return 0, nil, ErrProtocolViolation
				}
				return op, payload, nil
			}
			msgOp = op
			inFrag = true
			fragStart = time.Now()
			assembled = append(assembled[:0], payload...)
			if len(assembled) > c.getMaxFrame() {
				_ = c.CloseWithCode(CloseMessageTooBig, "message too big")
				return 0, nil, ErrFrameTooLarge
			}
		case OpContinuation:
			if !inFrag {
				_ = c.CloseWithCode(CloseProtocolError, "unexpected continuation frame")
				return 0, nil, ErrProtocolViolation
			}
			if len(assembled)+len(payload) > c.getMaxFrame() {
				_ = c.CloseWithCode(CloseMessageTooBig, "message too big")
				return 0, nil, ErrFrameTooLarge
			}
			assembled = append(assembled, payload...)
			if fin {
				if msgOp == OpText && !utf8.Valid(assembled) {
					_ = c.CloseWithCode(CloseInvalidPayload, "invalid UTF-8 in text frame")
					return 0, nil, ErrProtocolViolation
				}
				return msgOp, assembled, nil
			}
		default:
			_ = c.CloseWithCode(CloseProtocolError, "unknown opcode")
			return 0, nil, ErrProtocolViolation
		}
	}
}

func isValidWireCloseCode(code uint16) bool {
	if code < 1000 || code >= 5000 {
		return false
	}
	if code >= 1016 && code <= 2999 {
		return false
	}
	switch code {
	case 1004, 1005, 1006, 1015:
		return false
	}
	return true
}

func (c *Conn) acquireReader() *bufio.Reader {
	if !c.pooledReader {
		if c.closed.Load() {
			return nil
		}
		return c.br
	}
	for {
		n := c.brRef.Load()
		if n <= 0 {
			return nil
		}
		if c.brRef.CompareAndSwap(n, n+1) {
			return c.br
		}
	}
}

func (c *Conn) releaseReader() {
	if !c.pooledReader {
		return
	}
	if c.brRef.Add(-1) == 0 && c.br != nil {
		c.br.Reset(nil)
		readerPool.Put(c.br)
		c.br = nil
	}
}

func (c *Conn) readFrame() (fin bool, rsv byte, op byte, payload []byte, err error) {
	if c.closed.Load() {
		return false, 0, 0, nil, ErrClosed
	}
	br := c.acquireReader()
	if br == nil {
		return false, 0, 0, nil, ErrClosed
	}
	defer c.releaseReader()
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return false, 0, 0, nil, err
	}

	c.cbMu.RLock()
	rateFn := c.frameRateCheck
	c.cbMu.RUnlock()
	if rateFn != nil && !rateFn() {
		_ = c.CloseWithCode(ClosePolicyViolation, "frame rate limit exceeded")
		return false, 0, 0, nil, ErrProtocolViolation
	}

	fin = (hdr[0] & 0x80) != 0
	rsv = (hdr[0] >> 4) & 0x07
	op = hdr[0] & 0x0F
	masked := (hdr[1] & 0x80) != 0
	length := uint64(hdr[1] & 0x7F)

	if rsv != 0 {
		_ = c.CloseWithCode(CloseProtocolError, "reserved bits unsupported")
		return false, 0, 0, nil, ErrProtocolViolation
	}
	switch op {
	case OpContinuation, OpText, OpBinary, OpClose, OpPing, OpPong:
	default:
		_ = c.CloseWithCode(CloseProtocolError, "unknown opcode")
		return false, 0, 0, nil, ErrProtocolViolation
	}
	if op&0x08 != 0 && (!fin || length > 125) {
		_ = c.CloseWithCode(CloseProtocolError, "invalid control frame")
		return false, 0, 0, nil, ErrProtocolViolation
	}

	if c.isServer && !masked {
		_ = c.CloseWithCode(CloseProtocolError, "client frames must be masked")
		return false, 0, 0, nil, ErrProtocolViolation
	}
	if !c.isServer && masked {
		_ = c.CloseWithCode(CloseProtocolError, "server frames must not be masked")
		return false, 0, 0, nil, ErrProtocolViolation
	}

	switch length {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(br, ext[:]); err != nil {
			return false, 0, 0, nil, err
		}
		length = uint64(binary.BigEndian.Uint16(ext[:]))
		if length < 126 {
			_ = c.CloseWithCode(CloseProtocolError, "non-minimal 16-bit payload length")
			return false, 0, 0, nil, ErrProtocolViolation
		}
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(br, ext[:]); err != nil {
			return false, 0, 0, nil, err
		}
		length = binary.BigEndian.Uint64(ext[:])
		if length&(1<<63) != 0 {
			_ = c.CloseWithCode(CloseProtocolError, "invalid 64-bit payload length")
			return false, 0, 0, nil, ErrProtocolViolation
		}
		if length <= 0xFFFF {
			_ = c.CloseWithCode(CloseProtocolError, "non-minimal 64-bit payload length")
			return false, 0, 0, nil, ErrProtocolViolation
		}
	}

	maxLen := uint64(c.getMaxFrame())
	if length > maxLen {
		_ = c.CloseWithCode(CloseMessageTooBig, "frame exceeds 256 KiB")
		return false, 0, 0, nil, ErrFrameTooLarge
	}

	var maskKey [4]byte
	if masked {
		if _, err := io.ReadFull(br, maskKey[:]); err != nil {
			return false, 0, 0, nil, err
		}
	}

	if length > 0 {
		var scratch [4096]byte
		lr := io.LimitReader(br, int64(length))
		var offset uint64
		for offset < length {
			toRead := len(scratch)
			if rem := length - offset; rem < uint64(toRead) {
				toRead = int(rem)
			}
			n, rerr := io.ReadFull(lr, scratch[:toRead])
			if n > 0 {
				chunk := scratch[:n]
				if masked {
					for i := 0; i < n; i++ {
						chunk[i] ^= maskKey[(int(offset)+i)&3]
					}
				}
				payload = append(payload, chunk...)
				offset += uint64(n)
			}
			if rerr != nil {
				return false, 0, 0, nil, rerr
			}
		}
	}
	return fin, rsv, op, payload, nil
}

// WriteText writes a complete RFC 6455 text frame.
func (c *Conn) WriteText(payload []byte) error {
	if !utf8.Valid(payload) {
		return ErrProtocolViolation
	}
	c.dataWriteMu.Lock()
	defer c.dataWriteMu.Unlock()
	return c.writeFrame(true, OpText, payload)
}

// WriteBinary writes a complete RFC 6455 binary frame.
func (c *Conn) WriteBinary(payload []byte) error {
	c.dataWriteMu.Lock()
	defer c.dataWriteMu.Unlock()
	return c.writeFrame(true, OpBinary, payload)
}

// WritePing sends an RFC 6455 Ping control frame (<= 125 bytes).
func (c *Conn) WritePing(payload []byte) error {
	if len(payload) > 125 {
		return ErrFrameTooLarge
	}
	return c.writeFrame(true, OpPing, payload)
}

// WritePong sends an RFC 6455 Pong control frame (<= 125 bytes).
func (c *Conn) WritePong(payload []byte) error {
	if len(payload) > 125 {
		return ErrFrameTooLarge
	}
	return c.writeFrame(true, OpPong, payload)
}

// WriteFragmentedText sends a text payload split across multiple RFC 6455 fragments of chunkSize bytes.
func (c *Conn) WriteFragmentedText(payload []byte, chunkSize int) error {
	if len(payload) > c.getMaxFrame() {
		return ErrFrameTooLarge
	}
	if !utf8.Valid(payload) {
		return ErrProtocolViolation
	}
	c.dataWriteMu.Lock()
	defer c.dataWriteMu.Unlock()
	if chunkSize <= 0 || len(payload) <= chunkSize {
		return c.writeFrame(true, OpText, payload)
	}
	first := true
	for len(payload) > 0 {
		n := chunkSize
		if n > len(payload) {
			n = len(payload)
		}
		chunk := payload[:n]
		payload = payload[n:]
		fin := len(payload) == 0
		op := OpContinuation
		if first {
			op = OpText
			first = false
		}
		if err := c.writeFrame(fin, op, chunk); err != nil {
			return err
		}
	}
	return nil
}

// CloseWithCode sends an RFC 6455 Close frame and closes the underlying connection.
func (c *Conn) CloseWithCode(code uint16, reason string) error {
	if c == nil {
		return nil
	}
	err := c.writeCloseFrame(code, reason)
	closeErr := c.Close()
	if err != nil {
		return err
	}
	return closeErr
}

// Close closes the underlying socket immediately without sending a close frame.
func (c *Conn) Close() error {
	if c == nil {
		return nil
	}
	if !c.closed.Swap(true) {
		err := c.conn.Close()
		c.releaseReader()
		return err
	}
	return nil
}

func truncateUTF8Bytes(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	end := maxBytes
	for end > 0 && !utf8.RuneStart(s[end]) {
		end--
	}
	return s[:end]
}

func (c *Conn) writeCloseFrame(code uint16, reason string) error {
	if c == nil || c.closed.Load() {
		return ErrClosed
	}
	if !isValidWireCloseCode(code) {
		return ErrProtocolViolation
	}
	reason = strings.ToValidUTF8(reason, "")
	reason = truncateUTF8Bytes(reason, 123)
	buf := make([]byte, 2+len(reason))
	binary.BigEndian.PutUint16(buf[:2], code)
	copy(buf[2:], reason)
	return c.writeFrame(true, OpClose, buf)
}

func (c *Conn) writeFrame(fin bool, op byte, payload []byte) error {
	if c == nil || c.closed.Load() {
		return ErrClosed
	}
	if maxF := c.getMaxFrame(); len(payload) > maxF {
		return ErrFrameTooLarge
	}

	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed.Load() {
		return ErrClosed
	}
	c.deadlineMu.Lock()
	callerWD := c.writeDeadline
	c.deadlineMu.Unlock()
	dl := time.Now().Add(5 * time.Second)
	if !callerWD.IsZero() && callerWD.Before(dl) {
		dl = callerWD
	}
	_ = c.conn.SetWriteDeadline(dl)
	defer func() {
		c.deadlineMu.Lock()
		wd := c.writeDeadline
		c.deadlineMu.Unlock()
		_ = c.conn.SetWriteDeadline(wd)
	}()

	var hdr [14]byte
	hdrLen := 2
	if fin {
		hdr[0] = 0x80 | (op & 0x0F)
	} else {
		hdr[0] = op & 0x0F
	}

	n := len(payload)
	var maskBit byte
	if !c.isServer {
		maskBit = 0x80
	}
	switch {
	case n < 126:
		hdr[1] = maskBit | byte(n)
	case n <= 0xFFFF:
		hdr[1] = maskBit | 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		hdrLen = 4
	default:
		hdr[1] = maskBit | 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(n))
		hdrLen = 10
	}

	var maskKey [4]byte
	if !c.isServer {
		if _, err := rand.Read(maskKey[:]); err != nil {
			return err
		}
		copy(hdr[hdrLen:hdrLen+4], maskKey[:])
		hdrLen += 4
	}

	if c.isServer && n+hdrLen <= 4096 {
		bufPtr := writeBufPool.Get().(*[]byte)
		frame := *bufPtr
		copy(frame[:hdrLen], hdr[:hdrLen])
		copy(frame[hdrLen:hdrLen+n], payload)
		err := writeAll(c.conn, frame[:hdrLen+n])
		clear(frame[:hdrLen+n])
		writeBufPool.Put(bufPtr)
		return err
	}

	if err := writeAll(c.conn, hdr[:hdrLen]); err != nil {
		return err
	}
	if n == 0 {
		return nil
	}
	if c.isServer {
		return writeAll(c.conn, payload)
	}

	masked := make([]byte, n)
	for i := range payload {
		masked[i] = payload[i] ^ maskKey[i&3]
	}
	err := writeAll(c.conn, masked)
	clear(masked)
	return err
}

func writeAll(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		b = b[n:]
	}
	return nil
}

type handshakeLimitReader struct {
	r         io.Reader
	remaining int64
	done      atomic.Bool
}

func (h *handshakeLimitReader) Read(p []byte) (int, error) {
	if h.done.Load() {
		return h.r.Read(p)
	}
	if h.remaining <= 0 {
		return 0, fmt.Errorf("%w: handshake response headers exceed limit", ErrBadHandshake)
	}
	if int64(len(p)) > h.remaining {
		p = p[:h.remaining]
	}
	n, err := h.r.Read(p)
	h.remaining -= int64(n)
	return n, err
}

func headerContainsToken(h http.Header, key, token string) bool {
	for _, v := range h.Values(key) {
		for _, part := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(part), token) {
				return true
			}
		}
	}
	return false
}
