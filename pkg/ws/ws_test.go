package ws

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
)

func TestUpgradeAndDialSubprotocolsAndAuth(t *testing.T) {
	var gotUser, gotPass string
	var gotAuthOK bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUser, gotPass, gotAuthOK = r.BasicAuth()
		c, err := Upgrade(w, r, []string{"ocpp2.0.1", "ocpp1.6"})
		if err != nil {
			return
		}
		defer c.Close()

		if c.Subprotocol() != "ocpp2.0.1" {
			t.Errorf("server subprotocol = %q, want ocpp2.0.1", c.Subprotocol())
		}
		msg, err := c.ReadText()
		if err != nil {
			t.Errorf("server ReadText: %v", err)
			return
		}
		if err := c.WriteText([]byte("echo:" + string(msg))); err != nil {
			t.Errorf("server WriteText: %v", err)
		}
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/tenant/CP-01"
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	c, err := Dial(ctx, wsURL, DialOptions{
		Username:     "CP-01",
		Password:     "secret123",
		Subprotocols: []string{"ocpp1.6", "ocpp2.0.1"},
	})
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer c.Close()

	if c.Subprotocol() != "ocpp2.0.1" {
		t.Fatalf("client subprotocol = %q, want ocpp2.0.1", c.Subprotocol())
	}
	if err := c.WriteText([]byte(`[2,"1","Heartbeat",{}]`)); err != nil {
		t.Fatalf("WriteText: %v", err)
	}
	reply, err := c.ReadText()
	if err != nil {
		t.Fatalf("ReadText: %v", err)
	}
	if string(reply) != `echo:[2,"1","Heartbeat",{}]` {
		t.Fatalf("unexpected reply: %q", reply)
	}
	if !gotAuthOK || gotUser != "CP-01" || gotPass != "secret123" {
		t.Fatalf("basic auth mismatch: ok=%v user=%q pass=%q", gotAuthOK, gotUser, gotPass)
	}
}

func TestFragmentationPingPongAndClose1001(t *testing.T) {
	pongCh := make(chan []byte, 1)
	doneCh := make(chan struct{})

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(doneCh)
		c, err := Upgrade(w, r, []string{"ocpp1.6"})
		if err != nil {
			return
		}
		defer c.Close()
		c.SetPongHandler(func(b []byte) {
			select {
			case pongCh <- append([]byte(nil), b...):
			default:
			}
		})

		msg, err := c.ReadText()
		if err != nil {
			t.Errorf("ReadText fragmented: %v", err)
			return
		}
		if len(msg) != 5000 {
			t.Errorf("fragmented len = %d, want 5000", len(msg))
		}
		if err := c.WritePing([]byte("hb-ping")); err != nil {
			t.Errorf("WritePing: %v", err)
			return
		}
		// Read until close frame 1001 arrives.
		_, _, err = c.ReadMessage()
		var ce *CloseError
		if !errors.As(err, &ce) || ce.Code != CloseGoingAway {
			t.Errorf("expected CloseError 1001, got %v", err)
		}
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	c, err := Dial(context.Background(), wsURL, DialOptions{Subprotocols: []string{"ocpp1.6"}})
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}

	payload := bytes.Repeat([]byte("A"), 5000)
	if err := c.WriteFragmentedText(payload, 1024); err != nil {
		t.Fatalf("WriteFragmentedText: %v", err)
	}

	// Trigger client read loop briefly to handle server Ping -> automatic Pong, then close with 1001.
	go func() {
		_, _, _ = c.ReadMessage()
	}()

	select {
	case p := <-pongCh:
		if string(p) != "hb-ping" {
			t.Fatalf("pong payload = %q, want hb-ping", p)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for Pong")
	}

	if err := c.CloseWithCode(CloseGoingAway, "draining"); err != nil {
		t.Fatalf("CloseWithCode: %v", err)
	}
	<-doneCh
}

func TestMaxFrameSizeEnforcedAndConcurrentWrites(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := Upgrade(w, r, []string{"ocpp1.6"})
		if err != nil {
			return
		}
		defer c.Close()
		c.SetMaxFrameSize(1024)
		_, _, err = c.ReadMessage()
		if !errors.Is(err, ErrFrameTooLarge) {
			t.Errorf("expected ErrFrameTooLarge, got %v", err)
		}
	}))
	defer srv.Close()

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http")
	c, err := Dial(context.Background(), wsURL, DialOptions{Subprotocols: []string{"ocpp1.6"}})
	if err != nil {
		t.Fatalf("Dial: %v", err)
	}
	defer c.Close()

	// Oversized frame must be rejected by server.
	_ = c.WriteText(bytes.Repeat([]byte("X"), 2048))

	// Also verify concurrent writes on a normal connection don't race.
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := Upgrade(w, r, []string{"ocpp2.0.1"})
		if err != nil {
			return
		}
		defer conn.Close()
		for i := 0; i < 20; i++ {
			if _, err := conn.ReadText(); err != nil {
				return
			}
		}
	}))
	defer srv2.Close()

	c2, err := Dial(context.Background(), "ws"+strings.TrimPrefix(srv2.URL, "http"), DialOptions{Subprotocols: []string{"ocpp2.0.1"}})
	if err != nil {
		t.Fatalf("Dial 2: %v", err)
	}
	defer c2.Close()
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = c2.WriteText([]byte(`[2,"x","Heartbeat",{}]`))
		}()
	}
	wg.Wait()
}

func TestNegotiateSubprotocolAndAccept(t *testing.T) {
	// RFC 6455 §1.3 test vector
	key := "dGhlIHNhbXBsZSBub25jZQ=="
	if _, err := base64.StdEncoding.DecodeString(key); err != nil {
		t.Fatal(err)
	}
	if got := ComputeAccept(key); got != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" {
		t.Fatalf("ComputeAccept = %q, want s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", got)
	}
	if got := NegotiateSubprotocol([]string{"ocpp1.6, ocpp2.0.1"}, []string{"ocpp2.0.1", "ocpp1.6"}); got != "ocpp2.0.1" {
		t.Fatalf("NegotiateSubprotocol = %q, want ocpp2.0.1", got)
	}
	if got := NegotiateSubprotocol([]string{"ocpp1.6"}, []string{"ocpp2.0.1", "ocpp1.6"}); got != "ocpp1.6" {
		t.Fatalf("NegotiateSubprotocol = %q, want ocpp1.6", got)
	}
}

func TestDialRejectsCRLF(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name string
		url  string
		opts DialOptions
	}{
		{"url_cr", "ws://127.0.0.1:8080/a\rb", DialOptions{}},
		{"url_lf", "ws://127.0.0.1:8080/a\nb", DialOptions{}},
		{"subproto_crlf", "ws://127.0.0.1:8080/ok", DialOptions{Subprotocols: []string{"ocpp1.6\r\nX-Injected: 1"}}},
		{"header_name_crlf", "ws://127.0.0.1:8080/ok", DialOptions{Headers: http.Header{"X-Bad\r\nName": {"val"}}}},
		{"header_val_crlf", "ws://127.0.0.1:8080/ok", DialOptions{Headers: http.Header{"X-Test": {"val\r\nEvil: 1"}}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := Dial(ctx, tc.url, tc.opts)
			if err == nil {
				_ = c.Close()
				t.Fatalf("expected Dial to reject %s", tc.name)
			}
			if !errors.Is(err, ErrBadHandshake) && !strings.Contains(err.Error(), "control character") {
				t.Fatalf("unexpected error for %s: %v", tc.name, err)
			}
		})
	}
}

type deadlineTrackingConn struct {
	net.Conn
	mu             sync.Mutex
	writeDeadlines []time.Time
}

func (d *deadlineTrackingConn) Write(p []byte) (int, error) { return len(p), nil }
func (d *deadlineTrackingConn) Close() error                { return nil }
func (d *deadlineTrackingConn) SetWriteDeadline(t time.Time) error {
	d.mu.Lock()
	d.writeDeadlines = append(d.writeDeadlines, t)
	d.mu.Unlock()
	return nil
}

func TestWriteFrameSetsWriteDeadline(t *testing.T) {
	dc := &deadlineTrackingConn{}
	c := &Conn{
		conn:     dc,
		isServer: true,
	}
	if err := c.WritePong([]byte("hi")); err != nil {
		t.Fatalf("WritePong: %v", err)
	}
	dc.mu.Lock()
	defer dc.mu.Unlock()
	if len(dc.writeDeadlines) < 2 {
		t.Fatalf("expected SetWriteDeadline set and cleared, got %v", dc.writeDeadlines)
	}
	if dc.writeDeadlines[0].IsZero() {
		t.Fatal("expected non-zero 5s write deadline before frame write")
	}
	if !dc.writeDeadlines[len(dc.writeDeadlines)-1].IsZero() {
		t.Fatal("expected write deadline cleared after frame write")
	}
}

func maskedRawClientFrame(fin bool, op byte, payload []byte, extMode int) []byte {
	var b bytes.Buffer
	b0 := op & 0x0F
	if fin {
		b0 |= 0x80
	}
	b.WriteByte(b0)
	maskBit := byte(0x80)
	switch extMode {
	case 126:
		b.WriteByte(maskBit | 126)
		var ext [2]byte
		binary.BigEndian.PutUint16(ext[:], uint16(len(payload)))
		b.Write(ext[:])
	case 127:
		b.WriteByte(maskBit | 127)
		var ext [8]byte
		binary.BigEndian.PutUint64(ext[:], uint64(len(payload)))
		b.Write(ext[:])
	default:
		b.WriteByte(maskBit | byte(len(payload)))
	}
	mask := [4]byte{0x12, 0x34, 0x56, 0x78}
	b.Write(mask[:])
	for i, p := range payload {
		b.WriteByte(p ^ mask[i&3])
	}
	return b.Bytes()
}

func readServerCloseCode(t *testing.T, rawConn net.Conn) uint16 {
	t.Helper()
	_ = rawConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	c := &Conn{conn: rawConn, br: bufio.NewReader(rawConn), isServer: false}
	_, _, err := c.ReadMessage()
	var ce *CloseError
	if !errors.As(err, &ce) {
		t.Fatalf("expected CloseError from server, got %v", err)
	}
	return ce.Code
}

func TestWSRejectsBinaryFramesAndInvalidUTF8AndBadCloseCode(t *testing.T) {
	runRawServerCheck := func(t *testing.T, useReadText bool, wire []byte, wantClose uint16) {
		t.Helper()
		srvDone := make(chan error, 1)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			c, err := Upgrade(w, r, []string{"ocpp1.6"})
			if err != nil {
				srvDone <- err
				return
			}
			defer c.Close()
			if useReadText {
				_, err = c.ReadText()
			} else {
				_, _, err = c.ReadMessage()
			}
			srvDone <- err
		}))
		defer srv.Close()

		addr := strings.TrimPrefix(srv.URL, "http://")
		rawConn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		defer rawConn.Close()

		req := "GET / HTTP/1.1\r\nHost: " + addr + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: ocpp1.6\r\n\r\n"
		if _, err := io.WriteString(rawConn, req); err != nil {
			t.Fatal(err)
		}
		br := bufio.NewReader(rawConn)
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodGet})
		if err != nil || resp.StatusCode != 101 {
			t.Fatalf("handshake failed: resp=%v err=%v", resp, err)
		}
		if _, err := rawConn.Write(wire); err != nil {
			t.Fatal(err)
		}

		c := &Conn{conn: rawConn, br: br, isServer: false}
		_, _, rerr := c.ReadMessage()
		var ce *CloseError
		if !errors.As(rerr, &ce) || ce.Code != wantClose {
			t.Fatalf("client saw %v, want CloseError %d", rerr, wantClose)
		}
		serr := <-srvDone
		if !errors.Is(serr, ErrProtocolViolation) {
			t.Fatalf("server returned %v, want ErrProtocolViolation", serr)
		}
	}

	t.Run("binary_frame_1003", func(t *testing.T) {
		runRawServerCheck(t, true, maskedRawClientFrame(true, OpBinary, []byte{0x01, 0x02}, 0), CloseUnsupportedData)
	})
	t.Run("invalid_utf8_text_1007", func(t *testing.T) {
		runRawServerCheck(t, true, maskedRawClientFrame(true, OpText, []byte{0xff, 0xfe}, 0), CloseInvalidPayload)
	})
	t.Run("invalid_utf8_fragmented_text_1007", func(t *testing.T) {
		var buf bytes.Buffer
		buf.Write(maskedRawClientFrame(false, OpText, []byte("ok"), 0))
		buf.Write(maskedRawClientFrame(true, OpContinuation, []byte{0xff}, 0))
		runRawServerCheck(t, true, buf.Bytes(), CloseInvalidPayload)
	})
	t.Run("invalid_utf8_close_reason_1007", func(t *testing.T) {
		p := []byte{0x03, 0xe8, 0xff, 0xfe} // 1000 + invalid UTF-8
		runRawServerCheck(t, false, maskedRawClientFrame(true, OpClose, p, 0), CloseInvalidPayload)
	})
	for _, badCode := range []uint16{999, 1004, 1005, 1006, 1015, 2000, 5000} {
		t.Run("bad_close_code", func(t *testing.T) {
			var p [2]byte
			binary.BigEndian.PutUint16(p[:], badCode)
			runRawServerCheck(t, false, maskedRawClientFrame(true, OpClose, p[:], 0), CloseProtocolError)
		})
	}
	t.Run("non_minimal_126_length_1002", func(t *testing.T) {
		runRawServerCheck(t, true, maskedRawClientFrame(true, OpText, []byte("hello"), 126), CloseProtocolError)
	})
	t.Run("non_minimal_127_length_1002", func(t *testing.T) {
		runRawServerCheck(t, true, maskedRawClientFrame(true, OpText, bytes.Repeat([]byte("a"), 200), 127), CloseProtocolError)
	})
}

func TestNegotiateSubprotocolCanonicalAndDialValidation(t *testing.T) {
	if got := NegotiateSubprotocol([]string{"OCPP2.0.1"}, []string{"ocpp2.0.1", "ocpp1.6"}); got != "ocpp2.0.1" {
		t.Fatalf("NegotiateSubprotocol canonical casing = %q, want ocpp2.0.1", got)
	}

	// Server ignores requested subprotocol and returns none -> Dial must reject.
	srvNoProto := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := Upgrade(w, r, []string{"ocpp1.6"})
		if err == nil {
			_ = c.Close()
		}
	}))
	defer srvNoProto.Close()

	_, err := Dial(context.Background(), "ws"+strings.TrimPrefix(srvNoProto.URL, "http"), DialOptions{
		Subprotocols: []string{"ocpp2.0.1"},
	})
	if !errors.Is(err, ErrBadHandshake) {
		t.Fatalf("expected ErrBadHandshake on missing/mismatched subprotocol, got %v", err)
	}
}

func TestFrameRateCheckerCoversPingAndTruncatedHeaderNoOOM(t *testing.T) {
	var count atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := Upgrade(w, r, []string{"ocpp1.6"})
		if err != nil {
			return
		}
		defer c.Close()
		c.SetFrameRateChecker(func() bool {
			return count.Add(1) <= 2
		})
		_, _ = c.ReadText()
	}))
	defer srv.Close()

	c, err := Dial(context.Background(), "ws"+strings.TrimPrefix(srv.URL, "http"), DialOptions{Subprotocols: []string{"ocpp1.6"}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	for i := 0; i < 4; i++ {
		_ = c.WritePing([]byte("p"))
	}
	_, _, rerr := c.ReadMessage()
	var ce *CloseError
	if !errors.As(rerr, &ce) || ce.Code != ClosePolicyViolation {
		t.Fatalf("expected ClosePolicyViolation (1008) on Ping flood, got %v", rerr)
	}

	// Truncated 256 KiB frame header must fail with ErrUnexpectedEOF without pre-allocating 256 KiB.
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	go func() {
		// FIN+OpText, masked, len=127, extended len=262144, mask=0, 0 payload bytes, then EOF.
		var hdr [14]byte
		hdr[0] = 0x81
		hdr[1] = 0x80 | 127
		binary.BigEndian.PutUint64(hdr[2:10], DefaultMaxFrameBytes)
		_, _ = c2.Write(hdr[:])
		_ = c2.Close()
	}()
	sc := &Conn{conn: c1, br: bufio.NewReader(c1), isServer: true}
	allocs := testing.AllocsPerRun(1, func() {
		_, _, _, _, err = sc.readFrame()
	})
	if err == nil {
		t.Fatal("expected readFrame error on truncated 256 KiB frame")
	}
	if allocs > 5 {
		t.Fatalf("unexpected allocations on truncated 256 KiB header: %v", allocs)
	}
}

func TestWSConcurrentFragmentedWritesCloseUTF8DeadlineAndFragTimeout(t *testing.T) {
	// 1. Concurrent WriteFragmentedText and WriteText must never interleave continuation frames.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := Upgrade(w, r, []string{"ocpp1.6"})
		if err != nil {
			return
		}
		defer c.Close()
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			_ = c.WriteFragmentedText(bytes.Repeat([]byte("A"), 200), 17)
		}()
		go func() {
			defer wg.Done()
			_ = c.WriteText([]byte("SINGLE_TEXT_FRAME"))
		}()
		wg.Wait()
		time.Sleep(50 * time.Millisecond)
	}))
	defer srv.Close()

	// Verify Upgrade clears pre-existing read deadline if any was set before handshake, and concurrent reads succeed.
	c, err := Dial(context.Background(), "ws"+strings.TrimPrefix(srv.URL, "http"), DialOptions{Subprotocols: []string{"ocpp1.6"}})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	seen := map[string]bool{}
	for i := 0; i < 2; i++ {
		msg, err := c.ReadText()
		if err != nil {
			t.Fatalf("ReadText[%d] failed: %v", i, err)
		}
		seen[string(msg)] = true
	}
	if !seen[string(bytes.Repeat([]byte("A"), 200))] || !seen["SINGLE_TEXT_FRAME"] {
		t.Fatalf("fragmented and concurrent write interleaved/corrupted: %v", seen)
	}

	// 2. Rune-safe Close reason truncation across multi-byte UTF-8 boundary.
	longUTF8 := strings.Repeat("a", 121) + "😀😀" // byte 121..124 is 4-byte emoji
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()
	sc := &Conn{conn: c1, br: bufio.NewReader(c1), isServer: true}
	cc := &Conn{conn: c2, br: bufio.NewReader(c2), isServer: false}
	go func() {
		_ = sc.CloseWithCode(CloseNormalClosure, longUTF8)
	}()
	_, _, rerr := cc.ReadMessage()
	var ce *CloseError
	if !errors.As(rerr, &ce) {
		t.Fatalf("expected CloseError, got %v", rerr)
	}
	if len(ce.Reason) > 123 || !utf8.ValidString(ce.Reason) {
		t.Fatalf("close reason invalid UTF-8 or >123 bytes: len=%d valid=%v", len(ce.Reason), utf8.ValidString(ce.Reason))
	}

	// 3. Stalled fragmented message exceeds fragTimeout -> CloseProtocolError.
	p1, p2 := net.Pipe()
	defer p1.Close()
	defer p2.Close()
	readerConn := &Conn{conn: p1, br: bufio.NewReader(p1), isServer: true, fragTimeout: 40 * time.Millisecond}
	go func() {
		// FIN=false, OpText, masked=1
		_, _ = p2.Write(maskedRawClientFrame(false, OpText, []byte("part1"), 0))
		time.Sleep(150 * time.Millisecond)
		_ = p2.Close()
	}()
	_, _, ferr := readerConn.ReadMessage()
	if !errors.Is(ferr, ErrProtocolViolation) {
		t.Fatalf("expected ErrProtocolViolation on fragmented timeout, got %v", ferr)
	}
}

func TestNIT983FragmentationDeadlineRestoreIPv6HandshakeTimeoutAndRace(t *testing.T) {
	// 1. Fragmented message must restore caller readDeadline (zero = no deadline) on FIN=1,
	// so idle reads lasting longer than fragTimeout do not spuriously time out.
	p1, p2 := net.Pipe()
	defer p1.Close()
	defer p2.Close()
	sc := &Conn{conn: p1, br: bufio.NewReader(p1), isServer: true, fragTimeout: 40 * time.Millisecond}
	go func() {
		_, _ = p2.Write(maskedRawClientFrame(false, OpText, []byte("hel"), 0))
		_, _ = p2.Write(maskedRawClientFrame(true, OpContinuation, []byte("lo"), 0))
		time.Sleep(80 * time.Millisecond)
		_, _ = p2.Write(maskedRawClientFrame(true, OpText, []byte("after-idle"), 0))
	}()
	msg1, err := sc.ReadText()
	if err != nil || string(msg1) != "hello" {
		t.Fatalf("frag read1 = %q, %v", msg1, err)
	}
	msg2, err := sc.ReadText()
	if err != nil || string(msg2) != "after-idle" {
		t.Fatalf("post-frag read2 after >fragTimeout = %q, %v", msg2, err)
	}

	// 2. Tighter caller SetReadDeadline is never extended by fragLimit.
	q1, q2 := net.Pipe()
	defer q1.Close()
	defer q2.Close()
	scTight := &Conn{conn: q1, br: bufio.NewReader(q1), isServer: true, fragTimeout: 5 * time.Second}
	_ = scTight.SetReadDeadline(time.Now().Add(40 * time.Millisecond))
	go func() {
		_, _ = q2.Write(maskedRawClientFrame(false, OpText, []byte("part"), 0))
		time.Sleep(150 * time.Millisecond)
	}()
	_, _, terr := scTight.ReadMessage()
	var ne net.Error
	if !errors.As(terr, &ne) || !ne.Timeout() {
		t.Fatalf("expected caller read timeout instead of extending to 5s, got %v", terr)
	}

	// 3. Portless IPv6 literal URL parsing/dial attempts [::1]:80 instead of failing with missing port.
	_, ipv6Err := Dial(context.Background(), "ws://[::1]/ocpp", DialOptions{DialTimeout: 80 * time.Millisecond})
	if ipv6Err == nil || strings.Contains(ipv6Err.Error(), "missing port") {
		t.Fatalf("expected portless IPv6 Dial to add :80 and avoid 'missing port', got %v", ipv6Err)
	}

	// 4. Handshake timeout enforced even with context.Background() on a tarpit server.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	start := time.Now()
	_, hsErr := Dial(context.Background(), "ws://"+ln.Addr().String()+"/ocpp", DialOptions{DialTimeout: 60 * time.Millisecond})
	elapsed := time.Since(start)
	if hsErr == nil {
		t.Fatal("expected Dial to time out on stalled HTTP 101 handshake")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("Dial handshake took too long: %v", elapsed)
	}
	select {
	case ac := <-accepted:
		_ = ac.Close()
	default:
	}

	// 5. Concurrent SetMaxFrameSize + writeFrame/readFrame under -race.
	r1, r2 := net.Pipe()
	defer r1.Close()
	defer r2.Close()
	rc := &Conn{conn: r1, br: bufio.NewReader(r1), isServer: true}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 50; i++ {
			rc.SetMaxFrameSize(1024 + i)
		}
	}()
	go func() {
		defer wg.Done()
		buf := make([]byte, 4096)
		for {
			if _, err := r2.Read(buf); err != nil {
				return
			}
		}
	}()
	for i := 0; i < 20; i++ {
		_ = rc.WriteText([]byte("ping"))
	}
	_ = r1.Close()
	wg.Wait()
}
