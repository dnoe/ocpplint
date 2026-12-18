package ws

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

type fuzzMemConn struct {
	r      *bytes.Reader
	w      bytes.Buffer
	closed bool
}

func (m *fuzzMemConn) Read(p []byte) (int, error) {
	if m.closed {
		return 0, io.EOF
	}
	return m.r.Read(p)
}
func (m *fuzzMemConn) Write(p []byte) (int, error) {
	if m.closed {
		return 0, io.ErrClosedPipe
	}
	// Cap discarded response bytes to keep fuzz runs bounded in memory.
	if m.w.Len() < 4096 {
		m.w.Write(p)
	}
	return len(p), nil
}
func (m *fuzzMemConn) Close() error                       { m.closed = true; return nil }
func (m *fuzzMemConn) LocalAddr() net.Addr                { return &net.TCPAddr{} }
func (m *fuzzMemConn) RemoteAddr() net.Addr               { return &net.TCPAddr{} }
func (m *fuzzMemConn) SetDeadline(t time.Time) error      { return nil }
func (m *fuzzMemConn) SetReadDeadline(t time.Time) error  { return nil }
func (m *fuzzMemConn) SetWriteDeadline(t time.Time) error { return nil }

func makeMaskedFrame(fin bool, rsv, op byte, mask [4]byte, payload []byte) []byte {
	var hdr [14]byte
	b0 := op & 0x0F
	if fin {
		b0 |= 0x80
	}
	b0 |= (rsv & 0x07) << 4
	hdr[0] = b0

	n := len(payload)
	hdrLen := 2
	switch {
	case n < 126:
		hdr[1] = 0x80 | byte(n)
	case n <= 0xFFFF:
		hdr[1] = 0x80 | 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		hdrLen = 4
	default:
		hdr[1] = 0x80 | 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(n))
		hdrLen = 10
	}
	copy(hdr[hdrLen:hdrLen+4], mask[:])
	hdrLen += 4

	out := make([]byte, hdrLen+n)
	copy(out[:hdrLen], hdr[:hdrLen])
	for i := range payload {
		out[hdrLen+i] = payload[i] ^ mask[i&3]
	}
	return out
}

func FuzzWSFrameRead(f *testing.F) {
	mask := [4]byte{0x12, 0x34, 0x56, 0x78}
	// Valid masked text frame.
	f.Add(makeMaskedFrame(true, 0, OpText, mask, []byte(`[2,"1","Heartbeat",{}]`)), true)
	// Fragmented text + ping + continuation.
	var frag []byte
	frag = append(frag, makeMaskedFrame(false, 0, OpText, mask, []byte(`[2,"1",`))...)
	frag = append(frag, makeMaskedFrame(true, 0, OpPing, mask, []byte(`hi`))...)
	frag = append(frag, makeMaskedFrame(true, 0, OpContinuation, mask, []byte(`"Heartbeat",{}]`))...)
	f.Add(frag, true)
	// Unmasked client frame (must be rejected in server mode).
	f.Add([]byte{0x81, 0x02, 'h', 'i'}, true)
	// RSV bits set (must be rejected).
	f.Add(makeMaskedFrame(true, 1, OpText, mask, []byte("abc")), true)
	// 64-bit length with MSB set (1<<63).
	f.Add([]byte{0x81, 0xFF, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 1, 2, 3, 4}, true)
	// Non-minimal 16-bit length (<126).
	f.Add([]byte{0x81, 0xFE, 0x00, 0x05, 1, 2, 3, 4, 'a', 'b', 'c', 'd', 'e'}, true)
	// Oversized control frame (>125 bytes).
	f.Add(makeMaskedFrame(true, 0, OpPing, mask, bytes.Repeat([]byte("A"), 126)), true)
	// Invalid UTF-8 in close reason.
	f.Add(makeMaskedFrame(true, 0, OpClose, mask, []byte{0x03, 0xE8, 0xFF, 0xFE}), true)
	// Server-mode unmasked close frame (1000).
	f.Add([]byte{0x88, 0x02, 0x03, 0xE8}, false)

	const maxFrame = 4096
	f.Fuzz(func(t *testing.T, data []byte, isServer bool) {
		if len(data) > 16*1024 {
			return
		}
		mc := &fuzzMemConn{r: bytes.NewReader(data)}
		c := &Conn{
			conn:        mc,
			br:          bufio.NewReaderSize(mc, 4096),
			isServer:    isServer,
			fragTimeout: time.Second,
		}
		c.SetMaxFrameSize(maxFrame)
		c.brRef.Store(1)

		for range 8 {
			op, msg, err := c.ReadMessage()
			if err != nil {
				if len(msg) > maxFrame {
					t.Fatalf("returned oversized message %d > %d on error", len(msg), maxFrame)
				}
				break
			}
			if len(msg) > maxFrame {
				t.Fatalf("ReadMessage exceeded maxFrame: %d > %d", len(msg), maxFrame)
			}
			if op != OpText && op != OpBinary {
				t.Fatalf("ReadMessage returned non-data opcode %#x", op)
			}
			if op == OpText && !utf8.Valid(msg) {
				t.Fatalf("ReadMessage returned invalid UTF-8 for OpText")
			}
		}

		// Explicit protocol invariants on single-frame edge cases:
		if len(data) >= 2 && isServer {
			masked := (data[1] & 0x80) != 0
			rsv := (data[0] >> 4) & 0x07
			if !masked || rsv != 0 {
				mc2 := &fuzzMemConn{r: bytes.NewReader(data)}
				c2 := &Conn{
					conn:        mc2,
					br:          bufio.NewReaderSize(mc2, 4096),
					isServer:    true,
					fragTimeout: time.Second,
				}
				c2.SetMaxFrameSize(maxFrame)
				c2.brRef.Store(1)
				if _, _, err := c2.ReadMessage(); err == nil {
					t.Fatalf("server accepted unmasked (%v) or non-zero RSV (%d) frame", !masked, rsv)
				} else if !errors.Is(err, ErrProtocolViolation) && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
					// ErrFrameTooLarge can trigger before RSV check if length > maxFrame, which is also a rejection.
					if !errors.Is(err, ErrFrameTooLarge) {
						t.Fatalf("unexpected error on invalid server frame: %v", err)
					}
				}
			}
		}
	})
}

func FuzzNegotiateSubprotocol(f *testing.F) {
	f.Add("ocpp1.6, ocpp2.0.1", "ocpp2.0.1,ocpp1.6")
	f.Add("OCPP2.0.1", "ocpp2.0.1,ocpp1.6")
	f.Add("ocpp1.5, chat", "ocpp2.0.1,ocpp1.6")
	f.Add(" , , ", "")

	f.Fuzz(func(t *testing.T, headerRaw, prefRaw string) {
		var headers []string
		if headerRaw != "" {
			headers = strings.Split(headerRaw, "\n")
		}
		var prefs []string
		for _, p := range strings.Split(prefRaw, ",") {
			if tr := strings.TrimSpace(p); tr != "" {
				prefs = append(prefs, tr)
			}
		}
		effectivePrefs := prefs
		if len(effectivePrefs) == 0 {
			effectivePrefs = []string{"ocpp2.0.1", "ocpp1.6"}
		}

		got1 := NegotiateSubprotocol(headers, prefs)
		got2 := NegotiateSubprotocol(headers, prefs)
		if got1 != got2 {
			t.Fatalf("non-deterministic NegotiateSubprotocol: %q vs %q", got1, got2)
		}
		if got1 != "" && !slices.Contains(effectivePrefs, got1) {
			t.Fatalf("NegotiateSubprotocol returned %q not in %v", got1, effectivePrefs)
		}
	})
}
