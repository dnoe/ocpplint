package ws

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestNIT_CRE_DialCapsHandshakeHeaders(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = bufio.NewReader(conn).ReadString('\n')
		_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\n")
		chunk := "X-Pad: " + strings.Repeat("A", 1024) + "\r\n"
		for i := 0; i < 200; i++ {
			if _, werr := io.WriteString(conn, chunk); werr != nil {
				return
			}
		}
		_, _ = io.WriteString(conn, "\r\n")
	}()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err = Dial(ctx, "ws://"+ln.Addr().String()+"/ocpp", DialOptions{})
	if err == nil || !errors.Is(err, ErrBadHandshake) {
		t.Fatalf("expected ErrBadHandshake for oversized headers, got %v", err)
	}
}

func TestNIT_CRE_DialRejectsEmptyHostAndUnsolicitedHeaders(t *testing.T) {
	if _, err := Dial(context.Background(), "ws:///path", DialOptions{}); err == nil {
		t.Fatalf("expected error for empty hostname")
	}

	makeServer := func(extraHeader string) (string, func()) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			defer conn.Close()
			br := bufio.NewReader(conn)
			var key string
			for {
				line, err := br.ReadString('\n')
				if err != nil {
					return
				}
				if strings.HasPrefix(strings.ToLower(line), "sec-websocket-key:") {
					key = strings.TrimSpace(strings.SplitN(line, ":", 2)[1])
				}
				if line == "\r\n" {
					break
				}
			}
			_, _ = io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "+ComputeAccept(key)+"\r\n"+extraHeader+"\r\n")
		}()
		return "ws://" + ln.Addr().String() + "/ocpp", func() { _ = ln.Close() }
	}

	u1, c1 := makeServer("Sec-WebSocket-Extensions: permessage-deflate\r\n")
	defer c1()
	if _, err := Dial(context.Background(), u1, DialOptions{}); err == nil {
		t.Fatalf("expected unsolicited Sec-WebSocket-Extensions to fail")
	}

	u2, c2 := makeServer("Sec-WebSocket-Protocol: ocpp2.0.1\r\n")
	defer c2()
	if _, err := Dial(context.Background(), u2, DialOptions{}); err == nil {
		t.Fatalf("expected unsolicited Sec-WebSocket-Protocol to fail")
	}
}

func TestNIT_CRE_OversizedControlFrameCloses1002(t *testing.T) {
	cConn, sConn := net.Pipe()
	defer cConn.Close()
	defer sConn.Close()
	srv := &Conn{conn: sConn, br: bufio.NewReader(sConn), isServer: true}
	srv.maxFrame.Store(DefaultMaxFrameBytes)

	go func() {
		// Masked Ping with 7-bit length 126 (must fail immediately with 1002 before extended length).
		_, _ = cConn.Write([]byte{0x89, 0x80 | 126})
	}()

	go func() {
		_, _, _ = srv.ReadMessage()
	}()

	buf := make([]byte, 64)
	_ = cConn.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, err := cConn.Read(buf)
	if err != nil {
		t.Fatalf("expected close frame, got err=%v", err)
	}
	if n < 4 || buf[0] != 0x88 {
		t.Fatalf("expected close frame, got %x", buf[:n])
	}
	code := binary.BigEndian.Uint16(buf[2:4])
	if code != CloseProtocolError {
		t.Fatalf("close code = %d, want %d", code, CloseProtocolError)
	}
}
