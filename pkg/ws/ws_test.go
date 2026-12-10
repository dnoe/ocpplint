package ws

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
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
