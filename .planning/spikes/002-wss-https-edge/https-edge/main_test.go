package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const webSocketKey = "dGhlIHNhbXBsZSBub25jZQ=="

func TestHTTPSAndWebSocketRoutes(t *testing.T) {
	var backendCalls atomic.Int32
	maskedFrame := []byte{0x82, 0x82, 1, 2, 3, 4, 'o' ^ 1, 'k' ^ 2}
	replyFrame := []byte{0x82, 2, 'o', 'k'}
	origin := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		backendCalls.Add(1)
		if request.URL.RequestURI() != "/peer" || !isWebSocketUpgrade(request) ||
			request.Header.Get("Authorization") != "" || request.Header.Get("Cookie") != "" ||
			request.Header.Get("X-Forwarded-For") != "" {
			t.Errorf("unexpected forwarded request: path=%q", request.URL.RequestURI())
			writer.WriteHeader(http.StatusBadRequest)
			return
		}
		connection, buffered, err := http.NewResponseController(writer).Hijack()
		if err != nil {
			t.Errorf("hijacking origin connection: %v", err)
			return
		}
		defer connection.Close()
		if err := connection.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
			t.Errorf("setting origin deadline: %v", err)
			return
		}
		if _, err := fmt.Fprint(buffered, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"); err != nil {
			t.Errorf("writing origin upgrade: %v", err)
			return
		}
		if err := buffered.Flush(); err != nil {
			t.Errorf("flushing origin upgrade: %v", err)
			return
		}
		frame := make([]byte, len(maskedFrame))
		if _, err := io.ReadFull(buffered, frame); err != nil || !bytes.Equal(frame, maskedFrame) {
			t.Errorf("origin received %x, err %v", frame, err)
			return
		}
		if _, err := connection.Write(replyFrame); err != nil {
			t.Errorf("writing origin frame: %v", err)
		}
	}))
	defer origin.Close()
	backend, err := parseBackend(origin.URL)
	if err != nil {
		t.Fatal(err)
	}
	edge := httptest.NewTLSServer(newEdgeHandler(backend, "/peer", http.DefaultTransport))
	defer edge.Close()

	response, err := edge.Client().Get(edge.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	content, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || response.StatusCode != 200 || len(content) != payloadSize {
		t.Fatalf("website response status=%d length=%d err=%v", response.StatusCode, len(content), err)
	}
	const expectedHash = "5c34f691e37751b6f44d1c66b20fe7e3dc65f70530d6c58535aa58a5e7b1613c"
	if got := fmt.Sprintf("%x", sha256.Sum256(content)); got != expectedHash {
		t.Errorf("website SHA-256 got %s, want %s", got, expectedHash)
	}

	for _, test := range []struct {
		name        string
		path        string
		connection  string
		key         string
		body        string
		withHeaders bool
	}{
		{"ordinary request", "/peer", "", "", "", false},
		{"wrong path", "/elsewhere", "upgrade", webSocketKey, "", true},
		{"encoded path", "/%70eer", "upgrade", webSocketKey, "", true},
		{"URL query", "/peer?token=bogus", "upgrade", webSocketKey, "", true},
		{"similar connection token", "/peer", "x-upgrade", webSocketKey, "", true},
		{"malformed key", "/peer", "upgrade", "wrong", "", true},
		{"unexpected request body", "/peer", "upgrade", webSocketKey, "test", true},
	} {
		t.Run(test.name, func(t *testing.T) {
			request, err := http.NewRequest(http.MethodGet, edge.URL+test.path, strings.NewReader(test.body))
			if err != nil {
				t.Fatal(err)
			}
			if test.withHeaders {
				request.Header.Set("Connection", test.connection)
				request.Header.Set("Upgrade", "websocket")
				request.Header.Set("Sec-WebSocket-Version", "13")
				request.Header.Set("Sec-WebSocket-Key", test.key)
			}
			response, err := edge.Client().Do(request)
			if err != nil {
				t.Fatal(err)
			}
			response.Body.Close()
			if response.StatusCode != 404 {
				t.Errorf("got status %d, want 404", response.StatusCode)
			}
		})
	}
	if count := backendCalls.Load(); count != 0 {
		t.Fatalf("origin was called %d times for ordinary and rejected requests", count)
	}

	address, err := url.Parse(edge.URL)
	if err != nil {
		t.Fatal(err)
	}
	dialer := &net.Dialer{Timeout: 3 * time.Second}
	tlsConfig := edge.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	connection, err := tls.DialWithDialer(dialer, "tcp", address.Host, tlsConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer connection.Close()
	if err := connection.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := fmt.Fprintf(connection, "GET /peer HTTP/1.1\r\nHost: %s\r\nConnection: keep-alive\r\nConnection: UpGrAdE\r\nUpgrade: other, WebSocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: %s\r\nAuthorization: Bearer synthetic-lab-value\r\nCookie: synthetic=1\r\nX-Forwarded-For: 192.0.2.9\r\n\r\n", address.Host, webSocketKey); err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(connection)
	upgrade, err := http.ReadResponse(reader, nil)
	if err != nil {
		t.Fatal(err)
	}
	if upgrade.StatusCode != 101 || upgrade.Header.Get("Sec-WebSocket-Accept") != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" {
		t.Fatalf("invalid upgrade response: %s", upgrade.Status)
	}
	if _, err := connection.Write(maskedFrame); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, len(replyFrame))
	if _, err := io.ReadFull(reader, reply); err != nil || !bytes.Equal(reply, replyFrame) {
		t.Fatalf("edge returned %x, err %v", reply, err)
	}
	if count := backendCalls.Load(); count != 1 {
		t.Errorf("origin requests=%d, want 1", count)
	}
}
