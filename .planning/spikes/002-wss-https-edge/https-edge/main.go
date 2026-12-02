// https-edge serves a synthetic website and forwards one WebSocket route in the DPI lab.
package main

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"
)

const payloadSize = 256 * 1024

var labPrefixes = []netip.Prefix{
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("2001:db8::/32"),
}

func syntheticPayload() []byte {
	payload := make([]byte, 0, payloadSize)
	var input [4]byte
	for counter := uint32(0); counter < payloadSize/sha256.Size; counter++ {
		binary.BigEndian.PutUint32(input[:], counter)
		hash := sha256.Sum256(input[:])
		payload = append(payload, hash[:]...)
	}
	return payload
}

func containsToken(headers http.Header, name, want string) bool {
	for _, line := range headers.Values(name) {
		for token := range strings.SplitSeq(line, ",") {
			if strings.EqualFold(strings.TrimSpace(token), want) {
				return true
			}
		}
	}
	return false
}

func isWebSocketUpgrade(request *http.Request) bool {
	if request.Method != http.MethodGet || request.ProtoMajor != 1 ||
		request.ProtoMinor != 1 || request.ContentLength != 0 {
		return false
	}
	if !containsToken(request.Header, "Connection", "upgrade") ||
		!containsToken(request.Header, "Upgrade", "websocket") {
		return false
	}
	versions := request.Header.Values("Sec-WebSocket-Version")
	keys := request.Header.Values("Sec-WebSocket-Key")
	if len(versions) != 1 || versions[0] != "13" || len(keys) != 1 {
		return false
	}
	decoded, err := base64.StdEncoding.Strict().DecodeString(keys[0])
	return err == nil && len(decoded) == 16
}

func newEdgeHandler(backend *url.URL, tunnelPath string, transport http.RoundTripper) http.Handler {
	proxy := &httputil.ReverseProxy{
		Transport: transport,
		Rewrite: func(request *httputil.ProxyRequest) {
			request.SetURL(backend)
			// ReverseProxy examines the original Upgrade value, so the inbound handler
			// also canonicalizes these tokens before calling the proxy.
			request.Out.Header.Set("Connection", "Upgrade")
			request.Out.Header.Set("Upgrade", "websocket")
			request.Out.Header.Del("Authorization")
			request.Out.Header.Del("Cookie")
		},
	}
	payload := syntheticPayload()
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		requestPath := request.URL.EscapedPath()
		if requestPath == "/" && (request.Method == http.MethodGet || request.Method == http.MethodHead) {
			writer.Header().Set("Content-Type", "application/octet-stream")
			writer.Header().Set("Content-Length", strconv.Itoa(len(payload)))
			writer.Header().Set("Cache-Control", "no-store")
			if request.Method == http.MethodGet {
				_, _ = writer.Write(payload)
			}
			return
		}
		if request.RequestURI != tunnelPath || !isWebSocketUpgrade(request) {
			http.NotFound(writer, request)
			return
		}
		upgraded := request.Clone(request.Context())
		upgraded.Header.Set("Connection", "Upgrade")
		upgraded.Header.Set("Upgrade", "websocket")
		proxy.ServeHTTP(writer, upgraded)
	})
}

func validateLabEndpoint(value string) error {
	endpoint, err := netip.ParseAddrPort(value)
	if err != nil || endpoint.Port() == 0 {
		return fmt.Errorf("%q must be a literal lab IP with a nonzero port", value)
	}
	address := endpoint.Addr().Unmap()
	if address.IsLoopback() || address.IsPrivate() || address.IsLinkLocalUnicast() {
		return nil
	}
	for _, prefix := range labPrefixes {
		if prefix.Contains(address) {
			return nil
		}
	}
	return fmt.Errorf("%q is outside the lab address ranges", value)
}

func parseBackend(value string) (*url.URL, error) {
	backend, err := url.Parse(value)
	if err != nil || backend.Scheme != "http" || backend.Host == "" ||
		backend.User != nil || backend.Fragment != "" || backend.RawQuery != "" ||
		backend.ForceQuery || (backend.Path != "" && backend.Path != "/") ||
		backend.RawPath != "" || strings.Contains(value, "#") {
		return nil, fmt.Errorf("backend must have the form http://LAB_IP:PORT")
	}
	if err := validateLabEndpoint(backend.Host); err != nil {
		return nil, err
	}
	return backend, nil
}

func main() {
	listen := flag.String("listen", "", "explicit lab IP and port")
	cert := flag.String("cert", "", "HTTPS certificate PEM")
	key := flag.String("key", "", "HTTPS private key PEM")
	backendAddress := flag.String("backend", "", "local plain HTTP WebSocket origin")
	tunnelPath := flag.String("tunnel-path", "/peer", "single WebSocket route")
	flag.Parse()
	if flag.NArg() != 0 || *cert == "" || *key == "" {
		log.Fatal("supply --listen IP:PORT --cert CERT --key KEY --backend http://IP:PORT")
	}
	if err := validateLabEndpoint(*listen); err != nil {
		log.Fatal(err)
	}
	backend, err := parseBackend(*backendAddress)
	if err != nil {
		log.Fatal(err)
	}
	if !strings.HasPrefix(*tunnelPath, "/") || *tunnelPath == "/" ||
		path.Clean(*tunnelPath) != *tunnelPath ||
		(&url.URL{Path: *tunnelPath}).EscapedPath() != *tunnelPath {
		log.Fatal("--tunnel-path must be a clean absolute path distinct from /")
	}
	dialer := &net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		DialContext:           dialer.DialContext,
		DisableCompression:    true,
		ResponseHeaderTimeout: 5 * time.Second,
	}
	server := &http.Server{
		Addr:              *listen,
		Handler:           newEdgeHandler(backend, *tunnelPath, transport),
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 * 1024,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12},
	}
	log.Fatal(server.ListenAndServeTLS(*cert, *key))
}
