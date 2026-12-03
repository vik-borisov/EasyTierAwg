// endpoint-ech runs a controlled TLS 1.3 experiment using only loopback sockets.
package main

import (
	"bufio"
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"runtime"
	"syscall"
	"time"
)

const (
	ordinaryName = "ordinary.lab.test"
	innerName    = "inner.lab.test"
	publicName   = "public.lab.test"
	missingName  = "missing.lab.test"
	payloadSize  = 256 << 10
	ioTimeout    = 3 * time.Second
)

type material struct {
	ca, service, public   *x509.Certificate
	serviceTLS, publicTLS tls.Certificate
	keys                  []tls.EncryptedClientHelloKey
	config, staleConfig   []byte
	roots                 *x509.CertPool
	body, upload          []byte
}

func issue(template, issuer *x509.Certificate, signer ed25519.PrivateKey) (tls.Certificate, error) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	if signer == nil {
		signer = private
	}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, public, signer)
	if err != nil {
		return tls.Certificate{}, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: private, Leaf: leaf}, nil
}

func leafTemplate(serial int64, names ...string) *x509.Certificate {
	now := time.Now()
	return &x509.Certificate{
		SerialNumber: big.NewInt(serial), DNSNames: names,
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
}

func echConfig(key *ecdh.PrivateKey) []byte {
	publicKey := key.PublicKey().Bytes()
	// ECHConfig version 0xfe0d with X25519/HKDF-SHA256 and AES-128-GCM.
	body := []byte{7, 0, 0x20, 0, byte(len(publicKey))}
	body = append(body, publicKey...)
	body = append(body, 0, 4, 0, 1, 0, 1)
	body = append(body, 64, byte(len(publicName)))
	body = append(body, publicName...)
	body = append(body, 0, 0)
	config := binary.BigEndian.AppendUint16([]byte{0xfe, 0x0d}, uint16(len(body)))
	return append(config, body...)
}

func configList(config []byte) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(config))), config...)
}

func newMaterial() (material, error) {
	ca := leafTemplate(1)
	ca.ExtKeyUsage = nil
	ca.BasicConstraintsValid, ca.IsCA = true, true
	ca.KeyUsage = x509.KeyUsageCertSign
	caTLS, err := issue(ca, ca, nil)
	if err != nil {
		return material{}, err
	}
	signer := caTLS.PrivateKey.(ed25519.PrivateKey)
	serviceTLS, err := issue(leafTemplate(2, ordinaryName, innerName), caTLS.Leaf, signer)
	if err != nil {
		return material{}, err
	}
	publicTLS, err := issue(leafTemplate(3, publicName), caTLS.Leaf, signer)
	if err != nil {
		return material{}, err
	}
	active, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return material{}, err
	}
	stale, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return material{}, err
	}
	config := echConfig(active)
	roots := x509.NewCertPool()
	roots.AddCert(caTLS.Leaf)
	body := make([]byte, 0, payloadSize)
	upload := make([]byte, 0, payloadSize)
	for counter := uint32(0); counter < payloadSize/sha256.Size; counter++ {
		var input [5]byte
		binary.BigEndian.PutUint32(input[1:], counter)
		downloadHash := sha256.Sum256(input[1:])
		body = append(body, downloadHash[:]...)
		input[0] = 0x55
		uploadHash := sha256.Sum256(input[:])
		upload = append(upload, uploadHash[:]...)
	}
	return material{
		ca: caTLS.Leaf, service: serviceTLS.Leaf, public: publicTLS.Leaf,
		serviceTLS: serviceTLS, publicTLS: publicTLS,
		keys:   []tls.EncryptedClientHelloKey{{Config: config, PrivateKey: active.Bytes(), SendAsRetry: true}},
		config: configList(config), staleConfig: configList(echConfig(stale)), roots: roots, body: body, upload: upload,
	}, nil
}

func digest(data []byte) string { return fmt.Sprintf("%x", sha256.Sum256(data)) }

type byteReader []byte

func (r *byteReader) take(size int) ([]byte, error) {
	if size > len(*r) {
		return nil, io.ErrUnexpectedEOF
	}
	value := (*r)[:size]
	*r = (*r)[size:]
	return value, nil
}

func (r *byteReader) vector(width int) ([]byte, error) {
	prefix, err := r.take(width)
	if err != nil {
		return nil, err
	}
	length := int(prefix[0])
	if width == 2 {
		length = int(binary.BigEndian.Uint16(prefix))
	}
	return r.take(length)
}

func parseSNI(extension []byte) (string, error) {
	fields := byteReader(extension)
	names, err := fields.vector(2)
	if err != nil || len(fields) != 0 {
		return "", errors.New("invalid server_name extension")
	}
	list := byteReader(names)
	for len(list) > 0 {
		nameType, err := list.take(1)
		if err != nil {
			return "", err
		}
		value, err := list.vector(2)
		if err != nil {
			return "", err
		}
		if nameType[0] == 0 {
			return string(value), nil
		}
	}
	return "", nil
}

func parseOuterHello(message []byte) (string, bool, error) {
	hello := byteReader(message)
	if _, err := hello.take(34); err != nil {
		return "", false, err
	}
	// Session ID, cipher suites and legacy compression precede extensions.
	for _, width := range []int{1, 2, 1} {
		if _, err := hello.vector(width); err != nil {
			return "", false, err
		}
	}
	extensionData, err := hello.vector(2)
	if err != nil || len(hello) != 0 {
		return "", false, errors.New("invalid ClientHello extensions vector")
	}
	extensions := byteReader(extensionData)
	var outer string
	var ech bool
	for len(extensions) > 0 {
		tag, err := extensions.take(2)
		if err != nil {
			return "", false, err
		}
		body, err := extensions.vector(2)
		if err != nil {
			return "", false, err
		}
		switch binary.BigEndian.Uint16(tag) {
		case 0:
			outer, err = parseSNI(body)
			if err != nil {
				return "", false, err
			}
		case 0xfe0d:
			ech = true
		}
	}
	return outer, ech, nil
}

func captureHello(connection net.Conn) (wire, outerHello []byte, err error) {
	for len(outerHello) < 65536 {
		var header [5]byte
		if _, err := io.ReadFull(connection, header[:]); err != nil {
			return nil, nil, err
		}
		size := int(binary.BigEndian.Uint16(header[3:]))
		if header[0] != 22 || size == 0 || size > 16384 {
			return nil, nil, errors.New("expected TLS handshake record")
		}
		record := make([]byte, size)
		if _, err := io.ReadFull(connection, record); err != nil {
			return nil, nil, err
		}
		wire = append(wire, header[:]...)
		wire = append(wire, record...)
		outerHello = append(outerHello, record...)
		if len(outerHello) >= 4 {
			size := int(outerHello[1])<<16 | int(outerHello[2])<<8 | int(outerHello[3])
			if outerHello[0] != 1 || size < 34 || size > 65532 {
				return nil, nil, errors.New("expected bounded TLS ClientHello message")
			}
			if len(outerHello) >= size+4 {
				return wire, outerHello[4 : size+4], nil
			}
		}
	}
	return nil, nil, errors.New("incomplete TLS ClientHello")
}

type replayConn struct {
	net.Conn
	reader io.Reader
}

func (c replayConn) Read(buffer []byte) (int, error) { return c.reader.Read(buffer) }

type serverEvidence struct {
	Observed         bool   `json:"observed"`
	OuterSNI         string `json:"outer_sni,omitempty"`
	OuterHelloSHA256 string `json:"outer_hello_sha256,omitempty"`
	ECHOnWire        bool   `json:"ech_extension_on_wire"`
	BlockedBySNI     bool   `json:"blocked_by_sni"`
	CertSelectionSNI string `json:"certificate_selection_sni,omitempty"`
	HandshakeSNI     string `json:"handshake_sni,omitempty"`
	ECHAccepted      bool   `json:"ech_accepted"`
	HTTPRequested    bool   `json:"http_requested"`
	UploadBytes      int    `json:"upload_bytes"`
	UploadSHA256     string `json:"upload_sha256,omitempty"`
	UploadVerified   bool   `json:"upload_verified"`
	Error            string `json:"error,omitempty"`
}

type clientEvidence struct {
	TCPConnected  bool   `json:"tcp_connected"`
	TLSVersion    string `json:"tls_version,omitempty"`
	ECHAccepted   bool   `json:"ech_accepted"`
	VerifiedName  string `json:"verified_certificate_name,omitempty"`
	VerifiedSPKI  string `json:"verified_leaf_spki_sha256,omitempty"`
	RetryBytes    int    `json:"retry_config_bytes"`
	RetryMatches  bool   `json:"retry_matches_active_config"`
	HTTPStatus    int    `json:"http_status"`
	PayloadBytes  int    `json:"payload_bytes"`
	PayloadSHA256 string `json:"payload_sha256,omitempty"`
	Outcome       string `json:"outcome"`
	Error         string `json:"error,omitempty"`
}

type scenario struct {
	name, address, sni, filter, expected string
	clientECH                            []byte
	dns                                  dnsMode
	serverECH, trust                     bool
	listener                             *net.TCPListener
}

func serveOne(s scenario, m material) (observed serverEvidence) {
	if err := s.listener.SetDeadline(time.Now().Add(ioTimeout)); err != nil {
		observed.Error = err.Error()
		return
	}
	connection, err := s.listener.Accept()
	if err != nil {
		observed.Error = err.Error()
		return
	}
	defer connection.Close()
	observed.Observed = true
	if err := connection.SetDeadline(time.Now().Add(ioTimeout)); err != nil {
		observed.Error = err.Error()
		return
	}
	wire, hello, err := captureHello(connection)
	if err != nil {
		observed.Error = err.Error()
		return
	}
	observed.OuterHelloSHA256 = digest(wire)
	observed.OuterSNI, observed.ECHOnWire, err = parseOuterHello(hello)
	if err != nil {
		observed.Error = err.Error()
		return
	}
	if s.filter != "" && s.filter == observed.OuterSNI {
		observed.BlockedBySNI = true
		return
	}
	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		NextProtos: []string{"http/1.1"},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			observed.CertSelectionSNI = hello.ServerName
			if hello.ServerName == publicName {
				return &m.publicTLS, nil
			}
			return &m.serviceTLS, nil
		},
	}
	if s.serverECH {
		tlsConfig.EncryptedClientHelloKeys = m.keys
	}
	secured := tls.Server(replayConn{Conn: connection, reader: io.MultiReader(bytes.NewReader(wire), connection)}, tlsConfig)
	defer secured.Close()
	err = secured.Handshake()
	state := secured.ConnectionState()
	observed.HandshakeSNI = state.ServerName
	observed.ECHAccepted = state.ECHAccepted
	if err != nil {
		observed.Error = err.Error()
		return
	}
	request, err := http.ReadRequest(bufio.NewReader(secured))
	if err != nil {
		observed.Error = err.Error()
		return
	}
	defer request.Body.Close()
	if request.Method != http.MethodPost || request.RequestURI != "/payload" {
		observed.Error = "unexpected HTTP request"
		return
	}
	observed.HTTPRequested = true
	upload, err := io.ReadAll(io.LimitReader(request.Body, int64(len(m.upload)+1)))
	observed.UploadBytes, observed.UploadSHA256 = len(upload), digest(upload)
	if err != nil {
		observed.Error = err.Error()
		return
	}
	observed.UploadVerified = len(upload) == len(m.upload) && observed.UploadSHA256 == digest(m.upload)
	if !observed.UploadVerified {
		observed.Error = "unexpected request length or SHA-256"
		return
	}
	response := http.Response{
		Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, StatusCode: 200, Close: true,
		Header: http.Header{"Content-Type": {"application/octet-stream"}},
		Body:   io.NopCloser(bytes.NewReader(m.body)), ContentLength: int64(len(m.body)),
	}
	if err := response.Write(secured); err != nil {
		observed.Error = err.Error()
	}
	return
}

func probe(s scenario, m material) (observed clientEvidence) {
	connection, err := net.DialTimeout("tcp", s.address, ioTimeout)
	if err != nil {
		observed.Outcome, observed.Error = "tcp_error", err.Error()
		if errors.Is(err, syscall.ECONNREFUSED) {
			observed.Outcome = "tcp_refused"
		}
		return
	}
	defer connection.Close()
	observed.TCPConnected = true
	if err := connection.SetDeadline(time.Now().Add(ioTimeout)); err != nil {
		observed.Outcome, observed.Error = "tcp_error", err.Error()
		return
	}
	roots := m.roots
	if !s.trust {
		roots = x509.NewCertPool()
	}
	config := &tls.Config{
		ServerName: s.sni, RootCAs: roots, EncryptedClientHelloConfigList: s.clientECH,
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"},
	}
	secured := tls.Client(connection, config)
	defer secured.Close()
	err = secured.Handshake()
	state := secured.ConnectionState()
	observed.ECHAccepted = state.ECHAccepted
	if state.Version != 0 {
		observed.TLSVersion = tls.VersionName(state.Version)
	}
	if len(state.VerifiedChains) > 0 {
		leaf := state.VerifiedChains[0][0]
		observed.VerifiedSPKI = digest(leaf.RawSubjectPublicKeyInfo)
		if leaf.VerifyHostname(state.ServerName) == nil {
			observed.VerifiedName = state.ServerName
		}
	}
	if err != nil {
		observed.Outcome, observed.Error = "tls_error", err.Error()
		var rejection *tls.ECHRejectionError
		var hostname x509.HostnameError
		var untrusted x509.UnknownAuthorityError
		switch {
		case errors.As(err, &rejection):
			observed.Outcome = "ech_rejected"
			observed.RetryBytes = len(rejection.RetryConfigList)
			observed.RetryMatches = bytes.Equal(rejection.RetryConfigList, m.config)
		case errors.As(err, &hostname):
			observed.Outcome = "certificate_name_error"
		case errors.As(err, &untrusted):
			observed.Outcome = "certificate_trust_error"
		case err.Error() == "tls: malformed ECHConfigList":
			observed.Outcome = "invalid_ech_config"
		}
		return
	}
	request, err := http.NewRequest(http.MethodPost, "https://"+s.sni+"/payload", bytes.NewReader(m.upload))
	if err != nil {
		observed.Outcome, observed.Error = "http_error", err.Error()
		return
	}
	request.Header.Set("Content-Type", "application/octet-stream")
	request.Close = true
	if err := request.Write(secured); err != nil {
		observed.Outcome, observed.Error = "http_error", err.Error()
		return
	}
	response, err := http.ReadResponse(bufio.NewReader(secured), nil)
	if err != nil {
		observed.Outcome, observed.Error = "http_error", err.Error()
		return
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, int64(len(m.body)+1)))
	observed.HTTPStatus, observed.PayloadBytes = response.StatusCode, len(body)
	observed.PayloadSHA256 = digest(body)
	if err != nil {
		observed.Outcome, observed.Error = "http_error", err.Error()
		return
	}
	observed.Outcome = "ok"
	return
}

type result struct {
	Scenario       string         `json:"scenario"`
	Address        string         `json:"destination"`
	RequestedName  string         `json:"requested_name"`
	DeniedOuterSNI string         `json:"denied_outer_sni,omitempty"`
	DNS            *dnsEvidence   `json:"dns,omitempty"`
	Wire           serverEvidence `json:"server"`
	Client         clientEvidence `json:"client"`
	Passed         bool           `json:"passed"`
}

func runOne(s scenario, m material) result {
	r := result{Scenario: s.name, Address: s.address, RequestedName: s.sni, DeniedOuterSNI: s.filter}
	if s.dns != "" {
		var published []byte
		switch s.dns {
		case dnsKnown:
			published = m.config
		case dnsStale:
			published = m.staleConfig
		case dnsCorrupt:
			published = []byte{0, 5, 0xfe, 0x0d} // List length does not match the value.
		}
		evidence, decoded, err := resolveHTTPS(s.sni, s.dns, published)
		r.DNS = &evidence
		if err != nil {
			r.Client.Outcome, r.Client.Error = "dns_error", err.Error()
			return r
		}
		if !bytes.Equal(decoded, published) || (evidence.HTTPSRRCount == 0) != (s.dns == dnsNoRR) ||
			evidence.SvcParamECH != (published != nil) {
			r.Client.Outcome, r.Client.Error = "dns_error", "unexpected decoded HTTPS record"
			return r
		}
		s.clientECH = decoded
	}
	if s.listener == nil {
		r.Client = probe(s, m)
		r.Passed = r.Client.Outcome == "tcp_refused" && !r.Client.TCPConnected
		return r
	}
	done := make(chan serverEvidence, 1)
	go func() { done <- serveOne(s, m) }()
	r.Client, r.Wire = probe(s, m), <-done
	if s.expected == "invalid_ech_config" {
		r.Passed = r.Client.TCPConnected && r.Client.Outcome == s.expected &&
			r.Wire.Observed && r.Wire.OuterHelloSHA256 == "" && !r.Wire.HTTPRequested &&
			r.Wire.UploadBytes == 0 && r.Client.PayloadBytes == 0
		return r
	}
	outer := s.sni
	if s.clientECH != nil {
		outer = publicName
	}
	if !r.Wire.Observed || r.Wire.OuterSNI != outer || r.Wire.OuterHelloSHA256 == "" ||
		r.Wire.ECHOnWire != (s.clientECH != nil) || !r.Client.TCPConnected {
		return r
	}
	if s.expected == "sni_blocked" {
		r.Passed = r.Wire.BlockedBySNI && r.Client.Outcome == "tls_error" && !r.Wire.HTTPRequested
		return r
	}
	if r.Client.Outcome != s.expected || r.Wire.BlockedBySNI || r.Client.TLSVersion != "TLS 1.3" {
		return r
	}
	expectedECH := s.serverECH && bytes.Equal(s.clientECH, m.config)
	if r.Wire.ECHAccepted != expectedECH || r.Client.ECHAccepted != expectedECH {
		return r
	}
	if expectedECH && r.Wire.CertSelectionSNI != s.sni {
		return r
	}
	serviceSPKI := digest(m.service.RawSubjectPublicKeyInfo)
	publicSPKI := digest(m.public.RawSubjectPublicKeyInfo)
	switch s.expected {
	case "ok":
		r.Passed = r.Wire.HandshakeSNI == s.sni && r.Wire.CertSelectionSNI == s.sni &&
			r.Wire.HTTPRequested && r.Wire.Error == "" &&
			r.Wire.UploadVerified && r.Wire.UploadBytes == len(m.upload) &&
			r.Wire.UploadSHA256 == digest(m.upload) &&
			r.Client.VerifiedName == s.sni && r.Client.VerifiedSPKI == serviceSPKI &&
			r.Client.HTTPStatus == 200 && r.Client.PayloadBytes == len(m.body) &&
			r.Client.PayloadSHA256 == digest(m.body)
	case "ech_rejected":
		r.Passed = r.Wire.HandshakeSNI == publicName && r.Wire.CertSelectionSNI == publicName &&
			r.Client.VerifiedName == publicName && r.Client.VerifiedSPKI == publicSPKI &&
			r.Client.RetryMatches == s.serverECH && (r.Client.RetryBytes > 0) == s.serverECH &&
			!r.Wire.HTTPRequested && r.Wire.UploadBytes == 0 && r.Client.PayloadBytes == 0
	case "certificate_name_error", "certificate_trust_error":
		r.Passed = r.Client.VerifiedSPKI == "" && !r.Wire.HTTPRequested &&
			r.Wire.UploadBytes == 0 && r.Client.PayloadBytes == 0
	}
	return r
}

func run() (bool, error) {
	m, err := newMaterial()
	if err != nil {
		return false, err
	}
	a, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return false, err
	}
	defer a.Close()
	port := a.Addr().(*net.TCPAddr).Port
	b, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 2), Port: port})
	if err != nil {
		b, err = net.ListenTCP("tcp6", &net.TCPAddr{IP: net.IPv6loopback, Port: port})
		if err != nil {
			return false, err
		}
	}
	defer b.Close()
	addrA, addrB := a.Addr().String(), b.Addr().String()

	results := make([]result, 0, 21)
	for _, endpoint := range []struct {
		name, address string
		listener      *net.TCPListener
	}{
		{"a", addrA, a}, {"b", addrB, b},
	} {
		for _, name := range []string{ordinaryName, innerName} {
			results = append(results, runOne(scenario{
				name: "baseline_" + endpoint.name, address: endpoint.address, sni: name, expected: "ok",
				listener: endpoint.listener, serverECH: true, trust: true,
			}, m))
			expected := "ok"
			if name == innerName {
				expected = "sni_blocked"
			}
			results = append(results, runOne(scenario{
				name: "visible_sni_rule_" + endpoint.name, address: endpoint.address, sni: name,
				filter: innerName, expected: expected,
				listener: endpoint.listener, serverECH: true, trust: true,
			}, m))
		}
	}
	for _, s := range []scenario{
		{name: "dns_https_rr_absent", sni: innerName, expected: "ok", dns: dnsNoRR, serverECH: true, trust: true},
		{name: "dns_https_without_ech", sni: innerName, expected: "ok", dns: dnsNoParam, serverECH: true, trust: true},
		{name: "dns_ech_corrupt", sni: innerName, expected: "invalid_ech_config", dns: dnsCorrupt, serverECH: true, trust: true},
		{name: "ech_accepted", sni: innerName, filter: innerName, expected: "ok", dns: dnsKnown, serverECH: true, trust: true},
		{name: "ech_stale_key", sni: innerName, expected: "ech_rejected", dns: dnsStale, serverECH: true, trust: true},
		{name: "ech_server_disabled", sni: innerName, expected: "ech_rejected", dns: dnsKnown, trust: true},
		{name: "ech_wrong_inner_name", sni: missingName, expected: "certificate_name_error", dns: dnsKnown, serverECH: true, trust: true},
		{name: "ech_untrusted_inner", sni: innerName, expected: "certificate_trust_error", dns: dnsKnown, serverECH: true},
		{name: "ech_rejection_untrusted_outer", sni: innerName, expected: "certificate_trust_error", dns: dnsStale, serverECH: true},
	} {
		s.address, s.listener = addrA, a
		results = append(results, runOne(s, m))
	}
	if err := b.Close(); err != nil {
		return false, err
	}
	for _, name := range []string{ordinaryName, innerName} {
		results = append(results, runOne(scenario{
			name: "removed_b_a_control", address: addrA, sni: name, expected: "ok",
			listener: a, serverECH: true, trust: true,
		}, m))
		results = append(results, runOne(scenario{
			name: "removed_b_refusal", address: addrB, sni: name, expected: "tcp_refused",
		}, m))
	}
	allPassed := true
	for _, item := range results {
		allPassed = allPassed && item.Passed
	}
	evidence := struct {
		Experiment, GeneratedUTC, HostOS, HostArch, GoVersion, EndpointA, EndpointB string
		PayloadSHA256, UploadSHA256, CA_SHA256, ServiceLeafSPKI, PublicLeafSPKI     string
		AttemptsPerRow                                                              int
		AllPassed                                                                   bool
		Results                                                                     []result
	}{
		Experiment:   "DPI-4 local endpoint, outer SNI, HTTPS DNS and TLS 1.3 ECH",
		GeneratedUTC: time.Now().UTC().Format(time.RFC3339),
		HostOS:       runtime.GOOS, HostArch: runtime.GOARCH, GoVersion: runtime.Version(),
		EndpointA: addrA, EndpointB: addrB, PayloadSHA256: digest(m.body), UploadSHA256: digest(m.upload),
		CA_SHA256: digest(m.ca.Raw), ServiceLeafSPKI: digest(m.service.RawSubjectPublicKeyInfo),
		PublicLeafSPKI: digest(m.public.RawSubjectPublicKeyInfo),
		AttemptsPerRow: 1, AllPassed: allPassed, Results: results,
	}
	encoder := json.NewEncoder(os.Stdout)
	encoder.SetIndent("", "  ")
	return allPassed, encoder.Encode(evidence)
}

func main() {
	ok, err := run()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if !ok {
		os.Exit(1)
	}
}
