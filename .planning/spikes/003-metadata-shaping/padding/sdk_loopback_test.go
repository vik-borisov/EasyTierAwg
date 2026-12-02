package host_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"testing"
	"time"

	sdk "github.com/easytier/easytier/easytier-go"
	"github.com/easytier/easytier/easytier-go/platform"
)

var errOfflineProbe = errors.New("DPI-3 SDK probe permits only loopback TCP")

type dpi3NoDNS struct{}

func (dpi3NoDNS) LookupIP(context.Context, platform.DNSQuery) ([]netip.Addr, error) {
	return nil, errOfflineProbe
}

func (dpi3NoDNS) LookupTXT(context.Context, platform.DNSQuery) (string, error) {
	return "", errOfflineProbe
}

func (dpi3NoDNS) LookupSRV(context.Context, platform.DNSQuery) ([]*net.SRV, error) {
	return nil, errOfflineProbe
}

type dpi3Sockets struct {
	recordingSocketFactory
	mu     sync.Mutex
	writes []byte
}

func (s *dpi3Sockets) ListenTCP(ctx context.Context, options platform.TCPListenOptions) (net.Listener, error) {
	if options.Bind.LocalAddr == nil || !options.Bind.LocalAddr.IP.IsLoopback() {
		return nil, errOfflineProbe
	}
	return s.recordingSocketFactory.ListenTCP(ctx, options)
}

func (s *dpi3Sockets) ConnectTCP(ctx context.Context, options platform.TCPConnectOptions) (net.Conn, error) {
	if options.RemoteAddr == nil || !options.RemoteAddr.IP.IsLoopback() {
		return nil, errOfflineProbe
	}
	c, err := s.recordingSocketFactory.ConnectTCP(ctx, options)
	if err != nil {
		return nil, err
	}
	return &dpi3RecordingConn{Conn: c, sockets: s}, nil
}

func (*dpi3Sockets) BindUDP(context.Context, platform.UDPBindOptions) (net.PacketConn, error) {
	return nil, errOfflineProbe
}

func (s *dpi3Sockets) snapshot() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.writes...)
}

type dpi3RecordingConn struct {
	net.Conn
	sockets *dpi3Sockets
}

func (c *dpi3RecordingConn) Write(data []byte) (int, error) {
	count, err := c.Conn.Write(data)
	c.sockets.mu.Lock()
	c.sockets.writes = append(c.sockets.writes, data[:count]...)
	c.sockets.mu.Unlock()
	return count, err
}

func TestDPI3SDKLoopback(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	sockets := &dpi3Sockets{}
	host, err := sdk.New(ctx, sdk.Options{Platform: platform.Services{Sockets: sockets, DNS: dpi3NoDNS{}}})
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close(ctx)

	networkName := "dpi3-sdk-loopback-fixture"
	networkSecret := "dpi3-sdk-test-only-secret"
	serverIP, clientIP := "10.44.0.1", "10.44.0.2"
	builder := func(ip string) *sdk.InstanceConfigBuilder {
		return sdk.NewInstanceConfigBuilder(networkName).
			NetworkSecret(networkSecret).
			IPv4(netip.MustParsePrefix(ip + "/24")).
			P2P(sdk.P2PPolicy{Disable: true}).
			STUNServers().
			STUNServersV6().
			Encryption(true).
			SecureMode()
	}
	serverConfig, err := builder(serverIP).AddListeners("tcp://127.0.0.1:0").Build()
	if err != nil {
		t.Fatal(err)
	}
	server, err := host.CreateInstance(ctx, serverConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close(ctx)
	if err := server.Start(ctx); err != nil {
		t.Fatal(err)
	}
	port := sockets.listenerPort(t)
	clientConfig, err := builder(clientIP).AddPeers(fmt.Sprintf("tcp://127.0.0.1:%d", port)).Build()
	if err != nil {
		t.Fatal(err)
	}
	client, err := host.CreateInstance(ctx, clientConfig)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close(ctx)
	if err := client.Start(ctx); err != nil {
		t.Fatal(err)
	}
	for {
		clientPeers, err := client.ListPeer(ctx)
		if err != nil {
			t.Fatal(err)
		}
		serverPeers, err := server.ListPeer(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(clientPeers) > 0 && len(serverPeers) > 0 {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("neither side confirmed the configured peer before deadline")
		case <-time.After(100 * time.Millisecond):
		}
	}
	before := len(sockets.snapshot())
	type dataplane interface {
		SendPacket(context.Context, []byte) error
		ReceivePacket(context.Context) ([]byte, error)
	}
	exchange := func(sender, receiver dataplane, source, destination string, size int, pattern byte) {
		packet := ipv4Packet(net.ParseIP(source), net.ParseIP(destination), bytes.Repeat([]byte{pattern}, size))
		if err := sender.SendPacket(ctx, packet); err != nil {
			t.Fatal(err)
		}
		got, err := receiver.ReceivePacket(ctx)
		if err != nil || !bytes.Equal(got, packet) {
			t.Fatalf("length %d: delivered %d bytes with error %v", len(packet), len(got), err)
		}
	}
	for index, size := range []int{32, 63, 64, 127, 128, 256, 736} {
		exchange(client, server, clientIP, serverIP, size, byte(0x20+index))
		exchange(server, client, serverIP, clientIP, size, byte(0x30+index))
	}
	wire := sockets.snapshot()
	if before < 5 || len(wire) <= before {
		t.Fatal("the TCP client recorder did not observe the handshake and data")
	}
	for _, fragment := range []string{networkName, networkSecret} {
		if bytes.Contains(wire, []byte(fragment)) {
			t.Fatal("found a plain-text fixture value in the captured client stream")
		}
	}
	isClientHello := wire[0] == 0x16 && wire[1] == 0x03 && wire[5] == 0x01
	switch commit := sdk.CoreInfo().EasyTierCommit; commit {
	case "39375a69b9938564cc5b59373a27813f51feabb6":
		if isClientHello {
			t.Fatal("baseline TCP unexpectedly started with a TLS ClientHello")
		}
	case "d608509fb8610a198061ee447609f295906a8037":
		if !isClientHello {
			t.Fatalf("privacy TCP did not start with a TLS ClientHello: % x", wire[:6])
		}
	default:
		t.Fatalf("unexpected embedded core: %s", commit)
	}
	t.Logf("TCP delivered 14 exact overlay packets; client stream prefix % x, pre-data bytes %d, total bytes %d",
		wire[:6], before, len(wire))
}

func TestDPI3SDKLocalWSSListenerRejected(t *testing.T) {
	_, err := sdk.NewInstanceConfigBuilder("dpi3-sdk-loopback-fixture").
		NetworkSecret("dpi3-sdk-test-only-secret").
		SecureMode().
		AddListeners("wss://127.0.0.1:0").
		Build()
	if err == nil {
		t.Fatal("this pinned SDK accepted an inbound WSS listener")
	}
	t.Log(err)
}
