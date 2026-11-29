// Standalone peer for the Rust interop test. Build from the amneziawg-go module.
package main

import (
	"bufio"
	"encoding/base64"
	"fmt"
	"os"
	"strings"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/tuntest"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run() error {
	if len(os.Args) != 2 {
		return fmt.Errorf("expected the path to a test UAPI configuration")
	}
	config, err := os.ReadFile(os.Args[1])
	if err != nil {
		return err
	}
	tun := tuntest.NewChannelTUN()
	peer := device.NewDevice(tun.TUN(), conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
	defer peer.Close()
	if err := peer.IpcSet(string(config)); err != nil {
		return err
	}
	if err := peer.Up(); err != nil {
		return err
	}
	// The historical Go pin snapshots S4 before its first TUN read and
	// cannot correct that offset after configuration. Complete that initial
	// read with an empty batch slot before any IP packet is queued.
	tun.Outbound <- nil

	state, err := peer.IpcGet()
	if err != nil {
		return err
	}
	port := stateValue(state, "listen_port")
	if port == "" || port == "0" {
		return fmt.Errorf("Go peer did not bind a UDP port")
	}
	fmt.Println("port", port)

	commands := make(chan string)
	go func() {
		defer close(commands)
		scanner := bufio.NewScanner(os.Stdin)
		for scanner.Scan() {
			commands <- scanner.Text()
		}
	}()
	for {
		select {
		case command, ok := <-commands:
			if !ok {
				return nil
			}
			kind, payload, _ := strings.Cut(command, " ")
			switch kind {
			case "send":
				packet, err := base64.StdEncoding.DecodeString(payload)
				if err != nil {
					return err
				}
				tun.Outbound <- packet
			case "handshake":
				state, err := peer.IpcGet()
				if err != nil {
					return err
				}
				fmt.Printf("handshake %s.%s\n", stateValue(state, "last_handshake_time_sec"), stateValue(state, "last_handshake_time_nsec"))
			default:
				return fmt.Errorf("unknown command %q", kind)
			}
		case packet := <-tun.Inbound:
			fmt.Println("packet", base64.StdEncoding.EncodeToString(packet))
		}
	}
}

func stateValue(state, name string) string {
	for line := range strings.SplitSeq(state, "\n") {
		if value, ok := strings.CutPrefix(line, name+"="); ok {
			return value
		}
	}
	return ""
}
