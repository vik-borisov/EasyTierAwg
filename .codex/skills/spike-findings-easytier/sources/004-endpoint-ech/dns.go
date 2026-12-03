package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"strings"
	"time"
)

const (
	dnsHTTPS = 65
	dnsIN    = 1
	echKey   = 5
)

type dnsMode string

const (
	dnsKnown   dnsMode = "known_ech_config"
	dnsStale   dnsMode = "stale_ech_config"
	dnsCorrupt dnsMode = "corrupt_ech_config"
	dnsNoParam dnsMode = "https_rr_without_ech"
	dnsNoRR    dnsMode = "no_https_rr"
)

type dnsEvidence struct {
	Endpoint      string  `json:"endpoint"`
	Mode          dnsMode `json:"fixture_response"`
	QueryName     string  `json:"query_name"`
	QueryType     uint16  `json:"query_type"`
	ResponseBytes int     `json:"response_bytes"`
	RCode         int     `json:"rcode"`
	HTTPSRRCount  int     `json:"https_rr_count"`
	SvcPriority   uint16  `json:"svc_priority,omitempty"`
	SvcParamECH   bool    `json:"svcparam_ech_key_5_present"`
	ECHListBytes  int     `json:"ech_config_list_bytes"`
	ECHListSHA256 string  `json:"ech_config_list_sha256,omitempty"`
}

func dnsQuestion(name string) ([]byte, error) {
	// Fixed transaction ID for the dedicated loopback socket. RD and QDCOUNT=1.
	query := []byte{0x44, 0x33, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil, errors.New("invalid lab DNS name")
		}
		query = append(query, byte(len(label)))
		query = append(query, label...)
	}
	query = append(query, 0)
	query = binary.BigEndian.AppendUint16(query, dnsHTTPS)
	return binary.BigEndian.AppendUint16(query, dnsIN), nil
}

func dnsResponse(query []byte, mode dnsMode, config []byte) []byte {
	response := append([]byte(nil), query...)
	// QR, AA, RD, and NOERROR. One question and either zero or one answer.
	response[2] = 0x85
	if mode == dnsNoRR {
		return response
	}
	response[7] = 1
	rdata := []byte{0, 1, 0} // SvcPriority=1 and TargetName=".".
	if config != nil {
		rdata = binary.BigEndian.AppendUint16(rdata, echKey)
		rdata = binary.BigEndian.AppendUint16(rdata, uint16(len(config)))
		rdata = append(rdata, config...)
	}
	response = append(response, 0xc0, 0x0c) // Owner name points to the question.
	response = binary.BigEndian.AppendUint16(response, dnsHTTPS)
	response = binary.BigEndian.AppendUint16(response, dnsIN)
	response = binary.BigEndian.AppendUint32(response, 30)
	response = binary.BigEndian.AppendUint16(response, uint16(len(rdata)))
	return append(response, rdata...)
}

func parseDNSResponse(response, query []byte, observed *dnsEvidence) ([]byte, error) {
	observed.ResponseBytes = len(response)
	if len(response) < len(query) || !bytes.Equal(response[:2], query[:2]) ||
		response[2]&0x82 != 0x80 || binary.BigEndian.Uint16(response[4:6]) != 1 ||
		!bytes.Equal(response[12:len(query)], query[12:]) {
		return nil, errors.New("invalid DNS response header or question")
	}
	observed.RCode = int(response[3] & 15)
	count := int(binary.BigEndian.Uint16(response[6:8]))
	if observed.RCode != 0 || count > 1 {
		return nil, errors.New("unexpected DNS response code or answer count")
	}
	answers := response[len(query):]
	if count == 0 && len(answers) == 0 {
		return nil, nil
	}
	if count != 1 || len(answers) < 15 || !bytes.Equal(answers[:2], []byte{0xc0, 0x0c}) ||
		binary.BigEndian.Uint16(answers[2:4]) != dnsHTTPS ||
		binary.BigEndian.Uint16(answers[4:6]) != dnsIN ||
		int(binary.BigEndian.Uint16(answers[10:12])) != len(answers)-12 {
		return nil, errors.New("invalid synthetic HTTPS resource record")
	}
	observed.HTTPSRRCount = 1
	observed.SvcPriority = binary.BigEndian.Uint16(answers[12:14])
	if observed.SvcPriority != 1 || answers[14] != 0 {
		return nil, errors.New("unexpected HTTPS SvcPriority or TargetName")
	}
	params := byteReader(answers[15:])
	if len(params) == 0 {
		return nil, nil
	}
	key, err := params.take(2)
	if err != nil || binary.BigEndian.Uint16(key) != echKey {
		return nil, errors.New("expected HTTPS SvcParam ech (key 5)")
	}
	config, err := params.vector(2)
	if err != nil || len(config) == 0 || len(params) != 0 {
		return nil, errors.New("invalid ECH SvcParam value")
	}
	observed.SvcParamECH = true
	observed.ECHListBytes = len(config)
	observed.ECHListSHA256 = digest(config)
	return config, nil
}

func resolveHTTPS(name string, mode dnsMode, published []byte) (dnsEvidence, []byte, error) {
	observed := dnsEvidence{Mode: mode, QueryName: name, QueryType: dnsHTTPS}
	query, err := dnsQuestion(name)
	if err != nil {
		return observed, nil, err
	}
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return observed, nil, err
	}
	defer listener.Close()
	dnsAddress := listener.LocalAddr().(*net.UDPAddr)
	observed.Endpoint = dnsAddress.String()
	client, err := net.DialUDP("udp4", nil, dnsAddress)
	if err != nil {
		return observed, nil, err
	}
	defer client.Close()
	deadline := time.Now().Add(ioTimeout)
	if err := listener.SetDeadline(deadline); err != nil {
		return observed, nil, err
	}
	if err := client.SetDeadline(deadline); err != nil {
		return observed, nil, err
	}
	done := make(chan error, 1)
	go func() {
		var buffer [512]byte
		size, from, err := listener.ReadFromUDP(buffer[:])
		if err == nil {
			if bytes.Equal(buffer[:size], query) {
				_, err = listener.WriteToUDP(dnsResponse(buffer[:size], mode, published), from)
			} else {
				err = errors.New("unexpected DNS question")
			}
		}
		done <- err
	}()
	if _, err := client.Write(query); err != nil {
		return observed, nil, err
	}
	var response [512]byte
	size, err := client.Read(response[:])
	if err != nil {
		return observed, nil, err
	}
	if err := <-done; err != nil {
		return observed, nil, err
	}
	config, err := parseDNSResponse(response[:size], query, &observed)
	return observed, config, err
}
