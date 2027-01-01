package main

import (
	"encoding/binary"
	"strings"
	"testing"
)

const internetHeader = "sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n"

func TestEndpointIPv4(t *testing.T) {
	endpoint, err := parseEndpoint("0100007F:01BB", "ipv4", binary.LittleEndian)
	if err != nil || endpoint.String() != "127.0.0.1:443" {
		t.Fatalf("endpoint=%v error=%v", endpoint, err)
	}
	endpoint, err = parseEndpoint("7F000001:0050", "ipv4", binary.BigEndian)
	if err != nil || endpoint.String() != "127.0.0.1:80" {
		t.Fatalf("big-endian endpoint=%v error=%v", endpoint, err)
	}
}

func TestEndpointIPv6(t *testing.T) {
	cases := map[string]string{
		"00000000000000000000000001000000:0050": "[::1]:80",
		"B80D0120000000000000000001000000:01BB": "[2001:db8::1]:443",
		"0000000000000000FFFF00000100007F:0016": "[::ffff:127.0.0.1]:22",
	}
	for value, expected := range cases {
		endpoint, err := parseEndpoint(value, "ipv6", binary.LittleEndian)
		if err != nil || endpoint.String() != expected {
			t.Errorf("%s: endpoint=%v error=%v, expected %s", value, endpoint, err, expected)
		}
	}
}

func TestEndpointMalformed(t *testing.T) {
	for _, value := range []string{"foo", "GG000000:0050", "0100007F:FFFFF", "0000:0050"} {
		if _, err := parseEndpoint(value, "ipv4", binary.LittleEndian); err == nil {
			t.Errorf("accepted %q", value)
		}
	}
}

func TestTCPListener(t *testing.T) {
	line := "0: 0100007F:1F90 00000000:0000 0A 00000000:00000005 00:00000000 00000000 1000 0 42 1 0"
	socket, err := parseInternetLine(line, socketTables[0], binary.LittleEndian)
	if err != nil {
		t.Fatal(err)
	}
	if socket.State != "LISTEN" || socket.Inode != 42 || *socket.UID != 1000 ||
		*socket.RxQueue != 5 || socket.QueueUnit != "listen_backlog" {
		t.Fatalf("unexpected socket: %+v", socket)
	}
}

func TestTCPStateAndQueue(t *testing.T) {
	line := "1: 0100007F:1F90 0200007F:C001 01 0000000A:0000000F 01:00000010 00000002 1000 0 43 1 0"
	socket, err := parseInternetLine(line, socketTables[0], binary.LittleEndian)
	if err != nil {
		t.Fatal(err)
	}
	if socket.State != "ESTABLISHED" || *socket.TxQueue != 10 ||
		*socket.RxQueue != 15 || *socket.Retransmits != 2 || *socket.TimerTicks != 16 {
		t.Fatalf("unexpected values: %+v", socket)
	}
}

func TestUDPDropCount(t *testing.T) {
	line := "1: 00000000:0035 00000000:0000 07 00000000:00000020 00:00000000 00000000 0 0 56 2 0 7"
	socket, err := parseInternetLine(line, socketTables[2], binary.LittleEndian)
	if err != nil {
		t.Fatal(err)
	}
	if socket.State != "UNCONN" || socket.Drops == nil || *socket.Drops != 7 || socket.Retransmits != nil {
		t.Fatalf("unexpected UDP socket: %+v", socket)
	}
}

func TestUnixPaths(t *testing.T) {
	line := "0000000000000000: 00000002 00000000 00010000 0001 01 99 /run/a socket.sock"
	socket, err := parseUnixLine(line)
	if err != nil {
		t.Fatal(err)
	}
	if socket.Path != "/run/a socket.sock" || socket.State != "LISTEN" || socket.UnixType != "STREAM" {
		t.Fatalf("unexpected UNIX socket: %+v", socket)
	}
	abstract, err := parseUnixLine("0: 00000001 00000000 00000000 0002 01 100 @abstract")
	if err != nil || abstract.Path != "@abstract" {
		t.Fatalf("abstract path=%q error=%v", abstract.Path, err)
	}
}

func TestUnknownState(t *testing.T) {
	if state := internetState("tcp", 255); state != "UNKNOWN_FF" {
		t.Fatalf("state=%s", state)
	}
}

func TestMalformedRowIsReported(t *testing.T) {
	text := internetHeader + "bad row\n" +
		"0: 0100007F:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 42\n"
	rows, source := parseSocketTable(strings.NewReader(text), socketTables[0], binary.LittleEndian)
	if len(rows) != 1 || source.Status != "partial" || source.Skipped != 1 {
		t.Fatalf("rows=%d status=%+v", len(rows), source)
	}
}

func TestEmptyTableHeader(t *testing.T) {
	rows, source := parseSocketTable(strings.NewReader(internetHeader), socketTables[0], binary.LittleEndian)
	if len(rows) != 0 || source.Status != "ok" {
		t.Fatalf("unexpected source: %+v", source)
	}
	_, source = parseSocketTable(strings.NewReader(""), socketTables[0], binary.LittleEndian)
	if source.Status != "partial" {
		t.Fatalf("empty file status=%s", source.Status)
	}
}

func TestSockstatMemoryAndUnknownKeys(t *testing.T) {
	groups, source := parseSockstat(strings.NewReader(
		"sockets: used 10\nTCP: inuse 3 mem 2 future_counter 7\nFRAG: inuse 1 memory 500\n"), "sockstat", 65536)
	if source.Status != "ok" || len(groups) != 3 {
		t.Fatalf("groups=%v source=%+v", groups, source)
	}
	if groups[1].Bytes["mem"] != 131072 || groups[1].Values["future_counter"] != 7 ||
		groups[2].Bytes["memory"] != 500 {
		t.Fatalf("incorrect conversions: %+v", groups)
	}
}

func TestSockstatMissingIsNotZero(t *testing.T) {
	groups, source := parseSockstat(strings.NewReader("TCP: inuse 0 mem broken\n"), "sockstat", 4096)
	if source.Status != "partial" || groups[0].Values["inuse"] != 0 {
		t.Fatalf("unexpected values: %+v", groups)
	}
	if _, found := groups[0].Values["mem"]; found {
		t.Fatal("malformed counter was included")
	}
}

func TestMemoryOverflow(t *testing.T) {
	if _, ok := memoryBytes("TCP", "mem", int64(1<<63-1), 4096); ok {
		t.Fatal("overflowing conversion was accepted")
	}
}
