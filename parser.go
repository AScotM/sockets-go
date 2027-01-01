package main

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"
	"unicode"
)

const maxRecordBytes = 1024 * 1024
const maxIssues = 8

func recordIssue(source *SourceStatus, err error) {
	source.Skipped++
	source.Status = "partial"
	if len(source.Issues) < maxIssues {
		source.Issues = append(source.Issues, err.Error())
	}
}

func scannerFor(reader io.Reader) *bufio.Scanner {
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 4096), maxRecordBytes)
	return scanner
}

func parseUnsigned(value string, base int, bits int, label string) (uint64, error) {
	result, err := strconv.ParseUint(value, base, bits)
	if err != nil {
		return 0, fmt.Errorf("invalid %s %q", label, value)
	}
	return result, nil
}

func parseHexPair(value string, bits int, label string) (uint64, uint64, error) {
	left, right, found := strings.Cut(value, ":")
	if !found {
		return 0, 0, fmt.Errorf("invalid %s pair %q", label, value)
	}
	first, err := parseUnsigned(left, 16, bits, label)
	if err != nil {
		return 0, 0, err
	}
	second, err := parseUnsigned(right, 16, bits, label)
	if err != nil {
		return 0, 0, err
	}
	return first, second, nil
}

func parseEndpoint(value string, family string, order binary.ByteOrder) (*Endpoint, error) {
	addressHex, portHex, found := strings.Cut(value, ":")
	if !found || len(portHex) != 4 {
		return nil, fmt.Errorf("invalid endpoint %q", value)
	}
	port, err := parseUnsigned(portHex, 16, 16, "port")
	if err != nil {
		return nil, err
	}
	addressBytes, err := hex.DecodeString(addressHex)
	if err != nil {
		return nil, fmt.Errorf("invalid address %q", addressHex)
	}
	var address netip.Addr
	switch family {
	case "ipv4":
		if len(addressBytes) != 4 {
			return nil, fmt.Errorf("invalid IPv4 length")
		}
		var decoded [4]byte
		value32 := binary.BigEndian.Uint32(addressBytes)
		order.PutUint32(decoded[:], value32)
		address = netip.AddrFrom4(decoded)
	case "ipv6":
		if len(addressBytes) != 16 {
			return nil, fmt.Errorf("invalid IPv6 length")
		}
		var decoded [16]byte
		for offset := 0; offset < 16; offset += 4 {
			word := binary.BigEndian.Uint32(addressBytes[offset:offset+4])
			order.PutUint32(decoded[offset:offset+4], word)
		}
		address = netip.AddrFrom16(decoded)
	default:
		return nil, fmt.Errorf("unsupported family %q", family)
	}
	return &Endpoint{Address: address, Port: uint16(port)}, nil
}

var tcpStates = map[uint64]string{
	1: "ESTABLISHED",
	2: "SYN_SENT",
	3: "SYN_RECV",
	4: "FIN_WAIT1",
	5: "FIN_WAIT2",
	6: "TIME_WAIT",
	7: "CLOSE",
	8: "CLOSE_WAIT",
	9: "LAST_ACK",
	10: "LISTEN",
	11: "CLOSING",
	12: "NEW_SYN_RECV",
}

func internetState(protocol string, code uint64) string {
	if protocol == "tcp" {
		if state, found := tcpStates[code]; found {
			return state
		}
	} else {
		switch code {
		case 1:
			return "ESTABLISHED"
		case 7:
			return "UNCONN"
		}
	}
	return fmt.Sprintf("UNKNOWN_%02X", code)
}

func parseInternetLine(line string, table Table, order binary.ByteOrder) (Socket, error) {
	fields := strings.Fields(line)
	if len(fields) < 10 {
		return Socket{}, fmt.Errorf("expected at least ten columns")
	}
	if !strings.HasSuffix(fields[0], ":") {
		return Socket{}, fmt.Errorf("invalid row slot")
	}
	if _, err := parseUnsigned(strings.TrimSuffix(fields[0], ":"), 10, 64, "slot"); err != nil {
		return Socket{}, err
	}
	local, err := parseEndpoint(fields[1], table.Family, order)
	if err != nil {
		return Socket{}, err
	}
	remote, err := parseEndpoint(fields[2], table.Family, order)
	if err != nil {
		return Socket{}, err
	}
	state, err := parseUnsigned(fields[3], 16, 8, "state")
	if err != nil {
		return Socket{}, err
	}
	tx, rx, err := parseHexPair(fields[4], 64, "queue")
	if err != nil {
		return Socket{}, err
	}
	timer, ticks, err := parseHexPair(fields[5], 64, "timer")
	if err != nil {
		return Socket{}, err
	}
	retransmits, err := parseUnsigned(fields[6], 16, 64, "retransmit count")
	if err != nil {
		return Socket{}, err
	}
	uid, err := parseUnsigned(fields[7], 10, 64, "UID")
	if err != nil {
		return Socket{}, err
	}
	inode, err := parseUnsigned(fields[9], 10, 64, "inode")
	if err != nil {
		return Socket{}, err
	}
	socket := Socket{
		Table: table.Name, Protocol: table.Protocol, Family: table.Family,
		State: internetState(table.Protocol, state), StateCode: state,
		Local: local, Remote: remote, TxQueue: ptr(tx), RxQueue: ptr(rx),
		UID: ptr(uid), Inode: inode, Timer: ptr(timer), TimerTicks: ptr(ticks),
		QueueUnit: "bytes",
	}
	if table.Protocol == "tcp" {
		if socket.State == "LISTEN" {
			socket.QueueUnit = "listen_backlog"
		}
		socket.Retransmits = ptr(retransmits)
	}
	if (table.Protocol == "udp" || table.Protocol == "udplite") && len(fields) >= 13 {
		drops, err := parseUnsigned(fields[12], 10, 64, "drops")
		if err != nil {
			return Socket{}, err
		}
		socket.Drops = ptr(drops)
	}
	return socket, nil
}

func takeFields(line string, count int) ([]string, string) {
	fields := make([]string, 0, count)
	for len(fields) < count {
		line = strings.TrimLeftFunc(line, unicode.IsSpace)
		if line == "" {
			return fields, ""
		}
		end := strings.IndexFunc(line, unicode.IsSpace)
		if end < 0 {
			fields = append(fields, line)
			return fields, ""
		}
		fields = append(fields, line[:end])
		line = line[end:]
	}
	return fields, strings.TrimLeftFunc(line, unicode.IsSpace)
}

func unixType(code uint64) string {
	switch code {
	case 1:
		return "STREAM"
	case 2:
		return "DGRAM"
	case 3:
		return "RAW"
	case 4:
		return "RDM"
	case 5:
		return "SEQPACKET"
	default:
		return fmt.Sprintf("UNKNOWN_%04X", code)
	}
}

func unixState(code, flags uint64) string {
	if flags&0x10000 != 0 {
		return "LISTEN"
	}
	switch code {
	case 0:
		return "FREE"
	case 1:
		return "UNCONN"
	case 2:
		return "CONNECTING"
	case 3:
		return "CONNECTED"
	case 4:
		return "DISCONNECTING"
	default:
		return fmt.Sprintf("UNKNOWN_%02X", code)
	}
}

func parseUnixLine(line string) (Socket, error) {
	fields, path := takeFields(line, 7)
	if len(fields) < 7 {
		return Socket{}, fmt.Errorf("expected seven UNIX socket columns")
	}
	refs, err := parseUnsigned(fields[1], 16, 64, "UNIX reference count")
	if err != nil {
		return Socket{}, err
	}
	flags, err := parseUnsigned(fields[3], 16, 64, "UNIX flags")
	if err != nil {
		return Socket{}, err
	}
	typeCode, err := parseUnsigned(fields[4], 16, 16, "UNIX type")
	if err != nil {
		return Socket{}, err
	}
	state, err := parseUnsigned(fields[5], 16, 8, "UNIX state")
	if err != nil {
		return Socket{}, err
	}
	inode, err := parseUnsigned(fields[6], 10, 64, "inode")
	if err != nil {
		return Socket{}, err
	}
	return Socket{
		Table: "unix", Protocol: "unix", Family: "unix",
		State: unixState(state, flags), StateCode: state,
		Inode: inode, Path: path, UnixType: unixType(typeCode),
		UnixFlags: ptr(flags), UnixRefs: ptr(refs),
	}, nil
}

func validHeader(line string, table Table) bool {
	fields := strings.Fields(line)
	if len(fields) == 0 {
		return false
	}
	if table.Name == "unix" {
		return fields[0] == "Num" && strings.Contains(line, "Inode")
	}
	return fields[0] == "sl" && strings.Contains(line, "local_address") &&
		(strings.Contains(line, "rem_address") || strings.Contains(line, "remote_address"))
}

func parseSocketTable(reader io.Reader, table Table, order binary.ByteOrder) ([]Socket, SourceStatus) {
	source := SourceStatus{Name: table.Name, Status: "ok"}
	result := make([]Socket, 0)
	scanner := scannerFor(reader)
	lineNumber := 0
	headerFound := false
	for scanner.Scan() {
		lineNumber++
		line := scanner.Text()
		if strings.TrimSpace(line) == "" {
			continue
		}
		if !headerFound {
			headerFound = true
			if !validHeader(line, table) {
				recordIssue(&source, fmt.Errorf("line %d: unexpected header", lineNumber))
			}
			continue
		}
		var socket Socket
		var err error
		if table.Name == "unix" {
			socket, err = parseUnixLine(line)
		} else {
			socket, err = parseInternetLine(line, table, order)
		}
		if err != nil {
			recordIssue(&source, fmt.Errorf("line %d: %w", lineNumber, err))
			continue
		}
		result = append(result, socket)
	}
	if !headerFound {
		recordIssue(&source, fmt.Errorf("missing header"))
	}
	if err := scanner.Err(); err != nil {
		recordIssue(&source, err)
	}
	source.Records = len(result)
	return result, source
}

func memoryBytes(group string, key string, value int64, pageSize int) (int64, bool) {
	if value < 0 || pageSize <= 0 {
		return 0, false
	}
	switch {
	case (group == "TCP" || group == "UDP") && key == "mem":
		if value > int64(1<<63 - 1)/int64(pageSize) {
			return 0, false
		}
		return value * int64(pageSize), true
	case (group == "FRAG" || group == "FRAG6") && key == "memory":
		return value, true
	default:
		return 0, false
	}
}

func parseSockstat(reader io.Reader, name string, pageSize int) ([]CounterGroup, SourceStatus) {
	source := SourceStatus{Name: name, Status: "ok"}
	groups := make([]CounterGroup, 0)
	seen := make(map[string]bool)
	scanner := scannerFor(reader)
	lineNumber := 0
	for scanner.Scan() {
		lineNumber++
		fields := strings.Fields(scanner.Text())
		if len(fields) == 0 {
			continue
		}
		if !strings.HasSuffix(fields[0], ":") || len(fields) < 3 || len(fields)%2 == 0 {
			recordIssue(&source, fmt.Errorf("line %d: expected named key/value counters", lineNumber))
			continue
		}
		name := strings.TrimSuffix(fields[0], ":")
		if seen[name] {
			recordIssue(&source, fmt.Errorf("line %d: duplicate group %q", lineNumber, name))
			continue
		}
		seen[name] = true
		group := CounterGroup{Name: name, Values: make(map[string]int64)}
		for index := 1; index < len(fields); index += 2 {
			key := fields[index]
			if _, found := group.Values[key]; found {
				recordIssue(&source, fmt.Errorf("line %d: duplicate key %q", lineNumber, key))
				continue
			}
			value, err := strconv.ParseInt(fields[index+1], 10, 64)
			if err != nil {
				recordIssue(&source, fmt.Errorf("line %d: invalid value for %q", lineNumber, key))
				continue
			}
			group.Values[key] = value
			if converted, ok := memoryBytes(name, key, value, pageSize); ok {
				if group.Bytes == nil {
					group.Bytes = make(map[string]int64)
				}
				group.Bytes[key] = converted
			}
		}
		if len(group.Values) != 0 {
			groups = append(groups, group)
		}
	}
	if err := scanner.Err(); err != nil {
		recordIssue(&source, err)
	}
	if len(groups) == 0 {
		recordIssue(&source, fmt.Errorf("no valid counter groups"))
	}
	source.Records = len(groups)
	return groups, source
}
