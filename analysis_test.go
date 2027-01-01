package main

import (
	"encoding/binary"
	"io"
	"strings"
	"testing"
)

func testRows(t *testing.T) []Socket {
	t.Helper()
	lines := []string{
		"0: 0100007F:0050 00000000:0000 0A 00000000:00000002 00:00000000 00000000 0 0 42",
		"1: 0100007F:0050 0200007F:1234 01 00000003:00000005 00:00000000 00000000 1000 0 43",
		"2: 00000000:0035 00000000:0000 07 00000001:00000001 00:00000000 00000000 1000 0 44",
	}
	var rows []Socket
	for i, line := range lines {
		table := socketTables[0]
		if i == 2 {
			table = socketTables[2]
		}
		row, err := parseInternetLine(line, table, binary.LittleEndian)
		if err != nil {
			t.Fatal(err)
		}
		rows = append(rows, row)
	}
	unix, err := parseUnixLine("0: 00000001 00000000 00010000 0001 01 45 /run/test.sock")
	if err != nil {
		t.Fatal(err)
	}
	return append(rows, unix)
}

func TestCombinedFilters(t *testing.T) {
	rows := testRows(t)
	config, _, err := parseFlags([]string{"--protocol", "tcp", "--state", "established",
		"--uid", "1000", "--local-port", "80", "--remote", "127.0.0.0/8"}, io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	summary, selected := summarize(rows, config)
	if summary.Records != 4 || len(selected) != 1 || selected[0].Inode != 43 {
		t.Fatalf("summary=%+v selected=%+v", summary, selected)
	}
}

func TestListenerFilter(t *testing.T) {
	config := defaultConfig()
	config.Listen = true
	_, selected := summarize(testRows(t), config)
	if len(selected) != 2 {
		t.Fatalf("selected=%+v", selected)
	}
}

func TestQueueSummaryExcludesBacklog(t *testing.T) {
	summary, _ := summarize(testRows(t), defaultConfig())
	tcp := summary.Tables["tcp"]
	if tcp.QueueRows != 1 || tcp.TxBytes != 3 || tcp.RxBytes != 5 || tcp.Records != 2 {
		t.Fatalf("bad queue summary: %+v", tcp)
	}
}

func TestQueueSorting(t *testing.T) {
	rows := testRows(t)
	sortSockets(rows, "rx")
	if rows[0].Inode != 43 || rows[len(rows)-1].Family != "unix" {
		t.Fatalf("unexpected sort result: %+v", rows)
	}
}

func TestSnapshotDiff(t *testing.T) {
	rows := testRows(t)
	previous := []Socket{rows[0], rows[1], rows[2]}
	current := []Socket{rows[0], rows[1], rows[3]}
	current[1].State = "CLOSE_WAIT"
	sources := []SourceStatus{
		{Name: "tcp", Status: "ok"}, {Name: "udp", Status: "ok"},
		{Name: "unix", Status: "ok"},
	}
	changes := compareSnapshots(previous, current, sources, sources)
	if changes.Appeared != 1 || changes.Disappeared != 1 || changes.StateChanges != 1 {
		t.Fatalf("changes=%+v", changes)
	}
}

func TestDiffExcludesPartialSources(t *testing.T) {
	rows := testRows(t)
	previous := []Socket{rows[0]}
	before := []SourceStatus{{Name: "tcp", Status: "ok"}}
	after := []SourceStatus{{Name: "tcp", Status: "partial"}}
	changes := compareSnapshots(previous, nil, before, after)
	if changes.Disappeared != 0 || len(changes.ComparedTables) != 0 {
		t.Fatalf("partial table falsely reported changes: %+v", changes)
	}
}

func TestLimitAndSummary(t *testing.T) {
	config := defaultConfig()
	config.Limit = 1
	collection := Collection{Rows: testRows(t)}
	snapshot := inventory(collection, config)
	if snapshot.Summary.Selected != 4 || len(snapshot.Sockets) != 1 || snapshot.Omitted != 3 {
		t.Fatalf("snapshot=%+v", snapshot)
	}
	config.SummaryOnly = true
	snapshot = inventory(collection, config)
	if len(snapshot.Sockets) != 0 || snapshot.Omitted != 4 {
		t.Fatalf("summary only failed: %+v", snapshot)
	}
}

func TestInvalidFlags(t *testing.T) {
	cases := [][]string{
		{"--protocol", "bogus"}, {"--local-port", "65536"}, {"--uid", "-2"},
		{"--count", "4"}, {"--watch", "10ms"}, {"--json", "--pretty", "--watch", "1s"},
		{"--local", "wrong"}, {"--sort", "wrong"}, {"--limit", "0"},
		{"--netns-pid", "3", "--sockstat-path", "/tmp/file"},
	}
	for _, args := range cases {
		if _, _, err := parseFlags(args, io.Discard); err == nil {
			t.Errorf("accepted invalid flags: %v", args)
		}
	}
}

func TestOwnerFilterEnablesScan(t *testing.T) {
	config, _, err := parseFlags([]string{"--pid", "1234"}, io.Discard)
	if err != nil || !config.Owners {
		t.Fatalf("config=%+v err=%v", config, err)
	}
}

func TestTerminalSafety(t *testing.T) {
	if got := terminalSafe("a\x1b[31m\n"); got != "a?[31m?" {
		t.Fatalf("unsanitized output: %q", got)
	}
	if got := limitedText(strings.Repeat("x", 40), 12); len(got) != 12 {
		t.Fatalf("text is too long: %q", got)
	}
}
