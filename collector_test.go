package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

func writeFixture(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
}

func symlinkFixture(t *testing.T, target, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Fatal(err)
	}
}

func makeProcess(t *testing.T, root string, pid int, targets map[int]string) {
	t.Helper()
	path := filepath.Join(root, strconv.Itoa(pid))
	fields := make([]string, 50)
	for index := range fields {
		fields[index] = "0"
	}
	fields[0] = "S"
	fields[19] = "500"
	writeFixture(t, filepath.Join(path, "stat"), strconv.Itoa(pid)+" (test ) worker) "+strings.Join(fields, " "))
	writeFixture(t, filepath.Join(path, "comm"), "test worker\n")
	writeFixture(t, filepath.Join(path, "status"), "Uid: 1000 1000 1000 1000\n")
	writeFixture(t, filepath.Join(path, "cgroup"), "0::/system.slice/test.service\n")
	for fd, target := range targets {
		symlinkFixture(t, target, filepath.Join(path, "fd", strconv.Itoa(fd)))
	}
}

func makeProcFixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	writeFixture(t, filepath.Join(root, "net", "sockstat"), "sockets: used 2\nTCP: inuse 1 mem 2\n")
	writeFixture(t, filepath.Join(root, "net", "tcp"), internetHeader+
		"0: 00000000:0050 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 42\n")
	writeFixture(t, filepath.Join(root, "net", "unix"),
		"Num RefCount Protocol Flags Type St Inode Path\n0: 00000001 00000000 00010000 0001 01 43 /run/test.sock\n")
	symlinkFixture(t, "net:[99]", filepath.Join(root, "self", "ns", "net"))
	makeProcess(t, root, 101, map[int]string{3: "socket:[42]", 4: "socket:[42]", 5: "/dev/null"})
	makeProcess(t, root, 102, map[int]string{8: "socket:[42]", 9: "socket:[43]"})
	return root
}

func TestOwnerMappingMultipleProcessesAndFDs(t *testing.T) {
	root := makeProcFixture(t)
	config := defaultConfig()
	config.ProcRoot = root
	config.Owners = true
	collection, err := collect(context.Background(), config)
	if err != nil {
		t.Fatal(err)
	}
	if len(collection.Rows) != 2 || len(collection.Rows[0].Owners) != 2 ||
		len(collection.Rows[0].Owners[0].FDs) != 2 || collection.Rows[0].Owners[0].Unit != "test.service" {
		t.Fatalf("unexpected owner map: %+v", collection.Rows)
	}
	if collection.Snapshot.OwnerCoverage.MatchedSockets != 2 ||
		collection.Snapshot.OwnerCoverage.UnmatchedInodes != 0 {
		t.Fatalf("coverage=%+v", collection.Snapshot.OwnerCoverage)
	}
}

func TestMissingOptionalSources(t *testing.T) {
	config := defaultConfig()
	config.ProcRoot = makeProcFixture(t)
	config.Strict = true
	collection, err := collect(context.Background(), config)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, status := range collection.Snapshot.Sources {
		if status.Name == "sockstat6" && status.Status == "missing" {
			found = true
		}
	}
	if !found {
		t.Fatal("missing source not reported")
	}
}

func TestStrictRejectsMalformedTable(t *testing.T) {
	config := defaultConfig()
	config.ProcRoot = makeProcFixture(t)
	config.Strict = true
	writeFixture(t, filepath.Join(config.ProcRoot, "net", "tcp"), internetHeader+"invalid\n")
	if _, err := collect(context.Background(), config); err == nil {
		t.Fatal("strict mode accepted a malformed table")
	}
}

func TestNoReadableSources(t *testing.T) {
	config := defaultConfig()
	config.ProcRoot = t.TempDir()
	if _, err := collect(context.Background(), config); err == nil {
		t.Fatal("empty tree should fail")
	}
}

func TestNamespacePIDFixture(t *testing.T) {
	root := makeProcFixture(t)
	makeProcess(t, root, 200, map[int]string{3: "socket:[44]"})
	path := filepath.Join(root, "200")
	writeFixture(t, filepath.Join(path, "net", "tcp"), internetHeader+
		"0: 00000000:1234 00000000:0000 0A 00000000:00000000 00:00000000 00000000 1000 0 44\n")
	symlinkFixture(t, "net:[200]", filepath.Join(path, "ns", "net"))
	config := defaultConfig()
	config.ProcRoot = root
	config.NamespacePID = 200
	collection, err := collect(context.Background(), config)
	if err != nil || len(collection.Rows) != 1 {
		t.Fatalf("rows=%+v error=%v", collection.Rows, err)
	}
	if collection.Snapshot.Namespace != "net:[200]" || collection.Rows[0].Inode != 44 {
		t.Fatalf("incorrect namespace result: %+v", collection)
	}
}

func TestWatchProducesJSONLines(t *testing.T) {
	config := defaultConfig()
	config.ProcRoot = makeProcFixture(t)
	config.JSON = true
	config.Watch = 50 * time.Millisecond
	config.Count = 2
	var output bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := run(ctx, config, &output); err != nil {
		t.Fatal(err)
	}
	scanner := bufio.NewScanner(&output)
	count := 0
	for scanner.Scan() {
		count++
		var snapshot Snapshot
		if err := json.Unmarshal(scanner.Bytes(), &snapshot); err != nil {
			t.Fatal(err)
		}
		if snapshot.Summary.Records != 2 {
			t.Fatalf("snapshot=%+v", snapshot)
		}
		if count == 2 && snapshot.Changes == nil {
			t.Fatal("watch result did not contain changes")
		}
	}
	if count != 2 || scanner.Err() != nil {
		t.Fatalf("count=%d error=%v", count, scanner.Err())
	}
}

func TestLiveLoopbackSocket(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux procfs only")
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Skipf("loopback unavailable: %v", err)
	}
	defer listener.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	config := defaultConfig()
	config.Owners = true
	config.Listen = true
	config.LocalPort = port
	config.Protocols = map[string]bool{"tcp4": true}
	config.OwnerPID = os.Getpid()
	collection, err := collect(context.Background(), config)
	if err != nil {
		t.Fatal(err)
	}
	_, selected := summarize(collection.Rows, config)
	if len(selected) == 0 {
		t.Fatalf("loopback listener on port %d not found with owner", port)
	}
	for _, row := range selected {
		if row.Local != nil && int(row.Local.Port) == port && row.State == "LISTEN" {
			return
		}
	}
	t.Fatal("matching listener has unexpected state or port")
}
