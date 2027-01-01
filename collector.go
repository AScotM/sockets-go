package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

type Collection struct {
	Snapshot Snapshot
	Rows     []Socket
}

func unavailableSource(name string, err error) SourceStatus {
	status := "unreadable"
	if errors.Is(err, os.ErrNotExist) {
		status = "missing"
	}
	return SourceStatus{Name: name, Status: status, Issues: []string{err.Error()}}
}

func readSocketTable(path string, table Table) ([]Socket, SourceStatus) {
	file, err := os.Open(path)
	if err != nil {
		return nil, unavailableSource(table.Name, err)
	}
	defer file.Close()
	return parseSocketTable(file, table, binary.NativeEndian)
}

func readSockstat(path, name string, pageSize int) ([]CounterGroup, SourceStatus) {
	file, err := os.Open(path)
	if err != nil {
		return nil, unavailableSource(name, err)
	}
	defer file.Close()
	return parseSockstat(file, name, pageSize)
}

func processStart(path string) (uint64, error) {
	data, err := os.ReadFile(filepath.Join(path, "stat"))
	if err != nil {
		return 0, err
	}
	text := string(data)
	closeParen := strings.LastIndex(text, ")")
	if closeParen < 0 {
		return 0, fmt.Errorf("invalid process stat")
	}
	fields := strings.Fields(text[closeParen+1:])
	if len(fields) < 20 {
		return 0, fmt.Errorf("incomplete process stat")
	}
	return strconv.ParseUint(fields[19], 10, 64)
}

func procUID(path string) *uint64 {
	data, err := os.ReadFile(filepath.Join(path, "status"))
	if err != nil {
		return nil
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "Uid:") {
			fields := strings.Fields(strings.TrimPrefix(line, "Uid:"))
			if len(fields) > 0 {
				value, err := strconv.ParseUint(fields[0], 10, 64)
				if err == nil {
					return ptr(value)
				}
			}
			break
		}
	}
	return nil
}

func processCgroup(path string) (string, string) {
	data, err := os.ReadFile(filepath.Join(path, "cgroup"))
	if err != nil {
		return "", ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "0::") {
			cgroup := strings.TrimPrefix(line, "0::")
			unit := ""
			for _, component := range strings.Split(cgroup, "/") {
				if strings.HasSuffix(component, ".service") || strings.HasSuffix(component, ".scope") {
					unit = component
				}
			}
			return cgroup, unit
		}
	}
	return "", ""
}

func socketInode(target string) (uint64, bool) {
	if !strings.HasPrefix(target, "socket:[") || !strings.HasSuffix(target, "]") {
		return 0, false
	}
	inode, err := strconv.ParseUint(target[len("socket:["):len(target)-1], 10, 64)
	return inode, err == nil && inode != 0
}

func scanOwners(ctx context.Context, root string, rows []Socket) (map[uint64][]Owner, OwnerCoverage, error) {
	coverage := OwnerCoverage{Enabled: true}
	wanted := make(map[uint64]bool)
	for _, row := range rows {
		if row.Inode != 0 {
			wanted[row.Inode] = true
		}
	}
	matches := make(map[uint64][]Owner)
	if len(wanted) == 0 {
		return matches, coverage, nil
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		coverage.Error = err.Error()
		coverage.UnmatchedInodes = len(wanted)
		return matches, coverage, nil
	}
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, coverage, err
		}
		pid, err := strconv.Atoi(entry.Name())
		if err != nil || pid <= 0 || !entry.IsDir() {
			continue
		}
		coverage.ProcessesSeen++
		path := filepath.Join(root, entry.Name())
		start, err := processStart(path)
		if err != nil {
			coverage.ProcessesSkipped++
			continue
		}
		fds, err := os.ReadDir(filepath.Join(path, "fd"))
		if err != nil {
			coverage.ProcessesSkipped++
			continue
		}
		byInode := make(map[uint64][]int)
		for _, fd := range fds {
			if err := ctx.Err(); err != nil {
				return nil, coverage, err
			}
			fdNumber, err := strconv.Atoi(fd.Name())
			if err != nil || fdNumber < 0 {
				continue
			}
			target, err := os.Readlink(filepath.Join(path, "fd", fd.Name()))
			if err != nil {
				coverage.FDLinksSkipped++
				continue
			}
			inode, valid := socketInode(target)
			if valid && wanted[inode] {
				byInode[inode] = append(byInode[inode], fdNumber)
			}
		}
		if len(byInode) == 0 {
			coverage.ProcessesRead++
			continue
		}
		command, _ := os.ReadFile(filepath.Join(path, "comm"))
		uid := procUID(path)
		cgroup, unit := processCgroup(path)
		currentStart, err := processStart(path)
		if err != nil || currentStart != start {
			coverage.ProcessesSkipped++
			continue
		}
		coverage.ProcessesRead++
		for inode, descriptors := range byInode {
			sort.Ints(descriptors)
			owner := Owner{
				PID: pid, Command: strings.TrimSuffix(string(command), "\n"),
				UID: uid, Cgroup: cgroup, Unit: unit, FDs: descriptors,
			}
			matches[inode] = append(matches[inode], owner)
		}
	}
	for inode := range matches {
		owners := matches[inode]
		sort.Slice(owners, func(i, j int) bool {
			return owners[i].PID < owners[j].PID
		})
		matches[inode] = owners
	}
	coverage.UnmatchedInodes = len(wanted) - len(matches)
	for _, row := range rows {
		if len(matches[row.Inode]) != 0 {
			coverage.MatchedSockets++
		}
	}
	return matches, coverage, nil
}

func namespaceLink(root string, pid int) string {
	name := "self"
	if pid > 0 {
		name = strconv.Itoa(pid)
	}
	link, _ := os.Readlink(filepath.Join(root, name, "ns", "net"))
	return link
}

func collect(ctx context.Context, config Config) (Collection, error) {
	started := time.Now()
	collection := Collection{
		Snapshot: Snapshot{
			Version: version, Timestamp: started,
			NamespacePID: config.NamespacePID,
			PageSize: os.Getpagesize(),
			Sockstat: Sockstat{IPv4: []CounterGroup{}, IPv6: []CounterGroup{}},
			Sources: make([]SourceStatus, 0),
			Sockets: []Socket{},
		},
		Rows: make([]Socket, 0),
	}
	if err := ctx.Err(); err != nil {
		return collection, err
	}
	root := config.ProcRoot
	netRoot := filepath.Join(root, "net")
	var namespaceStart uint64
	if config.NamespacePID > 0 {
		processPath := filepath.Join(root, strconv.Itoa(config.NamespacePID))
		identity, err := processStart(processPath)
		if err != nil {
			return collection, fmt.Errorf("namespace process: %w", err)
		}
		namespaceStart = identity
		collection.Snapshot.NamespaceStartTicks = identity
		netRoot = filepath.Join(processPath, "net")
	}
	collection.Snapshot.Namespace = namespaceLink(root, config.NamespacePID)

	sockstatPath := config.SockstatPath
	if sockstatPath == "" {
		sockstatPath = filepath.Join(netRoot, "sockstat")
	}
	sockstat6Path := config.Sockstat6Path
	if sockstat6Path == "" {
		sockstat6Path = filepath.Join(netRoot, "sockstat6")
	}
	ipv4, status := readSockstat(sockstatPath, "sockstat", collection.Snapshot.PageSize)
	collection.Snapshot.Sockstat.IPv4 = ipv4
	collection.Snapshot.Sources = append(collection.Snapshot.Sources, status)
	ipv6, status := readSockstat(sockstat6Path, "sockstat6", collection.Snapshot.PageSize)
	collection.Snapshot.Sockstat.IPv6 = ipv6
	collection.Snapshot.Sources = append(collection.Snapshot.Sources, status)
	for _, table := range socketTables {
		if err := ctx.Err(); err != nil {
			return collection, err
		}
		records, status := readSocketTable(filepath.Join(netRoot, table.Name), table)
		collection.Rows = append(collection.Rows, records...)
		collection.Snapshot.Sources = append(collection.Snapshot.Sources, status)
	}
	usable := false
	for _, status := range collection.Snapshot.Sources {
		if status.Status == "ok" || status.Records > 0 {
			usable = true
		}
		if config.Strict && (status.Status == "partial" || status.Status == "unreadable") {
			return collection, fmt.Errorf("source %s is %s: %s", status.Name, status.Status, strings.Join(status.Issues, "; "))
		}
	}
	if !usable {
		return collection, fmt.Errorf("no readable socket statistics or tables in %s", netRoot)
	}
	if config.Owners {
		matches, coverage, err := scanOwners(ctx, root, collection.Rows)
		if err != nil {
			return collection, err
		}
		collection.Snapshot.OwnerCoverage = coverage
		for i := range collection.Rows {
			collection.Rows[i].Owners = matches[collection.Rows[i].Inode]
		}
	}
	if config.NamespacePID > 0 {
		path := filepath.Join(root, strconv.Itoa(config.NamespacePID))
		end, err := processStart(path)
		if err != nil || end != namespaceStart {
			return collection, fmt.Errorf("namespace process disappeared or changed identity")
		}
		finalNamespace := namespaceLink(root, config.NamespacePID)
		if collection.Snapshot.Namespace != "" && finalNamespace != collection.Snapshot.Namespace {
			return collection, fmt.Errorf("target network namespace changed during collection")
		}
	}
	collection.Snapshot.DurationMS = float64(time.Since(started)) / float64(time.Millisecond)
	return collection, nil
}
