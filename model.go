package main

import (
	"fmt"
	"net/netip"
	"time"
)

const version = "4.0.0"

type Table struct {
	Name     string
	Protocol string
	Family   string
}

var socketTables = []Table{
	{"tcp", "tcp", "ipv4"},
	{"tcp6", "tcp", "ipv6"},
	{"udp", "udp", "ipv4"},
	{"udp6", "udp", "ipv6"},
	{"udplite", "udplite", "ipv4"},
	{"udplite6", "udplite", "ipv6"},
	{"raw", "raw", "ipv4"},
	{"raw6", "raw", "ipv6"},
	{"unix", "unix", "unix"},
}

type SourceStatus struct {
	Name    string   `json:"name"`
	Status  string   `json:"status"`
	Records int      `json:"records"`
	Skipped int      `json:"skipped"`
	Issues  []string `json:"issues,omitempty"`
}

type CounterGroup struct {
	Name   string           `json:"name"`
	Values map[string]int64 `json:"values"`
	Bytes  map[string]int64 `json:"memory_bytes,omitempty"`
}

type Sockstat struct {
	IPv4 []CounterGroup `json:"ipv4"`
	IPv6 []CounterGroup `json:"ipv6"`
}

type Endpoint struct {
	Address netip.Addr `json:"address"`
	Port    uint16     `json:"port"`
}

func (endpoint Endpoint) String() string {
	return netip.AddrPortFrom(endpoint.Address, endpoint.Port).String()
}

type Socket struct {
	Table      string    `json:"table"`
	Protocol   string    `json:"protocol"`
	Family     string    `json:"family"`
	State      string    `json:"state"`
	StateCode  uint64    `json:"state_code"`
	Local      *Endpoint `json:"local,omitempty"`
	Remote     *Endpoint `json:"remote,omitempty"`
	TxQueue    *uint64   `json:"tx_queue,omitempty"`
	RxQueue    *uint64   `json:"rx_queue,omitempty"`
	QueueUnit  string    `json:"queue_unit,omitempty"`
	UID        *uint64   `json:"uid,omitempty"`
	Inode      uint64    `json:"inode"`
	Timer      *uint64   `json:"timer_code,omitempty"`
	TimerTicks *uint64   `json:"timer_ticks,omitempty"`
	Retransmits *uint64  `json:"retransmits,omitempty"`
	Drops      *uint64   `json:"drops,omitempty"`
	UnixType   string    `json:"unix_type,omitempty"`
	UnixFlags  *uint64   `json:"unix_flags,omitempty"`
	UnixRefs   *uint64   `json:"unix_refcount,omitempty"`
	Path       string    `json:"path,omitempty"`
	Owners     []Owner   `json:"owners,omitempty"`
}

type Owner struct {
	PID     int    `json:"pid"`
	Command string `json:"command,omitempty"`
	UID     *uint64 `json:"uid,omitempty"`
	Cgroup  string `json:"cgroup,omitempty"`
	Unit    string `json:"unit,omitempty"`
	FDs     []int  `json:"fds"`
}

type OwnerCoverage struct {
	Enabled        bool `json:"enabled"`
	ProcessesSeen  int  `json:"processes_seen"`
	ProcessesRead  int  `json:"processes_read"`
	ProcessesSkipped int `json:"processes_skipped"`
	FDLinksSkipped int  `json:"fd_links_skipped"`
	MatchedSockets int  `json:"matched_sockets"`
	UnmatchedInodes int `json:"unmatched_inodes"`
	Error          string `json:"error,omitempty"`
}

type TableSummary struct {
	Records   int            `json:"records"`
	Selected  int            `json:"selected"`
	States    map[string]int `json:"states"`
	TxBytes   uint64         `json:"tx_queue_bytes"`
	RxBytes   uint64         `json:"rx_queue_bytes"`
	QueueRows int            `json:"queue_rows"`
}

type Summary struct {
	Records   int                     `json:"records"`
	Selected  int                     `json:"selected"`
	Tables    map[string]TableSummary `json:"tables"`
}

type ChangeSummary struct {
	ComparedTables []string `json:"compared_tables"`
	ExcludedTables []string `json:"excluded_tables"`
	Appeared       int      `json:"appeared"`
	Disappeared    int      `json:"disappeared"`
	StateChanges   int      `json:"state_changes"`
}

type Snapshot struct {
	Version       string        `json:"version"`
	Timestamp     time.Time     `json:"timestamp"`
	DurationMS    float64       `json:"duration_ms"`
	Namespace     string        `json:"network_namespace,omitempty"`
	NamespacePID  int           `json:"namespace_pid,omitempty"`
	NamespaceStartTicks uint64 `json:"namespace_start_ticks,omitempty"`
	PageSize      int           `json:"page_size"`
	Sockstat      Sockstat      `json:"sockstat"`
	Sources       []SourceStatus `json:"sources"`
	Summary       Summary       `json:"summary"`
	OwnerCoverage OwnerCoverage `json:"owner_coverage"`
	Changes       *ChangeSummary `json:"changes,omitempty"`
	Sockets       []Socket      `json:"sockets"`
	Omitted       int           `json:"omitted_sockets"`
}

func (socket Socket) localText() string {
	if socket.Local == nil {
		return socket.Path
	}
	return socket.Local.String()
}

func (socket Socket) remoteText() string {
	if socket.Remote == nil {
		return ""
	}
	return socket.Remote.String()
}

func (socket Socket) identity() string {
	return fmt.Sprintf("%s|%d|%q|%q", socket.Table, socket.Inode, socket.localText(), socket.remoteText())
}

func ptr[T any](value T) *T {
	return &value
}
