package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"syscall"
	"time"
)

type Config struct {
	ProcRoot      string
	SockstatPath  string
	Sockstat6Path string
	NamespacePID  int
	OwnerPID      int
	Owners        bool
	Protocols     map[string]bool
	Family        string
	States        map[string]bool
	UID           int64
	Local         AddressFilter
	Remote        AddressFilter
	LocalPort     int
	RemotePort    int
	Listen        bool
	Sort          string
	Limit         int
	All           bool
	SummaryOnly   bool
	Details       bool
	JSON          bool
	Pretty        bool
	Strict        bool
	Watch         time.Duration
	Count         int
}

func csvSet(value string, upper bool) map[string]bool {
	set := make(map[string]bool)
	for _, field := range strings.Split(value, ",") {
		item := strings.TrimSpace(field)
		if item != "" {
			if upper {
				item = strings.ToUpper(item)
			} else {
				item = strings.ToLower(item)
			}
			set[item] = true
		}
	}
	return set
}

func allowed(value string, options ...string) bool {
	for _, option := range options {
		if option == value {
			return true
		}
	}
	return false
}

func defaultConfig() Config {
	return Config{
		ProcRoot: "/proc", Family: "all", UID: -1,
		LocalPort: -1, RemotePort: -1, Sort: "protocol", Limit: 40,
	}
}

func parseFlags(args []string, output io.Writer) (Config, bool, error) {
	config := defaultConfig()
	flags := flag.NewFlagSet("sockets-go", flag.ContinueOnError)
	flags.SetOutput(output)
	var showVersion bool
	var protocols, states, local, remote string
	flags.StringVar(&config.ProcRoot, "proc-root", config.ProcRoot, "Procfs root (offline fixtures supported)")
	flags.StringVar(&config.SockstatPath, "sockstat-path", "", "Override sockstat path")
	flags.StringVar(&config.Sockstat6Path, "sockstat6-path", "", "Override sockstat6 path")
	flags.IntVar(&config.NamespacePID, "netns-pid", 0, "Inspect network namespace visible through this PID")
	flags.BoolVar(&config.Owners, "owners", false, "Resolve socket inodes to visible process FDs")
	flags.IntVar(&config.OwnerPID, "pid", 0, "Filter by owning PID; enables owner scan")
	flags.StringVar(&protocols, "protocol", "", "Comma-separated tcp,tcp4,tcp6,udp,udp4,udp6,udplite,raw,unix")
	flags.StringVar(&config.Family, "family", config.Family, "Address family: all, ipv4, ipv6, unix")
	flags.StringVar(&states, "state", "", "Comma-separated socket states (e.g. LISTEN,ESTABLISHED)")
	flags.Int64Var(&config.UID, "uid", config.UID, "Socket UID for internet sockets")
	flags.StringVar(&local, "local", "", "Local IP address or CIDR")
	flags.StringVar(&remote, "remote", "", "Remote IP address or CIDR")
	flags.IntVar(&config.LocalPort, "local-port", config.LocalPort, "Local TCP/UDP/UDPLite port")
	flags.IntVar(&config.RemotePort, "remote-port", config.RemotePort, "Remote TCP/UDP/UDPLite port")
	flags.BoolVar(&config.Listen, "listen", false, "Select TCP and UNIX listening sockets")
	flags.StringVar(&config.Sort, "sort", config.Sort, "Sort by protocol,local,remote,state,tx,rx,inode,owners")
	flags.IntVar(&config.Limit, "limit", config.Limit, "Maximum inventory rows")
	flags.BoolVar(&config.All, "all", false, "Show all matching inventory rows")
	flags.BoolVar(&config.SummaryOnly, "summary-only", false, "Hide inventory rows")
	flags.BoolVar(&config.Details, "details", false, "Show extra queue and owner details")
	flags.BoolVar(&config.JSON, "json", false, "Emit JSON objects, one per snapshot")
	flags.BoolVar(&config.Pretty, "pretty", false, "Pretty-print a single JSON snapshot")
	flags.BoolVar(&config.Strict, "strict", false, "Fail on malformed/unreadable sources (missing files allowed)")
	flags.DurationVar(&config.Watch, "watch", 0, "Refresh interval (e.g. 2s or 500ms)")
	flags.IntVar(&config.Count, "count", 0, "Maximum snapshots in watch mode")
	flags.BoolVar(&showVersion, "version", false, "Print version")
	flags.Usage = func() {
		fmt.Fprintf(output, "sockets-go %s: Linux socket diagnostics\n\nUsage: sockets-go [options]\n\n", version)
		flags.PrintDefaults()
	}
	if err := flags.Parse(args); err != nil {
		return config, false, err
	}
	if flags.NArg() != 0 {
		return config, false, fmt.Errorf("unexpected positional arguments: %v", flags.Args())
	}
	if showVersion {
		return config, true, nil
	}
	if config.ProcRoot == "" {
		return config, false, fmt.Errorf("proc root must not be empty")
	}
	if config.NamespacePID < 0 || config.OwnerPID < 0 {
		return config, false, fmt.Errorf("PID values must be nonnegative")
	}
	if config.NamespacePID > 0 && (config.SockstatPath != "" || config.Sockstat6Path != "") {
		return config, false, fmt.Errorf("namespace PID and sockstat path overrides cannot be combined")
	}
	if config.UID < -1 {
		return config, false, fmt.Errorf("UID must be nonnegative")
	}
	if config.LocalPort < -1 || config.LocalPort > 65535 || config.RemotePort < -1 || config.RemotePort > 65535 {
		return config, false, fmt.Errorf("ports must be between 0 and 65535")
	}
	if config.Limit <= 0 {
		return config, false, fmt.Errorf("limit must be positive")
	}
	if config.Count < 0 || config.Watch < 0 {
		return config, false, fmt.Errorf("count and watch must be nonnegative")
	}
	if config.Count > 0 && config.Watch == 0 && config.Count != 1 {
		return config, false, fmt.Errorf("multiple snapshots require --watch")
	}
	if config.Watch > 0 && config.Watch < 50*time.Millisecond {
		return config, false, fmt.Errorf("watch interval must be at least 50ms")
	}
	if config.Pretty && (!config.JSON || (config.Watch > 0 && config.Count != 1)) {
		return config, false, fmt.Errorf("--pretty requires a single JSON snapshot")
	}
	config.Family = strings.ToLower(config.Family)
	if !allowed(config.Family, "all", "ipv4", "ipv6", "unix") {
		return config, false, fmt.Errorf("invalid family %q", config.Family)
	}
	if !allowed(config.Sort, "protocol", "local", "remote", "state", "tx", "rx", "inode", "owners") {
		return config, false, fmt.Errorf("invalid sort %q", config.Sort)
	}
	config.Protocols = csvSet(protocols, false)
	for protocol := range config.Protocols {
		if !allowed(protocol, "all", "tcp", "tcp4", "tcp6", "udp", "udp4", "udp6",
			"udplite", "udplite4", "udplite6", "raw", "raw4", "raw6", "unix") {
			return config, false, fmt.Errorf("invalid protocol %q", protocol)
		}
	}
	config.States = csvSet(states, true)
	if local != "" {
		filter, err := parseAddressFilter(local)
		if err != nil {
			return config, false, fmt.Errorf("invalid local address filter: %w", err)
		}
		config.Local = filter
	}
	if remote != "" {
		filter, err := parseAddressFilter(remote)
		if err != nil {
			return config, false, fmt.Errorf("invalid remote address filter: %w", err)
		}
		config.Remote = filter
	}
	if config.OwnerPID > 0 || config.Sort == "owners" {
		config.Owners = true
	}
	return config, false, nil
}

func inventory(collection Collection, config Config) Snapshot {
	snapshot := collection.Snapshot
	summary, selected := summarize(collection.Rows, config)
	snapshot.Summary = summary
	sortSockets(selected, config.Sort)
	if config.SummaryOnly {
		snapshot.Sockets = []Socket{}
		snapshot.Omitted = len(selected)
	} else {
		if !config.All && len(selected) > config.Limit {
			snapshot.Omitted = len(selected) - config.Limit
			selected = selected[:config.Limit]
		}
		snapshot.Sockets = selected
	}
	return snapshot
}

func run(ctx context.Context, config Config, writer io.Writer) error {
	var previous Collection
	havePrevious := false
	for cycle := 0; ; cycle++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		current, err := collect(ctx, config)
		if err != nil {
			return err
		}
		if havePrevious && current.Snapshot.Namespace == previous.Snapshot.Namespace &&
			current.Snapshot.NamespaceStartTicks == previous.Snapshot.NamespaceStartTicks {
			changes := compareSnapshots(previous.Rows, current.Rows, previous.Snapshot.Sources, current.Snapshot.Sources)
			current.Snapshot.Changes = &changes
		} else if havePrevious && config.NamespacePID > 0 {
			return fmt.Errorf("the selected namespace PID or network namespace changed")
		}
		if err := writeSnapshot(writer, inventory(current, config), config); err != nil {
			return err
		}
		previous = current
		havePrevious = true
		if config.Watch == 0 || (config.Count > 0 && cycle+1 >= config.Count) {
			return nil
		}
		timer := time.NewTimer(config.Watch)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
}

func main() {
	config, showVersion, err := parseFlags(os.Args[1:], os.Stderr)
	if errors.Is(err, flag.ErrHelp) {
		return
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "sockets-go: %s\n", terminalSafe(err.Error()))
		os.Exit(2)
	}
	if showVersion {
		fmt.Println(version)
		return
	}
	if runtime.GOOS != "linux" {
		fmt.Fprintln(os.Stderr, "sockets-go: Linux procfs required")
		os.Exit(1)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, config, os.Stdout); err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, syscall.EPIPE) {
		fmt.Fprintf(os.Stderr, "sockets-go: %s\n", terminalSafe(err.Error()))
		os.Exit(1)
	}
}
